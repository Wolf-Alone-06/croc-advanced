package rendezvous

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"croc_advanced/pkg/ddr"
)

// WebTunnelTransport hiện thực HTTP RoundTripper với cơ chế chèn tiêu đề ngụy trang Probe-Resistant.
type WebTunnelTransport struct {
	SharedSecret []byte
	SessionID    string
	Underlying   http.RoundTripper
}

// ComputeWebTunnelToken computes:
// Hex(Trunc_16B(HMAC-SHA256(K_webtunnel, SecretPath_ASCII || ":" || Timestamp30s_DecimalASCII || ":" || Nonce_B64URL)))
func ComputeWebTunnelToken(key []byte, secretPath string, timestampStep int64, nonceB64URL string) string {
	msg := fmt.Sprintf("%s:%d:%s", secretPath, timestampStep, nonceB64URL)
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// RoundTrip chèn các tiêu đề xác thực X-Croc-Token và X-Croc-Session trước khi gửi yêu cầu.
func (w *WebTunnelTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("sinh nonce that bai: %w", err)
	}
	nonceStr := base64.RawURLEncoding.EncodeToString(nonce[:])

	nowStep := time.Now().Unix() / 30
	tokenHex := ComputeWebTunnelToken(w.SharedSecret, req.URL.Path, nowStep, nonceStr)

	outReq := req.Clone(req.Context())
	outReq.Header.Set("X-Croc-Nonce", nonceStr)
	outReq.Header.Set("X-Croc-Token", tokenHex)
	outReq.Header.Set("X-Croc-Session", w.SessionID)
	outReq.Header.Set("Upgrade", "websocket")
	outReq.Header.Set("Connection", "Upgrade")

	rt := w.Underlying
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(outReq)
}

// DeriveDynamicEndpointPath dẫn xuất đường dẫn WebTunnel xoay vòng mỗi Epoch 5 phút (300s)
// nhằm tránh dấu vết URL tĩnh trước bộ dò quét chủ động (Paper 09 E-DoH §8.2).
func DeriveDynamicEndpointPath(wtKey []byte, epoch int64) string {
	var epochBytes [8]byte
	binary.BigEndian.PutUint64(epochBytes[:], uint64(epoch))
	h := hmac.New(sha256.New, wtKey)
	h.Write([]byte("CROC_WT_PATH:"))
	h.Write(epochBytes[:])
	sum := h.Sum(nil)
	defer ddr.ZeroizeMemory(sum)
	return fmt.Sprintf("/assets/v2/%s.js", hex.EncodeToString(sum[:8]))
}

// MimicryProfile cho phép cấu hình vỏ bọc HTTP tĩnh thay vì cố định duy nhất một banner NGINX.
type MimicryProfile struct {
	ServerBanner   string        // Tiêu đề Server (mặc định "nginx/1.16.1")
	WelcomeHTML    string        // Nội dung trang chủ (mặc định trang chào NGINX 612 bytes)
	NotFoundHTML   string        // Nội dung trang 404
	NotAllowedHTML string        // Nội dung trang 405
	LastModified   string        // Giá trị Last-Modified
	ETag           string        // Giá trị ETag
	RequireHost    string        // Nếu đặt khác rỗng, yêu cầu Host khớp chính xác tên miền ngụy trang
	KeepAliveIdle             time.Duration // Thời gian chờ kết nối giữ sống HTTP/1.1 (mặc định 15s)
	MaxKeepAlive              int           // Số yêu cầu tối đa trên một kết nối keep-alive (mặc định 1000)
	KeepAliveJitter           int           // Biên độ nhiễu tùy chọn quanh MaxKeepAlive (mặc định 0 để khớp NGINX thật)
	MaxKeepAliveDuration      time.Duration // Trần tổng thời gian sống của một kết nối mimicry (chống Slowloris, mặc định 60s)
	MaxConcurrentMimicryConns int           // Giới hạn số kết nối keep-alive mimicry đồng thời (mặc định 256)
	MaxMimicryConnsPerIP      int           // Giới hạn kết nối mimicry đồng thời theo IP/tiền tố /64 (chống port-rotation DoS, mặc định 16)
}

const (
	defaultNginxWelcomeHTML = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
    body {
        width: 35em;
        margin: 0 auto;
        font-family: Tahoma, Verdana, Arial, sans-serif;
    }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`
	defaultNginx404HTML = `<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx/1.16.1</center>
</body>
</html>`
	defaultNginx405HTML = `<html>
<head><title>405 Not Allowed</title></head>
<body>
<center><h1>405 Not Allowed</h1></center>
<hr><center>nginx/1.16.1</center>
</body>
</html>`
)

// DefaultMimicryProfile trả về cấu hình ngụy trang tương thích ngược NGINX 1.16.1 (body 612B),
// đồng thời nâng trần keepalive_requests lên 1000 và áp dụng trần Slowloris (60s / 256 kết nối đồng thời).
func DefaultMimicryProfile() MimicryProfile {
	return MimicryProfile{
		ServerBanner:              "nginx/1.16.1",
		WelcomeHTML:               defaultNginxWelcomeHTML,
		NotFoundHTML:              defaultNginx404HTML,
		NotAllowedHTML:            defaultNginx405HTML,
		LastModified:              "Tue, 13 Aug 2019 10:00:00 GMT",
		ETag:                      `"5d528b70-264"`,
		KeepAliveIdle:             15 * time.Second,
		MaxKeepAlive:              1000,
		KeepAliveJitter:           0,
		MaxKeepAliveDuration:      60 * time.Second,
		MaxConcurrentMimicryConns: 256,
		MaxMimicryConnsPerIP:      16,
	}
}

// ModernNginxMimicryProfile cấu hình ngụy trang đồng bộ với NGINX hiện đại (`nginx/1.30.6`, `keepalive_requests 1000`),
// sử dụng LastModified/ETag và thân phản hồi 404/405 CRLF chuẩn xác của nginx/1.30.6.
func ModernNginxMimicryProfile(serverBanner string) MimicryProfile {
	if strings.TrimSpace(serverBanner) == "" {
		serverBanner = "nginx/1.30.6"
	}
	return MimicryProfile{
		ServerBanner:              serverBanner,
		WelcomeHTML:               defaultNginxWelcomeHTML,
		NotFoundHTML:              fmt.Sprintf("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n", serverBanner),
		NotAllowedHTML:            fmt.Sprintf("<html>\r\n<head><title>405 Not Allowed</title></head>\r\n<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n", serverBanner),
		LastModified:              "Tue, 10 Nov 2026 00:00:00 GMT",
		ETag:                      `"69112c80-264"`,
		KeepAliveIdle:             15 * time.Second,
		MaxKeepAlive:              1000,
		KeepAliveJitter:           0,
		MaxKeepAliveDuration:      60 * time.Second,
		MaxConcurrentMimicryConns: 256,
		MaxMimicryConnsPerIP:      16,
	}
}

// resolveConnectionKeepAliveCap sinh ngưỡng yêu cầu tối đa cho từng kết nối riêng biệt trong [maxKA-jitter, maxKA+jitter].
func resolveConnectionKeepAliveCap(maxKA, jitter int) int {
	if maxKA <= 0 {
		maxKA = 1000
	}
	if jitter <= 0 {
		return maxKA
	}
	span := int64(2*jitter + 1)
	n, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return maxKA
	}
	capVal := maxKA - jitter + int(n.Int64())
	if capVal < 1 {
		return 1
	}
	return capVal
}

// WebTunnelServer quản lý cơ chế Legitimate Server Mimicry, kiểm tra Anti-Replay và nâng cấp socket (VULN-01/04/08/11).
type WebTunnelServer struct {
	SharedSecret       []byte                                // Khóa bí mật đối xứng bảo vệ Relay trước Active Probing
	EndpointPath       string                                // Đường dẫn WebSocket hợp lệ (mặc định "/api/v1/telemetry/stream")
	DynamicPathMode    bool                                  // Bật cơ chế xoay vòng EndpointPath theo Epoch 5 phút
	Profile            MimicryProfile                        // Cấu hình HTTP Mimicry & Persistent Keep-Alive
	OnUpgrade          func(conn net.Conn, sessionID string) // Callback khi bắt tay nâng cấp thành công
	replayMu           sync.Mutex                            // Khóa bảo vệ bộ nhớ đệm chống Replay, SharedSecret và cấu hình Server
	activeMimicryConns atomic.Int64                          // Bộ đếm số kết nối HTTP/1.1 keep-alive đang mở (chống Slowloris)
	perIPMu            sync.Mutex                            // Bảo vệ bản đồ giới hạn mimicry theo IP / /64 (Paper 05 QASM §2.3)
	perIPMimicryConns  map[string]int                        // Số kết nối keep-alive mimicry theo khóa IP nguồn
	seenNonces         map[string]time.Time                  // Bộ nhớ đệm Nonce chống tấn công phát lại (VULN-04)
	nonceFIFO          ddr.FIFOReplayState[string]           // Hàng đợi FIFO + dọn TTL dùng chung theo O(1)
	nonceTTL           time.Duration                         // Thời gian lưu trữ Nonce (mặc định 300s = 5 phút)
	maxNonces          int                                   // Giới hạn cứng số lượng Nonce lưu trữ chống DoS OOM (100,000 mục)
	shaperEnabled      bool                                  // Tùy chọn bọc kết nối sau Upgrade bằng ShapedConn 512B
	shaperConfig       ShaperConfig                          // Cấu hình ShapedConn áp dụng cho luồng WebTunnel
}

// NewWebTunnelServer khởi tạo WebTunnelServer đồng bộ mặc định an toàn với CLI:
// hồ sơ nginx/1.30.6 hiện đại, DynamicPathMode=true, ShapedConn=true và Bounded Nonce Cache.
func NewWebTunnelServer(sharedSecret []byte, onUpgrade func(conn net.Conn, sessionID string)) *WebTunnelServer {
	return &WebTunnelServer{
		SharedSecret:      sharedSecret,
		EndpointPath:      "/api/v1/telemetry/stream",
		DynamicPathMode:   true,
		Profile:           ModernNginxMimicryProfile(""),
		OnUpgrade:         onUpgrade,
		perIPMimicryConns: make(map[string]int),
		seenNonces:        make(map[string]time.Time),
		nonceTTL:          5 * time.Minute, // 300s bao trọn cửa sổ trượt [-2, +2] time-steps (150s)
		maxNonces:         100000,          // Giới hạn cứng 100,000 entries (khoảng 8MB RAM) chống DoS OOM
		shaperEnabled:     true,
		shaperConfig:      DefaultShaperConfig(),
	}
}

// NewModernWebTunnelServer khởi tạo WebTunnelServer sử dụng hồ sơ nginx/1.30.6 hiện đại (đồng bộ cùng NewWebTunnelServer).
func NewModernWebTunnelServer(sharedSecret []byte, onUpgrade func(conn net.Conn, sessionID string)) *WebTunnelServer {
	return NewWebTunnelServer(sharedSecret, onUpgrade)
}

// SetTrafficShaping bật hoặc tắt lớp định hình lưu lượng cell cố định ShapedConn sau bước nâng cấp WebTunnel.
func (s *WebTunnelServer) SetTrafficShaping(enable bool, cfg ...ShaperConfig) {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	s.shaperEnabled = enable
	if len(cfg) > 0 {
		s.shaperConfig = cfg[0]
	} else if s.shaperConfig.CellSize < 64 {
		s.shaperConfig = DefaultShaperConfig()
	}
}

// ConfigureHTTPServer ép http.Server chạy HTTP/1.1 thuần (tắt ALPN h2 / TLSNextProto) để luôn hỗ trợ http.Hijacker
// và đặt giới hạn timeout chống Slowloris ngay từ tầng đọc header HTTP.
func (s *WebTunnelServer) ConfigureHTTPServer(srv *http.Server) {
	if srv == nil {
		return
	}
	prof := s.effectiveProfile()
	srv.Handler = s
	srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	if srv.ReadHeaderTimeout <= 0 {
		srv.ReadHeaderTimeout = 10 * time.Second
	}
	if srv.IdleTimeout <= 0 {
		srv.IdleTimeout = prof.KeepAliveIdle
	}
	if srv.TLSConfig == nil {
		srv.TLSConfig = &tls.Config{
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
		}
	} else {
		if srv.TLSConfig.MinVersion < tls.VersionTLS13 {
			srv.TLSConfig.MinVersion = tls.VersionTLS13
		}
		srv.TLSConfig.SessionTicketsDisabled = true
	}
	s.replayMu.Lock()
	shaperOn := s.shaperEnabled
	s.replayMu.Unlock()
	if shaperOn {
		// MUFFLER / Snowflake §5.3: giữ kích thước TLS 1.3 record cố định theo cell 512B của ShapedConn.
		srv.TLSConfig.DynamicRecordSizingDisabled = true
	}
	srv.TLSConfig.NextProtos = []string{"http/1.1"}
}

// SetProfile cập nhật an toàn cấu hình MimicryProfile dưới mutex.
func (s *WebTunnelServer) SetProfile(prof MimicryProfile) {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	s.Profile = prof
}

// SetEndpointPath cập nhật an toàn đường dẫn WebTunnel tĩnh dưới mutex.
func (s *WebTunnelServer) SetEndpointPath(path string) {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	s.EndpointPath = path
}

// EnableDynamicPath bật hoặc tắt cơ chế đường dẫn WebTunnel xoay vòng theo Epoch 5 phút.
func (s *WebTunnelServer) EnableDynamicPath(enable bool) {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	s.DynamicPathMode = enable
}

// Close xóa sạch SharedSecret khỏi bộ nhớ RAM khi dừng máy chủ WebTunnel.
func (s *WebTunnelServer) Close() error {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	ddr.ZeroizeMemory(s.SharedSecret)
	s.SharedSecret = nil
	return nil
}

func (s *WebTunnelServer) effectiveProfile() MimicryProfile {
	def := DefaultMimicryProfile()
	s.replayMu.Lock()
	p := s.Profile
	s.replayMu.Unlock()
	if p.ServerBanner == "" {
		p.ServerBanner = def.ServerBanner
	}
	if p.WelcomeHTML == "" {
		p.WelcomeHTML = def.WelcomeHTML
	}
	if p.NotFoundHTML == "" {
		p.NotFoundHTML = def.NotFoundHTML
	}
	if p.NotAllowedHTML == "" {
		p.NotAllowedHTML = def.NotAllowedHTML
	}
	if p.LastModified == "" {
		p.LastModified = def.LastModified
	}
	if p.ETag == "" {
		p.ETag = def.ETag
	}
	if p.KeepAliveIdle <= 0 {
		p.KeepAliveIdle = def.KeepAliveIdle
	}
	if p.MaxKeepAlive <= 0 {
		p.MaxKeepAlive = def.MaxKeepAlive
	}
	if p.MaxKeepAliveDuration <= 0 {
		p.MaxKeepAliveDuration = def.MaxKeepAliveDuration
	}
	if p.MaxConcurrentMimicryConns <= 0 {
		p.MaxConcurrentMimicryConns = def.MaxConcurrentMimicryConns
	}
	if p.MaxMimicryConnsPerIP <= 0 {
		p.MaxMimicryConnsPerIP = def.MaxMimicryConnsPerIP
	}
	return p
}

// probeCheck thẩm định tính hợp lệ của Host, EndpointPath (tĩnh hoặc xoay vòng), X-Croc-Token và Anti-Replay.
func (s *WebTunnelServer) probeCheck(r *http.Request) (bool, string) {
	tokenHex := r.Header.Get("X-Croc-Token")
	nonceStr := r.Header.Get("X-Croc-Nonce")
	sessionID := r.Header.Get("X-Croc-Session")

	if tokenHex == "" || nonceStr == "" || sessionID == "" {
		return false, ""
	}

	nonce, err := base64.RawURLEncoding.DecodeString(nonceStr)
	if err != nil || len(nonce) != 16 {
		return false, ""
	}

	providedToken, err := hex.DecodeString(tokenHex)
	if err != nil || len(providedToken) != 16 {
		return false, ""
	}

	s.replayMu.Lock()
	secretLen := len(s.SharedSecret)
	secretCopy := make([]byte, secretLen)
	copy(secretCopy, s.SharedSecret)
	dynMode := s.DynamicPathMode
	staticPath := s.EndpointPath
	requireHost := s.Profile.RequireHost
	s.replayMu.Unlock()
	defer ddr.ZeroizeMemory(secretCopy)

	if secretLen == 0 {
		return false, ""
	}

	// Không thoát sớm khi sai Host hoặc sai Path trước vòng lặp HMAC để tránh lộ timing oracle.
	hostMatched := 1
	if requireHost != "" {
		reqHost := r.Host
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		reqHostSum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(reqHost))))
		expHostSum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(requireHost))))
		hostMatched = subtle.ConstantTimeCompare(reqHostSum[:], expHostSum[:])
	}

	now := time.Now()
	reqPath := r.URL.Path
	reqPathSum := sha256.Sum256([]byte(reqPath))
	pathMatched := 1
	if len(reqPath) > 512 {
		pathMatched = 0
		reqPath = reqPath[:512]
	}
	if dynMode {
		nowEpoch := now.Unix() / 300
		pathMatched = 0
		// Quét hết cả 3 Epoch [-1, 0, +1] trên băm SHA-256 cố định 32B để tránh thoát sớm và tránh rò độ dài
		for d := int64(-1); d <= 1; d++ {
			candidatePath := DeriveDynamicEndpointPath(secretCopy, nowEpoch+d)
			candSum := sha256.Sum256([]byte(candidatePath))
			pathMatched |= subtle.ConstantTimeCompare(reqPathSum[:], candSum[:])
		}
	} else if staticPath != "" {
		statSum := sha256.Sum256([]byte(staticPath))
		pathMatched &= subtle.ConstantTimeCompare(reqPathSum[:], statSum[:])
	}

	// Luôn chạy đủ toàn bộ 5 bước cửa sổ trượt [-2, +2] dù Host/Path đúng hay sai (constant-count scan)
	nowStep := now.Unix() / 30
	valid := 0

	for delta := int64(-2); delta <= 2; delta++ {
		step := nowStep + delta
		expectedHex := ComputeWebTunnelToken(secretCopy, reqPath, step, nonceStr)
		expectedToken, err := hex.DecodeString(expectedHex)
		if err == nil && len(expectedToken) == 16 {
			valid |= subtle.ConstantTimeCompare(providedToken, expectedToken)
		}
	}

	if (hostMatched & pathMatched & valid) != 1 {
		return false, ""
	}

	// Bộ lọc chống Replay (Bounded Anti-Replay Nonce Cache dùng chung FIFOReplayState O(1))
	s.replayMu.Lock()
	defer s.replayMu.Unlock()

	maxNonces := s.maxNonces
	if maxNonces <= 0 {
		maxNonces = 100000
	}
	nonceTTL := s.nonceTTL
	if nonceTTL <= 0 {
		nonceTTL = 5 * time.Minute
	}
	if !s.nonceFIFO.CheckAndRecord(&s.seenNonces, nonceStr, now, nonceTTL, maxNonces) {
		return false, ""
	}
	return true, sessionID
}

func validateWebSocketHeaders(r *http.Request) (string, bool) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return "", false
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return "", false
	}
	challengeKey := r.Header.Get("Sec-WebSocket-Key")
	decodedKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(challengeKey))
	if err != nil || len(decodedKey) != 16 {
		return "", false
	}
	return challengeKey, true
}

func (s *WebTunnelServer) completeHijackedUpgrade(conn net.Conn, bufrw *bufio.ReadWriter, challengeKey, sessionID, serverBanner string) bool {
	if s.OnUpgrade == nil {
		return false
	}
	acceptKey := computeAcceptKey(challengeKey)
	dateStr := time.Now().UTC().Format(http.TimeFormat)
	resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\n"+
		"Server: %s\r\n"+
		"Date: %s\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", serverBanner, dateStr, acceptKey)

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := bufrw.WriteString(resp); err != nil {
		return false
	}
	if err := bufrw.Flush(); err != nil {
		return false
	}

	_ = conn.SetReadDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Time{})
	var finalConn net.Conn = &bufferedConn{
		Conn: conn,
		r:    bufrw.Reader,
	}

	s.replayMu.Lock()
	shaperOn := s.shaperEnabled
	shaperCfg := s.shaperConfig
	s.replayMu.Unlock()
	if shaperOn {
		sc := NewShapedConn(finalConn, shaperCfg)
		if shaperCfg.ChaffInterval > 0 {
			sc.StartChaff(context.Background(), shaperCfg.ChaffInterval)
		}
		finalConn = sc
	}

	go s.OnUpgrade(finalConn, sessionID)
	return true
}

// ServeHTTP xử lý yêu cầu, phân nhánh ngụy trang HTTP/1.1 Keep-Alive thật và chuyển giao socket không mất byte.
func (s *WebTunnelServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	prof := s.effectiveProfile()
	valid, sessionID := s.probeCheck(r)
	challengeKey, wsOK := validateWebSocketHeaders(r)

	// Nếu là yêu cầu thăm dò hoặc tiêu đề Upgrade không hợp lệ -> Phục vụ web tĩnh ngụy trang chuẩn
	if !valid || !wsOK {
		s.serveLegitimateMimicry(w, r)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		// Không làm lộ thông báo lỗi "webserver does not support hijacking" (ví dụ qua HTTP/2); rơi về mimicry sạch
		s.serveLegitimateMimicry(w, r)
		return
	}

	conn, bufrw, err := hj.Hijack()
	if err != nil {
		s.serveLegitimateMimicry(w, r)
		return
	}

	if !s.completeHijackedUpgrade(conn, bufrw, challengeKey, sessionID, prof.ServerBanner) {
		conn.Close()
		return
	}
}

func shouldCloseMimicryConn(r *http.Request, reqCount, maxKeepAlive int) bool {
	if reqCount >= maxKeepAlive {
		return true
	}
	connHdr := strings.ToLower(r.Header.Get("Connection"))
	if strings.Contains(connHdr, "close") {
		return true
	}
	if !r.ProtoAtLeast(1, 1) && !strings.Contains(connHdr, "keep-alive") {
		return true
	}
	return false
}

func writeMimicryRaw(bufrw *bufio.ReadWriter, r *http.Request, closeConn bool, prof MimicryProfile) error {
	dateStr := time.Now().UTC().Format(http.TimeFormat)
	connValue := "keep-alive"
	if closeConn {
		connValue = "close"
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		body := []byte(prof.NotAllowedHTML)
		resp := fmt.Sprintf("HTTP/1.1 405 Not Allowed\r\n"+
			"Server: %s\r\n"+
			"Date: %s\r\n"+
			"Content-Type: text/html\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: %s\r\n\r\n", prof.ServerBanner, dateStr, len(body), connValue)
		if _, err := bufrw.WriteString(resp); err != nil {
			return err
		}
		if _, err := bufrw.Write(body); err != nil {
			return err
		}
		return bufrw.Flush()
	}

	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		body := []byte(prof.NotFoundHTML)
		resp := fmt.Sprintf("HTTP/1.1 404 Not Found\r\n"+
			"Server: %s\r\n"+
			"Date: %s\r\n"+
			"Content-Type: text/html\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: %s\r\n\r\n", prof.ServerBanner, dateStr, len(body), connValue)
		if _, err := bufrw.WriteString(resp); err != nil {
			return err
		}
		if r.Method == http.MethodGet {
			if _, err := bufrw.Write(body); err != nil {
				return err
			}
		}
		return bufrw.Flush()
	}

	body := []byte(prof.WelcomeHTML)
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\n"+
		"Server: %s\r\n"+
		"Date: %s\r\n"+
		"Content-Type: text/html\r\n"+
		"Content-Length: %d\r\n"+
		"Last-Modified: %s\r\n"+
		"Connection: %s\r\n"+
		"ETag: %s\r\n"+
		"Accept-Ranges: bytes\r\n\r\n",
		prof.ServerBanner, dateStr, len(body), prof.LastModified, connValue, prof.ETag)
	if _, err := bufrw.WriteString(resp); err != nil {
		return err
	}
	if r.Method == http.MethodGet {
		if _, err := bufrw.Write(body); err != nil {
			return err
		}
	}
	return bufrw.Flush()
}

func drainRequestBody(body io.ReadCloser, maxBytes int64) bool {
	if body == nil {
		return false
	}
	defer body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(body, maxBytes+1))
	return err != nil || n > maxBytes
}

func clientRateKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	v6 := ip.To16()
	masked := make(net.IP, net.IPv6len)
	copy(masked[:8], v6[:8])
	return masked.String() + "/64"
}

func (s *WebTunnelServer) acquireMimicrySlot(remoteAddr string, maxGlobal, maxPerIP int) (release func(), overCap bool) {
	curActive := s.activeMimicryConns.Add(1)
	overGlobal := maxGlobal > 0 && curActive > int64(maxGlobal)

	ipKey := clientRateKey(remoteAddr)
	s.perIPMu.Lock()
	if s.perIPMimicryConns == nil {
		s.perIPMimicryConns = make(map[string]int)
	}
	curPerIP := s.perIPMimicryConns[ipKey] + 1
	s.perIPMimicryConns[ipKey] = curPerIP
	s.perIPMu.Unlock()

	overPerIP := maxPerIP > 0 && curPerIP > maxPerIP
	return func() {
		s.activeMimicryConns.Add(-1)
		s.perIPMu.Lock()
		if v := s.perIPMimicryConns[ipKey]; v <= 1 {
			delete(s.perIPMimicryConns, ipKey)
		} else {
			s.perIPMimicryConns[ipKey] = v - 1
		}
		s.perIPMu.Unlock()
	}, overGlobal || overPerIP
}

const maxMimicryHeaderBytes = 64 * 1024

// readLimitedHTTPRequest đọc phần tiêu đề HTTP/1.x với giới hạn cứng maxHeaderBytes mà không làm mất byte pipelined sau \r\n\r\n.
func readLimitedHTTPRequest(br *bufio.Reader, maxHeaderBytes int) (*http.Request, error) {
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = maxMimicryHeaderBytes
	}
	var hdrBuf bytes.Buffer
	seenReqLine := false
	leadingBlank := 0
	for {
		var lineBuf []byte
		for {
			frag, err := br.ReadSlice('\n')
			if len(frag) > 0 {
				if hdrBuf.Len()+len(lineBuf)+len(frag) > maxHeaderBytes {
					return nil, errors.New("mimicry http header vuot qua gioi han chong OOM")
				}
				lineBuf = append(lineBuf, frag...)
			}
			if err == nil {
				break
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				return nil, err
			}
		}
		trimmed := bytes.TrimRight(lineBuf, "\r\n")
		if len(trimmed) == 0 {
			if !seenReqLine {
				leadingBlank++
				if leadingBlank > 2 {
					return nil, errors.New("mimicry http qua nhieu dong trong")
				}
				continue
			}
			hdrBuf.Write(lineBuf)
			break
		}
		seenReqLine = true
		hdrBuf.Write(lineBuf)
	}

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(hdrBuf.Bytes())))
	if err != nil {
		return nil, err
	}
	if len(req.TransferEncoding) > 0 && strings.EqualFold(req.TransferEncoding[0], "chunked") {
		req.Body = io.NopCloser(httputil.NewChunkedReader(br))
	} else if req.ContentLength > 0 {
		req.Body = io.NopCloser(io.LimitReader(br, req.ContentLength))
	}
	return req, nil
}

// serveLegitimateMimicry mô phỏng hành vi HTTP/1.1 Keep-Alive thật của NGINX qua Socket Hijacking.
// Giữ slot và đặt SetReadDeadline TRƯỚC khi xả thân request nhằm chặn triệt để Slowloris body-drip bypass.
func (s *WebTunnelServer) serveLegitimateMimicry(w http.ResponseWriter, r *http.Request) {
	prof := s.effectiveProfile()
	releaseSlot, overCapacity := s.acquireMimicrySlot(r.RemoteAddr, prof.MaxConcurrentMimicryConns, prof.MaxMimicryConnsPerIP)
	defer releaseSlot()

	var preExceeded bool
	if overCapacity {
		// Quá ngưỡng đồng thời hoặc IP: xả nhanh tối đa 64KB nếu body đã nằm sẵn trong buffer (2ms deadline)
		// để tránh kernel TCP phát RST khi đóng socket mà vẫn phản hồi cover HTTP chuẩn ngay lập tức.
		preExceeded = true
		if r.Body != nil && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
			_ = drainRequestBody(r.Body, 64*1024)
		}
	} else {
		bodyWait := prof.KeepAliveIdle
		if prof.MaxKeepAliveDuration > 0 && prof.MaxKeepAliveDuration < bodyWait {
			bodyWait = prof.MaxKeepAliveDuration
		}
		if bodyWait <= 0 {
			bodyWait = 15 * time.Second
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(bodyWait))
		preExceeded = drainRequestBody(r.Body, 64*1024)
	}

	if hj, ok := w.(http.Hijacker); ok {
		if conn, bufrw, err := hj.Hijack(); err == nil {
			handedOff := false
			defer func() {
				if !handedOff {
					conn.Close()
				}
			}()

			connMaxKA := resolveConnectionKeepAliveCap(prof.MaxKeepAlive, prof.KeepAliveJitter)
			reqCount := 1
			closeConn := preExceeded || overCapacity || shouldCloseMimicryConn(r, reqCount, connMaxKA)
			initWriteWait := prof.KeepAliveIdle
			if prof.MaxKeepAliveDuration > 0 && prof.MaxKeepAliveDuration < initWriteWait {
				initWriteWait = prof.MaxKeepAliveDuration
			}
			if initWriteWait <= 0 {
				initWriteWait = 15 * time.Second
			}
			_ = conn.SetWriteDeadline(time.Now().Add(initWriteWait))
			if err := writeMimicryRaw(bufrw, r, closeConn, prof); err != nil {
				return
			}
			if closeConn {
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				if overCapacity {
					// Xả phần byte còn tồn đọng trong buffer đọc (nếu có) với deadline ngắn để đóng kết nối bằng FIN thay vì TCP RST.
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
					_, _ = io.Copy(io.Discard, io.LimitReader(bufrw.Reader, 4096))
				}
				return
			}

			connDeadline := time.Now().Add(prof.MaxKeepAliveDuration)

			// Vòng lặp HTTP/1.1 persistent connection chống nhận diện ngắt kết nối sớm và Slowloris/OOM/Slow-Read
			for reqCount < connMaxKA {
				nowLoop := time.Now()
				if !nowLoop.Before(connDeadline) {
					return
				}
				stepDeadline := nowLoop.Add(prof.KeepAliveIdle)
				if stepDeadline.After(connDeadline) {
					stepDeadline = connDeadline
				}
				if err := conn.SetReadDeadline(stepDeadline); err != nil {
					return
				}

				nextReq, err := readLimitedHTTPRequest(bufrw.Reader, maxMimicryHeaderBytes)
				if err != nil {
					return
				}
				// Giữ deadline đọc trong suốt quá trình xả thân gói kế tiếp để chống Slowloris bên trong keep-alive
				nextExceeded := drainRequestBody(nextReq.Body, 64*1024)
				if nextExceeded {
					_ = conn.SetWriteDeadline(stepDeadline)
					_ = writeMimicryRaw(bufrw, nextReq, true, prof)
					return
				}

				if valid, sessionID := s.probeCheck(nextReq); valid {
					if challengeKey, wsOK := validateWebSocketHeaders(nextReq); wsOK {
						if s.completeHijackedUpgrade(conn, bufrw, challengeKey, sessionID, prof.ServerBanner) {
							handedOff = true
						}
						return
					}
				}

				reqCount++
				closeConn = shouldCloseMimicryConn(nextReq, reqCount, connMaxKA)
				_ = conn.SetWriteDeadline(stepDeadline)
				if err := writeMimicryRaw(bufrw, nextReq, closeConn, prof); err != nil {
					return
				}
				if closeConn {
					return
				}
			}
			return
		}
	}

	// Nhánh dự phòng cho ResponseWriter không hỗ trợ Hijack (ví dụ httptest.ResponseRecorder hoặc HTTP/2)
	dateStr := time.Now().UTC().Format(http.TimeFormat)
	w.Header().Set("Server", prof.ServerBanner)
	w.Header().Set("Date", dateStr)
	w.Header().Set("Content-Type", "text/html")
	if r.ProtoMajor < 2 {
		if preExceeded || overCapacity || shouldCloseMimicryConn(r, 1, prof.MaxKeepAlive) {
			w.Header().Set("Connection", "close")
		} else {
			w.Header().Set("Connection", "keep-alive")
		}
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		body := []byte(prof.NotAllowedHTML)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusMethodNotAllowed)
		w.Write(body)
		return
	}
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		body := []byte(prof.NotFoundHTML)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusNotFound)
		if r.Method == http.MethodGet {
			w.Write(body)
		}
		return
	}

	body := []byte(prof.WelcomeHTML)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
	w.Header().Set("Last-Modified", prof.LastModified)
	w.Header().Set("ETag", prof.ETag)
	w.Header().Set("Accept-Ranges", "bytes")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		w.Write(body)
	}
}
