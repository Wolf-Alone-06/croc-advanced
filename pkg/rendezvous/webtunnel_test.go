package rendezvous

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"croc_advanced/pkg/ddr"
)

func generateValidHeaders(sharedSecret []byte, sessionID string, timeOffsetSec int64) (tokenHex, nonceStr string) {
	return generateValidHeadersWithPath(sharedSecret, "/api/v1/telemetry/stream", sessionID, timeOffsetSec)
}

func generateValidHeadersWithPath(sharedSecret []byte, path, sessionID string, timeOffsetSec int64) (tokenHex, nonceStr string) {
	var nonce [16]byte
	rand.Read(nonce[:])
	nonceStr = base64.RawURLEncoding.EncodeToString(nonce[:])

	step := (time.Now().Unix() + timeOffsetSec) / 30
	tokenHex = ComputeWebTunnelToken(sharedSecret, path, step, nonceStr)
	return tokenHex, nonceStr
}

func TestWebTunnel_ProbeCheck_ValidAndInvalid(t *testing.T) {
	secret := []byte("relay-mesh-shared-secret-key-32b")
	var upgradedSession string
	server := NewWebTunnelServer(secret, func(conn net.Conn, sessID string) {
		upgradedSession = sessID
	})
	server.EnableDynamicPath(false)
	_ = upgradedSession

	// 1. Request hợp lệ trong khung thời gian hiện tại
	token, nonce := generateValidHeaders(secret, "session-valid-01", 0)
	req := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
	req.Header.Set("X-Croc-Token", token)
	req.Header.Set("X-Croc-Nonce", nonce)
	req.Header.Set("X-Croc-Session", "session-valid-01")

	valid, sessID := server.probeCheck(req)
	if !valid || sessID != "session-valid-01" {
		t.Fatalf("Expected valid check with session-valid-01, got valid=%v sessID=%s", valid, sessID)
	}

	// 2. Chống Replay: gửi lại cùng nonce vừa dùng -> phải bị từ chối
	valid2, _ := server.probeCheck(req)
	if valid2 {
		t.Fatal("Replayed nonce must be rejected by anti-replay cache")
	}

	// 3. Request sai token -> bị từ chối
	badReq := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
	badReq.Header.Set("X-Croc-Token", "00112233445566778899aabbccddeeff")
	badReq.Header.Set("X-Croc-Nonce", nonce)
	badReq.Header.Set("X-Croc-Session", "bad-session")
	if validBad, _ := server.probeCheck(badReq); validBad {
		t.Fatal("Invalid token must be rejected")
	}

	// 4. Sai endpoint path (Active probing quét đường dẫn lạ) -> bị từ chối
	wrongPathReq := httptest.NewRequest("GET", "/admin/login", nil)
	wrongPathReq.Header.Set("X-Croc-Token", token)
	wrongPathReq.Header.Set("X-Croc-Nonce", nonce)
	wrongPathReq.Header.Set("X-Croc-Session", "sess")
	if validPath, _ := server.probeCheck(wrongPathReq); validPath {
		t.Fatal("Probe to wrong path must be rejected")
	}
}

func TestWebTunnel_TimeDriftWindow(t *testing.T) {
	secret := []byte("relay-mesh-shared-secret-key-32b")
	server := NewWebTunnelServer(secret, nil)
	server.EnableDynamicPath(false)

	// Cửa sổ trượt cho phép [-2, +2] steps (mỗi step 30s = 60s)
	// Thử lệch +60 giây (vẫn trong ngưỡng [-2, +2])
	token60s, nonce60s := generateValidHeaders(secret, "session-drift-60", 60)
	req60 := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
	req60.Header.Set("X-Croc-Token", token60s)
	req60.Header.Set("X-Croc-Nonce", nonce60s)
	req60.Header.Set("X-Croc-Session", "session-drift-60")

	if valid, _ := server.probeCheck(req60); !valid {
		t.Fatal("Token with +60s drift within window should be accepted")
	}

	// Thử lệch quá xa (+300 giây = +10 steps) -> Phải bị từ chối
	token300s, nonce300s := generateValidHeaders(secret, "session-expired", 300)
	req300 := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
	req300.Header.Set("X-Croc-Token", token300s)
	req300.Header.Set("X-Croc-Nonce", nonce300s)
	req300.Header.Set("X-Croc-Session", "session-expired")

	if valid, _ := server.probeCheck(req300); valid {
		t.Fatal("Token outside drift window (>60s) must be rejected")
	}
}

func TestWebTunnel_BoundedNonceCache_AntiDoS(t *testing.T) {
	secret := []byte("relay-mesh-shared-secret-key-32b")
	server := NewWebTunnelServer(secret, nil)
	server.EnableDynamicPath(false)
	server.maxNonces = 100 // Đặt ngưỡng nhỏ để kiểm thử bounded eviction

	// Bơm 150 nonces hợp lệ
	for i := 0; i < 150; i++ {
		sess := fmt.Sprintf("sess-%d", i)
		token, nonce := generateValidHeaders(secret, sess, 0)
		req := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
		req.Header.Set("X-Croc-Token", token)
		req.Header.Set("X-Croc-Nonce", nonce)
		req.Header.Set("X-Croc-Session", sess)

		valid, _ := server.probeCheck(req)
		if !valid {
			t.Fatalf("Legitimate request %d should be valid", i)
		}
	}

	// Đảm bảo kích thước map không vượt trần quá mức cho phép
	server.replayMu.Lock()
	mapSize := len(server.seenNonces)
	server.replayMu.Unlock()

	if mapSize > 120 {
		t.Fatalf("Cache size exceeded bounded threshold: got %d", mapSize)
	}
}

func TestWebTunnel_LegitimateMimicryServing(t *testing.T) {
	secret := []byte("relay-mesh-shared-secret-key-32b")
	server := NewWebTunnelServer(secret, nil)
	server.SetProfile(DefaultMimicryProfile())

	// Yêu cầu probe không có header hoặc header sai
	req := httptest.NewRequest("GET", "/index.html", nil)
	rec := httptest.NewRecorder()

	server.ServeHTTP(rec, req)

	// Phải trả về chuẩn NGINX 200 OK 612 Bytes
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for mimicry probe, got %d", rec.Code)
	}
	serverHdr := rec.Header().Get("Server")
	if serverHdr != "nginx/1.16.1" {
		t.Fatalf("Expected Server header 'nginx/1.16.1', got %s", serverHdr)
	}
	if rec.Body.Len() != 612 {
		t.Fatalf("Expected NGINX body length exactly 612 bytes, got %d", rec.Body.Len())
	}
}

// MockDDRProvider giả lập hạ tầng DDR lưu trữ vé trong bộ nhớ
type MockDDRProvider struct {
	tickets map[string]ddr.EncryptedTicket
}

func newMockDDRProvider() *MockDDRProvider {
	return &MockDDRProvider{tickets: make(map[string]ddr.EncryptedTicket)}
}

func (m *MockDDRProvider) PublishTicket(ctx context.Context, subdomain string, ticket ddr.EncryptedTicket) (time.Duration, error) {
	m.tickets[subdomain] = ticket
	return 300 * time.Second, nil
}

func (m *MockDDRProvider) FetchTicket(ctx context.Context, subdomain string) (ddr.EncryptedTicket, error) {
	t, ok := m.tickets[subdomain]
	if !ok {
		return ddr.EncryptedTicket{}, fmt.Errorf("ticket not found for subdomain %s", subdomain)
	}
	return t, nil
}

func (m *MockDDRProvider) RevokeTicket(ctx context.Context, subdomain string) error {
	delete(m.tickets, subdomain)
	return nil
}

func TestWebTunnel_BufferedConn_NoByteSwallowing(t *testing.T) {
	// Kiểm tra VULN-11: bufferedConn không nuốt byte của bufio.Reader
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	// Ghi trước một số byte vào buffer
	prefixedData := []byte("PRE_BUFFERED_DATA_")
	bufferedStream := strings.NewReader(string(prefixedData))

	bc := &bufferedConn{
		Conn: serverConn,
		r:    bufferedStream,
	}

	readBuf := make([]byte, len(prefixedData))
	n, err := bc.Read(readBuf)
	if err != nil {
		t.Fatalf("bufferedConn.Read failed: %v", err)
	}
	if n != len(prefixedData) || string(readBuf) != string(prefixedData) {
		t.Fatalf("Expected %s, got %s", string(prefixedData), string(readBuf))
	}
}

func TestClient_AnnounceAndJoin_Roundtrip(t *testing.T) {
	provider := newMockDDRProvider()
	relayAddrs := []string{"127.0.0.1:8443"}
	client := NewClient(provider, relayAddrs)
	defer client.Close()
	client.SetAllowPrivateAddrs(true)

	var fileHash, relayPubKey, wtKey [32]byte
	rand.Read(fileHash[:])
	rand.Read(relayPubKey[:])
	rand.Read(wtKey[:])

	client.SetWebTunnelKey(wtKey)

	ctx := context.Background()
	passphrase := "crystal-mountain-river-ocean"

	cfg := AnnounceConfig{
		Passphrase:   passphrase,
		FileHash:     fileHash,
		RelayAddrs:   relayAddrs,
		RelayPubKey:  relayPubKey,
		WebTunnelKey: wtKey,
		TTL:          300 * time.Second,
	}

	// Alice gọi Announce
	ticket, err := client.Announce(ctx, cfg)
	if err != nil {
		t.Fatalf("Announce failed: %v", err)
	}

	if ticket.FileHash != fileHash || len(ticket.RelayAddrs) != 1 {
		t.Fatal("Ticket contents mismatch")
	}

	// Bob gọi Join với cùng Passphrase
	bobTicket, err := client.Join(ctx, passphrase)
	if err != nil {
		t.Fatalf("Join failed: %v", err)
	}

	if bobTicket.SessionID != ticket.SessionID || bobTicket.FileHash != fileHash {
		t.Fatal("Bob did not receive matching session ticket")
	}
}

func TestWebTunnel_NonceCache_FIFORetainsNewestEvictsOldest(t *testing.T) {
	secret := []byte("relay-mesh-shared-secret-key-32b")
	server := NewWebTunnelServer(secret, nil)
	server.EnableDynamicPath(false)
	server.maxNonces = 10

	type pair struct {
		tok   string
		nonce string
	}
	var pairs []pair
	for i := 0; i < 12; i++ {
		tok, nonce := generateValidHeaders(secret, fmt.Sprintf("sess-%d", i), 0)
		req := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
		req.Header.Set("X-Croc-Token", tok)
		req.Header.Set("X-Croc-Nonce", nonce)
		req.Header.Set("X-Croc-Session", fmt.Sprintf("sess-%d", i))
		if ok, _ := server.probeCheck(req); !ok {
			t.Fatalf("nonce %d should be accepted", i)
		}
		pairs = append(pairs, pair{tok, nonce})
		time.Sleep(time.Millisecond)
	}

	// Nonce mới nhất (#2..#11) bắt buộc vẫn nằm trong bộ nhớ đệm và bị chặn phát lại!
	for i := 2; i < 12; i++ {
		req := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
		req.Header.Set("X-Croc-Token", pairs[i].tok)
		req.Header.Set("X-Croc-Nonce", pairs[i].nonce)
		req.Header.Set("X-Croc-Session", fmt.Sprintf("sess-%d", i))
		if ok, _ := server.probeCheck(req); ok {
			t.Fatalf("recent nonce #%d must NOT be evicted early; replay must fail", i)
		}
	}

	server.replayMu.Lock()
	sz := len(server.seenNonces)
	server.replayMu.Unlock()
	if sz > 10 {
		t.Fatalf("expected FIFO cache size <= 10, got %d", sz)
	}
}

func TestWebTunnel_HTTP2Fallback_NoHijackLeakAndNoConnectionHeader(t *testing.T) {
	secret := []byte("relay-mesh-shared-secret-key-32b")
	server := NewModernWebTunnelServer(secret, nil)

	// 1. Yêu cầu giả HTTP/2 với probeCheck thất bại -> không được gắn header Connection: keep-alive
	req := httptest.NewRequest("GET", "/", nil)
	req.Proto = "HTTP/2.0"
	req.ProtoMajor = 2
	req.ProtoMinor = 0
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on HTTP/2 mimicry fallback, got %d", rec.Code)
	}
	if gotConn := rec.Header().Get("Connection"); gotConn != "" {
		t.Fatalf("HTTP/2 fallback must not emit forbidden Connection header, got %q", gotConn)
	}

	// 2. Yêu cầu Upgrade hợp lệ tới ResponseWriter không hỗ trợ http.Hijacker -> không lộ chuỗi "hijacking"
	tok, nonce := generateValidHeaders(secret, "h2-upgrade", 0)
	upReq := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
	upReq.Proto = "HTTP/2.0"
	upReq.ProtoMajor = 2
	upReq.ProtoMinor = 0
	upReq.Header.Set("X-Croc-Token", tok)
	upReq.Header.Set("X-Croc-Nonce", nonce)
	upReq.Header.Set("X-Croc-Session", "h2-upgrade")
	upReq.Header.Set("Upgrade", "websocket")
	upReq.Header.Set("Sec-WebSocket-Version", "13")
	upReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	upRec := httptest.NewRecorder()
	server.ServeHTTP(upRec, upReq)
	if strings.Contains(strings.ToLower(upRec.Body.String()), "hijack") {
		t.Fatalf("must not leak hijacking internal error on non-hijacker: %q", upRec.Body.String())
	}
	if upRec.Header().Get("Connection") != "" {
		t.Fatalf("HTTP/2 fallback must not set Connection header, got %q", upRec.Header().Get("Connection"))
	}
}

func TestWebTunnel_AuditFixes_LimitedHeaderOOM_Pipeline_OnUpgradeNil_RoundTripImmutable(t *testing.T) {
	// 1. readLimitedHTTPRequest chặn header quá lớn (OOM DoS) và bảo toàn 100% byte pipelined sau \r\n\r\n
	rawStream := "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n" +
		"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n" +
		"HELLO" +
		"GET / HTTP/1.1\r\nHost: x\r\nX-Pad: " + strings.Repeat("A", 128) + "\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(rawStream))
	r1, err := readLimitedHTTPRequest(br, 64*1024)
	if err != nil || r1.Method != "GET" {
		t.Fatalf("readLimitedHTTPRequest req1 failed: %v", err)
	}
	r2, err := readLimitedHTTPRequest(br, 64*1024)
	if err != nil || r2.Method != "POST" {
		t.Fatalf("readLimitedHTTPRequest req2 failed: %v", err)
	}
	body2, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if string(body2) != "HELLO" {
		t.Fatalf("pipelined body corrupted/swallowed: got %q", string(body2))
	}
	if _, err := readLimitedHTTPRequest(br, 100); err == nil || !strings.Contains(err.Error(), "vuot qua gioi han") {
		t.Fatalf("expected oversized header error with limit=100, got: %v", err)
	}

	// 2. End-to-end TLS keep-alive sau Hijack ngắt ngay khi request #2 gửi >64KiB header
	secret := []byte("relay-mesh-shared-secret-key-32b")
	srv := NewModernWebTunnelServer(secret, nil)
	ts := httptest.NewTLSServer(srv)
	defer func() {
		srv.Close()
		ts.Close()
	}()
	addr := strings.TrimPrefix(ts.URL, "https://")
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
	cReader := bufio.NewReader(c)
	resp, err := http.ReadResponse(cReader, &http.Request{Method: "GET"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("initial keep-alive request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nX-Evil: %s\r\n\r\n", addr, strings.Repeat("Z", 70*1024))
	if _, rerr := http.ReadResponse(cReader, &http.Request{Method: "GET"}); rerr == nil {
		t.Fatal("expected server to close connection on >64KiB mimicry header")
	}

	// 3. completeHijackedUpgrade trả false khi OnUpgrade == nil
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	if srv.completeHijackedUpgrade(p1, bufio.NewReadWriter(bufio.NewReader(p1), bufio.NewWriter(p1)), "dGhlIHNhbXBsZSBub25jZQ==", "s1", "nginx/1.30.6") {
		t.Fatal("expected completeHijackedUpgrade with OnUpgrade == nil to return false")
	}

	// 4. WebTunnelTransport.RoundTrip không mutate req.Header gốc
	rt := &WebTunnelTransport{
		SharedSecret: secret,
		SessionID:    "sess-immut",
		Underlying: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("X-Croc-Token") == "" || r.Header.Get("X-Croc-Session") != "sess-immut" {
				t.Fatal("cloned request missing WebTunnel headers")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		}),
	}
	origReq := httptest.NewRequest("GET", "https://relay.example/api/v1/telemetry/stream", nil)
	if _, err := rt.RoundTrip(origReq); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if origReq.Header.Get("X-Croc-Token") != "" || origReq.Header.Get("X-Croc-Nonce") != "" {
		t.Fatal("WebTunnelTransport.RoundTrip mutated caller req.Header")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

