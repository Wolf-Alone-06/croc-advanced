package ddr

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultWorkerUserAgent    = "croc-advanced-worker/2.1 (Native-TLS1.3)"
	defaultWorkerRetryBackoff = 200 * time.Millisecond
)

// CloudflareWorkerProvider hiện thực DDRProvider thông qua Public Worker/Serverless Edge Gateway.
// Mặc định dùng Binary Wire Format (application/octet-stream) chống dấu vân tay JSON tĩnh, TLS 1.3 và Capability Revocation.
type CloudflareWorkerProvider struct {
	mu                  sync.RWMutex
	WorkerEndpoint      string        // Địa chỉ Public Worker chính (ví dụ: "https://ddr.croc.network")
	FallbackEndpoints   []string      // Danh sách Worker/Lambda dự phòng khi endpoint chính lỗi/bị chặn
	AuthToken           string        // Mã token ủy nhiệm xác thực quyền ghi/xóa vé trên Worker KV (VULN-13)
	FetchAuthToken      string        // Token chống DoW khi Receiver gọi GET tra cứu vé (Paper 04/06)
	authTokenBytes      []byte        // Bản lưu []byte của AuthToken để ZeroizeMemory xóa sạch khỏi RAM
	fetchAuthTokenBytes []byte        // Bản lưu []byte của FetchAuthToken để ZeroizeMemory xóa sạch khỏi RAM
	RevokeCapSecret     []byte        // Khóa capability thu hồi vé độc lập theo từng subdomain (chống Lateral Takedown)
	UseLegacyJSON         bool          // Chế độ tương thích JSON cũ; mặc định false -> Binary Wire Format
	EnableEndpointHopping bool          // Luân chuyển ưu tiên các Worker/Serverless endpoint (FaaSHopping)
	UserAgent             string        // User-Agent tùy chỉnh (tránh "Go-http-client/...")
	RetryBackoff          time.Duration // Thời gian nghỉ trước khi thử lại khi gặp HTTP 502/503
	HTTPClient            *http.Client  // HTTP Client với TLS 1.3, chống redirect và timeout tối ưu
	BlockPrivateIPs       bool          // Bật SSRF DialContext + Redirect guard khi nối Endpoint công cộng (CLI mặc định true)
	hopStep               atomic.Uint64
	defaultHTTPCli        *http.Client
}

// NewCloudflareWorkerProvider khởi tạo thể hiện CloudflareWorkerProvider chuẩn production.
func NewCloudflareWorkerProvider(workerEndpoint string, authToken string) *CloudflareWorkerProvider {
	return newWorkerProvider(workerEndpoint, []byte(authToken), authToken, 8*time.Second)
}

// NewCloudflareWorkerProviderBytes khởi tạo CloudflareWorkerProvider nhận authToken dạng []byte để có thể tẩy RAM triệt để.
func NewCloudflareWorkerProviderBytes(workerEndpoint string, authToken []byte) *CloudflareWorkerProvider {
	return newWorkerProvider(workerEndpoint, authToken, "", 8*time.Second)
}

// NewLambdaWorkerProvider khởi tạo provider tối ưu cho AWS Lambda Gateway với timeout 15s (chịu Cold Start).
func NewLambdaWorkerProvider(workerEndpoint string, authToken string) *CloudflareWorkerProvider {
	return newWorkerProvider(workerEndpoint, []byte(authToken), authToken, 15*time.Second)
}

func newWorkerProvider(workerEndpoint string, authTokenBytes []byte, legacyStr string, timeout time.Duration) *CloudflareWorkerProvider {
	var tokCopy []byte
	if len(authTokenBytes) > 0 {
		tokCopy = make([]byte, len(authTokenBytes))
		copy(tokCopy, authTokenBytes)
	}
	c := &CloudflareWorkerProvider{
		WorkerEndpoint:  strings.TrimRight(workerEndpoint, "/"),
		AuthToken:       legacyStr,
		authTokenBytes:  tokCopy,
		UserAgent:       defaultWorkerUserAgent,
		RetryBackoff:    defaultWorkerRetryBackoff,
		BlockPrivateIPs: true, // Fail-closed chống SSRF/DNS Rebinding mặc định (MED-04)
	}
	c.HTTPClient = NewSSRFGuardedHTTPClient(timeout, c.isBlockPrivate, nil)
	return c
}

func (c *CloudflareWorkerProvider) isBlockPrivate() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.BlockPrivateIPs
}

// SetAuthTokenBytes thiết lập AuthToken dạng []byte (sao chép độc lập và tẩy sạch bản cũ).
func (c *CloudflareWorkerProvider) SetAuthTokenBytes(token []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ZeroizeMemory(c.authTokenBytes)
	c.AuthToken = ""
	if len(token) > 0 {
		c.authTokenBytes = make([]byte, len(token))
		copy(c.authTokenBytes, token)
	} else {
		c.authTokenBytes = nil
	}
}

// SetFetchAuthTokenBytes thiết lập FetchAuthToken dạng []byte (sao chép độc lập và tẩy sạch bản cũ).
func (c *CloudflareWorkerProvider) SetFetchAuthTokenBytes(token []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ZeroizeMemory(c.fetchAuthTokenBytes)
	c.FetchAuthToken = ""
	if len(token) > 0 {
		c.fetchAuthTokenBytes = make([]byte, len(token))
		copy(c.fetchAuthTokenBytes, token)
	} else {
		c.fetchAuthTokenBytes = nil
	}
}

// DeriveRevokeCapability dẫn xuất cặp (tokenHex, hashHex) chuyên biệt cho từng subdomain từ RevokeCapSecret.
// Sender chỉ gửi hashHex (X-DDR-Revoke-Hash) khi Publish; khi Revoke mới trình tokenHex để Worker kiểm tra SHA-256(token) == hash.
func DeriveRevokeCapability(secret []byte, subdomain string) (tokenHex string, hashHex string) {
	if len(secret) == 0 {
		return "", ""
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("CROC_DDR_REVOKE:"))
	mac.Write([]byte(subdomain))
	rawToken := mac.Sum(nil)
	defer ZeroizeMemory(rawToken)

	hash := sha256.Sum256(rawToken)
	defer ZeroizeMemory(hash[:])

	return hex.EncodeToString(rawToken), hex.EncodeToString(hash[:])
}

// SetEndpointHopping bật hoặc tắt cơ chế luân chuyển ưu tiên Worker/Lambda endpoints (FaaSHopping)
// mà vẫn giữ nguyên kiểm tra TLS 1.3 nghiêm ngặt.
func (c *CloudflareWorkerProvider) SetEndpointHopping(enable bool) {
	c.mu.Lock()
	c.EnableEndpointHopping = enable
	c.mu.Unlock()
}

type workerConfigSnapshot struct {
	endpoints  []string
	authToken  []byte
	fetchToken []byte
	revokeCap  []byte
	useLegacy  bool
	userAgent  string
	backoff    time.Duration
	httpClient *http.Client
}

func (c *CloudflareWorkerProvider) snapshot() workerConfigSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()

	eps := make([]string, 0, 1+len(c.FallbackEndpoints))
	if trimmed := strings.TrimRight(strings.TrimSpace(c.WorkerEndpoint), "/"); trimmed != "" {
		eps = append(eps, trimmed)
	}
	for _, fb := range c.FallbackEndpoints {
		if trimmed := strings.TrimRight(strings.TrimSpace(fb), "/"); trimmed != "" {
			eps = append(eps, trimmed)
		}
	}
	if c.EnableEndpointHopping && len(eps) > 1 {
		step := int(c.hopStep.Add(1)-1) % len(eps)
		rotated := make([]string, len(eps))
		for i := range eps {
			rotated[i] = eps[(i+step)%len(eps)]
		}
		eps = rotated
	}

	var authCopy []byte
	if len(c.authTokenBytes) > 0 {
		authCopy = make([]byte, len(c.authTokenBytes))
		copy(authCopy, c.authTokenBytes)
	} else if c.AuthToken != "" {
		authCopy = []byte(c.AuthToken)
	}

	var fetchCopy []byte
	if len(c.fetchAuthTokenBytes) > 0 {
		fetchCopy = make([]byte, len(c.fetchAuthTokenBytes))
		copy(fetchCopy, c.fetchAuthTokenBytes)
	} else if c.FetchAuthToken != "" {
		fetchCopy = []byte(c.FetchAuthToken)
	}

	var capCopy []byte
	if len(c.RevokeCapSecret) > 0 {
		capCopy = make([]byte, len(c.RevokeCapSecret))
		copy(capCopy, c.RevokeCapSecret)
	}

	ua := c.UserAgent
	if ua == "" {
		ua = defaultWorkerUserAgent
	}
	backoff := c.RetryBackoff
	if backoff <= 0 {
		backoff = defaultWorkerRetryBackoff
	}

	return workerConfigSnapshot{
		endpoints:  eps,
		authToken:  authCopy,
		fetchToken: fetchCopy,
		revokeCap:  capCopy,
		useLegacy:  c.UseLegacyJSON,
		userAgent:  ua,
		backoff:    backoff,
		httpClient: c.HTTPClient,
	}
}

// Close xóa sạch bí mật thu hồi và token xác thực khỏi bộ nhớ RAM an toàn đồng thời.
func (c *CloudflareWorkerProvider) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	ZeroizeMemory(c.RevokeCapSecret)
	ZeroizeMemory(c.authTokenBytes)
	ZeroizeMemory(c.fetchAuthTokenBytes)
	c.RevokeCapSecret = nil
	c.authTokenBytes = nil
	c.fetchAuthTokenBytes = nil
	c.AuthToken = ""
	c.FetchAuthToken = ""
	return nil
}

func (c *CloudflareWorkerProvider) client(custom *http.Client) *http.Client {
	if custom != nil {
		return custom
	}
	c.mu.RLock()
	cli := c.defaultHTTPCli
	c.mu.RUnlock()
	if cli != nil {
		return cli
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.defaultHTTPCli == nil {
		c.defaultHTTPCli = NewSSRFGuardedHTTPClient(8*time.Second, c.isBlockPrivate, nil)
	}
	return c.defaultHTTPCli
}

// doWithRetry thực thi request HTTP và thử lại 1 lần nếu nhận mã 502 Bad Gateway / 503 Service Unavailable.
func (c *CloudflareWorkerProvider) doWithRetry(ctx context.Context, httpCli *http.Client, backoff time.Duration, buildReq func() (*http.Request, error)) (*http.Response, error) {
	cli := c.client(httpCli)
	for attempt := 0; attempt < 2; attempt++ {
		req, err := buildReq()
		if err != nil {
			return nil, err
		}
		if c.isBlockPrivate() && req.URL != nil {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return nil, fmt.Errorf("ssrf control: worker endpoint yeu cau https khi BlockPrivateIPs=true (%s)", req.URL.String())
			}
			if ip := net.ParseIP(req.URL.Hostname()); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
				return nil, fmt.Errorf("ssrf control: tu choi IP link-local/metadata (%s)", ip.String())
			}
		}
		resp, err := cli.Do(req)
		if err != nil {
			if attempt == 0 && ctx.Err() == nil {
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-timer.C:
				}
				continue
			}
			return nil, err
		}

		if (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable) && attempt == 0 {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		return resp, nil
	}
	return nil, errors.New("vuot qua so lan thu lai http worker")
}

// cfPayload cấu trúc JSON trao đổi dữ liệu với Cloudflare Worker Gateway.
type cfPayload struct {
	Version      uint8  `json:"v"`
	SessionIDHex string `json:"s"`
	NonceHex     string `json:"n"`
	CipherHex    string `json:"c"`
	HMACHex      string `json:"h"`
	Expiration   int64  `json:"exp"`
}

// PublishTicket đẩy vé hẹn song song lên TẤT CẢ Worker/Serverless endpoints cấu hình (WorkerEndpoint + FallbackEndpoints)
// với context.WithTimeout cho từng mirror; thành công khi có ít nhất 1 endpoint ghi nhận hợp lệ.
func (c *CloudflareWorkerProvider) PublishTicket(ctx context.Context, subdomain string, ticket EncryptedTicket) (time.Duration, error) {
	if err := ValidateSubdomainLabel(subdomain); err != nil {
		return 0, err
	}
	if len(ticket.Ciphertext) > 1400 {
		return 0, fmt.Errorf("ciphertext (%d bytes) vuot qua nguong tran 1400 bytes", len(ticket.Ciphertext))
	}

	snap := c.snapshot()
	defer ZeroizeMemory(snap.revokeCap)
	defer ZeroizeMemory(snap.authToken)
	defer ZeroizeMemory(snap.fetchToken)

	if len(snap.endpoints) == 0 {
		return 0, errors.New("khong co worker endpoint nao duoc cau hinh")
	}

	var data []byte
	var contentType string
	var err error

	if snap.useLegacy {
		payload := cfPayload{
			Version:      ticket.Version,
			SessionIDHex: hex.EncodeToString(ticket.SessionID[:]),
			NonceHex:     hex.EncodeToString(ticket.Nonce[:]),
			CipherHex:    hex.EncodeToString(ticket.Ciphertext),
			HMACHex:      hex.EncodeToString(ticket.HMAC[:]),
			Expiration:   time.Now().Add(60 * time.Second).Unix(),
		}
		data, err = json.Marshal(payload)
		if err != nil {
			return 0, fmt.Errorf("marshal cf payload that bai: %w", err)
		}
		contentType = "application/json"
	} else {
		data, err = ticket.MarshalWire()
		if err != nil {
			return 0, fmt.Errorf("marshal binary wire ticket that bai: %w", err)
		}
		contentType = "application/octet-stream"
	}

	capSecret := snap.revokeCap
	if len(capSecret) == 0 {
		capSecret = RevokeCapabilitySecretFromContext(ctx)
		defer ZeroizeMemory(capSecret)
	}
	_, revokeHashHex := DeriveRevokeCapability(capSecret, subdomain)

	epTimeout := 8 * time.Second
	if snap.httpClient != nil && snap.httpClient.Timeout > 0 {
		epTimeout = snap.httpClient.Timeout
	}

	var resMu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	successCount := 0

	for _, base := range snap.endpoints {
		wg.Add(1)
		go func(epBase string) {
			defer wg.Done()
			epCtx, cancel := context.WithTimeout(ctx, epTimeout)
			defer cancel()

			url := fmt.Sprintf("%s/ticket/%s", epBase, subdomain)
			resp, reqErr := c.doWithRetry(epCtx, snap.httpClient, snap.backoff, func() (*http.Request, error) {
				req, err := http.NewRequestWithContext(epCtx, http.MethodPut, url, bytes.NewReader(data))
				if err != nil {
					return nil, err
				}
				req.Header.Set("Content-Type", contentType)
				req.Header.Set("User-Agent", snap.userAgent)
				if len(snap.authToken) > 0 {
					req.Header.Set("Authorization", "Bearer "+string(snap.authToken))
				}
				if revokeHashHex != "" {
					req.Header.Set("X-DDR-Revoke-Hash", revokeHashHex)
				}
				return req, nil
			})
			if reqErr != nil {
				resMu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", epBase, reqErr))
				resMu.Unlock()
				return
			}

			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()

			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
				resMu.Lock()
				successCount++
				resMu.Unlock()
				return
			}
			resMu.Lock()
			errs = append(errs, fmt.Errorf("%s: worker tra ve ma loi %d: %s", epBase, resp.StatusCode, string(body)))
			resMu.Unlock()
		}(base)
	}
	wg.Wait()

	if successCount == 0 {
		return 0, fmt.Errorf("gui request toi cloudflare/serverless worker that bai: %w", errors.Join(errs...))
	}
	return 60 * time.Second, nil
}

// FetchTicket đọc và phân tích vé hẹn từ Worker/Lambda KV với Fallback đa endpoint, chống Redirect và giải mã đa định dạng.
func (c *CloudflareWorkerProvider) FetchTicket(ctx context.Context, subdomain string) (EncryptedTicket, error) {
	if err := ValidateSubdomainLabel(subdomain); err != nil {
		return EncryptedTicket{}, err
	}
	snap := c.snapshot()
	defer ZeroizeMemory(snap.revokeCap)
	defer ZeroizeMemory(snap.authToken)
	defer ZeroizeMemory(snap.fetchToken)

	if len(snap.endpoints) == 0 {
		return EncryptedTicket{}, errors.New("khong co worker endpoint nao duoc cau hinh")
	}

	var errs []error
	for _, base := range snap.endpoints {
		ticket, err := c.fetchFromEndpoint(ctx, snap, base, subdomain)
		if err == nil {
			return ticket, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", base, err))
	}
	return EncryptedTicket{}, fmt.Errorf("truy van worker ddr that bai: %w", errors.Join(errs...))
}

func (c *CloudflareWorkerProvider) fetchFromEndpoint(ctx context.Context, snap workerConfigSnapshot, baseEndpoint, subdomain string) (EncryptedTicket, error) {
	var ticket EncryptedTicket
	url := fmt.Sprintf("%s/ticket/%s", baseEndpoint, subdomain)

	resp, err := c.doWithRetry(ctx, snap.httpClient, snap.backoff, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("User-Agent", snap.userAgent)
		if len(snap.fetchToken) > 0 {
			req.Header.Set("X-DDR-Fetch-Auth", string(snap.fetchToken))
		}
		return req, nil
	})
	if err != nil {
		return ticket, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return ticket, fmt.Errorf("tu choi chuyen huong http %d (chong redirect hijack)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return ticket, errors.New("khong tim thay ve hen tren ddr (status 404)")
	}
	if resp.StatusCode == http.StatusForbidden {
		return ticket, errors.New("tu choi truy cap hoac ham/ve da bi xoa tren serverless ddr (status 403)")
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return ticket, fmt.Errorf("worker bao loi http %d: %s", resp.StatusCode, string(body))
	}

	// Đọc body qua LimitReader tối đa 64 KB nhằm chống OOM Crash (VULN-13)
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return ticket, fmt.Errorf("doc du lieu tu worker that bai: %w", err)
	}

	// Hỗ trợ DDR_FETCH_RESPONSE (4+63+N): kiểm tra cả status byte (0x00 mới hợp lệ)
	if len(bodyBytes) >= 67 && bodyBytes[0] <= 0x02 && bodyBytes[4] == 0x01 && !bytes.HasPrefix(bytes.TrimSpace(bodyBytes), []byte("{")) {
		respStatus, _, tWire, err := UnmarshalFetchResponse(bodyBytes)
		if err == nil {
			if respStatus != 0x00 {
				return ticket, fmt.Errorf("ddr worker fetch response bao loi status 0x%02x", respStatus)
			}
			return tWire, nil
		}
	}
	if len(bodyBytes) >= 63 && bodyBytes[0] == 0x01 && !bytes.HasPrefix(bytes.TrimSpace(bodyBytes), []byte("{")) {
		if err := ticket.UnmarshalWire(bodyBytes); err == nil {
			return ticket, nil
		}
	}

	var payload cfPayload
	if err := json.Unmarshal(bodyBytes, &payload); err != nil {
		return ticket, fmt.Errorf("decode json tu worker that bai: %w", err)
	}
	if payload.Expiration > 0 && time.Now().Unix() > payload.Expiration {
		return ticket, fmt.Errorf("ve hen json tren worker da het han (exp=%d)", payload.Expiration)
	}

	ticket.Version = payload.Version
	if ticket.Version != 0x01 {
		return ticket, fmt.Errorf("phien ban ddr trong payload worker khong hop le: 0x%02x", ticket.Version)
	}

	// Giải mã SessionID Hex (16 bytes = 32 hex chars) với kiểm tra độ dài và lỗi (VULN-07)
	if len(payload.SessionIDHex) != 32 {
		return ticket, fmt.Errorf("do dai session_id hex khong hop le (%d != 32)", len(payload.SessionIDHex))
	}
	if _, err := hex.Decode(ticket.SessionID[:], []byte(payload.SessionIDHex)); err != nil {
		return ticket, fmt.Errorf("giai ma session_id hex that bai: %w", err)
	}

	// Giải mã Nonce Hex (12 bytes = 24 hex chars)
	if len(payload.NonceHex) != 24 {
		return ticket, fmt.Errorf("do dai nonce hex khong hop le (%d != 24)", len(payload.NonceHex))
	}
	if _, err := hex.Decode(ticket.Nonce[:], []byte(payload.NonceHex)); err != nil {
		return ticket, fmt.Errorf("giai ma nonce hex that bai: %w", err)
	}

	// Giải mã Ciphertext Hex
	ct, err := hex.DecodeString(payload.CipherHex)
	if err != nil {
		return ticket, fmt.Errorf("giai ma ciphertext hex that bai: %w", err)
	}
	if len(ct) > 1400 {
		return ticket, fmt.Errorf("ciphertext (%d bytes) vuot qua gioi han 1400 bytes", len(ct))
	}
	ticket.Ciphertext = ct

	// Giải mã HMAC Hex (32 bytes = 64 hex chars)
	if len(payload.HMACHex) != 64 {
		return ticket, fmt.Errorf("do dai hmac hex khong hop le (%d != 64)", len(payload.HMACHex))
	}
	if _, err := hex.Decode(ticket.HMAC[:], []byte(payload.HMACHex)); err != nil {
		return ticket, fmt.Errorf("giai ma hmac hex that bai: %w", err)
	}

	return ticket, nil
}

// RevokeTicket xóa bản ghi song song trên toàn bộ Worker endpoints kèm Bearer Auth và Capability Token.
func (c *CloudflareWorkerProvider) RevokeTicket(ctx context.Context, subdomain string) error {
	if err := ValidateSubdomainLabel(subdomain); err != nil {
		return err
	}
	snap := c.snapshot()
	defer ZeroizeMemory(snap.revokeCap)
	defer ZeroizeMemory(snap.authToken)
	defer ZeroizeMemory(snap.fetchToken)

	if len(snap.endpoints) == 0 {
		return errors.New("khong co worker endpoint nao duoc cau hinh")
	}

	capSecret := snap.revokeCap
	if len(capSecret) == 0 {
		capSecret = RevokeCapabilitySecretFromContext(ctx)
		defer ZeroizeMemory(capSecret)
	}
	revokeTokenHex, _ := DeriveRevokeCapability(capSecret, subdomain)

	epTimeout := 8 * time.Second
	if snap.httpClient != nil && snap.httpClient.Timeout > 0 {
		epTimeout = snap.httpClient.Timeout
	}

	var resMu sync.Mutex
	var wg sync.WaitGroup
	var errs []error

	for _, base := range snap.endpoints {
		wg.Add(1)
		go func(epBase string) {
			defer wg.Done()
			epCtx, cancel := context.WithTimeout(ctx, epTimeout)
			defer cancel()

			url := fmt.Sprintf("%s/ticket/%s", epBase, subdomain)
			resp, err := c.doWithRetry(epCtx, snap.httpClient, snap.backoff, func() (*http.Request, error) {
				req, reqErr := http.NewRequestWithContext(epCtx, http.MethodDelete, url, nil)
				if reqErr != nil {
					return nil, reqErr
				}
				req.Header.Set("User-Agent", snap.userAgent)
				if len(snap.authToken) > 0 {
					req.Header.Set("Authorization", "Bearer "+string(snap.authToken))
				}
				if revokeTokenHex != "" {
					req.Header.Set("X-DDR-Revoke-Token", revokeTokenHex)
				}
				return req, nil
			})
			if err != nil {
				resMu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", epBase, err))
				resMu.Unlock()
				return
			}

			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()

			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent &&
				resp.StatusCode != http.StatusNotFound {
				resMu.Lock()
				errs = append(errs, fmt.Errorf("%s: xoa ve that bai ma loi %d: %s", epBase, resp.StatusCode, string(body)))
				resMu.Unlock()
			}
		}(base)
	}
	wg.Wait()
	return errors.Join(errs...)
}
