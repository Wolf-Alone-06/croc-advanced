package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"croc_advanced/pkg/ddr"
)

func makeTestTicket(t *testing.T) ddr.EncryptedTicket {
	t.Helper()
	var sess [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	_, _ = rand.Read(sess[:])
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(hmacTag[:])
	ct := make([]byte, 512)
	_, _ = rand.Read(ct)
	return ddr.EncryptedTicket{
		Version:    0x01,
		SessionID:  sess,
		Nonce:      nonce,
		Ciphertext: ct,
		HMAC:       hmacTag,
	}
}

func makeTestTicketWire(t *testing.T) []byte {
	t.Helper()
	tk := makeTestTicket(t)
	wire, err := tk.MarshalWire()
	if err != nil {
		t.Fatalf("MarshalWire: %v", err)
	}
	return wire
}

func TestDDRWorkerServer_PublishFetchCapabilityRevoke(t *testing.T) {
	srv := newDDRWorkerServer(serverConfig{
		authToken:  "write-secret-token",
		fetchToken: "fetch-secret-token",
		ttl:        30 * time.Second,
		maxTickets: 16,
	})
	defer srv.closeSecrets()

	ts := httptest.NewTLSServer(srv)
	defer ts.Close()

	capSecret := []byte("0123456789abcdef0123456789abcdef")
	wrongSecret := []byte("fedcba9876543210fedcba9876543210")

	prov := ddr.NewCloudflareWorkerProviderBytes(ts.URL, []byte("write-secret-token"))
	defer prov.Close()
	prov.BlockPrivateIPs = false
	prov.SetFetchAuthTokenBytes([]byte("fetch-secret-token"))
	prov.RevokeCapSecret = append([]byte(nil), capSecret...)
	prov.HTTPClient = ts.Client()

	sub := "abc123def456"
	et := makeTestTicket(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := prov.PublishTicket(ctx, sub, et); err != nil {
		t.Fatalf("PublishTicket failed: %v", err)
	}

	got, err := prov.FetchTicket(ctx, sub)
	if err != nil {
		t.Fatalf("FetchTicket failed: %v", err)
	}
	if got.SessionID != et.SessionID || got.HMAC != et.HMAC || len(got.Ciphertext) != len(et.Ciphertext) {
		t.Fatalf("fetched ticket mismatch")
	}

	// Wrong fetch token must be rejected
	wrongFetchProv := ddr.NewCloudflareWorkerProviderBytes(ts.URL, []byte("write-secret-token"))
	defer wrongFetchProv.Close()
	wrongFetchProv.BlockPrivateIPs = false
	wrongFetchProv.SetFetchAuthTokenBytes([]byte("bad-fetch-token"))
	wrongFetchProv.HTTPClient = ts.Client()
	if _, err := wrongFetchProv.FetchTicket(ctx, sub); err == nil {
		t.Fatalf("expected error with wrong fetch token")
	}

	// Wrong revoke capability must be rejected without deleting the ticket
	wrongRevokeProv := ddr.NewCloudflareWorkerProviderBytes(ts.URL, []byte("write-secret-token"))
	defer wrongRevokeProv.Close()
	wrongRevokeProv.BlockPrivateIPs = false
	wrongRevokeProv.RevokeCapSecret = append([]byte(nil), wrongSecret...)
	wrongRevokeProv.HTTPClient = ts.Client()
	if err := wrongRevokeProv.RevokeTicket(ctx, sub); err == nil {
		t.Fatalf("expected revoke mismatch error")
	}

	// Ticket must still exist after failed revoke
	if _, err := prov.FetchTicket(ctx, sub); err != nil {
		t.Fatalf("ticket disappeared after unauthorized revoke: %v", err)
	}

	// Valid revoke capability deletes the ticket
	if err := prov.RevokeTicket(ctx, sub); err != nil {
		t.Fatalf("valid RevokeTicket failed: %v", err)
	}

	// Subsequent fetch returns 404
	if _, err := prov.FetchTicket(ctx, sub); err == nil {
		t.Fatalf("expected 404 after revoke")
	}

	// Healthz works
	resp, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", resp.StatusCode)
	}
}

func TestDDRWorkerServer_ExpiryAndSubdomainValidation(t *testing.T) {
	srv := newDDRWorkerServer(serverConfig{
		ttl:        80 * time.Millisecond,
		maxTickets: 4,
	})
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()

	prov := ddr.NewCloudflareWorkerProvider(ts.URL, "")
	defer prov.Close()
	prov.BlockPrivateIPs = false
	prov.HTTPClient = ts.Client()

	ctx := context.Background()
	et := makeTestTicket(t)
	if _, err := prov.PublishTicket(ctx, "exp-test-1", et); err != nil {
		t.Fatalf("PublishTicket failed: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if _, err := prov.FetchTicket(ctx, "exp-test-1"); err == nil {
		t.Fatalf("expected expired ticket to fail")
	}

	// Invalid path traversal / uppercase subdomain rejected at handler
	resp, err := ts.Client().Get(ts.URL + "/ticket/BAD_SUB")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid subdomain, got %d", resp.StatusCode)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("injected read error")
}

func TestDDRWorkerServer_RoutingAndValidationEdges(t *testing.T) {
	srv := newDDRWorkerServer(serverConfig{
		authToken:  "write-secret",
		fetchToken: "fetch-secret",
		ttl:        5 * time.Second,
		maxTickets: 8,
	})
	defer srv.closeSecrets()

	// Unknown route -> 404
	req := httptest.NewRequest(http.MethodGet, "/unknown", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route, got %d", rec.Code)
	}

	// Unsupported method -> 405
	req = httptest.NewRequest(http.MethodPost, "/ticket/valid-sub-1", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST, got %d", rec.Code)
	}

	// PUT without Bearer prefix -> 403
	req = httptest.NewRequest(http.MethodPut, "/ticket/valid-sub-1", bytes.NewReader([]byte{0x01}))
	req.Header.Set("Authorization", "Basic abc")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid auth scheme, got %d", rec.Code)
	}

	// PUT with read failure -> 400
	req = httptest.NewRequest(http.MethodPut, "/ticket/valid-sub-1", failingReader{})
	req.Header.Set("Authorization", "Bearer write-secret")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for failing body reader, got %d", rec.Code)
	}

	// PUT exceeding maxTicketWireBytes (2048) -> 413
	req = httptest.NewRequest(http.MethodPut, "/ticket/valid-sub-1", bytes.NewReader(make([]byte, maxTicketWireBytes+1)))
	req.Header.Set("Authorization", "Bearer write-secret")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized payload, got %d", rec.Code)
	}

	// PUT invalid wire format -> 400
	req = httptest.NewRequest(http.MethodPut, "/ticket/valid-sub-1", bytes.NewReader([]byte("bad-wire")))
	req.Header.Set("Authorization", "Bearer write-secret")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid wire ticket, got %d", rec.Code)
	}

	// Valid wire ticket with bad X-DDR-Revoke-Hash -> 400
	wireBytes := makeTestTicketWire(t)
	req = httptest.NewRequest(http.MethodPut, "/ticket/valid-sub-1", bytes.NewReader(wireBytes))
	req.Header.Set("Authorization", "Bearer write-secret")
	req.Header.Set("X-DDR-Revoke-Hash", "not-hex")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid revoke hash, got %d", rec.Code)
	}

	// Valid PUT followed by overwrite on same subdomain -> both 201
	for i := 0; i < 2; i++ {
		w := makeTestTicketWire(t)
		req = httptest.NewRequest(http.MethodPut, "/ticket/valid-sub-1", bytes.NewReader(w))
		req.Header.Set("Authorization", "Bearer write-secret")
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("PUT attempt %d expected 201, got %d", i, rec.Code)
		}
	}
}

func TestDDRWorkerServer_CapacityPruningAndDeleteEdges(t *testing.T) {
	srv := newDDRWorkerServer(serverConfig{
		authToken:  "write-secret",
		ttl:        45 * time.Millisecond,
		maxTickets: 2,
	})
	defer srv.closeSecrets()

	putTicket := func(sub, revokeHashHex string) int {
		w := makeTestTicketWire(t)
		req := httptest.NewRequest(http.MethodPut, "/ticket/"+sub, bytes.NewReader(w))
		req.Header.Set("Authorization", "Bearer write-secret")
		if revokeHashHex != "" {
			req.Header.Set("X-DDR-Revoke-Hash", revokeHashHex)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := putTicket("cap-sub-1", ""); code != http.StatusCreated {
		t.Fatalf("cap-sub-1 PUT = %d, want 201", code)
	}
	if code := putTicket("cap-sub-2", ""); code != http.StatusCreated {
		t.Fatalf("cap-sub-2 PUT = %d, want 201", code)
	}
	// Store is full -> 429
	if code := putTicket("cap-sub-3", ""); code != http.StatusTooManyRequests {
		t.Fatalf("cap-sub-3 PUT while full = %d, want 429", code)
	}

	// Wait for expiry so PUT triggers pruneExpiredLocked and accepts cap-sub-3
	time.Sleep(65 * time.Millisecond)
	if code := putTicket("cap-sub-3", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"); code != http.StatusCreated {
		t.Fatalf("cap-sub-3 PUT after expiry = %d, want 201", code)
	}

	// DELETE unauthorized -> 403
	req := httptest.NewRequest(http.MethodDelete, "/ticket/cap-sub-3", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE unauthorized = %d, want 403", rec.Code)
	}

	// DELETE non-existent -> 404
	req = httptest.NewRequest(http.MethodDelete, "/ticket/does-not-exist", nil)
	req.Header.Set("Authorization", "Bearer write-secret")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing = %d, want 404", rec.Code)
	}

	// DELETE with missing X-DDR-Revoke-Token -> 403
	req = httptest.NewRequest(http.MethodDelete, "/ticket/cap-sub-3", nil)
	req.Header.Set("Authorization", "Bearer write-secret")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE missing revoke token = %d, want 403", rec.Code)
	}

	// DELETE expired ticket -> 404
	time.Sleep(65 * time.Millisecond)
	req = httptest.NewRequest(http.MethodDelete, "/ticket/cap-sub-3", nil)
	req.Header.Set("Authorization", "Bearer write-secret")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE expired = %d, want 404", rec.Code)
	}
}

func writeSelfSignedCertPair(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatalf("WriteFile cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatalf("WriteFile key: %v", err)
	}
	pool = x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatalf("AppendCertsFromPEM failed")
	}
	return certPath, keyPath, pool
}

func TestDDRWorkerServer_JanitorAndRunServerTLS13(t *testing.T) {
	// Default bounds and janitor cleanup
	srv := newDDRWorkerServer(serverConfig{})
	if srv.ttl != 60*time.Second || srv.maxTickets != 4096 {
		t.Fatalf("unexpected defaults: ttl=%v maxTickets=%d", srv.ttl, srv.maxTickets)
	}
	srv.ttl = 25 * time.Millisecond
	w := makeTestTicketWire(t)
	req := httptest.NewRequest(http.MethodPut, "/ticket/janitor-sub", bytes.NewReader(w))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("janitor PUT = %d", rec.Code)
	}

	jCtx, jCancel := context.WithCancel(context.Background())
	srv.startJanitor(jCtx, 10*time.Millisecond)
	// Also exercise default interval fallback before immediate cancel
	dCtx, dCancel := context.WithCancel(context.Background())
	srv.startJanitor(dCtx, 0)
	dCancel()

	deadline := time.Now().Add(500 * time.Millisecond)
	cleaned := false
	for time.Now().Before(deadline) {
		srv.mu.RLock()
		n := len(srv.tickets)
		srv.mu.RUnlock()
		if n == 0 {
			cleaned = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	jCancel()
	srv.closeSecrets()
	if !cleaned {
		t.Fatalf("janitor did not prune expired ticket")
	}

	// runServer error on invalid listenAddr and missing certs
	if err := runServer(context.Background(), serverConfig{listenAddr: "127.0.0.1:0", certFile: "/no/such/cert", keyFile: "/no/such/key"}, nil); err == nil {
		t.Fatalf("expected error from missing cert files")
	}
	if err := runServer(context.Background(), serverConfig{listenAddr: "invalid:addr:99999"}, nil); err == nil {
		t.Fatalf("expected error from invalid listen address")
	}

	// Full TLS 1.3 runServer lifecycle
	certPath, keyPath, pool := writeSelfSignedCertPair(t, t.TempDir())
	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()

	go func() {
		errCh <- runServer(srvCtx, serverConfig{
			listenAddr: "127.0.0.1:0",
			certFile:   certPath,
			keyFile:    keyPath,
			authToken:  "tls-write",
			fetchToken: "tls-fetch",
			ttl:        5 * time.Second,
			maxTickets: 16,
		}, readyCh)
	}()

	var addr string
	select {
	case addr = <-readyCh:
	case err := <-errCh:
		t.Fatalf("runServer exited before listening: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for runServer listener")
	}

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS13,
			},
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get("https://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("TLS /healthz failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("unexpected /healthz response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection")
	}

	srvCancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("runServer returned non-nil on graceful shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for graceful runServer shutdown")
	}
}
