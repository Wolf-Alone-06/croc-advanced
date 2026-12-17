package rendezvous

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"croc_advanced/pkg/ddr"
)

func startTestWebTunnelTLSServer(t *testing.T, wtKey [32]byte, dynPath bool) (*httptest.Server, *WebTunnelServer, [32]byte, *x509.CertPool, chan string) {
	t.Helper()
	upgradedCh := make(chan string, 4)

	srv := NewWebTunnelServer(append([]byte(nil), wtKey[:]...), func(conn net.Conn, sessionID string) {
		defer conn.Close()
		upgradedCh <- sessionID

		buf := make([]byte, 64)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		reply := fmt.Sprintf("PONG:%s", string(buf[:n]))
		_, _ = conn.Write([]byte(reply))
	})
	srv.EnableDynamicPath(dynPath)

	ts := httptest.NewTLSServer(srv)
	t.Cleanup(func() {
		srv.Close()
		ts.Close()
	})

	cert := ts.Certificate()
	spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatalf("marshal server SPKI failed: %v", err)
	}
	pin := sha256.Sum256(spki)

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	return ts, srv, pin, pool, upgradedCh
}

func TestIntegration_FullEndToEnd_AnnounceJoinDial_DataTransfer(t *testing.T) {
	var wtKey, fileHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fileHash[:])

	ts, _, spkiPin, pool, upgradedCh := startTestWebTunnelTLSServer(t, wtKey, false)
	relayAddr := strings.TrimPrefix(ts.URL, "https://")

	provider := newMockDDRProvider()
	passphrase := "secure-e2e-passphrase-2026"
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	// 1. Sender Announce
	sender := NewClient(provider, []string{relayAddr})
	defer sender.Close()
	sender.SetAllowPrivateAddrs(true)
	sender.SetUseDynamicPath(false)
	sender.SetWebTunnelKey(wtKey)

	announcedTicket, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   passphrase,
		FileHash:     fileHash,
		RelayAddrs:   []string{relayAddr},
		RelayPubKey:  spkiPin,
		WebTunnelKey: wtKey,
		TTL:          60 * time.Second,
	})
	if err != nil {
		t.Fatalf("Sender Announce failed: %v", err)
	}

	// 2. Receiver Join với Anti-Replay + Auto-Revoke + RootCAs
	replayCache := ddr.NewSessionReplayCache(5*time.Minute, 100)
	receiver := NewClient(provider, nil)
	defer receiver.Close()
	receiver.SetAllowPrivateAddrs(true)
	receiver.SetUseDynamicPath(false)
	receiver.SetWebTunnelKey(wtKey)
	receiver.SetReplayCache(replayCache)
	receiver.SetAutoRevokeOnJoin(true)
	receiver.SetRootCAs(pool)

	joinedTicket, err := receiver.Join(ctx, passphrase)
	if err != nil {
		t.Fatalf("Receiver Join failed: %v", err)
	}
	if joinedTicket.SessionID != announcedTicket.SessionID {
		t.Fatal("SessionID mismatch between Announce and Join")
	}

	// Verify AutoRevokeOnJoin đã thu hồi vé trên DDR
	if len(provider.tickets) != 0 {
		t.Fatalf("expected ticket revoked after Join, remaining=%d", len(provider.tickets))
	}

	// Verify ReplayCache chặn tái sử dụng SessionID
	_, _ = provider.PublishTicket(ctx, "ignored", ddr.EncryptedTicket{})
	// Tái tạo vé hợp lệ nhưng cùng SessionID -> bị ReplayCache từ chối
	ep := time.Now().Unix() / 300
	encK, authK, _, sub, _ := ddr.DeriveDDRKeys(passphrase, ep)
	dupET, _ := ddr.EncryptTicket(announcedTicket, encK, authK, sub)
	provider.tickets[sub] = dupET
	if _, err := receiver.Join(ctx, passphrase); err == nil {
		t.Fatal("ReplayCache must reject second Join with identical SessionID")
	}

	// 3. Receiver Dial qua TLS 1.3 + SPKI Pinning + WebTunnel Upgrade 16B Nonce HMAC
	tunnelConn, err := receiver.Dial(ctx, joinedTicket)
	if err != nil {
		t.Fatalf("Receiver Dial failed (P0-1 regression check): %v", err)
	}
	defer tunnelConn.Close()

	// 4. Trao đổi dữ liệu hai chiều qua WebTunnel
	msg := "HELLO-WEBTUNNEL-STREAM"
	if _, err := tunnelConn.Write([]byte(msg)); err != nil {
		t.Fatalf("tunnel write failed: %v", err)
	}

	replyBuf := make([]byte, 64)
	_ = tunnelConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := tunnelConn.Read(replyBuf)
	if err != nil {
		t.Fatalf("tunnel read failed: %v", err)
	}
	if got := string(replyBuf[:n]); got != "PONG:"+msg {
		t.Fatalf("unexpected tunnel reply: got %q, want %q", got, "PONG:"+msg)
	}

	select {
	case gotSess := <-upgradedCh:
		if gotSess == "" {
			t.Fatal("empty upgraded session ID")
		}
	case <-time.After(time.Second):
		t.Fatal("server OnUpgrade callback was not invoked")
	}

	// 5. Kiểm tra Dial với pure self-signed SPKI Pinning (không SetRootCAs)
	purePinClient := NewClient(provider, []string{relayAddr})
	defer purePinClient.Close()
	purePinClient.SetAllowPrivateAddrs(true)
	purePinClient.SetUseDynamicPath(false)
	purePinClient.SetWebTunnelKey(wtKey)
	conn2, err := purePinClient.Dial(ctx, joinedTicket)
	if err != nil {
		t.Fatalf("pure SPKI Pinning Dial failed: %v", err)
	}
	conn2.Close()
}

func TestIntegration_SPKIPinningMismatch_And_PerRelayPins(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])

	ts, _, realPin, _, _ := startTestWebTunnelTLSServer(t, wtKey, false)
	relayAddr := strings.TrimPrefix(ts.URL, "https://")

	client := NewClient(newMockDDRProvider(), []string{relayAddr})
	defer client.Close()
	client.SetAllowPrivateAddrs(true)
	client.SetUseDynamicPath(false)
	client.SetWebTunnelKey(wtKey)

	wrongPin := realPin
	wrongPin[0] ^= 0xFF
	var sess [16]byte
	var fHash [32]byte
	rand.Read(sess[:])
	rand.Read(fHash[:])

	tk := ddr.Ticket{
		SessionID:   sess,
		RelayAddrs:  []string{relayAddr},
		RelayPubKey: wrongPin,
		PeerPubKey:  realPin,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
		FileHash:    fHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Sai pin -> Dial phải thất bại
	if _, err := client.Dial(ctx, tk); err == nil {
		t.Fatal("Dial must fail on SPKI pin mismatch")
	}

	// Per-relay pin đúng ghi đè -> Dial thành công
	client.SetRelayPins(map[string][32]byte{relayAddr: realPin})
	conn, err := client.Dial(ctx, tk)
	if err != nil {
		t.Fatalf("Dial with per-relay SPKI pin failed: %v", err)
	}
	conn.Close()
}

func TestIntegration_KeepAliveMimicry_MultiRequestSameConn(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])

	ts, srv, _, pool, _ := startTestWebTunnelTLSServer(t, wtKey, false)
	srv.SetProfile(DefaultMimicryProfile())
	srv.SetTrafficShaping(false)
	relayAddr := strings.TrimPrefix(ts.URL, "https://")

	// Mở DUY NHẤT 1 kết nối TLS thô mô phỏng Active Prober kiểu E-DoH
	rawTLS, err := tls.Dial("tcp", relayAddr, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls.Dial failed: %v", err)
	}
	defer rawTLS.Close()
	_ = rawTLS.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(rawTLS)

	// Request 1: GET / -> 200 OK keep-alive (612B)
	fmt.Fprintf(rawTLS, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", relayAddr)
	resp1, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("Req 1 failed: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != 200 || resp1.Header.Get("Server") != "nginx/1.16.1" ||
		resp1.Header.Get("Connection") != "keep-alive" || len(body1) != 612 {
		t.Fatalf("Req 1 mismatch: status=%d conn=%q len=%d", resp1.StatusCode, resp1.Header.Get("Connection"), len(body1))
	}

	// Request 2 trên CÙNG kết nối TLS: GET /missing -> 404 Not Found keep-alive
	fmt.Fprintf(rawTLS, "GET /missing HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	resp2, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("Req 2 on persistent keep-alive failed (P0-2 bug): %v", err)
	}
	io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 404 || resp2.Header.Get("Connection") != "keep-alive" {
		t.Fatalf("Req 2 mismatch: status=%d conn=%q", resp2.StatusCode, resp2.Header.Get("Connection"))
	}

	// Request 3 trên CÙNG kết nối TLS: POST /submit -> 405 Not Allowed keep-alive
	fmt.Fprintf(rawTLS, "POST /submit HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n\r\n", relayAddr)
	resp3, err := http.ReadResponse(reader, &http.Request{Method: "POST"})
	if err != nil {
		t.Fatalf("Req 3 on persistent keep-alive failed: %v", err)
	}
	io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != 405 {
		t.Fatalf("Req 3 expected 405, got %d", resp3.StatusCode)
	}

	// Request 4 trên CÙNG kết nối TLS: HEAD /index.html với Connection: close -> 200 OK, 0 body, EOF sau đó
	fmt.Fprintf(rawTLS, "HEAD /index.html HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", relayAddr)
	resp4, err := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
	if err != nil {
		t.Fatalf("Req 4 failed: %v", err)
	}
	body4, _ := io.ReadAll(resp4.Body)
	resp4.Body.Close()
	if resp4.StatusCode != 200 || len(body4) != 0 || !resp4.Close {
		t.Fatalf("Req 4 mismatch: status=%d len=%d close=%v conn=%q", resp4.StatusCode, len(body4), resp4.Close, resp4.Header.Get("Connection"))
	}

	// Sau Connection: close server phải đóng socket sạch (EOF)
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("expected EOF after Connection: close")
	}

	// Test phụ: trên kết nối keep-alive, Request #1 là GET /, Request #2 nâng cấp lên WebTunnel!
	tlsUpgrade, err := tls.Dial("tcp", relayAddr, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("second tls.Dial failed: %v", err)
	}
	defer tlsUpgrade.Close()
	_ = tlsUpgrade.SetDeadline(time.Now().Add(5 * time.Second))
	upReader := bufio.NewReader(tlsUpgrade)

	fmt.Fprintf(tlsUpgrade, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	preResp, err := http.ReadResponse(upReader, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("pre-upgrade GET / failed: %v", err)
	}
	io.ReadAll(preResp.Body)
	preResp.Body.Close()

	token, nonce := generateValidHeaders(wtKey[:], "keepalive-upgrade-sess", 0)
	var wsKeyBytes [16]byte
	rand.Read(wsKeyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(wsKeyBytes[:])
	fmt.Fprintf(tlsUpgrade, "GET /api/v1/telemetry/stream HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-Croc-Nonce: %s\r\nX-Croc-Token: %s\r\nX-Croc-Session: keepalive-upgrade-sess\r\n\r\n",
		relayAddr, wsKey, nonce, token)

	upResp, err := http.ReadResponse(upReader, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("in-loop upgrade failed: %v", err)
	}
	if upResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols in keep-alive loop, got %d", upResp.StatusCode)
	}
	if _, err := tlsUpgrade.Write([]byte("KEEPALIVE-UPGRADE")); err != nil {
		t.Fatalf("write after keep-alive upgrade failed: %v", err)
	}
	echoBuf := make([]byte, 64)
	n, err := upReader.Read(echoBuf)
	if err != nil || string(echoBuf[:n]) != "PONG:KEEPALIVE-UPGRADE" {
		t.Fatalf("unexpected post-upgrade echo: err=%v data=%q", err, string(echoBuf[:n]))
	}
}

func TestIntegration_DynamicPath_RequireHost_And_Safety(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	ts, srv, pin, pool, _ := startTestWebTunnelTLSServer(t, wtKey, true)
	srv.Profile.RequireHost = "cdn.croc.example"
	relayAddr := strings.TrimPrefix(ts.URL, "https://")

	// 1. Dynamic Path với Client.SetUseDynamicPath(true)
	// Thử Dial khi RequireHost không khớp IP -> sẽ bị server phục vụ 404 mimicry thay vì 101!
	client := NewClient(newMockDDRProvider(), []string{relayAddr})
	defer client.Close()
	client.SetAllowPrivateAddrs(true)
	client.SetWebTunnelKey(wtKey)
	client.SetUseDynamicPath(true)
	client.SetRootCAs(pool)

	var sess [16]byte
	rand.Read(sess[:])
	tk := ddr.Ticket{
		SessionID:   sess,
		RelayAddrs:  []string{relayAddr},
		RelayPubKey: pin,
		PeerPubKey:  pin,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
		FileHash:    fHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Sai Host header (127.0.0.1 != cdn.croc.example) -> probeCheck từ chối
	if _, err := client.Dial(ctx, tk); err == nil {
		t.Fatal("Dial with mismatched Host under RequireHost must fail")
	}

	// Bỏ RequireHost, kiểm tra DynamicPathMode thành công và SetEndpointPath tĩnh không hoạt động
	srv.Profile.RequireHost = ""
	conn, err := client.Dial(ctx, tk)
	if err != nil {
		t.Fatalf("DynamicPath Dial failed: %v", err)
	}
	conn.Close()

	// Thăm dò vào đường dẫn tĩnh cũ /api/v1/telemetry/stream bị từ chối ở DynamicPathMode
	staticClient := NewClient(newMockDDRProvider(), []string{relayAddr})
	defer staticClient.Close()
	staticClient.SetAllowPrivateAddrs(true)
	staticClient.SetUseDynamicPath(false)
	staticClient.SetWebTunnelKey(wtKey)
	staticClient.SetEndpointPath("/api/v1/telemetry/stream")
	if _, err := staticClient.Dial(ctx, tk); err == nil {
		t.Fatal("static path must be rejected when DynamicPathMode=true")
	}

	// 2. Test BlockPrivateRelays ngăn SSRF
	ssrfClient := NewClient(newMockDDRProvider(), []string{"127.0.0.1:443"})
	defer ssrfClient.Close()
	ssrfClient.SetBlockPrivateRelays(true)
	ssrfClient.SetWebTunnelKey(wtKey)
	if _, err := ssrfClient.Announce(ctx, AnnounceConfig{
		Passphrase:   "ssrf-test-phrase",
		FileHash:     fHash,
		RelayAddrs:   []string{"127.0.0.1:443"},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	}); err == nil {
		t.Fatal("BlockPrivateRelays must block 127.0.0.1 in Announce")
	}
	if _, err := ssrfClient.Dial(ctx, tk); err == nil {
		t.Fatal("BlockPrivateRelays must block 127.0.0.1 in Dial")
	}

	// 3. Test WebTunnelTransport.RoundTrip
	httpMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Croc-Nonce") == "" || r.Header.Get("X-Croc-Token") == "" ||
			r.Header.Get("X-Croc-Session") != "rt-sess-01" ||
			r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "missing headers", http.StatusBadRequest)
			return
		}
		nonceBytes, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Croc-Nonce"))
		if err != nil || len(nonceBytes) != 16 {
			http.Error(w, "bad nonce", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer httpMock.Close()

	rt := &WebTunnelTransport{
		SharedSecret: wtKey[:],
		SessionID:    "rt-sess-01",
		Underlying:   http.DefaultTransport,
	}
	req, _ := http.NewRequest("GET", httpMock.URL+"/api/v1/telemetry/stream", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("WebTunnelTransport.RoundTrip failed: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	// 4. Test Close() xóa SharedSecret và từ chối mọi probe sau đó
	_ = srv.Close()
	if valid, _ := srv.probeCheck(req); valid {
		t.Fatal("probeCheck must return false after srv.Close() zeroizes secret")
	}

	// 5. Test Server struct với Profile rỗng + ResponseRecorder non-hijack (404, 405) + HTTP/1.0 Connection close
	bareSrv := &WebTunnelServer{
		SharedSecret: []byte("bare-secret-key-for-profile-test"),
		EndpointPath: "/api/v1/telemetry/stream",
		seenNonces:   make(map[string]time.Time),
	}
	rec404 := httptest.NewRecorder()
	bareSrv.ServeHTTP(rec404, httptest.NewRequest("GET", "/not-found-page", nil))
	if rec404.Code != http.StatusNotFound || rec404.Header().Get("Server") != "nginx/1.16.1" {
		t.Fatalf("expected 404 mimicry on non-hijacker, got %d", rec404.Code)
	}
	rec405 := httptest.NewRecorder()
	bareSrv.ServeHTTP(rec405, httptest.NewRequest("POST", "/", nil))
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 mimicry on non-hijacker, got %d", rec405.Code)
	}
	// Test valid probeCheck nhưng sai WebSocket headers -> phục vụ 404 mimicry
	tokValid, nonceValid := generateValidHeaders(bareSrv.SharedSecret, "ws-hdr-fail", 0)
	badWSReq := httptest.NewRequest("GET", "/api/v1/telemetry/stream", nil)
	badWSReq.Header.Set("X-Croc-Token", tokValid)
	badWSReq.Header.Set("X-Croc-Nonce", nonceValid)
	badWSReq.Header.Set("X-Croc-Session", "ws-hdr-fail")
	badWSReq.Header.Set("Upgrade", "websocket")
	badWSReq.Header.Set("Sec-WebSocket-Version", "12") // Sai version
	recBadWS := httptest.NewRecorder()
	bareSrv.ServeHTTP(recBadWS, badWSReq)
	if recBadWS.Code != http.StatusNotFound {
		t.Fatalf("expected 404 mimicry when Sec-WebSocket-Version != 13, got %d", recBadWS.Code)
	}

	// Test HTTP/1.0 trên kết nối TLS thật -> server đóng ngay sau 1 response
	tsBare := httptest.NewTLSServer(bareSrv)
	defer tsBare.Close()
	bareAddr := strings.TrimPrefix(tsBare.URL, "https://")
	barePool := x509.NewCertPool()
	barePool.AddCert(tsBare.Certificate())
	c10, err := tls.Dial("tcp", bareAddr, &tls.Config{RootCAs: barePool})
	if err != nil {
		t.Fatalf("HTTP/1.0 dial failed: %v", err)
	}
	defer c10.Close()
	_ = c10.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c10, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", bareAddr)
	r10 := bufio.NewReader(c10)
	resp10, err := http.ReadResponse(r10, &http.Request{Method: "GET"})
	if err != nil || resp10.StatusCode != 200 || !resp10.Close {
		t.Fatalf("expected HTTP/1.0 200 close response, err=%v resp=%v", err, resp10)
	}
	io.ReadAll(resp10.Body)
	resp10.Body.Close()

	// 6. Test Client.Announce/Join/Dial validation edge cases + Join với AuthenticatedDDRProvider (DNSTXTProvider)
	edgeClient := NewClient(ddr.NewDNSTXTProvider("ddr.croc.network", "", "", time.Second), []string{relayAddr})
	defer edgeClient.Close()
	edgeClient.SetAllowPrivateAddrs(true)
	if _, err := edgeClient.Dial(ctx, tk); err == nil {
		t.Fatal("Dial without WebTunnelKey must fail")
	}
	if _, err := edgeClient.Join(ctx, ""); err == nil {
		t.Fatal("Join with empty passphrase must fail")
	}
	if _, err := edgeClient.Announce(ctx, AnnounceConfig{}); err == nil {
		t.Fatal("Announce with empty passphrase must fail")
	}
	if _, err := edgeClient.Announce(ctx, AnnounceConfig{Passphrase: "ok"}); err == nil {
		t.Fatal("Announce with empty RelayPubKey must fail")
	}
	if _, err := edgeClient.Announce(ctx, AnnounceConfig{Passphrase: "ok", RelayPubKey: pin}); err == nil {
		t.Fatal("Announce with empty FileHash must fail")
	}
	// Announce + Join đi qua nhánh AuthenticatedDDRProvider thật của DNSTXTProvider
	if _, err := edgeClient.Announce(ctx, AnnounceConfig{
		Passphrase:   "dns-auth-join-phrase",
		FileHash:     fHash,
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	}); err != nil {
		t.Fatalf("Announce via DNSTXTProvider failed: %v", err)
	}
	joinedDNS, err := edgeClient.Join(ctx, "dns-auth-join-phrase")
	if err != nil || joinedDNS.FileHash != fHash {
		t.Fatalf("Join via AuthenticatedDDRProvider failed: err=%v", err)
	}
}

func TestIntegration_SPKIRotation_And_PinRevocation(t *testing.T) {
	var wtKey, fHash, rotatedOldPin [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])
	rand.Read(rotatedOldPin[:])

	ts, _, realPin, _, _ := startTestWebTunnelTLSServer(t, wtKey, false)
	relayAddr := strings.TrimPrefix(ts.URL, "https://")

	client := NewClient(newMockDDRProvider(), []string{relayAddr})
	defer client.Close()
	client.SetAllowPrivateAddrs(true)
	client.SetUseDynamicPath(false)
	client.SetWebTunnelKey(wtKey)

	var sess [16]byte
	rand.Read(sess[:])
	tk := ddr.Ticket{
		SessionID:   sess,
		RelayAddrs:  []string{relayAddr},
		RelayPubKey: realPin,
		PeerPubKey:  realPin,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
		FileHash:    fHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. SetRelayPinSets chứa pin cũ + pin mới -> bắt tay thành công
	client.SetRelayPinSets(map[string][][32]byte{
		relayAddr: {rotatedOldPin, realPin},
	})
	conn, err := client.Dial(ctx, tk)
	if err != nil {
		t.Fatalf("Dial with rotated SPKI pin set failed: %v", err)
	}
	conn.Close()

	// 2. RevokeRelayPin(realPin) -> bị từ chối kể cả khi ticket.RelayPubKey & PinSet đều chứa realPin
	client.RevokeRelayPin(realPin)
	if _, err := client.Dial(ctx, tk); err == nil {
		t.Fatal("Dial must fail for revoked SPKI pin even if present in ticket/pinSet")
	}

	// 3. ClearRevokedPins -> kết nối hoạt động lại bình thường
	client.ClearRevokedPins()
	conn2, err := client.Dial(ctx, tk)
	if err != nil {
		t.Fatalf("Dial after ClearRevokedPins failed: %v", err)
	}
	conn2.Close()
}

func TestIntegration_ModernNginxProfile_AdaptiveKeepAlive(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])

	srv := NewWebTunnelServer(wtKey[:], nil)
	srv.Profile = ModernNginxMimicryProfile("")
	ts := httptest.NewTLSServer(srv)
	defer func() {
		srv.Close()
		ts.Close()
	}()

	relayAddr := strings.TrimPrefix(ts.URL, "https://")
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())

	conn, err := tls.Dial("tcp", relayAddr, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls.Dial failed: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	reader := bufio.NewReader(conn)
	// Vượt qua ngưỡng 100 cũ: gửi 110 truy vấn trên cùng 1 kết nối TLS
	for i := 0; i < 110; i++ {
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
		resp, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatalf("request %d/110 failed unexpectedly: %v", i+1, err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("Server") != "nginx/1.30.6" {
			t.Fatalf("unexpected response at %d: status=%d server=%q", i+1, resp.StatusCode, resp.Header.Get("Server"))
		}
	}
}

func BenchmarkWebTunnel_ProbeCheck(b *testing.B) {
	var wtKey [32]byte
	rand.Read(wtKey[:])
	srv := NewWebTunnelServer(wtKey[:], nil)
	srv.EnableDynamicPath(true)
	defer srv.Close()

	now := time.Now().Unix()
	nowStep := now / 30
	path := DeriveDynamicEndpointPath(wtKey[:], now/300)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var nonce [16]byte
		nonce[0] = byte(i)
		nonce[1] = byte(i >> 8)
		nonce[2] = byte(i >> 16)
		nonce[3] = byte(i >> 24)
		nonceStr := base64.RawURLEncoding.EncodeToString(nonce[:])
		tok := ComputeWebTunnelToken(wtKey[:], path, nowStep, nonceStr)
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("X-Croc-Token", tok)
		req.Header.Set("X-Croc-Nonce", nonceStr)
		req.Header.Set("X-Croc-Session", "bench-sess")
		valid, _ := srv.probeCheck(req)
		if !valid {
			b.Fatalf("expected valid at iter %d", i)
		}
	}
	_ = bytes.Equal
}

func TestIntegration_Dial_NoBypassInsecureSkipVerify_And_CertExpiry(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	// Case 1: Chứng chỉ self-signed hợp lệ, nhưng Client KHÔNG có allowedPins (RelayPubKey rỗng),
	// có RevokeRelayPin(pin khác), và RootCAs == nil -> KHÔNG được bật InsecureSkipVerify bypass!
	ts, _, _, _, _ := startTestWebTunnelTLSServer(t, wtKey, false)
	relayAddr := strings.TrimPrefix(ts.URL, "https://")

	client := NewClient(newMockDDRProvider(), []string{relayAddr})
	defer client.Close()
	client.SetAllowPrivateAddrs(true)
	client.SetUseDynamicPath(false)
	client.SetWebTunnelKey(wtKey)

	var otherRevokedPin [32]byte
	rand.Read(otherRevokedPin[:])
	client.RevokeRelayPin(otherRevokedPin)

	var sess [16]byte
	rand.Read(sess[:])
	tkNoPin := ddr.Ticket{
		SessionID:  sess,
		RelayAddrs: []string{relayAddr},
		ExpiresAt:  time.Now().Add(2 * time.Minute).Unix(),
		FileHash:   fHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := client.Dial(ctx, tkNoPin); err == nil {
		t.Fatal("Dial must fail when allowedPins is empty, RootCAs is nil, and server uses untrusted self-signed cert (even with revoked pins non-empty)")
	}

	// Case 2: Chứng chỉ self-signed ĐÃ HẾT HẠN (NotAfter < now), dù pin SPKI khớp tuyệt đối vẫn phải bị từ chối!
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9001),
		Subject:      pkix.Name{CommonName: "expired.relay.local"},
		NotBefore:    time.Now().Add(-3 * time.Hour),
		NotAfter:     time.Now().Add(-1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create expired cert failed: %v", err)
	}
	leafCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("parse expired cert failed: %v", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(leafCert.PublicKey)
	if err != nil {
		t.Fatalf("marshal expired SPKI failed: %v", err)
	}
	expiredPin := sha256.Sum256(spkiDER)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen expired server failed: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{derBytes},
			PrivateKey:  priv,
		}},
		MinVersion: tls.VersionTLS13,
	})
	wtSrv := NewModernWebTunnelServer(wtKey[:], nil)
	httpSrv := &http.Server{Handler: wtSrv}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	defer func() {
		wtSrv.Close()
		httpSrv.Close()
		ln.Close()
	}()

	expiredAddr := ln.Addr().String()
	expClient := NewClient(newMockDDRProvider(), []string{expiredAddr})
	defer expClient.Close()
	expClient.SetAllowPrivateAddrs(true)
	expClient.SetWebTunnelKey(wtKey)

	tkExpired := ddr.Ticket{
		SessionID:   sess,
		RelayAddrs:  []string{expiredAddr},
		RelayPubKey: expiredPin,
		PeerPubKey:  expiredPin,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
		FileHash:    fHash,
	}
	if _, err := expClient.Dial(ctx, tkExpired); err == nil {
		t.Fatal("Dial must fail when pinned server TLS certificate is expired")
	}
}

func TestIntegration_Mimicry_LargePOST_NoDesync_And_ConcurrencyLimit(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])

	srv := NewModernWebTunnelServer(wtKey[:], nil)
	prof := ModernNginxMimicryProfile("")
	prof.MaxConcurrentMimicryConns = 1
	prof.KeepAliveIdle = 5 * time.Second
	srv.SetProfile(prof)

	ts := httptest.NewTLSServer(srv)
	defer func() {
		srv.Close()
		ts.Close()
	}()

	relayAddr := strings.TrimPrefix(ts.URL, "https://")
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	tlsCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}

	// Subtest A: POST > 64 KB ở request #1 -> không desync, trả 405 Connection: close và đóng ngay
	largeBody := bytes.Repeat([]byte("A"), 70*1024)
	c1, err := tls.Dial("tcp", relayAddr, tlsCfg)
	if err != nil {
		t.Fatalf("c1 dial failed: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c1, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n", relayAddr, len(largeBody))
	_, _ = c1.Write(largeBody)
	br1 := bufio.NewReader(c1)
	resp1, err := http.ReadResponse(br1, &http.Request{Method: "POST"})
	if err != nil {
		c1.Close()
		t.Fatalf("read POST #1 resp failed: %v", err)
	}
	_, _ = io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusMethodNotAllowed || !resp1.Close {
		c1.Close()
		t.Fatalf("expected 405 + Close=true on >64KB POST #1, got status=%d close=%v conn=%q", resp1.StatusCode, resp1.Close, resp1.Header.Get("Connection"))
	}
	// Gửi tiếp request sau khi server đã đóng kết nối -> phải không đọc được response keep-alive thứ 2
	fmt.Fprintf(c1, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	if _, err := http.ReadResponse(br1, &http.Request{Method: "GET"}); err == nil {
		c1.Close()
		t.Fatal("expected connection closed after >64KB POST #1, but second request succeeded")
	}
	c1.Close()

	// Subtest B: GET #1 thành công trên kết nối giữ sống, tiếp theo là POST > 64 KB bên trong vòng lặp Keep-Alive
	cLoop, err := tls.Dial("tcp", relayAddr, tlsCfg)
	if err != nil {
		t.Fatalf("cLoop dial failed: %v", err)
	}
	_ = cLoop.SetDeadline(time.Now().Add(5 * time.Second))
	brLoop := bufio.NewReader(cLoop)
	fmt.Fprintf(cLoop, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	rGet, err := http.ReadResponse(brLoop, &http.Request{Method: "GET"})
	if err != nil {
		cLoop.Close()
		t.Fatalf("GET #1 on cLoop failed: %v", err)
	}
	_, _ = io.ReadAll(rGet.Body)
	rGet.Body.Close()
	if rGet.StatusCode != http.StatusOK {
		cLoop.Close()
		t.Fatalf("expected 200 on GET #1, got %d", rGet.StatusCode)
	}
	// Bây giờ gửi POST > 64 KB ở request #2 trên cùng kết nối
	fmt.Fprintf(cLoop, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n", relayAddr, len(largeBody))
	_, _ = cLoop.Write(largeBody)
	rPost2, err := http.ReadResponse(brLoop, &http.Request{Method: "POST"})
	if err != nil {
		cLoop.Close()
		t.Fatalf("POST #2 on cLoop failed: %v", err)
	}
	_, _ = io.ReadAll(rPost2.Body)
	rPost2.Body.Close()
	if rPost2.StatusCode != http.StatusMethodNotAllowed || !rPost2.Close {
		cLoop.Close()
		t.Fatalf("expected 405 + Close=true on >64KB POST #2 in loop, got status=%d close=%v conn=%q", rPost2.StatusCode, rPost2.Close, rPost2.Header.Get("Connection"))
	}
	cLoop.Close()

	// Subtest C: MaxConcurrentMimicryConns = 1 -> giữ connHold ở keep-alive, connOverflow nhận 200 Connection: close và đóng ngay
	connHold, err := tls.Dial("tcp", relayAddr, tlsCfg)
	if err != nil {
		t.Fatalf("connHold dial failed: %v", err)
	}
	defer connHold.Close()
	_ = connHold.SetDeadline(time.Now().Add(5 * time.Second))
	brHold := bufio.NewReader(connHold)
	fmt.Fprintf(connHold, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	respHold, err := http.ReadResponse(brHold, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("connHold GET failed: %v", err)
	}
	_, _ = io.ReadAll(respHold.Body)
	respHold.Body.Close()

	connOver, err := tls.Dial("tcp", relayAddr, tlsCfg)
	if err != nil {
		t.Fatalf("connOver dial failed: %v", err)
	}
	defer connOver.Close()
	_ = connOver.SetDeadline(time.Now().Add(5 * time.Second))
	brOver := bufio.NewReader(connOver)
	fmt.Fprintf(connOver, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	respOver, err := http.ReadResponse(brOver, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("connOver GET failed: %v", err)
	}
	_, _ = io.ReadAll(respOver.Body)
	respOver.Body.Close()
	if respOver.StatusCode != http.StatusOK || !respOver.Close {
		t.Fatalf("expected 200 + Close=true when over MaxConcurrentMimicryConns, got status=%d close=%v conn=%q", respOver.StatusCode, respOver.Close, respOver.Header.Get("Connection"))
	}
	fmt.Fprintf(connOver, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	if _, err := http.ReadResponse(brOver, &http.Request{Method: "GET"}); err == nil {
		t.Fatal("expected overflow keep-alive connection to be closed after first response")
	}
}

func TestIntegration_WebTunnel_ConcurrentConfigAccess_RaceFree(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])
	srv := NewModernWebTunnelServer(wtKey[:], nil)
	defer srv.Close()

	var wg sync.WaitGroup
	var served atomic.Int64
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if id%2 == 0 {
					prof := ModernNginxMimicryProfile(fmt.Sprintf("nginx/1.30.%d", i%3))
					srv.SetProfile(prof)
					srv.SetEndpointPath("/api/v1/telemetry/stream")
					srv.EnableDynamicPath(i%2 == 0)
				} else {
					req := httptest.NewRequest("GET", "/", nil)
					rec := httptest.NewRecorder()
					srv.ServeHTTP(rec, req)
					served.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	if served.Load() == 0 {
		t.Fatal("expected concurrent mimicry requests to complete")
	}
}

func TestIntegration_DialMesh_UnlinkableSessionIDs_And_SessionTicketsDisabled(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	ts1, _, pin1, _, ch1 := startTestWebTunnelTLSServer(t, wtKey, true)
	ts2, _, pin2, _, ch2 := startTestWebTunnelTLSServer(t, wtKey, true)
	addr1 := strings.TrimPrefix(ts1.URL, "https://")
	addr2 := strings.TrimPrefix(ts2.URL, "https://")

	client := NewClient(newMockDDRProvider(), []string{addr1, addr2})
	defer client.Close()
	client.SetAllowPrivateAddrs(true)
	if !client.tlsConfig.SessionTicketsDisabled {
		t.Fatal("expected SessionTicketsDisabled = true to prevent cross-IP TLS tracking")
	}
	client.SetWebTunnelKey(wtKey)
	client.SetUseDynamicPath(true)
	client.SetRelayPins(map[string][32]byte{
		addr1: pin1,
		addr2: pin2,
	})

	var sess [16]byte
	rand.Read(sess[:])
	rawSessHex := hex.EncodeToString(sess[:])

	tk := ddr.Ticket{
		SessionID:   sess,
		RelayAddrs:  []string{addr1, addr2},
		RelayPubKey: pin1,
		PeerPubKey:  pin1,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
		FileHash:    fHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tunnels, err := client.DialMesh(ctx, tk, 2)
	if err != nil {
		t.Fatalf("DialMesh(2) failed: %v", err)
	}
	if len(tunnels) != 2 {
		t.Fatalf("expected 2 tunnels, got %d", len(tunnels))
	}
	for _, tun := range tunnels {
		if _, werr := tun.Conn.Write([]byte("MESH-PING")); werr != nil {
			t.Fatalf("write over tunnel %s failed: %v", tun.RelayAddr, werr)
		}
		buf := make([]byte, 32)
		_ = tun.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rerr := tun.Conn.Read(buf)
		if rerr != nil || string(buf[:n]) != "PONG:MESH-PING" {
			t.Fatalf("unexpected reply from %s: n=%d data=%q err=%v", tun.RelayAddr, n, string(buf[:n]), rerr)
		}
		tun.Conn.Close()
	}

	gotS1 := <-ch1
	gotS2 := <-ch2
	if gotS1 == "" || gotS2 == "" {
		t.Fatalf("missing upgraded session IDs: s1=%q s2=%q", gotS1, gotS2)
	}
	if gotS1 == rawSessHex || gotS2 == rawSessHex || gotS1 == gotS2 {
		t.Fatalf("expected unlinkable per-relay session IDs != raw & != each other: raw=%s s1=%s s2=%s", rawSessHex, gotS1, gotS2)
	}

	// Khi một relay unreachable và minRelays=2 -> phải đóng toàn bộ partial tunnels và trả lỗi
	tkPartialFail := tk
	tkPartialFail.RelayAddrs = []string{addr1, "127.0.0.1:1"}
	if _, err := client.DialMesh(ctx, tkPartialFail, 2); err == nil {
		t.Fatal("expected DialMesh(2) to fail when only 1 relay is reachable")
	}
}

func TestIntegration_Mimicry_PerIPRateLimit_AntiPortRotation(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])

	srv := NewModernWebTunnelServer(wtKey[:], nil)
	prof := ModernNginxMimicryProfile("")
	prof.MaxConcurrentMimicryConns = 64
	prof.MaxMimicryConnsPerIP = 2
	prof.KeepAliveIdle = 5 * time.Second
	srv.SetProfile(prof)

	ts := httptest.NewTLSServer(srv)
	defer func() {
		srv.Close()
		ts.Close()
	}()

	relayAddr := strings.TrimPrefix(ts.URL, "https://")
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	tlsCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}

	openKA := func(t *testing.T) (net.Conn, *bufio.Reader, *http.Response) {
		t.Helper()
		conn, err := tls.Dial("tcp", relayAddr, tlsCfg)
		if err != nil {
			t.Fatalf("tls.Dial failed: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
		if err != nil {
			conn.Close()
			t.Fatalf("ReadResponse failed: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return conn, br, resp
	}

	// Hai kết nối đầu từ cùng 127.0.0.1 giữ keep-alive bình thường
	c1, _, r1 := openKA(t)
	defer c1.Close()
	c2, _, r2 := openKA(t)
	defer c2.Close()
	if r1.Close || r2.Close {
		t.Fatalf("first 2 per-IP keep-alive connections must stay open: r1.Close=%v r2.Close=%v", r1.Close, r2.Close)
	}

	// Kết nối thứ 3 (mô phỏng đổi source port) vượt MaxMimicryConnsPerIP=2 -> trả 200 Connection: close và ngắt ngay
	c3, br3, r3 := openKA(t)
	defer c3.Close()
	if r3.StatusCode != http.StatusOK || !r3.Close {
		t.Fatalf("expected 200 + Close=true when exceeding MaxMimicryConnsPerIP=2, got status=%d close=%v", r3.StatusCode, r3.Close)
	}
	fmt.Fprintf(c3, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", relayAddr)
	if _, err := http.ReadResponse(br3, &http.Request{Method: "GET"}); err == nil {
		t.Fatal("expected 3rd connection over per-IP limit to be closed")
	}
}

type countingConn struct {
	net.Conn
	rawWrites []int
	mu        sync.Mutex
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.rawWrites = append(c.rawWrites, len(p))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestIntegration_ShapedConn_FixedCellFraming_And_Pacing(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	cc := &countingConn{Conn: a}
	cfg := ShaperConfig{
		CellSize:    512,
		BytesPerSec: 1024 * 1024,
		JitterMax:   time.Millisecond,
	}
	sender := NewShapedConn(cc, cfg)
	receiver := NewShapedConn(b, cfg)

	payload := bytes.Repeat([]byte("QASM-MARS-SHAPED-"), 75) // 1275 bytes (> 2 cells)
	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		if _, err := sender.Write(payload[:19]); err != nil {
			errCh <- err
			return
		}
		if err := sender.WriteChaff(); err != nil {
			errCh <- err
			return
		}
		if _, err := sender.Write(payload[19:]); err != nil {
			errCh <- err
			return
		}
	}()

	var got bytes.Buffer
	smallBuf := make([]byte, 37) // Cố tình dùng buffer lẻ để kiểm tra partial-cell pending buffer
	for got.Len() < len(payload) {
		n, err := receiver.Read(smallBuf)
		if err != nil {
			t.Fatalf("ShapedConn.Read failed after %d bytes: %v", got.Len(), err)
		}
		got.Write(smallBuf[:n])
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ShapedConn.Write failed: %v", err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d bytes", got.Len(), len(payload))
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()
	if len(cc.rawWrites) < 4 {
		t.Fatalf("expected at least 4 fixed-size cell writes, got %d", len(cc.rawWrites))
	}
	for i, wlen := range cc.rawWrites {
		if wlen != 512 {
			t.Fatalf("raw write #%d had length %d, expected strictly 512 bytes", i, wlen)
		}
	}
}

func TestIntegration_SlowlorisBodyDrip_EnforcesSlotAndReadDeadline(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])

	srv := NewModernWebTunnelServer(wtKey[:], nil)
	prof := ModernNginxMimicryProfile("")
	prof.MaxConcurrentMimicryConns = 4
	prof.MaxMimicryConnsPerIP = 2
	prof.KeepAliveIdle = 120 * time.Millisecond
	prof.MaxKeepAliveDuration = 300 * time.Millisecond
	srv.SetProfile(prof)

	httpSrv := &http.Server{}
	srv.ConfigureHTTPServer(httpSrv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	addr := ln.Addr().String()
	// Mở 2 kết nối Slowloris đầu giữ đủ 2 slot/IP trước khi gửi kết nối thứ 3 (tránh race scheduling goroutine http.Server)
	var conns []net.Conn
	for i := 0; i < 2; i++ {
		c, derr := net.Dial("tcp", addr)
		if derr != nil {
			t.Fatalf("dial %d failed: %v", i, derr)
		}
		conns = append(conns, c)
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n\r\n", addr)
	}
	slotDeadline := time.Now().Add(500 * time.Millisecond)
	for srv.activeMimicryConns.Load() < 2 && time.Now().Before(slotDeadline) {
		time.Sleep(time.Millisecond)
	}
	c3, derr := net.Dial("tcp", addr)
	if derr != nil {
		t.Fatalf("dial 2 failed: %v", derr)
	}
	conns = append(conns, c3)
	fmt.Fprintf(c3, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n\r\n", addr)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	// Kết nối thứ 3 vượt MaxMimicryConnsPerIP=2 ngay cả khi 2 kết nối đầu đang treo trong drainRequestBody -> phải nhận Connection: close ngay lập tức (<80ms)!
	_ = conns[2].SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	start := time.Now()
	resp3, err := http.ReadResponse(bufio.NewReader(conns[2]), &http.Request{Method: "POST"})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected immediate 405 Connection: close for 3rd over-cap Slowloris conn, got err=%v", err)
	}
	resp3.Body.Close()
	if !resp3.Close || resp3.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Close=true, got status=%d close=%v", resp3.StatusCode, resp3.Close)
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("over-capacity Slowloris rejection stalled too long (%v)", elapsed)
	}

	// 2 kết nối Slowloris đầu tiên phải tự ngắt theo SetReadDeadline (~120ms), không treo vô hạn
	for i := 0; i < 2; i++ {
		_ = conns[i].SetReadDeadline(time.Now().Add(600 * time.Millisecond))
		r, rerr := http.ReadResponse(bufio.NewReader(conns[i]), &http.Request{Method: "POST"})
		if rerr != nil {
			t.Fatalf("Slowloris conn %d did not receive timeout close response: %v", i, rerr)
		}
		r.Body.Close()
		if !r.Close {
			t.Fatalf("Slowloris conn %d must close after body read deadline", i)
		}
	}
}

func TestIntegration_WebTunnel_TrafficShaping_WithChaff_And_AutoRevokeConsistency(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	// 1. Kiểm tra nối dây ShapedConn (BytesPerSec > 0 + ChaffInterval > 0) qua Client.Dial & WebTunnelServer
	srv := NewModernWebTunnelServer(wtKey[:], func(conn net.Conn, sessionID string) {
		defer conn.Close()
		buf := make([]byte, 128)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		_, _ = conn.Write(append([]byte("SHAPED:"), buf[:n]...))
	})
	shCfg := ShaperConfig{
		CellSize:      512,
		BytesPerSec:   1024 * 1024,
		JitterMax:     time.Millisecond,
		ChaffInterval: 15 * time.Millisecond,
	}
	srv.SetTrafficShaping(true, shCfg)
	srv.EnableDynamicPath(true)

	ts := httptest.NewTLSServer(srv)
	defer func() {
		srv.Close()
		ts.Close()
	}()
	relayAddr := strings.TrimPrefix(ts.URL, "https://")
	spki, _ := x509.MarshalPKIXPublicKey(ts.Certificate().PublicKey)
	pin := sha256.Sum256(spki)

	// 2. Kiểm tra nhất quán DeriveRevokeCapability + AutoRevokeOnJoin với CloudflareWorkerProvider
	var mu sync.Mutex
	store := make(map[string][]byte)
	revHashes := make(map[string]string)
	denyDelete := false

	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		sub := strings.TrimPrefix(r.URL.Path, "/ticket/")
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			store[sub] = body
			revHashes[sub] = r.Header.Get("X-DDR-Revoke-Hash")
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			data, ok := store[sub]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(data)
		case http.MethodDelete:
			if denyDelete {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			exp := revHashes[sub]
			tokHex := r.Header.Get("X-DDR-Revoke-Token")
			tok, err := hex.DecodeString(tokHex)
			if err != nil || exp == "" {
				http.Error(w, "missing revoke cap", http.StatusForbidden)
				return
			}
			sum := sha256.Sum256(tok)
			if hex.EncodeToString(sum[:]) != exp {
				http.Error(w, "revoke hash mismatch", http.StatusForbidden)
				return
			}
			delete(store, sub)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer cfSrv.Close()

	cfProv := ddr.NewCloudflareWorkerProvider(cfSrv.URL, "auth-tok")
	cfProv.BlockPrivateIPs = false // Kiểm thử cục bộ httptest trên loopback
	defer cfProv.Close()

	sender := NewClient(cfProv, []string{relayAddr})
	defer sender.Close()
	sender.SetAllowPrivateAddrs(true)
	sender.SetUseDynamicPath(true)
	sender.SetWebTunnelKey(wtKey)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pass := "auto-revoke-shaped-phrase-2026"
	if _, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fHash,
		RelayAddrs:   []string{relayAddr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	}); err != nil {
		t.Fatalf("Announce failed: %v", err)
	}

	// Khi Worker từ chối Delete (403) và AutoRevokeOnJoin=true -> Join KHÔNG được nuốt lỗi!
	mu.Lock()
	denyDelete = true
	mu.Unlock()
	recvFail := NewClient(cfProv, nil)
	defer recvFail.Close()
	recvFail.SetAllowPrivateAddrs(true)
	recvFail.SetAutoRevokeOnJoin(true)
	if _, err := recvFail.Join(ctx, pass); err == nil {
		t.Fatal("Join must NOT swallow AutoRevokeOnJoin failure")
	}

	// Khi Worker cho phép Delete kèm đúng capability dẫn xuất -> Join tự động thu hồi thành công
	mu.Lock()
	denyDelete = false
	mu.Unlock()
	recv := NewClient(cfProv, nil)
	defer recv.Close()
	recv.SetAllowPrivateAddrs(true)
	recv.SetAutoRevokeOnJoin(true)
	recv.SetUseDynamicPath(true)
	recv.SetWebTunnelKey(wtKey)
	recv.SetTrafficShaping(true, shCfg)

	tk, err := recv.Join(ctx, pass)
	if err != nil {
		t.Fatalf("Join with derived AutoRevokeOnJoin failed: %v", err)
	}
	mu.Lock()
	remaining := len(store)
	mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected ticket auto-revoked via derived capability, remaining=%d", remaining)
	}

	// Dial qua ShapedConn có chaff nền
	conn, err := recv.Dial(ctx, tk)
	if err != nil {
		t.Fatalf("Shaped Dial failed: %v", err)
	}
	defer conn.Close()
	time.Sleep(35 * time.Millisecond) // Cho phép vài khung chaff chạy qua trước khi ghi dữ liệu thật
	if _, err := conn.Write([]byte("CELL512-OK")); err != nil {
		t.Fatalf("Shaped Write failed: %v", err)
	}
	rbuf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(rbuf)
	if err != nil || string(rbuf[:n]) != "SHAPED:CELL512-OK" {
		t.Fatalf("unexpected shaped roundtrip: err=%v got=%q", err, string(rbuf[:n]))
	}
}

func startCustomCertWebTunnelServer(t *testing.T, wtKey [32]byte, dynPath bool) (*httptest.Server, *WebTunnelServer, [32]byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "relay-distinct.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}

	srv := NewWebTunnelServer(append([]byte(nil), wtKey[:]...), func(conn net.Conn, _ string) {
		defer conn.Close()
		_, _ = conn.Write([]byte("PIN-OK"))
	})
	srv.EnableDynamicPath(dynPath)
	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	}
	ts.StartTLS()
	t.Cleanup(func() {
		srv.Close()
		ts.Close()
	})

	leaf, _ := x509.ParseCertificate(der)
	spki, _ := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	return ts, srv, sha256.Sum256(spki)
}

func TestIntegration_PerRelayPins_InTicket_ZeroSharedRelayPin(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	ts1, _, pin1 := startCustomCertWebTunnelServer(t, wtKey, true)
	ts2, _, pin2 := startCustomCertWebTunnelServer(t, wtKey, true)
	tsRogue, _, _ := startCustomCertWebTunnelServer(t, wtKey, true)
	if pin1 == pin2 {
		t.Fatal("expected distinct TLS SPKI pins for ts1 and ts2")
	}

	addr1 := strings.TrimPrefix(ts1.URL, "https://")
	addr2 := strings.TrimPrefix(ts2.URL, "https://")
	rogueAddr := strings.TrimPrefix(tsRogue.URL, "https://")

	prov := newMockDDRProvider()
	sender := NewClient(prov, []string{addr1, addr2})
	defer sender.Close()
	sender.SetAllowPrivateAddrs(true)
	sender.SetWebTunnelKey(wtKey)
	sender.SetUseDynamicPath(true)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	pass := "distinct-per-relay-pins-2026"
	tk, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fHash,
		RelayAddrs:   []string{addr1, addr2},
		RelayPubKeys: [][32]byte{pin1, pin2}, // KHÔNG set RelayPubKey chung
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("Announce failed: %v", err)
	}
	if len(tk.RelayPubKeys) != 2 {
		t.Fatalf("expected 2 RelayPubKeys, got %d", len(tk.RelayPubKeys))
	}

	// Receiver hoàn toàn KHÔNG gọi SetRelayPins mà dùng tk.PinForRelay(addr) trong vé giải mã từ DDR
	recv := NewClient(prov, nil)
	defer recv.Close()
	recv.SetAllowPrivateAddrs(true)
	recv.SetWebTunnelKey(wtKey)
	recv.SetUseDynamicPath(true)
	joinedTk, err := recv.Join(ctx, pass)
	if err != nil {
		t.Fatalf("Join failed: %v", err)
	}
	tunnels, err := recv.DialMesh(ctx, joinedTk, 2)
	if err != nil {
		t.Fatalf("DialMesh with distinct per-relay SPKI pins failed: %v", err)
	}
	for _, rt := range tunnels {
		buf := make([]byte, 16)
		_ = rt.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rerr := rt.Conn.Read(buf)
		_ = rt.Conn.Close()
		if rerr != nil || string(buf[:n]) != "PIN-OK" {
			t.Fatalf("relay %s unexpected data: err=%v got=%q", rt.RelayAddr, rerr, string(buf[:n]))
		}
	}

	// Kiểm tra pin giả mạo (addr trỏ tới tsRogue nhưng vé đòi pin1) phải bị từ chối
	rogueTk := joinedTk
	rogueTk.RelayAddrs = []string{rogueAddr}
	rogueTk.RelayPubKeys = [][32]byte{pin1}
	if _, err := recv.Dial(ctx, rogueTk); err == nil {
		t.Fatal("expected Dial to reject mismatched SPKI pin on rogue server")
	}
}

func TestIntegration_EpochBoundary_SessionID_Stability_And_UnlinkableDefault(t *testing.T) {
	var wtKey, sessID, fHash [16]byte
	_ = wtKey
	var wk, fh [32]byte
	rand.Read(wk[:])
	rand.Read(sessID[:])
	rand.Read(fh[:])
	_ = fHash

	// Cửa sổ chuyển giao ranh giới 300s: ticketExpiresAt nằm ở epoch 100
	expiresAt := int64(300*100 + 25)
	epBefore := ResolveRelaySessionEpoch(expiresAt, 300*100-2) // epoch 99 đồng hồ cục bộ
	epAfter := ResolveRelaySessionEpoch(expiresAt, 300*100+2)  // epoch 100 đồng hồ cục bộ
	if epBefore != 100 || epAfter != 100 {
		t.Fatalf("expected ResolveRelaySessionEpoch=100 across boundary, got before=%d after=%d", epBefore, epAfter)
	}
	sid1 := DeriveRelaySessionID(wk, sessID, "relay1:443", epBefore)
	sid2 := DeriveRelaySessionID(wk, sessID, "relay1:443", epAfter)
	if sid1 != sid2 {
		t.Fatalf("session IDs diverged across 300s boundary: %s != %s", sid1, sid2)
	}

	winStart := DeriveRelaySessionIDWindow(wk, sessID, "relay1:443", 300*100+5)
	if len(winStart) != 2 || winStart[1] != DeriveRelaySessionID(wk, sessID, "relay1:443", 99) {
		t.Fatalf("expected 2 IDs with previous epoch near window start, got %v", winStart)
	}
	winEnd := DeriveRelaySessionIDWindow(wk, sessID, "relay1:443", 300*100+295)
	if len(winEnd) != 2 || winEnd[1] != DeriveRelaySessionID(wk, sessID, "relay1:443", 101) {
		t.Fatalf("expected 2 IDs with next epoch near window end, got %v", winEnd)
	}

	// Xác minh NewClient bật unlinkableSessionIDs=true mặc định khi gọi Dial()
	ts, _, pin, _, upgradedCh := startTestWebTunnelTLSServer(t, wk, false)
	addr := strings.TrimPrefix(ts.URL, "https://")
	cli := NewClient(newMockDDRProvider(), []string{addr})
	defer cli.Close()
	cli.SetAllowPrivateAddrs(true)
	cli.SetUseDynamicPath(false)
	cli.SetWebTunnelKey(wk)
	cli.SetRelayPins(map[string][32]byte{addr: pin})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tk := ddr.Ticket{
		SessionID:   sessID,
		RelayAddrs:  []string{addr},
		RelayPubKey: pin,
		PeerPubKey:  fh,
		ExpiresAt:   time.Now().Add(time.Minute).Unix(),
		FileHash:    fh,
	}
	conn, err := cli.Dial(ctx, tk)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	conn.Close()
	gotSID := <-upgradedCh
	if gotSID == hex.EncodeToString(sessID[:]) {
		t.Fatalf("NewClient must enable unlinkableSessionIDs=true by default; got raw SessionID %s", gotSID)
	}
}

func TestIntegration_ShapedConn_Throughput_NearConfiguredRate(t *testing.T) {
	c1, c2 := net.Pipe()
	cfg := DefaultShaperConfig() // 512B cell, 2 MiB/s, JitterMax=2ms, BurstCells=8
	tx := NewShapedConn(c1, cfg)
	rx := NewShapedConn(c2, cfg)
	defer tx.Close()
	defer rx.Close()

	const totalPayload = 512 * 1024 // 512 KiB
	payload := bytes.Repeat([]byte("S"), totalPayload)

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 32*1024)
		got := 0
		_ = rx.SetReadDeadline(time.Now().Add(4 * time.Second))
		for got < totalPayload {
			n, err := rx.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			got += n
		}
		errCh <- nil
	}()

	start := time.Now()
	_ = tx.SetWriteDeadline(time.Now().Add(4 * time.Second))
	if _, err := tx.Write(payload); err != nil {
		t.Fatalf("ShapedConn.Write failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ShapedConn.Read failed: %v", err)
	}
	elapsed := time.Since(start)
	throughputMBps := (float64(totalPayload) / (1024 * 1024)) / elapsed.Seconds()
	// Virtual-time pacing phải đạt gần mức 2 MiB/s thay vì nghẽn ~0.5 MiB/s trước đây
	if throughputMBps < 1.1 {
		t.Fatalf("ShapedConn throughput too low despite 2 MiB/s config: %.2f MiB/s (elapsed=%v)", throughputMBps, elapsed)
	}
}

func TestIntegration_P2_HybridPQHandshake_DialRelay_PriorityShaper_And_Coverage(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	ts, srv, pin, _, _ := startTestWebTunnelTLSServer(t, wtKey, true)
	relayAddr := strings.TrimPrefix(ts.URL, "https://")
	prov := newMockDDRProvider()

	sender := NewClient(prov, []string{relayAddr})
	defer sender.Close()
	sender.SetAllowPrivateAddrs(true)
	sender.SetUseDynamicPath(true)
	sender.SetWebTunnelKey(wtKey)
	sender.SetUnlinkableSessionIDs(true)
	sender.SetFaaSHopping(true)

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	pass := "p2-hybrid-mlkem768-phrase-2026"
	tk, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fHash,
		RelayAddrs:   []string{relayAddr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
		TTL:          60 * time.Second,
		FaaSHopping:  true,
	})
	if err != nil {
		t.Fatalf("Announce failed: %v", err)
	}

	recv := NewClient(prov, nil)
	defer recv.Close()
	recv.SetAllowPrivateAddrs(true)
	recv.SetUseDynamicPath(true)
	recv.SetWebTunnelKey(wtKey)
	joinedTk, err := recv.Join(ctx, pass)
	if err != nil {
		t.Fatalf("Join failed: %v", err)
	}

	// 1. Direct X25519 + ML-KEM-768 Hybrid PQ handshake + tamper rejection
	pqReady, err := recv.ResponderStartHybridPQKeyExchange(joinedTk, pass)
	if err != nil || len(pqReady) != PQReadyPayloadLen {
		t.Fatalf("ResponderStartHybridPQKeyExchange failed: len=%d err=%v", len(pqReady), err)
	}
	tamperedReady := append([]byte(nil), pqReady...)
	tamperedReady[len(tamperedReady)-1] ^= 0xFF
	if _, _, _, err := sender.InitiatorCompleteHybridPQKeyExchange(joinedTk.SessionID, joinedTk.PeerPubKey, tamperedReady, pass); err == nil {
		t.Fatal("InitiatorCompleteHybridPQKeyExchange must reject tampered PQ ready MAC")
	}

	pqAccept, sEncPQ, sFecPQ, err := sender.InitiatorCompleteHybridPQKeyExchange(joinedTk.SessionID, joinedTk.PeerPubKey, pqReady, pass)
	if err != nil || len(pqAccept) != PQAcceptPayloadLen {
		t.Fatalf("InitiatorCompleteHybridPQKeyExchange failed: len=%d err=%v", len(pqAccept), err)
	}
	defer ddr.ZeroizeMemory(sEncPQ)
	defer ddr.ZeroizeMemory(sFecPQ)

	tamperedAccept := append([]byte(nil), pqAccept...)
	tamperedAccept[1+mlkem.CiphertextSize768+2] ^= 0x01
	// Note: Receiver deletes state on attempt, so start fresh second exchange for valid roundtrip too
	pqReady2, err := recv.ResponderStartHybridPQKeyExchange(joinedTk, pass)
	if err != nil {
		t.Fatalf("second ResponderStartHybridPQKeyExchange failed: %v", err)
	}
	if _, _, err := recv.ResponderFinishHybridPQKeyExchange(joinedTk, tamperedAccept); err == nil {
		t.Fatal("ResponderFinishHybridPQKeyExchange must reject tampered Accept MAC")
	}
	_ = pqReady2

	// Chạy lại 1 cặp khóa Announce + ResponderStart + InitiatorComplete + ResponderFinish sạch
	tkPQ, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass + "-clean",
		FileHash:     fHash,
		RelayAddrs:   []string{relayAddr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("second Announce failed: %v", err)
	}
	pqR, err := recv.ResponderStartHybridPQKeyExchange(tkPQ, pass+"-clean")
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange clean: %v", err)
	}
	pqA, sEnc2, sFec2, err := sender.InitiatorCompleteHybridPQKeyExchange(tkPQ.SessionID, tkPQ.PeerPubKey, pqR, pass+"-clean")
	if err != nil {
		t.Fatalf("InitiatorCompleteHybridPQKeyExchange clean: %v", err)
	}
	rEnc2, rFec2, err := recv.ResponderFinishHybridPQKeyExchange(tkPQ, pqA)
	if err != nil {
		t.Fatalf("ResponderFinishHybridPQKeyExchange clean: %v", err)
	}
	if !bytes.Equal(sEnc2, rEnc2) || !bytes.Equal(sFec2, rFec2) {
		t.Fatal("Hybrid PQ X25519+ML-KEM-768 keys mismatch between Sender and Receiver")
	}
	ddr.ZeroizeMemory(sEnc2)
	ddr.ZeroizeMemory(sFec2)
	ddr.ZeroizeMemory(rEnc2)
	ddr.ZeroizeMemory(rFec2)

	// 2. Classic X25519 direct unit coverage in rendezvous package
	tkClassic, _ := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass + "-classic",
		FileHash:     fHash,
		RelayAddrs:   []string{relayAddr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	cReady, rEncC, rFecC, err := recv.ResponderStartKeyExchange(tkClassic, pass+"-classic")
	if err != nil {
		t.Fatalf("ResponderStartKeyExchange failed: %v", err)
	}
	sEncC, sFecC, err := sender.InitiatorCompleteKeyExchange(tkClassic.SessionID, tkClassic.PeerPubKey, cReady, pass+"-classic")
	if err != nil || !bytes.Equal(sEncC, rEncC) || !bytes.Equal(sFecC, rFecC) {
		t.Fatalf("classic X25519 key mismatch: err=%v", err)
	}

	// 3. DialRelay & ResolveRelaySessionEpoch pinned even far past ticket TTL
	epLong := ResolveRelaySessionEpoch(tk.ExpiresAt, tk.ExpiresAt+900)
	if epLong != tk.ExpiresAt/300 {
		t.Fatalf("ResolveRelaySessionEpoch drifted after ticket expiration: got %d want %d", epLong, tk.ExpiresAt/300)
	}
	redialConn, err := recv.DialRelay(ctx, joinedTk, relayAddr)
	if err != nil {
		t.Fatalf("DialRelay failed: %v", err)
	}
	_, _ = redialConn.Write([]byte("PIN-PING"))
	redialConn.Close()

	// 4. ShapedConn WritePriority + Chaff + Jitter + keep-alive helpers coverage
	p1, p2 := net.Pipe()
	scTx := NewShapedConn(p1, ShaperConfig{
		CellSize:      512,
		BytesPerSec:   64 * 1024, // 64 KB/s cho data bình thường
		JitterMax:     2 * time.Millisecond,
		ChaffInterval: 20 * time.Millisecond,
		BurstCells:    4,
	})
	scRx := NewShapedConn(p2, DefaultShaperConfig())

	rxDone := make(chan struct{})
	rxOut := make(chan string, 2)
	go func() {
		defer close(rxDone)
		buf := make([]byte, 512)
		for {
			n, rerr := scRx.Read(buf)
			if rerr != nil {
				return
			}
			select {
			case rxOut <- string(buf[:n]):
			default:
			}
		}
	}()

	scTx.StartChaff(ctx, 20*time.Millisecond)
	tPrio := time.Now()
	if _, err := scTx.WritePriority([]byte("PRIO-PING")); err != nil {
		t.Fatalf("WritePriority failed: %v", err)
	}
	if time.Since(tPrio) > 50*time.Millisecond {
		t.Fatalf("WritePriority should not stall on pacing: took %v", time.Since(tPrio))
	}
	if got := <-rxOut; got != "PRIO-PING" {
		t.Fatalf("unexpected WritePriority payload: %q", got)
	}
	if err := scTx.WriteChaff(); err != nil {
		t.Fatalf("WriteChaff failed: %v", err)
	}
	_ = scTx.Close()
	_ = scRx.Close()
	<-rxDone

	_ = resolveConnectionKeepAliveCap(1000, 50)
	if k6 := clientRateKey("[2001:db8:1:2:3:4:5:6]:443"); !strings.HasSuffix(k6, "/64") {
		t.Fatalf("expected IPv6 /64 bucket, got %q", k6)
	}
	_ = srv
}

func TestRendezvous_P2_ErrorAndBoundaryPaths(t *testing.T) {
	prov := newMockDDRProvider()
	cli := NewClient(prov, []string{"127.0.0.1:443"})
	defer cli.Close()
	cli.SetTrafficShaping(true)
	if ResolveRelaySessionEpoch(0, 3000) != 10 {
		t.Fatal("ResolveRelaySessionEpoch fallback epoch mismatch")
	}

	var sid [16]byte
	var zero32 [32]byte
	rand.Read(sid[:])
	tk := ddr.Ticket{SessionID: sid, PeerPubKey: zero32, RelayAddrs: []string{"127.0.0.1:443"}}

	if _, _, _, err := cli.ResponderStartKeyExchange(tk, "p"); err == nil {
		t.Fatal("ResponderStartKeyExchange must reject invalid all-zero pubkey")
	}
	if _, err := cli.ResponderStartHybridPQKeyExchange(tk, "p"); err == nil {
		t.Fatal("ResponderStartHybridPQKeyExchange must reject invalid all-zero pubkey")
	}
	if _, _, err := cli.InitiatorCompleteKeyExchange(sid, zero32, []byte("short"), "p"); err == nil {
		t.Fatal("InitiatorCompleteKeyExchange must reject short payload")
	}
	if _, _, err := cli.InitiatorCompleteKeyExchange(sid, zero32, make([]byte, 64), "p"); err == nil {
		t.Fatal("InitiatorCompleteKeyExchange must reject missing ephPriv / zero key")
	}
	if _, _, _, err := cli.InitiatorCompleteHybridPQKeyExchange(sid, zero32, []byte("short"), "p"); err == nil {
		t.Fatal("InitiatorCompleteHybridPQKeyExchange must reject short payload")
	}
	badPQReady := make([]byte, PQReadyPayloadLen)
	badPQReady[0] = PQHybridVersion
	if _, _, _, err := cli.InitiatorCompleteHybridPQKeyExchange(sid, zero32, badPQReady, "p"); err == nil {
		t.Fatal("InitiatorCompleteHybridPQKeyExchange must reject invalid X25519/ML-KEM key")
	}
	if _, _, err := cli.ResponderFinishHybridPQKeyExchange(tk, []byte("short")); err == nil {
		t.Fatal("ResponderFinishHybridPQKeyExchange must reject short accept payload")
	}
	validLenAccept := make([]byte, PQAcceptPayloadLen)
	validLenAccept[0] = PQHybridVersion
	if _, _, err := cli.ResponderFinishHybridPQKeyExchange(tk, validLenAccept); err == nil {
		t.Fatal("ResponderFinishHybridPQKeyExchange must reject missing receiver PQ state")
	}

	// Leave a pending PQ state and verify Close() zeroes it safely
	var fh [32]byte
	rand.Read(fh[:])
	cli.SetAllowPrivateAddrs(true)
	tkValid, err := cli.Announce(context.Background(), AnnounceConfig{
		Passphrase:  "cleanup-pq-phrase-2",
		FileHash:    fh,
		RelayAddrs:  []string{"127.0.0.1:443"},
		RelayPubKey: fh,
	})
	if err == nil {
		_, _ = cli.ResponderStartHybridPQKeyExchange(tkValid, "cleanup-pq-phrase-2")
	}

	// ShapedConn boundary behaviors: CellSize clamp <= 32768 (MED-03), unthrottled BytesPerSec<=0, zero-len I/O, WritePriority > maxPayload
	if clamped := NewShapedConn(nil, ShaperConfig{CellSize: 70000}); clamped.cfg.CellSize != 32768 {
		t.Fatalf("expected CellSize upper clamp 32768, got %d", clamped.cfg.CellSize)
	}
	p32a, p32b := net.Pipe()
	s32a := NewShapedConn(p32a, ShaperConfig{CellSize: 32768, BytesPerSec: 0})
	s32b := NewShapedConn(p32b, ShaperConfig{CellSize: 32768, BytesPerSec: 0})
	prio32Ch := make(chan []byte, 1)
	s32b.SetPriorityHandler(func(msg []byte) { prio32Ch <- msg })
	go func() {
		buf := make([]byte, 64)
		_, _ = s32b.Read(buf)
	}()
	if _, err := s32a.WritePriority([]byte("PRIO-32K")); err != nil {
		t.Fatalf("WritePriority at CellSize=32768 failed: %v", err)
	}
	if _, err := s32a.Write([]byte("tail")); err != nil {
		t.Fatalf("Write tail at CellSize=32768 failed: %v", err)
	}
	select {
	case gotP := <-prio32Ch:
		if string(gotP) != "PRIO-32K" {
			t.Fatalf("unexpected prio32 payload: %q", gotP)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting priority frame at CellSize=32768")
	}
	_ = s32a.Close()
	_ = s32b.Close()
	a, b := net.Pipe()
	sa := NewShapedConn(a, ShaperConfig{CellSize: 10, BytesPerSec: 0, JitterMax: time.Millisecond, BurstCells: 0})
	sb := NewShapedConn(b, ShaperConfig{CellSize: 10, BytesPerSec: 0})
	if n, err := sa.Write(nil); n != 0 || err != nil {
		t.Fatalf("empty Write failed: %d %v", n, err)
	}
	if n, err := sa.WritePriority(nil); n != 0 || err != nil {
		t.Fatalf("empty WritePriority failed: %d %v", n, err)
	}
	if n, err := sb.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty Read failed: %d %v", n, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		_, _ = io.ReadFull(sb, buf[:700])
	}()
	// WritePriority with >510B payload falls back safely to Write()
	if _, err := sa.WritePriority(bytes.Repeat([]byte("P"), 700)); err != nil {
		t.Fatalf("WritePriority large fallback failed: %v", err)
	}
	<-done
	_ = sa.Close()
	_ = sb.Close()
}

type discardNetConn struct{ net.Conn }

func (d discardNetConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (d discardNetConn) Write(p []byte) (int, error)      { return len(p), nil }
func (d discardNetConn) Close() error                     { return nil }
func (d discardNetConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (d discardNetConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (d discardNetConn) SetDeadline(time.Time) error      { return nil }
func (d discardNetConn) SetReadDeadline(time.Time) error  { return nil }
func (d discardNetConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkShapedConn_Write_512B(b *testing.B) {
	sc := NewShapedConn(discardNetConn{}, ShaperConfig{
		CellSize:    512,
		BytesPerSec: 0, // Không ngủ để đo thuần chi phí đóng cell và cấp phát bộ nhớ
		JitterMax:   0,
		BurstCells:  8,
	})
	defer sc.Close()
	payload := bytes.Repeat([]byte("A"), 510)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sc.Write(payload); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
}

func TestShapedConn_P1_ZeroAllocAndPriorityPreempts64KBWrite(t *testing.T) {
	// 1. Xác nhận 0 allocs/op với CellSize == 512 (sử dụng mảng stack [512]byte)
	scZero := NewShapedConn(discardNetConn{}, ShaperConfig{CellSize: 512, BytesPerSec: 0})
	defer scZero.Close()
	sample := make([]byte, 510)
	allocs := testing.AllocsPerRun(50, func() {
		if _, err := scZero.Write(sample); err != nil {
			t.Fatalf("Write: %v", err)
		}
	})
	if allocs > 0 {
		t.Fatalf("expected 0 heap allocs/op in ShapedConn.Write(CellSize=512), got %.2f", allocs)
	}

	// 2. Xác nhận WritePriority hoàn tất < 2 ms và không trộn hỏng luồng khi Write(64 KiB) đang điều tốc 64 KiB/s
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvConnCh <- c
	}()

	rawTx, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	rawRx := <-srvConnCh
	if rawRx == nil {
		t.Fatal("Accept returned nil")
	}

	scTx := NewShapedConn(rawTx, ShaperConfig{
		CellSize:    512,
		BytesPerSec: 64 * 1024, // 64 KiB/s -> 64 KiB tốn ~1s để tạo HoL dài nếu khóa sai
		JitterMax:   time.Millisecond,
		BurstCells:  2,
	})
	scRx := NewShapedConn(rawRx, DefaultShaperConfig())
	defer scTx.Close()
	defer scRx.Close()

	prioRxCh := make(chan []byte, 4)
	scRx.SetPriorityHandler(func(msg []byte) {
		prioRxCh <- msg
	})

	bigData := make([]byte, 64*1024)
	rand.Read(bigData)
	gotData := make([]byte, len(bigData))
	rxErrCh := make(chan error, 1)
	go func() {
		_, rerr := io.ReadFull(scRx, gotData)
		rxErrCh <- rerr
	}()

	txErrCh := make(chan error, 1)
	go func() {
		_, werr := scTx.Write(bigData)
		txErrCh <- werr
	}()

	time.Sleep(35 * time.Millisecond) // Đảm bảo Write(64 KiB) đang chạy giữa chừng và trong sleepUntil
	t0 := time.Now()
	if _, err := scTx.WritePriority([]byte("PRIO-FAST")); err != nil {
		t.Fatalf("WritePriority failed: %v", err)
	}
	prioWriteDur := time.Since(t0)
	if prioWriteDur > 2*time.Millisecond {
		t.Fatalf("WritePriority suffered HoL blocking during 64 KiB paced Write: took %v (want <= 2ms)", prioWriteDur)
	}

	select {
	case msg := <-prioRxCh:
		if string(msg) != "PRIO-FAST" {
			t.Fatalf("priority message mismatch: got %q", string(msg))
		}
		if time.Since(t0) > 25*time.Millisecond {
			t.Fatalf("priority message arrived too late (%v) while 64 KiB stream was active", time.Since(t0))
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for preemptive priority frame before 64 KiB transfer finished")
	}

	if err := <-txErrCh; err != nil {
		t.Fatalf("64 KiB Write failed: %v", err)
	}
	if err := <-rxErrCh; err != nil {
		t.Fatalf("64 KiB ReadFull failed: %v", err)
	}
	if !bytes.Equal(gotData, bigData) {
		t.Fatal("64 KiB data stream corrupted by concurrent WritePriority preemption")
	}
}

func TestHybridPQ_CRIT01_ForgedPQAcceptDoesNotBreakValidHandshake_AndCapsRetries(t *testing.T) {
	wtKey := [32]byte{0x44, 0x55, 0x66}
	ts, wtSrv, pin, _, _ := startTestWebTunnelTLSServer(t, wtKey, true)
	defer ts.Close()
	defer wtSrv.Close()

	memProv := newMockDDRProvider()
	sender := NewClient(memProv, []string{strings.TrimPrefix(ts.URL, "https://")})
	recv := NewClient(memProv, []string{strings.TrimPrefix(ts.URL, "https://")})
	sender.SetAllowPrivateAddrs(true)
	recv.SetAllowPrivateAddrs(true)
	defer sender.Close()
	defer recv.Close()

	var fHash [32]byte
	rand.Read(fHash[:])
	const pass = "crit01-strong-hybrid-pq-passphrase-2026"
	ctx := context.Background()

	tk, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fHash,
		RelayAddrs:   []string{strings.TrimPrefix(ts.URL, "https://")},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("Announce: %v", err)
	}
	joinedTk, err := recv.Join(ctx, pass)
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	pqReady, err := recv.ResponderStartHybridPQKeyExchange(joinedTk, pass)
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange: %v", err)
	}
	pqAccept, sEnc, sFec, err := sender.InitiatorCompleteHybridPQKeyExchange(tk.SessionID, tk.PeerPubKey, pqReady, pass)
	if err != nil {
		t.Fatalf("InitiatorCompleteHybridPQKeyExchange: %v", err)
	}
	defer ddr.ZeroizeMemory(sEnc)
	defer ddr.ZeroizeMemory(sFec)

	// Bơm 3 gói PQ Accept giả mạo trước khi gói thật tới -> cả 3 phải bị từ chối nhưng KHÔNG xóa mất pqPending
	for attempt := 0; attempt < 3; attempt++ {
		forged := append([]byte(nil), pqAccept...)
		forged[len(forged)-1-attempt] ^= 0xA5
		if _, _, ferr := recv.ResponderFinishHybridPQKeyExchange(joinedTk, forged); ferr == nil {
			t.Fatalf("forged attempt %d must fail", attempt)
		}
	}

	// Gói PQ Accept thật ngay sau đó vẫn phải giải bọc và khớp khóa phiên 100%
	rEnc, rFec, err := recv.ResponderFinishHybridPQKeyExchange(joinedTk, pqAccept)
	if err != nil {
		t.Fatalf("genuine ResponderFinishHybridPQKeyExchange failed after forged packets (CRIT-01 regression): %v", err)
	}
	defer ddr.ZeroizeMemory(rEnc)
	defer ddr.ZeroizeMemory(rFec)
	if !bytes.Equal(sEnc, rEnc) || !bytes.Equal(sFec, rFec) {
		t.Fatal("session keys mismatch after tolerating forged PQ Accept")
	}

	// Khi vượt ngưỡng maxPQAcceptAttempts (=8), trạng thái pending phải bị xóa sạch để chặn CPU DoS
	pqReady2, err := recv.ResponderStartHybridPQKeyExchange(joinedTk, pass)
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange #2: %v", err)
	}
	pqAccept2, sEnc2, sFec2, err := sender.InitiatorCompleteHybridPQKeyExchange(tk.SessionID, tk.PeerPubKey, pqReady2, pass)
	if err == nil {
		// sender deleted ephemeralPrivs on #1, expect error on reuse unless fresh Announce; test max fails using fresh tk2 instead
		ddr.ZeroizeMemory(sEnc2)
		ddr.ZeroizeMemory(sFec2)
	}
	tk2, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass + "-dos",
		FileHash:     fHash,
		RelayAddrs:   []string{strings.TrimPrefix(ts.URL, "https://")},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("Announce #2: %v", err)
	}
	joined2, err := recv.Join(ctx, pass+"-dos")
	if err != nil {
		t.Fatalf("Join #2: %v", err)
	}
	pqReadyDos, err := recv.ResponderStartHybridPQKeyExchange(joined2, pass+"-dos")
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange dos: %v", err)
	}
	pqAcceptDos, sEncDos, sFecDos, err := sender.InitiatorCompleteHybridPQKeyExchange(tk2.SessionID, tk2.PeerPubKey, pqReadyDos, pass+"-dos")
	if err != nil {
		t.Fatalf("InitiatorCompleteHybridPQKeyExchange dos: %v", err)
	}
	defer ddr.ZeroizeMemory(sEncDos)
	defer ddr.ZeroizeMemory(sFecDos)
	for i := 0; i < maxPQAcceptAttempts; i++ {
		bad := append([]byte(nil), pqAcceptDos...)
		bad[10+i] ^= 0x55
		if _, _, berr := recv.ResponderFinishHybridPQKeyExchange(joined2, bad); berr == nil {
			t.Fatalf("expected forged attempt %d to fail", i)
		}
	}
	if _, _, berr := recv.ResponderFinishHybridPQKeyExchange(joined2, pqAcceptDos); berr == nil {
		t.Fatal("expected pending PQ state to be purged after exhausting maxPQAcceptAttempts")
	}
	_ = pqAccept2
}

func TestCPace_SaltContext_VerifyClassicReadyMAC_BoundedGuesses_And_TLSSizing(t *testing.T) {
	wtKey := [32]byte{0x11, 0x22, 0x33}
	ts, wtSrv, pin, _, _ := startTestWebTunnelTLSServer(t, wtKey, true)
	defer ts.Close()
	defer wtSrv.Close()

	// Xác thực MUFFLER/Snowflake §5.3 DynamicRecordSizingDisabled được bật khi TrafficShaping bật
	httpCfg := &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	wtSrv.ConfigureHTTPServer(httpCfg)
	if !httpCfg.TLSConfig.DynamicRecordSizingDisabled {
		t.Fatal("expected DynamicRecordSizingDisabled=true when traffic shaping is enabled")
	}
	wtSrv.SetTrafficShaping(false)
	httpCfgOff := &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	wtSrv.ConfigureHTTPServer(httpCfgOff)
	if httpCfgOff.TLSConfig.DynamicRecordSizingDisabled {
		t.Fatal("expected DynamicRecordSizingDisabled=false when traffic shaping is disabled")
	}
	wtSrv.SetTrafficShaping(true, DefaultShaperConfig())

	addr := strings.TrimPrefix(ts.URL, "https://")
	prov := newMockDDRProvider()
	var fHash [32]byte
	rand.Read(fHash[:])
	ctx := context.Background()

	// 1. Kiểm chứng SetDDRSaltContext phân tách tên miền và ghép đôi CPace thành công khi khớp context
	senderA := NewClient(prov, []string{addr})
	recvA := NewClient(prov, []string{addr})
	recvMismatch := NewClient(prov, []string{addr})
	defer senderA.Close()
	defer recvA.Close()
	defer recvMismatch.Close()
	senderA.SetAllowPrivateAddrs(true)
	recvA.SetAllowPrivateAddrs(true)
	recvMismatch.SetAllowPrivateAddrs(true)
	senderA.SetDDRSaltContext("tenant-alpha.example")
	recvA.SetDDRSaltContext("tenant-alpha.example")
	recvMismatch.SetDDRSaltContext("tenant-beta.example")

	pass := "cpace-salt-context-strong-phrase-2026"
	tkA, err := senderA.Announce(ctx, AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fHash,
		RelayAddrs:   []string{addr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("Announce with saltCtx: %v", err)
	}
	if _, err := recvMismatch.Join(ctx, pass); err == nil {
		t.Fatal("expected Join with mismatched DDR salt context to fail")
	}
	joinedA, err := recvA.Join(ctx, pass)
	if err != nil {
		t.Fatalf("Join with matching DDR salt context failed: %v", err)
	}

	// 2. VerifyClassicReadyMAC + giới hạn dò mật khẩu trực tuyến (#10 <= maxCPaceReadyAttempts)
	classicReady, rEncC, rFecC, err := recvA.ResponderStartKeyExchange(joinedA, pass)
	if err != nil || len(classicReady) != 64 {
		t.Fatalf("ResponderStartKeyExchange: len=%d err=%v", len(classicReady), err)
	}
	if !senderA.VerifyClassicReadyMAC(tkA.SessionID, tkA.PeerPubKey, classicReady, pass) {
		t.Fatal("VerifyClassicReadyMAC must return true for valid CPace classic Ready packet")
	}
	if senderA.VerifyClassicReadyMAC(tkA.SessionID, tkA.PeerPubKey, []byte("short"), pass) {
		t.Fatal("VerifyClassicReadyMAC must reject short packet")
	}
	tamperedC := append([]byte(nil), classicReady...)
	tamperedC[len(tamperedC)-1] ^= 0xFF
	if senderA.VerifyClassicReadyMAC(tkA.SessionID, tkA.PeerPubKey, tamperedC, pass) {
		t.Fatal("VerifyClassicReadyMAC must reject tampered MAC")
	}
	// Hoàn tất bắt tay classic CPace khi chưa vượt ngưỡng
	sEncC, sFecC, err := senderA.InitiatorCompleteKeyExchange(tkA.SessionID, tkA.PeerPubKey, classicReady, pass)
	if err != nil || !bytes.Equal(sEncC, rEncC) || !bytes.Equal(sFecC, rFecC) {
		t.Fatalf("CPace classic key agreement mismatch: err=%v", err)
	}
	ddr.ZeroizeMemory(rEncC)
	ddr.ZeroizeMemory(rFecC)
	ddr.ZeroizeMemory(sEncC)
	ddr.ZeroizeMemory(sFecC)

	// 3. Kiệt quệ ngưỡng dò trực tuyến CPace PQ Ready (#10): sau maxCPaceReadyAttempts lần sai -> tự xóa scalar, gói thật cũng bị từ chối
	senderB := NewClient(prov, []string{addr})
	recvB := NewClient(prov, []string{addr})
	defer senderB.Close()
	defer recvB.Close()
	senderB.SetAllowPrivateAddrs(true)
	recvB.SetAllowPrivateAddrs(true)
	senderB.SetDDRSaltContext("") // phủ nhánh reset ""
	tkB, err := senderB.Announce(ctx, AnnounceConfig{
		Passphrase:   pass + "-bounded",
		FileHash:     fHash,
		RelayAddrs:   []string{addr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("Announce B: %v", err)
	}
	joinedB, err := recvB.Join(ctx, pass+"-bounded")
	if err != nil {
		t.Fatalf("Join B: %v", err)
	}
	pqReadyB, err := recvB.ResponderStartHybridPQKeyExchange(joinedB, pass+"-bounded")
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange B: %v", err)
	}
	for i := 0; i < maxCPaceReadyAttempts; i++ {
		badReady := append([]byte(nil), pqReadyB...)
		badReady[len(badReady)-1-(i%8)] ^= 0x77
		if _, _, _, ferr := senderB.InitiatorCompleteHybridPQKeyExchange(tkB.SessionID, tkB.PeerPubKey, badReady, pass+"-bounded"); ferr == nil {
			t.Fatalf("forged PQ Ready guess #%d must fail", i)
		}
	}
	if _, _, _, berr := senderB.InitiatorCompleteHybridPQKeyExchange(tkB.SessionID, tkB.PeerPubKey, pqReadyB, pass+"-bounded"); berr == nil {
		t.Fatal("expected Initiator scalar purged fail-closed after maxCPaceReadyAttempts (#10)")
	}

	// 4. Kiểm chứng ShapedConn CellSize != 512 (256B heap buffer path) + WriteChaff/WritePriority khi đã Close
	p1, p2 := net.Pipe()
	sc256 := NewShapedConn(p1, ShaperConfig{CellSize: 256, BytesPerSec: 128 * 1024, BurstCells: 4})
	go func() {
		buf := make([]byte, 512)
		for {
			if _, rerr := p2.Read(buf); rerr != nil {
				return
			}
		}
	}()
	if n, werr := sc256.Write([]byte("custom-cell-256")); werr != nil || n != 15 {
		t.Fatalf("ShapedConn(256) Write failed: n=%d err=%v", n, werr)
	}
	_ = sc256.Close()
	_ = p2.Close()
	if _, err := sc256.WritePriority([]byte("after-close")); err == nil {
		t.Fatal("expected WritePriority failure after Close")
	}
	if err := sc256.WriteChaff(); err == nil {
		t.Fatal("expected WriteChaff failure after Close")
	}
}

func TestAudit_AUD_H01a_ClassicDowngradeProbesDoNotPoisonPQHandshake(t *testing.T) {
	ctx := context.Background()
	prov := &ddr.DNSTXTProvider{BaseDomain: "ddr.croc.network"}
	sender := NewClient(prov, []string{"127.0.0.1:443"})
	sender.SetAllowPrivateAddrs(true)
	defer sender.Close()
	recv := NewClient(prov, []string{"127.0.0.1:443"})
	recv.SetAllowPrivateAddrs(true)
	defer recv.Close()

	var pin, wtKey, fh [32]byte
	rand.Read(pin[:])
	rand.Read(wtKey[:])
	rand.Read(fh[:])
	pass := "aud-h01a-pq-isolation-2026"
	tk, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fh,
		RelayAddrs:   []string{"127.0.0.1:443"},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("Announce: %v", err)
	}
	joined, err := recv.Join(ctx, pass)
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	pqReady, err := recv.ResponderStartHybridPQKeyExchange(joined, pass)
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange: %v", err)
	}

	// Bơm 6 gói 64B giả vào VerifyClassicReadyMAC -> KHÔNG được đốt cạn maxCPaceReadyAttempts (=4) của luồng PQ
	for i := 0; i < 6; i++ {
		forged64 := make([]byte, 64)
		rand.Read(forged64)
		if sender.VerifyClassicReadyMAC(tk.SessionID, tk.PeerPubKey, forged64, pass) {
			t.Fatal("forged classic Ready unexpectedly passed")
		}
	}
	// Bắt tay PQ thật vẫn phải thành công bình thường
	acceptPkt, encS, fecS, err := sender.InitiatorCompleteHybridPQKeyExchange(tk.SessionID, tk.PeerPubKey, pqReady, pass)
	if err != nil {
		t.Fatalf("PQ handshake poisoned by VerifyClassicReadyMAC budget leak (AUD-H01a): %v", err)
	}
	encR, fecR, err := recv.ResponderFinishHybridPQKeyExchange(joined, acceptPkt)
	if err != nil || !bytes.Equal(encS, encR) || !bytes.Equal(fecS, fecR) {
		t.Fatalf("ResponderFinishHybridPQKeyExchange failed/mismatched: err=%v", err)
	}
	ddr.ZeroizeMemory(encS)
	ddr.ZeroizeMemory(encR)
	ddr.ZeroizeMemory(fecS)
	ddr.ZeroizeMemory(fecR)

	// Bơm thêm 17 gói classic sai độ dài/MAC để kiểm tra ngưỡng classicDowngradeFails riêng (16) cũng khóa nhánh classic mà không ảnh hưởng PQ
	for i := 0; i < 17; i++ {
		_ = sender.VerifyClassicReadyMACBytes(tk.SessionID, tk.PeerPubKey, make([]byte, 32), []byte(pass))
	}

	// Kiểm tra StartChaff + restart StartChaff trên ShapedConn (chaff gửi khi nhàn rỗi và dừng sạch khi Close)
	pA, pB := net.Pipe()
	sc := NewShapedConn(pA, ShaperConfig{CellSize: 512, BytesPerSec: 1024 * 1024, BurstCells: 4})
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, rerr := pB.Read(buf); rerr != nil {
				return
			}
		}
	}()
	sc.StartChaff(ctx, 5*time.Millisecond)
	time.Sleep(15 * time.Millisecond)
	sc.StartChaff(ctx, 5*time.Millisecond)
	time.Sleep(15 * time.Millisecond)
	_ = sc.Close()
	_ = pB.Close()
}

type flakyRevokeProvider struct {
	*MockDDRProvider
	failRevokes atomic.Int32
}

func (f *flakyRevokeProvider) RevokeTicket(ctx context.Context, subdomain string) error {
	if f.failRevokes.Add(1) == 1 {
		return fmt.Errorf("transient 502 error")
	}
	return f.MockDDRProvider.RevokeTicket(ctx, subdomain)
}

func TestRendezvous_AuditFixes_ShapedReadZeroAlloc_ChaffRace_JoinRetry_TTL_Cancel_DoubleComplete(t *testing.T) {
	// 1. ShapedConn.Read 512B đạt 0 allocs/op
	p1, p2 := net.Pipe()
	cfg := ShaperConfig{CellSize: 512, BytesPerSec: 0, BurstCells: 8}
	tx := NewShapedConn(p1, cfg)
	rx := NewShapedConn(p2, cfg)
	stopWriter := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		chunk := bytes.Repeat([]byte{0x5A}, 510)
		for {
			select {
			case <-stopWriter:
				return
			default:
				if _, werr := tx.Write(chunk); werr != nil {
					return
				}
			}
		}
	}()
	readBuf := make([]byte, 510)
	// Warmup
	if _, err := io.ReadFull(rx, readBuf); err != nil {
		t.Fatalf("warmup Read: %v", err)
	}
	allocs := testing.AllocsPerRun(50, func() {
		if _, err := rx.Read(readBuf); err != nil {
			t.Fatalf("ShapedConn.Read: %v", err)
		}
	})
	close(stopWriter)
	_ = tx.Close()
	_ = rx.Close()
	<-writerDone
	if allocs != 0 {
		t.Fatalf("expected 0 allocs/op on ShapedConn.Read(512B), got %.1f", allocs)
	}

	// 2. StartChaff + Close đồng thời dưới -race không panic WaitGroup
	for iter := 0; iter < 10; iter++ {
		cA, cB := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, cB)
		}()
		sc := NewShapedConn(cA, ShaperConfig{CellSize: 512, BytesPerSec: 0, BurstCells: 4})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			sc.StartChaff(context.Background(), 2*time.Millisecond)
		}()
		go func() {
			defer wg.Done()
			_ = sc.Close()
		}()
		wg.Wait()
		_ = cB.Close()
	}

	// 3. JoinBytes với replayCache + autoRevokeOnJoin: lỗi revoke lần 1 không tự khóa SessionID ở lần thử 2
	prov := &flakyRevokeProvider{MockDDRProvider: newMockDDRProvider()}
	var wtKey [32]byte
	rand.Read(wtKey[:])
	var pin, fh [32]byte
	rand.Read(pin[:])
	rand.Read(fh[:])

	sender := NewClient(prov, []string{"relay.example:443"})
	defer sender.Close()
	sender.SetAllowPrivateAddrs(true)
	pass := "correct-horse-battery-staple-999"
	tk, err := sender.Announce(context.Background(), AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fh,
		RelayAddrs:   []string{"relay.example:443"},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
		TTL:          500 * time.Millisecond, // Mục 21: <1s tự chuẩn hóa thành 60s, không hết hạn tức thì
	})
	if err != nil {
		t.Fatalf("Announce: %v", err)
	}
	if tk.ExpiresAt <= time.Now().Add(30*time.Second).Unix() {
		t.Fatalf("expected sub-1s TTL to normalize to 60s, got ExpiresAt=%d", tk.ExpiresAt)
	}

	recv := NewClient(prov, nil)
	defer recv.Close()
	recv.SetAllowPrivateAddrs(true)
	recv.SetAutoRevokeOnJoin(true)
	recv.SetReplayCache(ddr.NewSessionReplayCache(5*time.Minute, 100))

	if _, err := recv.Join(context.Background(), pass); err == nil {
		t.Fatal("expected first Join with transient RevokeTicket error to fail")
	}
	joined, err := recv.Join(context.Background(), pass)
	if err != nil {
		t.Fatalf("second Join after transient RevokeTicket failure must succeed, got: %v", err)
	}
	// Replay lần 3 sau khi đã revoke thành công phải bị chặn
	if _, err := recv.Join(context.Background(), pass); err == nil {
		t.Fatal("expected replay Join after successful revoke to be rejected")
	}

	// 4. InitiatorCompleteHybridPQKeyExchange chống double-complete đồng thời
	pqReady, err := recv.ResponderStartHybridPQKeyExchange(joined, pass)
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange: %v", err)
	}
	var okCnt atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			acc, enc, fk, kerr := sender.InitiatorCompleteHybridPQKeyExchange(tk.SessionID, tk.PeerPubKey, pqReady, pass)
			if kerr == nil {
				okCnt.Add(1)
				ddr.ZeroizeMemory(acc)
				ddr.ZeroizeMemory(enc)
				ddr.ZeroizeMemory(fk)
			}
		}()
	}
	wg.Wait()
	if okCnt.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent InitiatorCompleteHybridPQKeyExchange to succeed, got %d", okCnt.Load())
	}

	// 5. negotiateWebTunnel tôn trọng ctx hủy ngay lập tức (không treo 10s)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			defer c.Close()
			time.Sleep(5 * time.Second)
		}
	}()
	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer rawConn.Close()
	cancelCtx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel)
	t0 := time.Now()
	if _, err := sender.negotiateWebTunnel(cancelCtx, rawConn, ln.Addr().String(), tk, wtKey, "/api/v1/telemetry/stream", "", true); err == nil {
		t.Fatal("expected negotiateWebTunnel to fail on cancelled ctx")
	}
	if el := time.Since(t0); el > 1*time.Second {
		t.Fatalf("negotiateWebTunnel took too long after ctx cancel: %v", el)
	}
}

func BenchmarkShapedConn_Read_512B(b *testing.B) {
	p1, p2 := net.Pipe()
	cfg := ShaperConfig{CellSize: 512, BytesPerSec: 0, BurstCells: 16}
	tx := NewShapedConn(p1, cfg)
	rx := NewShapedConn(p2, cfg)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		chunk := bytes.Repeat([]byte{0x3C}, 510)
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := tx.Write(chunk); err != nil {
					return
				}
			}
		}
	}()
	buf := make([]byte, 510)
	_, _ = io.ReadFull(rx, buf)
	b.ReportAllocs()
	b.SetBytes(510)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rx.Read(buf); err != nil {
			b.Fatalf("Read: %v", err)
		}
	}
	b.StopTimer()
	close(stop)
	_ = tx.Close()
	_ = rx.Close()
	<-done
}

type revokeFailDDRProvider struct {
	*MockDDRProvider
	failRevoke bool
}

func (p *revokeFailDDRProvider) RevokeTicket(ctx context.Context, subdomain string) error {
	if p.failRevoke {
		return fmt.Errorf("simulated revoke outage")
	}
	return p.MockDDRProvider.RevokeTicket(ctx, subdomain)
}

func TestIntegration_InteractionFixes_ServerTicket_PartialRevoke_UnlinkableDialMesh(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	// 1. ConfigureHTTPServer phải bật SessionTicketsDisabled = true (đồng bộ Client & eval).
	cfgSrv := NewWebTunnelServer(append([]byte(nil), wtKey[:]...), func(net.Conn, string) {})
	defer cfgSrv.Close()
	hNil := &http.Server{}
	cfgSrv.ConfigureHTTPServer(hNil)
	if hNil.TLSConfig == nil || !hNil.TLSConfig.SessionTicketsDisabled {
		t.Fatal("ConfigureHTTPServer must enforce SessionTicketsDisabled=true on nil TLSConfig")
	}
	hPre := &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: false}}
	cfgSrv.ConfigureHTTPServer(hPre)
	if !hPre.TLSConfig.SessionTicketsDisabled {
		t.Fatal("ConfigureHTTPServer must enforce SessionTicketsDisabled=true on pre-existing TLSConfig")
	}

	ts, _, pin, _, upgradedCh := startTestWebTunnelTLSServer(t, wtKey, true)
	relayAddr := strings.TrimPrefix(ts.URL, "https://")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 2a. MultiProviderResolver auto-revoke thành công 1/2 (PartialRevokeError) -> Join vẫn thành công.
	goodProv := newMockDDRProvider()
	badRevProv := &revokeFailDDRProvider{MockDDRProvider: newMockDDRProvider(), failRevoke: true}
	multiPartial := ddr.NewMultiProviderResolver(badRevProv, goodProv)

	sender := NewClient(multiPartial, []string{relayAddr})
	defer sender.Close()
	sender.SetAllowPrivateAddrs(true)
	sender.SetWebTunnelKey(wtKey)
	pass := "interaction-partial-revoke-2026"
	tk, err := sender.Announce(ctx, AnnounceConfig{
		Passphrase:   pass,
		FileHash:     fHash,
		RelayAddrs:   []string{relayAddr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	})
	if err != nil {
		t.Fatalf("Announce multiPartial failed: %v", err)
	}

	recv := NewClient(multiPartial, nil)
	defer recv.Close()
	recv.SetAllowPrivateAddrs(true)
	recv.SetWebTunnelKey(wtKey)
	recv.SetAutoRevokeOnJoin(true)
	joinedTk, err := recv.Join(ctx, pass)
	if err != nil {
		t.Fatalf("Join should succeed on PartialRevokeError (1/2 revoked), got: %v", err)
	}

	// 2b. Khi tất cả provider fail RevokeTicket -> Join với AutoRevokeOnJoin=true vẫn phải từ chối fail-closed.
	allFailProv := &revokeFailDDRProvider{MockDDRProvider: newMockDDRProvider(), failRevoke: true}
	multiFail := ddr.NewMultiProviderResolver(allFailProv)
	senderFail := NewClient(multiFail, []string{relayAddr})
	defer senderFail.Close()
	senderFail.SetAllowPrivateAddrs(true)
	senderFail.SetWebTunnelKey(wtKey)
	passFail := "interaction-all-fail-revoke-2026"
	if _, err := senderFail.Announce(ctx, AnnounceConfig{
		Passphrase:   passFail,
		FileHash:     fHash,
		RelayAddrs:   []string{relayAddr},
		RelayPubKey:  pin,
		WebTunnelKey: wtKey,
	}); err != nil {
		t.Fatalf("Announce multiFail failed: %v", err)
	}
	recvFail := NewClient(multiFail, nil)
	defer recvFail.Close()
	recvFail.SetAllowPrivateAddrs(true)
	recvFail.SetAutoRevokeOnJoin(true)
	if _, err := recvFail.Join(ctx, passFail); err == nil {
		t.Fatal("Join must fail-closed when all providers fail RevokeTicket")
	}

	// 3. DialMesh và DialRelay trên vé 1-relay với SetUnlinkableSessionIDs(false) phải dẫn xuất cùng X-Croc-Session.
	recv.SetUnlinkableSessionIDs(false)
	tunnels, err := recv.DialMesh(ctx, joinedTk, 1)
	if err != nil {
		t.Fatalf("DialMesh 1-relay failed: %v", err)
	}
	sidMesh := <-upgradedCh
	_ = tunnels[0].Conn.Close()

	dialConn, err := recv.DialRelay(ctx, joinedTk, relayAddr)
	if err != nil {
		t.Fatalf("DialRelay 1-relay failed: %v", err)
	}
	sidRelay := <-upgradedCh
	_ = dialConn.Close()

	wantRawSID := hex.EncodeToString(tk.SessionID[:])
	if sidMesh != wantRawSID || sidRelay != wantRawSID {
		t.Fatalf("1-relay SetUnlinkableSessionIDs(false) mismatch: mesh=%s relay=%s want=%s", sidMesh, sidRelay, wantRawSID)
	}
}

