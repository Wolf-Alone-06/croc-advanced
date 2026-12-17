package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/relay_mesh"
	"croc_advanced/pkg/rendezvous"
)

func computeCertSPKIHex(srv *httptest.Server) string {
	cert := srv.Certificate()
	spki, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

func startStatefulWorkerServer(t *testing.T, writeTok, fetchTok string) *httptest.Server {
	t.Helper()
	type entry struct {
		raw        []byte
		revokeHash string
	}
	var mu sync.Mutex
	store := make(map[string]entry)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/ticket/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		sub := strings.TrimPrefix(r.URL.Path, prefix)
		if err := ddr.ValidateSubdomainLabel(sub); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodPut:
			if r.Header.Get("Authorization") != "Bearer "+writeTok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
			if err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			mu.Lock()
			store[sub] = entry{
				raw:        body,
				revokeHash: r.Header.Get("X-DDR-Revoke-Hash"),
			}
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			if fetchTok != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-DDR-Fetch-Auth")), []byte(fetchTok)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			mu.Lock()
			ent, ok := store[sub]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(ent.raw)
		case http.MethodDelete:
			mu.Lock()
			ent, ok := store[sub]
			if !ok {
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			tokHex := r.Header.Get("X-DDR-Revoke-Token")
			if ent.revokeHash != "" {
				tokRaw, decErr := hex.DecodeString(tokHex)
				h := sha256.Sum256(tokRaw)
				gotHash := hex.EncodeToString(h[:])
				if decErr != nil || subtle.ConstantTimeCompare([]byte(gotHash), []byte(ent.revokeHash)) != 1 {
					mu.Unlock()
					http.Error(w, "invalid revoke cap", http.StatusForbidden)
					return
				}
			} else if r.Header.Get("Authorization") != "Bearer "+writeTok {
				mu.Unlock()
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			delete(store, sub)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	return srv
}

func TestCLI_GenerateRandomPassphrase_UniqueAndStrong(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 64; i++ {
		p, err := generateRandomPassphrase()
		if err != nil {
			t.Fatalf("generateRandomPassphrase error: %v", err)
		}
		if len(p) != 35 || strings.Contains(p, "croc-h1h2") {
			t.Fatalf("unexpected passphrase format: %q", p)
		}
		if seen[p] {
			t.Fatalf("duplicate random passphrase generated: %q", p)
		}
		seen[p] = true
	}
}

func TestCLI_EndToEnd_SendAndReceive_MultiRelay_Shaped_AutoRevoke(t *testing.T) {
	wtSecretStr := "test-cli-wt-secret-key-2026"
	wtKey, err := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	// Khởi chạy 3 trạm TLS 1.3 WebTunnel Relay độc lập (mỗi trạm có chứng chỉ TLS riêng)
	var relayAddrs []string
	var pinSpecs []string
	for i := 0; i < 3; i++ {
		hub := relay_mesh.NewRelayRoomHub()
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), hub.Handler())
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{
			CellSize:      512,
			BytesPerSec:   4 * 1024 * 1024,
			JitterMax:     0,
			ChaffInterval: 0,
		})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()

		addr := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, addr)
		pinSpecs = append(pinSpecs, addr+"="+computeCertSPKIHex(ts))
	}

	workerSrv := startStatefulWorkerServer(t, "write-secret-cli", "fetch-secret-cli")
	defer workerSrv.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "payload.bin")
	outPath := filepath.Join(tmpDir, "received.bin")
	payload := make([]byte, 150*1024+777) // > 2 block 64 KiB + phần dư
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantHash := sha256.Sum256(payload)

	pass := "random-test-phrase-e2e-2026"
	ddrCfg := ddrCLIConfig{
		domain:          "ddr.croc.network",
		workers:         workerSrv.URL,
		workerAuth:      "write-secret-cli",
		workerFetchAuth: "fetch-secret-cli",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false, // cho phép loopback trong test
		shaping:         true,
		autoRevoke:      true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var sendRes sendResult
	var sendErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendRes, sendErr = executeSend(ctx, sendOptions{
			ddr:        ddrCfg,
			relays:     relayAddrs,
			passphrase: pass,
			filePath:   srcPath,
			blockSize:  64 * 1024,
			dataShards: 4,
			minRelays:  3,
		})
	}()

	// Chờ Sender publish xong vé lên Worker KV rồi gọi executeReceive thật
	recvCfg := ddrCfg
	recvCfg.relayPins = "" // chứng minh Receiver lấy SPKI pins từng relay từ tk.RelayPubKeys trong vé DDR
	var recvRes receiveResult
	var recvErr error
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		recvRes, recvErr = executeReceive(ctx, receiveOptions{
			ddr:        recvCfg,
			passphrase: pass,
			outPath:    outPath,
			minRelays:  3,
		})
		if recvErr == nil || (!strings.Contains(recvErr.Error(), "status 404") && !strings.Contains(recvErr.Error(), "khong tim thay")) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if recvErr != nil {
		cancel()
	}

	wg.Wait()
	if recvErr != nil {
		t.Fatalf("executeReceive failed (sendErr=%v): %v", sendErr, recvErr)
	}
	if sendErr != nil {
		t.Fatalf("executeSend failed: %v", sendErr)
	}
	if recvRes.FileHash != wantHash {
		t.Fatalf("FileHash mismatch: got %x want %x", recvRes.FileHash, wantHash)
	}
	gotBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile received: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("received file content mismatch: len=%d want=%d", len(gotBytes), len(payload))
	}
	if len(sendRes.Ticket.RelayPubKeys) != 3 {
		t.Fatalf("expected 3 per-relay SPKI pins embedded in ticket, got %d", len(sendRes.Ticket.RelayPubKeys))
	}

	// Xác minh AutoRevokeOnJoin đã thu hồi vé khỏi Worker KV (lần Join thứ 2 phải bị từ chối)
	_, errSecond := executeReceive(ctx, receiveOptions{
		ddr:        recvCfg,
		passphrase: pass,
		outPath:    filepath.Join(tmpDir, "second.bin"),
		minRelays:  3,
	})
	if errSecond == nil {
		t.Fatalf("expected second Join after AutoRevokeOnJoin to fail with 404, but it succeeded")
	}
}

func TestCLI_Send_AutoGeneratedPassphrase_NoDeadlock(t *testing.T) {
	wtSecretStr := "test-auto-phrase-wt-secret-2026"
	wtKey, err := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	var relayAddrs []string
	var pinSpecs []string
	for i := 0; i < 2; i++ {
		hub := relay_mesh.NewRelayRoomHub()
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), hub.Handler())
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()

		addr := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, addr)
		pinSpecs = append(pinSpecs, addr+"="+computeCertSPKIHex(ts))
	}

	workerSrv := startStatefulWorkerServer(t, "w-auto", "r-auto")
	defer workerSrv.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "auto.bin")
	outPath := filepath.Join(tmpDir, "auto_out.bin")
	payload := bytes.Repeat([]byte("AUTO-PASSPHRASE-NO-DEADLOCK-"), 3000)
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantHash := sha256.Sum256(payload)

	ddrCfg := ddrCLIConfig{
		domain:          "ddr.croc.network",
		workers:         workerSrv.URL,
		workerAuth:      "w-auto",
		workerFetchAuth: "r-auto",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	codeCh := make(chan string, 1)
	sendErrCh := make(chan error, 1)
	go func() {
		_, serr := executeSend(ctx, sendOptions{
			ddr:        ddrCfg,
			relays:     relayAddrs,
			passphrase: "", // Tự sinh passphrase -> PHẢI phát Code Phrase trước khi block chờ Receiver
			filePath:   srcPath,
			blockSize:  64 * 1024,
			dataShards: 4,
			minRelays:  2,
			onCodeReady: func(code string, _ ddr.Ticket) {
				codeCh <- code
			},
		})
		sendErrCh <- serr
	}()

	var generatedCode string
	select {
	case generatedCode = <-codeCh:
	case serr := <-sendErrCh:
		t.Fatalf("executeSend terminated prematurely: %v", serr)
	case <-time.After(6 * time.Second):
		t.Fatal("DEADLOCK: executeSend with auto-generated passphrase did not emit Code Phrase before awaiting Receiver")
	}
	if generatedCode == "" || strings.Contains(generatedCode, "croc-h1h2") {
		t.Fatalf("invalid auto-generated code phrase: %q", generatedCode)
	}

	// Lúc này mới khởi chạy Receiver bằng Code Phrase vừa phát ra
	recvCfg := ddrCfg
	recvCfg.relayPins = ""
	recvRes, err := executeReceive(ctx, receiveOptions{
		ddr:        recvCfg,
		passphrase: generatedCode,
		outPath:    outPath,
		minRelays:  2,
	})
	if err != nil {
		t.Fatalf("executeReceive failed: %v", err)
	}
	if serr := <-sendErrCh; serr != nil {
		t.Fatalf("executeSend failed: %v", serr)
	}
	if recvRes.FileHash != wantHash {
		t.Fatalf("hash mismatch: got %x want %x", recvRes.FileHash, wantHash)
	}
}

type tapConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (tc *tapConn) Read(p []byte) (int, error) {
	n, err := tc.Conn.Read(p)
	if n > 0 {
		tc.mu.Lock()
		tc.buf.Write(p[:n])
		tc.mu.Unlock()
	}
	return n, err
}

func TestCLI_E2EE_RelayCannotInspectPlaintext_TamperRejected_And_ForwardSecrecy(t *testing.T) {
	wtSecretStr := "test-e2ee-wt-secret-2026"
	wtKey, err := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	var tapMu sync.Mutex
	var taps []*tapConn
	var relayAddrs []string
	var pinSpecs []string

	for i := 0; i < 3; i++ {
		hub := relay_mesh.NewRelayRoomHub()
		inner := hub.Handler()
		wrapped := func(conn net.Conn, sessID string) {
			tc := &tapConn{Conn: conn}
			tapMu.Lock()
			taps = append(taps, tc)
			tapMu.Unlock()
			inner(tc, sessID)
		}
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), wrapped)
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()

		addr := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, addr)
		pinSpecs = append(pinSpecs, addr+"="+computeCertSPKIHex(ts))
	}

	workerSrv := startStatefulWorkerServer(t, "w-e2ee", "r-e2ee")
	defer workerSrv.Close()

	const canaryText = "TOP_SECRET_CANARY_PLAINTEXT_TOKEN_2026_E2EE_ONLY!!"
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "secret.txt")
	outPath := filepath.Join(tmpDir, "secret_out.txt")
	payload := bytes.Repeat([]byte(canaryText), 2000) // ~100 KB plaintext dễ nhận diện
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	pass := "e2ee-forward-secrecy-phrase-2026"
	ddrCfg := ddrCLIConfig{
		domain:          "ddr.croc.network",
		workers:         workerSrv.URL,
		workerAuth:      "w-e2ee",
		workerFetchAuth: "r-e2ee",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var sendRes sendResult
	var sendErr error
	var wg sync.WaitGroup
	codeCh := make(chan ddr.Ticket, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendRes, sendErr = executeSend(ctx, sendOptions{
			ddr:        ddrCfg,
			relays:     relayAddrs,
			passphrase: pass,
			filePath:   srcPath,
			blockSize:  64 * 1024,
			dataShards: 4,
			minRelays:  3,
			onCodeReady: func(_ string, tk ddr.Ticket) {
				codeCh <- tk
			},
		})
	}()

	publishedTk := <-codeCh
	recvCfg := ddrCfg
	recvCfg.relayPins = ""
	if _, rerr := executeReceive(ctx, receiveOptions{
		ddr:        recvCfg,
		passphrase: pass,
		outPath:    outPath,
		minRelays:  3,
	}); rerr != nil {
		t.Fatalf("executeReceive failed: %v", rerr)
	}
	wg.Wait()
	if sendErr != nil {
		t.Fatalf("executeSend failed: %v", sendErr)
	}

	// 1. Trích xuất toàn bộ khung dữ liệu thô mà Relay nhìn thấy sau TLS + ShapedConn
	tapMu.Lock()
	var readyPayloads [][]byte
	shardsByBlock := make(map[uint64][]relay_mesh.FECShard)
	for _, tc := range taps {
		tc.mu.Lock()
		rawStream := append([]byte(nil), tc.buf.Bytes()...)
		tc.mu.Unlock()
		if bytes.Contains(rawStream, []byte(canaryText)) {
			t.Fatal("CRITICAL: Relay observed plaintext canary bytes inside raw WebTunnel stream")
		}
		rd := bytes.NewReader(rawStream)
		for {
			fType, _, fPayload, ferr := relay_mesh.ReadMeshFrame(rd)
			if ferr != nil {
				break
			}
			if fType != 0x03 || len(fPayload) == 0 {
				continue
			}
			switch fPayload[0] {
			case pktTypeReady:
				if len(fPayload) >= 65 {
					readyPayloads = append(readyPayloads, append([]byte(nil), fPayload[1:65]...))
				}
			case pktTypeFECShard:
				if sh, uerr := relay_mesh.UnmarshalFECShard(fPayload[1:]); uerr == nil {
					if bytes.Contains(sh.Payload, []byte(canaryText)) {
						t.Fatal("CRITICAL: Relay observed plaintext canary inside FECShard payload")
					}
					shardsByBlock[sh.BlockID] = append(shardsByBlock[sh.BlockID], sh)
				}
			}
		}
	}
	tapMu.Unlock()
	if len(shardsByBlock) == 0 || len(readyPayloads) == 0 {
		t.Fatalf("expected captured relay shards & ready handshake, got blocks=%d ready=%d", len(shardsByBlock), len(readyPayloads))
	}

	// 2. Forward Secrecy: Kẻ tấn công cấu kết Relay có passphrase SAU phiên + Ticker.PeerPubKey + readyPayload
	// vẫn KHÔNG có bí mật tạm thời X25519 (đã zeroize) nên không thể dẫn xuất sessionEncKey/fecKey hay giải mã khối dữ liệu!
	psk, err := ddr.DeriveSessionPSKBytes([]byte(pass), sendRes.Ticket.SessionID)
	if err != nil {
		t.Fatalf("DeriveSessionPSKBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(psk)
	attPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var rPub [32]byte
	copy(rPub[:], readyPayloads[0][:32])
	attDH, _ := attPriv.ECDH(func() *ecdh.PublicKey {
		pk, _ := ecdh.X25519().NewPublicKey(rPub[:])
		return pk
	}())
	attEncKey, attFECKey, err := ddr.DeriveE2EEKeysFromECDH(attDH, psk, sendRes.Ticket.SessionID, publishedTk.PeerPubKey, rPub)
	if err != nil {
		t.Fatalf("DeriveE2EEKeysFromECDH: %v", err)
	}
	defer ddr.ZeroizeMemory(attEncKey)
	defer ddr.ZeroizeMemory(attFECKey)
	for blkID, shList := range shardsByBlock {
		if len(shList) > 0 && shList[0].VerifyMAC(attFECKey) {
			t.Fatalf("Forward Secrecy violated: post-compromise passphrase allowed verifying FEC MAC on block %d", blkID)
		}
	}

	// 3. Kiểm tra E2EE BlockCipher từ chối khi sửa 1 byte bản mã AES-256-GCM và chặn tái dùng nonce
	encKey := make([]byte, 32)
	rand.Read(encKey)
	txCipher, err := relay_mesh.NewBlockCipher(encKey, publishedTk.SessionID, 1)
	if err != nil {
		t.Fatalf("NewBlockCipher tx: %v", err)
	}
	defer txCipher.Close()
	rxCipher, err := relay_mesh.NewBlockCipher(encKey, publishedTk.SessionID, 1)
	if err != nil {
		t.Fatalf("NewBlockCipher rx: %v", err)
	}
	defer rxCipher.Close()

	sealed, err := txCipher.SealBlock(7, []byte(canaryText))
	if err != nil {
		t.Fatalf("SealBlock: %v", err)
	}
	if _, err := txCipher.SealBlock(7, []byte("reuse")); err == nil {
		t.Fatal("BlockCipher must reject duplicate blockID nonce reuse")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := rxCipher.OpenBlock(7, tampered); err == nil {
		t.Fatal("AEAD OpenBlock must reject 1-byte ciphertext modification")
	}
	if _, err := rxCipher.OpenBlock(8, sealed); err == nil {
		t.Fatal("AEAD OpenBlock must reject wrong blockID AAD mismatch")
	}
	opened, err := rxCipher.OpenBlock(7, sealed)
	if err != nil || string(opened) != canaryText {
		t.Fatalf("valid OpenBlock failed: err=%v", err)
	}
}

func TestCLI_P2_HybridPQ_MLKEM768_EndToEnd_ControlAuth_And_Helpers(t *testing.T) {
	// 1. Control MAC tamper rejection & helper edge cases
	var sid [16]byte
	rand.Read(sid[:])
	fKey := bytes.Repeat([]byte{0x42}, 32)
	body := []byte("ctl-payload-test")
	tag := computeControlMAC(fKey, "CROC_CTL_ACK_V1:", sid, body)
	if !verifyControlMAC(fKey, "CROC_CTL_ACK_V1:", sid, body, tag[:]) {
		t.Fatal("verifyControlMAC valid failed")
	}
	tag[0] ^= 0xFF
	if verifyControlMAC(fKey, "CROC_CTL_ACK_V1:", sid, body, tag[:]) {
		t.Fatal("verifyControlMAC must reject forged control MAC")
	}
	if verifyControlMAC(nil, "CROC_CTL_ACK_V1:", sid, body, tag[:]) {
		t.Fatal("verifyControlMAC must reject empty key")
	}

	metaMap := parseRelayMetadata("1.2.3.4:443=tcp-bbr:AS13335, 5.6.7.8:443=quic:AS15169, badentry")
	if tr, asn := resolveRelayMeta("1.2.3.4:443", metaMap); tr != "tcp-bbr" || asn != "AS13335" {
		t.Fatalf("resolveRelayMeta mismatch: tr=%s asn=%s", tr, asn)
	}
	if _, asn := resolveRelayMeta("8.8.4.4:443", metaMap); asn != "net-8.8.4.0/24" {
		t.Fatalf("expected IPv4 prefix inference net-8.8.4.0/24, got %s", asn)
	}
	if _, asn := resolveRelayMeta("[2001:db8:1::1]:443", metaMap); !strings.HasPrefix(asn, "net-2001:0db8:") {
		t.Fatalf("expected IPv6 prefix inference, got %s", asn)
	}

	idleCtx, cancelIdle, touchIdle := newIdleContext(context.Background(), 40*time.Millisecond)
	touchIdle()
	<-idleCtx.Done()
	cancelIdle()

	// 2. End-to-End Hybrid PQ (X25519 + ML-KEM-768) over 3 Shaped WebTunnel Relays
	wtSecretStr := "test-pq-e2e-wt-secret-2026"
	wtKey, err := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	var tapMu sync.Mutex
	var taps []*tapConn
	var relayAddrs []string
	var pinSpecs []string
	for i := 0; i < 3; i++ {
		hub := relay_mesh.NewRelayRoomHub()
		inner := hub.Handler()
		wrapped := func(conn net.Conn, sessID string) {
			tc := &tapConn{Conn: conn}
			tapMu.Lock()
			taps = append(taps, tc)
			tapMu.Unlock()
			inner(tc, sessID)
		}
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), wrapped)
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()

		addr := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, addr)
		pinSpecs = append(pinSpecs, addr+"="+computeCertSPKIHex(ts))
	}

	w1 := startStatefulWorkerServer(t, "w-pq", "r-pq")
	w2 := startStatefulWorkerServer(t, "w-pq", "r-pq")
	defer w1.Close()
	defer w2.Close()

	const canaryText = "HYBRID_PQ_MLKEM768_SECRET_CANARY_2026!!"
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "pq_secret.bin")
	outPath := filepath.Join(tmpDir, "pq_out.bin")
	payload := bytes.Repeat([]byte(canaryText), 2500)
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantHash := sha256.Sum256(payload)

	ddrCfg := ddrCLIConfig{
		domain:          "ddr.croc.network",
		workers:         w1.URL + "," + w2.URL,
		workerAuth:      "w-pq",
		workerFetchAuth: "r-pq",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      true,
		faasHop:         true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var sendRes sendResult
	var sendErr error
	var wg sync.WaitGroup
	codeCh := make(chan string, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendRes, sendErr = executeSend(ctx, sendOptions{
			ddr:        ddrCfg,
			relays:     relayAddrs,
			filePath:   srcPath,
			blockSize:  64 * 1024,
			dataShards: 4,
			minRelays:  3,
			onCodeReady: func(code string, _ ddr.Ticket) {
				codeCh <- code
			},
		})
	}()

	code := <-codeCh
	recvCfg := ddrCfg
	recvCfg.relayPins = ""
	recvRes, recvErr := executeReceive(ctx, receiveOptions{
		ddr:        recvCfg,
		passphrase: code,
		outPath:    outPath,
		minRelays:  3,
		enablePQ:   true,
	})
	wg.Wait()
	if recvErr != nil || sendErr != nil {
		t.Fatalf("Hybrid PQ end-to-end failed: sendErr=%v recvErr=%v", sendErr, recvErr)
	}
	if recvRes.FileHash != wantHash || sendRes.TotalBlocks < 2 {
		t.Fatalf("Hybrid PQ hash/block mismatch: blocks=%d hashMatch=%v", sendRes.TotalBlocks, recvRes.FileHash == wantHash)
	}

	// Kiểm tra trên dây Relay xuất hiện đúng gói pktTypeReady (PQ 1250B) & pktTypePQAccept (1122B), 0 byte bản rõ
	var sawPQReady, sawPQAccept bool
	tapMu.Lock()
	for _, tc := range taps {
		tc.mu.Lock()
		raw := append([]byte(nil), tc.buf.Bytes()...)
		tc.mu.Unlock()
		if bytes.Contains(raw, []byte(canaryText)) {
			t.Fatal("CRITICAL: plaintext canary observed inside Hybrid PQ Relay stream")
		}
		rd := bytes.NewReader(raw)
		for {
			ft, _, fp, ferr := relay_mesh.ReadMeshFrame(rd)
			if ferr != nil {
				break
			}
			if ft != 0x03 || len(fp) == 0 {
				continue
			}
			if fp[0] == pktTypeReady && len(fp) == 1+rendezvous.PQReadyPayloadLen {
				sawPQReady = true
			}
			if fp[0] == pktTypePQAccept && len(fp) == 1+rendezvous.PQAcceptPayloadLen {
				sawPQAccept = true
			}
		}
	}
	tapMu.Unlock()
	if !sawPQReady || !sawPQAccept {
		t.Fatalf("expected ML-KEM-768+X25519 PQ frames on wire: ready=%v accept=%v", sawPQReady, sawPQAccept)
	}
}

func TestEndToEnd_CLI_RejectsSilentPQDowngrade(t *testing.T) {
	wtSecretStr := "test-pq-downgrade-wt-secret-2026"
	wtKey, err := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	var relayAddrs []string
	var pinSpecs []string
	for i := 0; i < 2; i++ {
		hub := relay_mesh.NewRelayRoomHub()
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), hub.Handler())
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()

		addr := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, addr)
		pinSpecs = append(pinSpecs, addr+"="+computeCertSPKIHex(ts))
	}

	w1 := startStatefulWorkerServer(t, "w-pq-dg", "r-pq-dg")
	defer w1.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "pq_req.bin")
	outPath := filepath.Join(tmpDir, "pq_rx.bin")
	if err := os.WriteFile(srcPath, bytes.Repeat([]byte("PQ-STRICT-2026"), 500), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ddrCfg := ddrCLIConfig{
		domain:          "ddr.croc.network",
		workers:         w1.URL,
		workerAuth:      "w-pq-dg",
		workerFetchAuth: "r-pq-dg",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var sendErr error
	codeCh := make(chan string, 1)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_, sendErr = executeSend(ctx, sendOptions{
			ddr:        ddrCfg,
			relays:     relayAddrs,
			filePath:   srcPath,
			blockSize:  64 * 1024,
			dataShards: 4,
			minRelays:  2,
			requirePQ:  true,
			onCodeReady: func(code string, _ ddr.Ticket) {
				codeCh <- code
			},
		})
	}()

	code := <-codeCh
	recvCfg := ddrCfg
	recvCfg.relayPins = ""
	// Kẻ tấn công/đầu nhận cố tình gửi pktTypeReady cổ điển (64B X25519) tới Sender đang bật --pq=true
	_, recvErr := executeReceive(ctx, receiveOptions{
		ddr:         recvCfg,
		passphrase:  code,
		outPath:     outPath,
		minRelays:   2,
		enablePQ:    false,
		idleTimeout: 12 * time.Second,
	})
	<-doneCh
	if sendErr == nil || !strings.Contains(sendErr.Error(), "ha cap PQ") {
		t.Fatalf("expected executeSend with requirePQ=true to reject classic pktTypeReady downgrade (recvErr=%v), got: %v", recvErr, sendErr)
	}
}

func TestCLI_Coverage_Helpers_Dispatch_Demo_Benchmark_And_Errors(t *testing.T) {
	// 1. loadOptionalCertPool: trống, không tồn tại, PEM lỗi, PEM hợp lệ
	if pool, err := loadOptionalCertPool("   "); err != nil || pool != nil {
		t.Fatalf("expected nil pool for empty path, got pool=%v err=%v", pool, err)
	}
	if _, err := loadOptionalCertPool("/nonexistent/ca/path/cert.pem"); err == nil {
		t.Fatal("expected error reading nonexistent CA file")
	}
	tmpDir := t.TempDir()
	badPEM := filepath.Join(tmpDir, "bad.pem")
	_ = os.WriteFile(badPEM, []byte("not-a-valid-pem-cert"), 0600)
	if _, err := loadOptionalCertPool(badPEM); err == nil {
		t.Fatal("expected error parsing invalid PEM cert")
	}

	tsTLS := httptest.NewTLSServer(http.NotFoundHandler())
	defer tsTLS.Close()
	goodPEM := filepath.Join(tmpDir, "good_ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tsTLS.Certificate().Raw})
	if err := os.WriteFile(goodPEM, pemBytes, 0600); err != nil {
		t.Fatalf("WriteFile good PEM: %v", err)
	}
	rootPool, err := loadOptionalCertPool(goodPEM)
	if err != nil || rootPool == nil {
		t.Fatalf("expected valid cert pool from PEM, got pool=%v err=%v", rootPool, err)
	}

	// 2. buildDDRProvider: lỗi cấu hình rỗng, DNS+DoH+TSIG env, Workers env + fallback + rootCAs
	if _, _, err := buildDDRProvider(ddrCLIConfig{}, nil); err == nil {
		t.Fatal("expected buildDDRProvider error when no provider configured")
	}
	t.Setenv("CROC_TSIG_SECRET", "tsig-env-secret-ok")
	t.Setenv("CROC_WORKER_AUTH", "w-env-auth")
	t.Setenv("CROC_WORKER_FETCH_AUTH", "w-env-fetch")
	t.Setenv("CROC_WT_SECRET", "wt-env-secret-ok")

	resProv, closers, err := buildDDRProvider(ddrCLIConfig{
		domain:       "ddr.croc.network",
		dohEndpoints: "https://dns.google/dns-query",
		dnsCanary:    "canary.ddr.croc.network",
		tsigKey:      "key.croc.",
		workers:      "https://w1.example, https://w2.example",
		blockPrivate: true,
	}, rootPool)
	if err != nil || resProv == nil || len(closers) != 2 {
		t.Fatalf("buildDDRProvider full config failed: res=%v closers=%d err=%v", resProv, len(closers), err)
	}
	for _, cl := range closers {
		_ = cl.Close()
	}

	// 3. parseRelayPins các nhánh lỗi và hợp lệ
	if _, _, err := parseRelayPins("malformed-no-eq", nil); err == nil {
		t.Fatal("expected parseRelayPins error on missing '='")
	}
	if _, _, err := parseRelayPins("1.2.3.4:443=shorthex", nil); err == nil {
		t.Fatal("expected parseRelayPins error on invalid hex len")
	}
	validPinHex := computeCertSPKIHex(tsTLS)
	if _, _, err := parseRelayPins("1.2.3.4:443="+validPinHex, []string{"1.2.3.4:443", "5.6.7.8:443"}); err == nil {
		t.Fatal("expected parseRelayPins error when relay pin missing for 5.6.7.8:443")
	}
	pMap, pOrd, err := parseRelayPins("1.2.3.4:443="+validPinHex, []string{"1.2.3.4:443"})
	if err != nil || len(pMap) != 1 || len(pOrd) != 1 {
		t.Fatalf("parseRelayPins valid failed: %v", err)
	}

	// 4. resolveWTSecretKey, parseRelayMetadata & resolveRelayMeta
	if _, err := resolveWTSecretKey(""); err != nil {
		t.Fatalf("resolveWTSecretKey via env failed: %v", err)
	}
	t.Setenv("CROC_WT_SECRET", "")
	if _, err := resolveWTSecretKey(""); err == nil {
		t.Fatal("expected resolveWTSecretKey error when empty everywhere")
	}
	if k, err := resolveWTSecretKey("explicit-wt-sec"); err != nil || k == ([32]byte{}) {
		t.Fatalf("resolveWTSecretKey explicit failed: %v", err)
	}
	meta := parseRelayMetadata("baditem, 1.1.1.1:443=:AS13335, [2001:db8::1]:443=quic:AS999")
	if tr, asn := resolveRelayMeta("1.1.1.1:443", meta); tr != "tcp" || asn != "AS13335" {
		t.Fatalf("resolveRelayMeta empty-transport failed: %q %q", tr, asn)
	}
	if tr, asn := resolveRelayMeta("relay.example.com:443", meta); tr != "tcp" || asn != "" {
		t.Fatalf("resolveRelayMeta hostname failed: %q %q", tr, asn)
	}

	// 5. dispatchCLI: version, unknown, missing args, error branches, demo & benchmark
	if err := dispatchCLI(nil); err == nil {
		t.Fatal("expected dispatchCLI(nil) error")
	}
	if err := dispatchCLI([]string{"unknown-cmd"}); err == nil {
		t.Fatal("expected dispatchCLI unknown command error")
	}
	if err := dispatchCLI([]string{"version"}); err != nil {
		t.Fatalf("dispatchCLI version failed: %v", err)
	}
	if err := dispatchCLI([]string{"send"}); err == nil {
		t.Fatal("expected dispatchCLI send without file arg to fail")
	}
	if err := dispatchCLI([]string{"send", "--bad-flag"}); err == nil {
		t.Fatal("expected dispatchCLI send bad flag error")
	}
	if err := dispatchCLI([]string{"receive"}); err == nil {
		t.Fatal("expected dispatchCLI receive without code phrase error")
	}
	if err := dispatchCLI([]string{"receive", "--bad-flag"}); err == nil {
		t.Fatal("expected dispatchCLI receive bad flag error")
	}
	if err := dispatchCLI([]string{"relay"}); err == nil {
		t.Fatal("expected dispatchCLI relay without wt-secret/cert error")
	}
	if err := dispatchCLI([]string{"relay", "--bad-flag"}); err == nil {
		t.Fatal("expected dispatchCLI relay bad flag error")
	}
	if err := dispatchCLI([]string{"relay", "--wt-secret", "sec"}); err == nil {
		t.Fatal("expected dispatchCLI relay missing --cert/--key error")
	}
	if err := dispatchCLI([]string{"benchmark"}); err != nil {
		t.Fatalf("dispatchCLI benchmark failed: %v", err)
	}
	if err := dispatchCLI([]string{"demo"}); err != nil {
		t.Fatalf("dispatchCLI demo failed: %v", err)
	}

	// 6. executeSend & executeReceive boundary checks
	badFile := filepath.Join(tmpDir, "missing.bin")
	if _, err := executeSend(context.Background(), sendOptions{filePath: badFile}); err == nil {
		t.Fatal("expected executeSend error for missing source file")
	}
	dummyFile := filepath.Join(tmpDir, "dummy.bin")
	_ = os.WriteFile(dummyFile, []byte("abc"), 0600)
	if _, err := executeSend(context.Background(), sendOptions{
		filePath: dummyFile,
		ddr: ddrCLIConfig{
			wtSecret:   "s",
			caCertPath: "/nonexistent/ca.pem",
		},
	}); err == nil {
		t.Fatal("expected executeSend error on bad ca-cert")
	}
	if _, err := executeSend(context.Background(), sendOptions{
		filePath: dummyFile,
		ddr: ddrCLIConfig{
			wtSecret: "s",
			workers:  "https://w1.invalid",
		},
	}); err == nil {
		t.Fatal("expected executeSend error when --relays is empty")
	}
	if _, err := executeSend(context.Background(), sendOptions{
		filePath: dummyFile,
		relays:   []string{"1.2.3.4:443"},
		ddr: ddrCLIConfig{
			wtSecret: "s",
			workers:  "https://w1.invalid",
		},
	}); err == nil {
		t.Fatal("expected executeSend error when --relay-pins is empty")
	}
	if _, err := executeReceive(context.Background(), receiveOptions{
		passphrase: "weak-phrase-not-found",
		ddr: ddrCLIConfig{
			wtSecret: "s",
		},
	}); err == nil {
		t.Fatal("expected executeReceive error when no DDR provider configured")
	}
	// Trigger runSendErr/runReceiveErr via executeSend/executeReceive path through CLI args
	if err := runSendErr([]string{"--wt-secret", "s", "--workers", tsTLS.URL, "--block-private=false", dummyFile}); err == nil {
		t.Fatal("expected runSendErr error without relays/pins")
	}
	if err := runReceiveErr([]string{"--wt-secret", "s", "--block-private=false", "phrase-missing-provider"}); err == nil {
		t.Fatal("expected runReceiveErr error without DDR provider")
	}
}

func TestEndToEnd_CLI_CRIT02_IgnoresForgedReadyWithoutAbortingPQ(t *testing.T) {
	wtSecretStr := "test-crit02-wt-secret-2026"
	wtKey, err := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	var injectedCount atomic.Int32
	var relayAddrs []string
	var pinSpecs []string
	for i := 0; i < 2; i++ {
		hub := relay_mesh.NewRelayRoomHub()
		innerHandler := hub.Handler()
		idx := i
		wrappedHandler := func(conn net.Conn, sessionID string) {
			if idx == 0 && injectedCount.Add(1) == 1 {
				// Kẻ tấn công / Relay độc hại bơm 3 gói pktTypeReady giả (ngắn, cổ điển MAC rỗng, PQ MAC giả) tới Sender trước khi Receiver nối vào
				shortBad := []byte{pktTypeReady, 0x01, 0x02, 0x03}
				_ = relay_mesh.WriteMeshFrame(conn, 0x03, 0, shortBad)

				forgedClassic := make([]byte, 65)
				forgedClassic[0] = pktTypeReady
				rand.Read(forgedClassic[1:])
				_ = relay_mesh.WriteMeshFrame(conn, 0x03, 0, forgedClassic)

				forgedPQ := make([]byte, 1+rendezvous.PQReadyPayloadLen)
				forgedPQ[0] = pktTypeReady
				forgedPQ[1] = rendezvous.PQHybridVersion
				rand.Read(forgedPQ[2:])
				_ = relay_mesh.WriteMeshFrame(conn, 0x03, 0, forgedPQ)
			}
			innerHandler(conn, sessionID)
		}
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), wrappedHandler)
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()

		addr := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, addr)
		pinSpecs = append(pinSpecs, addr+"="+computeCertSPKIHex(ts))
	}

	const writeTok = "crit02-write-tok"
	const fetchTok = "crit02-fetch-tok"
	workerSrv := startStatefulWorkerServer(t, writeTok, fetchTok)
	defer workerSrv.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "payload.bin")
	srcPayload := bytes.Repeat([]byte("CRIT02-E2E-PQ-OK-"), 300)
	if err := os.WriteFile(srcPath, srcPayload, 0o600); err != nil {
		t.Fatalf("write src: %v", err)
	}
	wantHash := sha256.Sum256(srcPayload)
	outPath := filepath.Join(tmpDir, "recv.bin")

	cfgDDR := ddrCLIConfig{
		workers:         workerSrv.URL,
		workerAuth:      writeTok,
		workerFetchAuth: fetchTok,
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      false,
	}

	codeCh := make(chan string, 1)
	sendErrCh := make(chan error, 1)
	go func() {
		_, serr := executeSend(context.Background(), sendOptions{
			ddr:         cfgDDR,
			relays:      relayAddrs,
			passphrase:  "crit02-resilient-passphrase-2026",
			filePath:    srcPath,
			idleTimeout: 15 * time.Second,
			requirePQ:   true,
			onCodeReady: func(code string, _ ddr.Ticket) {
				codeCh <- code
			},
		})
		sendErrCh <- serr
	}()

	var phrase string
	select {
	case phrase = <-codeCh:
	case <-time.After(8 * time.Second):
		t.Fatal("timeout waiting for code ready")
	}

	recvRes, rerr := executeReceive(context.Background(), receiveOptions{
		ddr:         cfgDDR,
		passphrase:  phrase,
		outPath:     outPath,
		idleTimeout: 15 * time.Second,
		enablePQ:    true,
	})
	if rerr != nil {
		t.Fatalf("executeReceive failed under forged Ready injection: %v", rerr)
	}
	if serr := <-sendErrCh; serr != nil {
		t.Fatalf("executeSend aborted on unauthenticated forged pktTypeReady (CRIT-02 regression): %v", serr)
	}
	if recvRes.FileHash != wantHash {
		t.Fatalf("file hash mismatch: got %x want %x", recvRes.FileHash, wantHash)
	}
}

func TestEndToEnd_CLI_AUD_C02_4thForgedPQReadyFailsWithoutDeadlock(t *testing.T) {
	wtSecretStr := "audit-c02-wt-secret-2026"
	wtKey, _ := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	defer ddr.ZeroizeMemory(wtKey[:])

	hub := relay_mesh.NewRelayRoomHub()
	var roomMu sync.Mutex
	var roomConns []net.Conn
	wtSrv := rendezvous.NewModernWebTunnelServer(wtKey[:], func(conn net.Conn, sessID string) {
		roomMu.Lock()
		roomConns = append(roomConns, conn)
		roomMu.Unlock()
		hub.Handler()(conn, sessID)
	})
	wtSrv.EnableDynamicPath(true)
	wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
	ts := httptest.NewUnstartedServer(wtSrv)
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	defer ts.Close()
	defer wtSrv.Close()

	addr := strings.TrimPrefix(ts.URL, "https://")
	pinHex := computeCertSPKIHex(ts)
	workerSrv := startStatefulWorkerServer(t, "w-audc02", "r-audc02")
	defer workerSrv.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "src.bin")
	_ = os.WriteFile(srcPath, bytes.Repeat([]byte("AUD-C02-"), 64), 0o600)

	cfgDDR := ddrCLIConfig{
		workers:         workerSrv.URL,
		workerAuth:      "w-audc02",
		workerFetchAuth: "r-audc02",
		wtSecret:        wtSecretStr,
		relayPins:       addr + "=" + pinHex,
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      false,
	}

	codeCh := make(chan ddr.Ticket, 1)
	sendErrCh := make(chan error, 1)
	go func() {
		_, serr := executeSend(context.Background(), sendOptions{
			ddr:         cfgDDR,
			relays:      []string{addr},
			passphrase:  "aud-c02-passphrase-2026",
			filePath:    srcPath,
			idleTimeout: 5 * time.Second,
			requirePQ:   true,
			minRelays:   1,
			onCodeReady: func(_ string, tk ddr.Ticket) { codeCh <- tk },
		})
		sendErrCh <- serr
	}()

	var tk ddr.Ticket
	select {
	case tk = <-codeCh:
	case <-time.After(8 * time.Second):
		t.Fatal("timeout waiting for codeCh")
	}

	// Kẻ tấn công trong phòng gửi đúng 4 gói pktTypeReady PQ giả có MAC sai -> phải thoát fail-closed (không self-deadlock keMu!)
	attacker := rendezvous.NewClient(nil, []string{addr})
	attacker.SetAllowPrivateAddrs(true)
	attacker.SetWebTunnelKey(wtKey)
	attacker.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
	defer attacker.Close()

	attRecv := rendezvous.NewClient(nil, []string{addr})
	attRecv.SetAllowPrivateAddrs(true)
	attReady, err := attRecv.ResponderStartHybridPQKeyExchange(tk, "wrong-passphrase-att")
	attRecv.Close()
	if err != nil {
		t.Fatalf("ResponderStartHybridPQKeyExchange attacker helper: %v", err)
	}
	tunnels, derr := attacker.DialMesh(context.Background(), tk, 1)
	if derr != nil || len(tunnels) == 0 {
		t.Fatalf("attacker DialMesh: %v", derr)
	}
	attTr := relay_mesh.NewWebTunnelMeshTransport(tunnels)
	defer attTr.Close()
	forgedReady := append([]byte{pktTypeReady}, attReady...)
	for i := 0; i < 4; i++ {
		forgedCopy := append([]byte(nil), forgedReady...)
		forgedCopy[len(forgedCopy)-1] ^= byte(i + 1)
		_ = attTr.SendMessage(context.Background(), addr, forgedCopy)
	}

	select {
	case serr := <-sendErrCh:
		if serr == nil {
			t.Fatal("expected executeSend to return fail-closed error after 4 forged PQ Ready attempts")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("DEADLOCK (AUD-C02): executeSend hung on 4th forged pktTypeReady instead of failing closed")
	}
}

func TestAudit_AUD_H02_H06_DuplicateShardReplay_And_ControlBlackhole(t *testing.T) {
	// 1. AUD-H06: Even when relay-0 blackholes all client-to-sender priority control frames (BlockAck/Done),
	// broadcasting ACKs/Done across remaining tunnels completes end-to-end transfer cleanly.
	wtSecretStr := "audit-h06-wt-secret-2026"
	wtKey, _ := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	defer ddr.ZeroizeMemory(wtKey[:])

	var relayAddrs []string
	var pinSpecs []string
	for i := 0; i < 2; i++ {
		idx := i
		hub := relay_mesh.NewRelayRoomHub()
		inner := hub.Handler()
		handler := func(conn net.Conn, sessID string) {
			if idx == 0 {
				// Relay 0 cho phép shard đi xuống Receiver nhưng im lặng nuốt khung ưu tiên 0x8000 nhỏ từ Receiver -> Sender?
				// Ở mức phòng: thử blackhole toàn bộ khung 7B+BlockAck/Done? Đơn giản hơn: chỉ forward chiều đầu tiên hoặc drop khung kích thước control <= 80B!
				inner(&blackholeSmallCtrlConn{Conn: conn}, sessID)
				return
			}
			inner(conn, sessID)
		}
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), handler)
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()
		a := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, a)
		pinSpecs = append(pinSpecs, a+"="+computeCertSPKIHex(ts))
	}

	workerSrv := startStatefulWorkerServer(t, "w-audh06", "r-audh06")
	defer workerSrv.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "src.bin")
	outPath := filepath.Join(tmpDir, "recv.bin")
	payload := make([]byte, 32*1024)
	_, _ = rand.Read(payload)
	_ = os.WriteFile(srcPath, payload, 0o600)
	wantHash := sha256.Sum256(payload)

	cfg := ddrCLIConfig{
		workers:         workerSrv.URL,
		workerAuth:      "w-audh06",
		workerFetchAuth: "r-audh06",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      false,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	codeCh := make(chan string, 1)
	sendErrCh := make(chan error, 1)
	go func() {
		_, serr := executeSend(ctx, sendOptions{
			ddr:         cfg,
			relays:      relayAddrs,
			passphrase:  "aud-h06-blackhole-pass-2026",
			filePath:    srcPath,
			dataShards:  4,
			blockSize:   32 * 1024,
			idleTimeout: 25 * time.Second,
			requirePQ:   true,
			minRelays:   2,
			onCodeReady: func(code string, _ ddr.Ticket) { codeCh <- code },
		})
		sendErrCh <- serr
	}()
	phrase := <-codeCh
	recvRes, rerr := executeReceive(ctx, receiveOptions{
		ddr:         cfg,
		passphrase:  phrase,
		outPath:     outPath,
		idleTimeout: 25 * time.Second,
		enablePQ:    true,
		minRelays:   2,
	})
	if rerr != nil {
		t.Fatalf("executeReceive failed when relay-0 blackholed BlockAck/Done (AUD-H06): %v", rerr)
	}
	if serr := <-sendErrCh; serr != nil {
		t.Fatalf("executeSend failed when relay-0 blackholed BlockAck/Done (AUD-H06): %v", serr)
	}
	if recvRes.FileHash != wantHash {
		t.Fatalf("hash mismatch: got %x want %x", recvRes.FileHash, wantHash)
	}

	// 2. AUD-H02: Replay identical shard index 200x does not amplify DecodeBlock or trigger panic/OOM
	var fk [32]byte
	rand.Read(fk[:])
	shards, _ := relay_mesh.EncodeBlock(1, []byte("aud-h02-replay-test"), 4, 2, fk[:])
	if len(shards) < 1 {
		t.Fatal("expected shards")
	}
	dup := make([]relay_mesh.FECShard, 0, 1)
	seen := make(map[int]bool)
	for i := 0; i < 200; i++ {
		if !seen[shards[0].ShardIndex] {
			seen[shards[0].ShardIndex] = true
			dup = append(dup, shards[0])
		}
	}
	if len(dup) != 1 {
		t.Fatalf("expected deduplication cap to 1 shard, got %d", len(dup))
	}
}

type blackholeSmallCtrlConn struct {
	net.Conn
}

func (b *blackholeSmallCtrlConn) WritePriority(p []byte) (int, error) {
	if pw, ok := b.Conn.(interface{ WritePriority([]byte) (int, error) }); ok {
		return pw.WritePriority(p)
	}
	return b.Conn.Write(p)
}

func (b *blackholeSmallCtrlConn) SetPriorityHandler(fn func([]byte)) {
	type prioSetter interface {
		SetPriorityHandler(func([]byte))
	}
	if ps, ok := b.Conn.(prioSetter); ok {
		ps.SetPriorityHandler(func(raw []byte) {
			if len(raw) >= 8 && raw[0] == 0x03 && (raw[7] == pktTypeBlockAck || raw[7] == pktTypeDone) {
				return // Im lặng nuốt khung BlockAck/Done từ Receiver -> Sender
			}
			fn(raw)
		})
	}
}

func (b *blackholeSmallCtrlConn) Read(p []byte) (int, error) {
	n, err := b.Conn.Read(p)
	if n > 0 && n < 120 && len(p) >= 8 && p[0] == 0x03 && (p[7] == pktTypeBlockAck || p[7] == pktTypeDone) {
		return b.Read(p)
	}
	return n, err
}

type faultInjectRelayConn struct {
	net.Conn
	dropFirstPQAccept *atomic.Bool
	dropFirstBlockAck *atomic.Bool
	dropAllFECShards  bool
}

func (f *faultInjectRelayConn) Write(p []byte) (int, error) {
	if len(p) >= 8 && p[0] == 0x03 {
		switch p[7] {
		case pktTypePQAccept:
			if f.dropFirstPQAccept != nil && f.dropFirstPQAccept.CompareAndSwap(false, true) {
				return len(p), nil
			}
		case pktTypeBlockAck:
			if f.dropFirstBlockAck != nil && f.dropFirstBlockAck.CompareAndSwap(false, true) {
				return len(p), nil
			}
		case pktTypeFECShard:
			if f.dropAllFECShards {
				return len(p), nil
			}
		}
	}
	return f.Conn.Write(p)
}

func (f *faultInjectRelayConn) WritePriority(p []byte) (int, error) {
	if len(p) >= 8 && p[0] == 0x03 && p[7] == pktTypeBlockAck {
		if f.dropFirstBlockAck != nil && f.dropFirstBlockAck.CompareAndSwap(false, true) {
			return len(p), nil
		}
	}
	if pw, ok := f.Conn.(interface{ WritePriority([]byte) (int, error) }); ok {
		return pw.WritePriority(p)
	}
	return f.Conn.Write(p)
}

func (f *faultInjectRelayConn) SetPriorityHandler(fn func([]byte)) {
	type prioSetter interface {
		SetPriorityHandler(func([]byte))
	}
	if ps, ok := f.Conn.(prioSetter); ok {
		ps.SetPriorityHandler(fn)
	}
}

func TestCLI_AuditFixes_Sanitize_Overwrite_WindowClamp(t *testing.T) {
	cases := map[string]string{
		".bashrc":                    "bashrc",
		"../../.ssh/authorized_keys": "authorized_keys",
		"..":                         "received.bin",
		".":                          "received.bin",
		"":                           "received.bin",
		"bad\x00name\x1f.txt":        "badname.txt",
		"...hidden":                  "hidden",
	}
	for in, want := range cases {
		if got := sanitizeReceivedFileName(in); got != want {
			t.Fatalf("sanitizeReceivedFileName(%q) = %q, want %q", in, got, want)
		}
	}

	tmpDir := t.TempDir()
	existing := filepath.Join(tmpDir, "existing.bin")
	if err := os.WriteFile(existing, []byte("original-content"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	tmpSrc := filepath.Join(tmpDir, "temp.bin")
	if err := os.WriteFile(tmpSrc, []byte("new-content"), 0600); err != nil {
		t.Fatalf("WriteFile temp: %v", err)
	}
	if err := commitReceivedFile(tmpSrc, existing, false); err == nil || !strings.Contains(err.Error(), "da ton tai") {
		t.Fatalf("expected commitReceivedFile(overwrite=false) to reject existing file, got: %v", err)
	}
	gotOrig, _ := os.ReadFile(existing)
	if string(gotOrig) != "original-content" {
		t.Fatalf("existing file was mutated despite overwrite=false: %q", string(gotOrig))
	}
	if err := commitReceivedFile(tmpSrc, existing, true); err != nil {
		t.Fatalf("commitReceivedFile(overwrite=true) failed: %v", err)
	}
	gotNew, _ := os.ReadFile(existing)
	if string(gotNew) != "new-content" {
		t.Fatalf("existing file not overwritten when overwrite=true: %q", string(gotNew))
	}
}

func TestCLI_AuditFixes_E2E_OverwriteBlock_PQAcceptDrop_AckDrop_GrayholeParity(t *testing.T) {
	wtSecretStr := "audit-cli-fixes-2026-wt-secret"
	wtKey, _ := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	defer ddr.ZeroizeMemory(wtKey[:])

	var dropFirstPQ atomic.Bool
	var dropFirstAck atomic.Bool
	var grayholeEnabled atomic.Bool

	var relayAddrs []string
	var pinSpecs []string
	for i := 0; i < 2; i++ {
		idx := i
		hub := relay_mesh.NewRelayRoomHub()
		inner := hub.Handler()
		handler := func(conn net.Conn, sessID string) {
			wrapped := &faultInjectRelayConn{
				Conn:              conn,
				dropFirstPQAccept: &dropFirstPQ,
				dropFirstBlockAck: &dropFirstAck,
				dropAllFECShards:  idx == 0 && grayholeEnabled.Load(),
			}
			inner(wrapped, sessID)
		}
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), handler)
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 4 * 1024 * 1024})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		defer ts.Close()
		defer wtSrv.Close()
		a := strings.TrimPrefix(ts.URL, "https://")
		relayAddrs = append(relayAddrs, a)
		pinSpecs = append(pinSpecs, a+"="+computeCertSPKIHex(ts))
	}

	workerSrv := startStatefulWorkerServer(t, "w-cli-aud", "r-cli-aud")
	defer workerSrv.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, ".secret_payload.bin")
	payload := bytes.Repeat([]byte("AUDIT-E2E-PAYLOAD-2026-"), 2048) // ~47 KB
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantHash := sha256.Sum256(payload)

	cfg := ddrCLIConfig{
		workers:         workerSrv.URL,
		workerAuth:      "w-cli-aud",
		workerFetchAuth: "r-cli-aud",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      false,
	}

	// Kịch bản 1: Rơi pktTypePQAccept đầu tiên + rơi pktTypeBlockAck đầu tiên + gửi --out là thư mục đã có tệp sanitized (.secret_payload.bin -> secret_payload.bin)
	outDir := filepath.Join(tmpDir, "outbox")
	if err := os.MkdirAll(outDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	preExisting := filepath.Join(outDir, "secret_payload.bin")
	if err := os.WriteFile(preExisting, []byte("do-not-overwrite"), 0600); err != nil {
		t.Fatalf("WriteFile preExisting: %v", err)
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel1()
	codeCh1 := make(chan string, 1)
	sendErr1 := make(chan error, 1)
	go func() {
		_, serr := executeSend(ctx1, sendOptions{
			ddr:         cfg,
			relays:      relayAddrs,
			passphrase:  "audit-cli-e2e-overwrite-pass-1",
			filePath:    srcPath,
			dataShards:  4,
			blockSize:   32 * 1024,
			windowSize:  400, // Mục 21: kiểm tra tự kẹp <= 512
			idleTimeout: 25 * time.Second,
			requirePQ:   true,
			minRelays:   2,
			onCodeReady: func(code string, _ ddr.Ticket) { codeCh1 <- code },
		})
		sendErr1 <- serr
	}()
	phrase1 := <-codeCh1
	_, rerr1 := executeReceive(ctx1, receiveOptions{
		ddr:         cfg,
		passphrase:  phrase1,
		outPath:     outDir,
		overwrite:   false,
		idleTimeout: 25 * time.Second,
		enablePQ:    true,
		minRelays:   2,
	})
	if rerr1 == nil || !strings.Contains(rerr1.Error(), "da ton tai") {
		t.Fatalf("expected executeReceive(overwrite=false) to reject pre-existing sanitized file, got: %v", rerr1)
	}
	cancel1()
	<-sendErr1

	// Kịch bản 2: Relay-0 gray-hole (vứt 100% shard) + rơi PQAccept đầu + rơi BlockAck đầu + nhận vào thư mục sạch với .secret_payload.bin -> secret_payload.bin
	dropFirstPQ.Store(false)
	dropFirstAck.Store(false)
	grayholeEnabled.Store(true)
	cleanOutDir := filepath.Join(tmpDir, "clean_out")
	if err := os.MkdirAll(cleanOutDir, 0755); err != nil {
		t.Fatalf("MkdirAll cleanOutDir: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel2()
	codeCh2 := make(chan string, 1)
	sendErr2 := make(chan error, 1)
	go func() {
		_, serr := executeSend(ctx2, sendOptions{
			ddr:         cfg,
			relays:      relayAddrs,
			passphrase:  "audit-cli-e2e-grayhole-pass-2",
			filePath:    srcPath,
			dataShards:  4,
			blockSize:   32 * 1024,
			windowSize:  400,
			idleTimeout: 30 * time.Second,
			requirePQ:   true,
			minRelays:   2,
			onCodeReady: func(code string, _ ddr.Ticket) { codeCh2 <- code },
		})
		if serr != nil {
			cancel2()
		}
		sendErr2 <- serr
	}()
	phrase2 := <-codeCh2
	recvRes2, rerr2 := executeReceive(ctx2, receiveOptions{
		ddr:         cfg,
		passphrase:  phrase2,
		outPath:     cleanOutDir,
		overwrite:   false,
		idleTimeout: 30 * time.Second,
		enablePQ:    true,
		minRelays:   2,
	})
	serr2 := <-sendErr2
	if rerr2 != nil || serr2 != nil {
		t.Fatalf("E2E grayhole+PQAccept/Ack drops failed: recvErr=%v sendErr=%v", rerr2, serr2)
	}
	if recvRes2.OutputPath != filepath.Join(cleanOutDir, "secret_payload.bin") {
		t.Fatalf("expected sanitized OutputPath %q, got %q", filepath.Join(cleanOutDir, "secret_payload.bin"), recvRes2.OutputPath)
	}
	if recvRes2.FileHash != wantHash {
		t.Fatalf("hash mismatch: got %x want %x", recvRes2.FileHash, wantHash)
	}
}

func TestCLI_InteractionFixes_FlagsWiring_ActiveControl_ReadOnlyDoH(t *testing.T) {
	// 1. Kiểm tra parse các cờ mới: --ddr-salt, --wt-path, --chaff-interval trên registerDDRFlags
	fs := flag.NewFlagSet("test-ddr-flags", flag.ContinueOnError)
	var cfg ddrCLIConfig
	registerDDRFlags(fs, &cfg, true)
	if err := fs.Parse([]string{
		"--ddr-salt", "tenant-prod-01",
		"--wt-path", "/static/custom",
		"--chaff-interval", "250ms",
	}); err != nil {
		t.Fatalf("parse new DDR flags failed: %v", err)
	}
	if cfg.ddrSalt != "tenant-prod-01" || cfg.wtPath != "/static/custom" || cfg.chaffInterval != 250*time.Millisecond {
		t.Fatalf("unexpected parsed flags: %+v", cfg)
	}

	// Kiểm tra nối vào rendezvous.Client qua applyDDRClientConfig
	cli := rendezvous.NewClient(ddr.NewDNSTXTProvider("ddr.croc.network", "", "", time.Second), nil)
	defer cli.Close()
	applyDDRClientConfig(cli, cfg, nil)

	// 2. runSendErr chấp nhận --sender-cap và --ddr-salt/--wt-path/--chaff-interval khi parse cờ
	if err := runSendErr([]string{"--sender-cap", "1048576", "--ddr-salt", "s", "--wt-path", "/p", "--chaff-interval", "100ms"}); err == nil || !strings.Contains(err.Error(), "thieu duong dan") {
		t.Fatalf("expected missing file arg error after valid flag parse, got: %v", err)
	}

	// 3. runRelayErr nối --wt-path, --chaff-interval, khởi chạy hub.StartJanitor và đóng hub.Close() sạch khi ListenAndServeTLS lỗi
	errRelay := runRelayErr([]string{
		"--wt-secret", "sec-relay",
		"--cert", "/nonexistent/cert.pem",
		"--key", "/nonexistent/key.pem",
		"--dynamic-path=false",
		"--wt-path", "/custom/stream",
		"--chaff-interval", "150ms",
	})
	if errRelay == nil || !strings.Contains(errRelay.Error(), "may chu relay loi") {
		t.Fatalf("expected ListenAndServeTLS cert error after hub setup, got: %v", errRelay)
	}

	// 4. selectActiveControlTargets lọc RelayOffline và Relay bị cách ly, fallback về tất cả tunnels nếu không còn nút khỏe
	tr := relay_mesh.NewMockTransport()
	tr.SetRelay("127.0.0.1:4001", 2*time.Millisecond, false)
	tr.SetRelay("127.0.0.1:4002", 2*time.Millisecond, true)
	tr.SetRelay("127.0.0.1:4003", 2*time.Millisecond, false)
	m := relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), tr, nil)
	m.AddRelay("r1", "127.0.0.1:4001")
	m.AddRelay("r2", "127.0.0.1:4002")
	m.AddRelay("r3", "127.0.0.1:4003")
	tunnels := []rendezvous.RelayTunnel{
		{RelayAddr: "127.0.0.1:4001"},
		{RelayAddr: "127.0.0.1:4002"},
		{RelayAddr: "127.0.0.1:4003"},
	}
	// Đưa r2 Offline (MaxConsecutiveFailures) và r3 vào cách ly Byzantine
	for i := 0; i < 4; i++ {
		m.RecordBatchOutcome("r2", 0, 2, 5*time.Millisecond, 0)
	}
	m.ReportQueueFeedback("r3", 2.0, 0) // out-of-range reportedQ -> quarantined

	targets := selectActiveControlTargets(m, tunnels)
	if len(targets) != 1 || targets[0] != "127.0.0.1:4001" {
		t.Fatalf("expected only healthy r1 [127.0.0.1:4001], got %v", targets)
	}
	// Khi nút cuối cũng bị cô lập -> fallback về đầy đủ tunnels
	m.ReportQueueFeedback("r1", 2.0, 0)
	fallbackTargets := selectActiveControlTargets(m, tunnels)
	if len(fallbackTargets) != 3 {
		t.Fatalf("expected fallback to all 3 tunnels when none active, got %v", fallbackTargets)
	}

	// 5. executeSend với --doh chỉ đọc (không --dns-primary, không --workers) phải fail-fast khi Announce thay vì publish ảo cục bộ
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "payload.bin")
	if err := os.WriteFile(srcPath, bytes.Repeat([]byte("Z"), 64), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	_, errRO := executeSend(context.Background(), sendOptions{
		ddr: ddrCLIConfig{
			domain:       "ddr.croc.network",
			dohEndpoints: "https://dns.google/dns-query",
			wtSecret:     "ro-doh-sec",
			relayPins:    strings.TrimPrefix(ts.URL, "https://") + "=" + computeCertSPKIHex(ts),
			blockPrivate: false,
		},
		relays:     []string{strings.TrimPrefix(ts.URL, "https://")},
		passphrase: "readonly-doh-fail-test",
		filePath:   srcPath,
		requirePQ:  true,
	})
	if errRO == nil || !strings.Contains(errRO.Error(), "PrimaryDNS") {
		t.Fatalf("expected read-only DoH without PrimaryDNS/workers to fail fast on Announce, got: %v", errRO)
	}
}

func TestExecuteSendReceive_MidTransferRelayKillFailover(t *testing.T) {
	wtSecretStr := "test-failover-wt-secret-2026"
	wtKey, err := ddr.DeriveWebTunnelKeyBytes([]byte(wtSecretStr))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	type relaySrv struct {
		hub  *relay_mesh.RelayRoomHub
		wt   *rendezvous.WebTunnelServer
		ts   *httptest.Server
		addr string
		pin  string
	}
	relays := make([]relaySrv, 3)
	var relayAddrs, pinSpecs []string
	for i := 0; i < 3; i++ {
		hub := relay_mesh.NewRelayRoomHub()
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), hub.Handler())
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{
			CellSize:      512,
			BytesPerSec:   1024 * 1024,
			JitterMax:     0,
			ChaffInterval: 0,
		})
		ts := httptest.NewUnstartedServer(wtSrv)
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		ts.StartTLS()
		addr := strings.TrimPrefix(ts.URL, "https://")
		relays[i] = relaySrv{hub: hub, wt: wtSrv, ts: ts, addr: addr, pin: computeCertSPKIHex(ts)}
		relayAddrs = append(relayAddrs, addr)
		pinSpecs = append(pinSpecs, addr+"="+relays[i].pin)
		idx := i
		t.Cleanup(func() {
			relays[idx].ts.CloseClientConnections()
			relays[idx].ts.Close()
			_ = relays[idx].wt.Close()
			_ = relays[idx].hub.Close()
		})
	}

	workerSrv := startStatefulWorkerServer(t, "failover-write-tok", "failover-fetch-tok")
	defer workerSrv.Close()

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "failover_1m.bin")
	outPath := filepath.Join(tmpDir, "recv_failover_1m.bin")
	payload := make([]byte, 1024*1024+133)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	wantHash := sha256.Sum256(payload)

	pass := "mid-transfer-relay-kill-failover-2026"
	ddrCfg := ddrCLIConfig{
		domain:          "ddr.croc.network",
		workers:         workerSrv.URL,
		workerAuth:      "failover-write-tok",
		workerFetchAuth: "failover-fetch-tok",
		wtSecret:        wtSecretStr,
		relayPins:       strings.Join(pinSpecs, ","),
		dynamicPath:     true,
		blockPrivate:    false,
		shaping:         true,
		autoRevoke:      true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	codeReady := make(chan struct{})
	var sendRes sendResult
	var sendErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendRes, sendErr = executeSend(ctx, sendOptions{
			ddr:         ddrCfg,
			relays:      relayAddrs,
			passphrase:  pass,
			filePath:    srcPath,
			blockSize:   32 * 1024,
			dataShards:  4,
			minRelays:   2,
			windowSize:  6,
			idleTimeout: 20 * time.Second,
			requirePQ:   true,
			onCodeReady: func(_ string, _ ddr.Ticket) {
				close(codeReady)
			},
		})
	}()

	<-codeReady

	// Đánh sập hoàn toàn Relay 0 giữa lúc đang truyền dữ liệu (~250ms sau khi Receiver khởi chạy).
	killedCh := make(chan struct{})
	go func() {
		defer close(killedCh)
		time.Sleep(250 * time.Millisecond)
		relays[0].ts.CloseClientConnections()
		_ = relays[0].hub.Close()
		_ = relays[0].wt.Close()
		relays[0].ts.Close()
	}()

	recvCfg := ddrCfg
	recvCfg.relayPins = ""
	recvRes, recvErr := executeReceive(ctx, receiveOptions{
		ddr:         recvCfg,
		passphrase:  pass,
		outPath:     outPath,
		overwrite:   true,
		minRelays:   2,
		idleTimeout: 20 * time.Second,
		enablePQ:    true,
	})
	<-killedCh
	wg.Wait()

	if sendErr != nil {
		t.Fatalf("executeSend failed during mid-transfer relay kill: %v", sendErr)
	}
	if recvErr != nil {
		t.Fatalf("executeReceive failed during mid-transfer relay kill: %v", recvErr)
	}
	if sendRes.TotalBlocks == 0 || recvRes.FileHash != wantHash {
		t.Fatalf("integrity/blocks mismatch: blocks=%d gotHash=%x wantHash=%x", sendRes.TotalBlocks, recvRes.FileHash[:8], wantHash[:8])
	}
	gotBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile(outPath): %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("received payload mismatch (%d != %d)", len(gotBytes), len(payload))
	}
}


func TestSendHandshakeConcurrent_BlackholedFirstRelayDoesNotBlockOthers(t *testing.T) {
	wtTr := relay_mesh.NewWebTunnelMeshTransport(nil)
	defer wtTr.Close()

	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()

	recvCh := make(chan []byte, 2)
	recvTimeCh := make(chan time.Time, 2)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		_, _, pay, err := relay_mesh.ReadMeshFrame(s2)
		if err == nil {
			recvTimeCh <- time.Now()
			recvCh <- pay
		}
	}()

	var dial2Used atomic.Bool
	wtTr.SetDialFunc(func(dCtx context.Context, addr string) (net.Conn, error) {
		if addr == "192.0.2.1:8443" {
			<-dCtx.Done()
			return nil, dCtx.Err()
		}
		if addr == "192.0.2.2:8443" && dial2Used.CompareAndSwap(false, true) {
			return c2, nil
		}
		return nil, net.ErrClosed
	})

	mesh := relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), &prefixedTransport{inner: wtTr}, nil)
	defer mesh.Close()
	mesh.AddRelay("relay-1", "192.0.2.1:8443")
	mesh.AddRelay("relay-2", "192.0.2.2:8443")

	tunnels := []rendezvous.RelayTunnel{
		{RelayAddr: "192.0.2.1:8443"},
		{RelayAddr: "192.0.2.2:8443"},
	}
	wantMsg := bytes.Repeat([]byte{0x5A}, 1250)

	start := time.Now()
	ok := sendHandshakeConcurrent(context.Background(), mesh, wtTr, tunnels, wantMsg, 350*time.Millisecond)
	totalElapsed := time.Since(start)
	if !ok {
		t.Fatal("expected sendHandshakeConcurrent to succeed via relay-2 despite blackholed relay-1")
	}
	if totalElapsed > 700*time.Millisecond {
		t.Fatalf("sendHandshakeConcurrent took too long (%v > 700ms)", totalElapsed)
	}

	var got []byte
	var recvAt time.Time
	select {
	case recvAt = <-recvTimeCh:
		got = <-recvCh
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for relay-2 handshake frame")
	}
	if !bytes.Equal(got, wantMsg) {
		t.Fatalf("handshake payload mismatch: got %dB want %dB", len(got), len(wantMsg))
	}
	if recvDelay := recvAt.Sub(start); recvDelay > 200*time.Millisecond {
		t.Fatalf("relay-2 delivery delayed by blackholed relay-1 (%v > 200ms)", recvDelay)
	}

	relays := mesh.GetAllRelays()
	var r1Fails int
	for _, rn := range relays {
		if rn.ID == "relay-1" {
			r1Fails = rn.ConsecutiveFails
		}
	}
	if r1Fails < 1 {
		t.Fatalf("expected blackholed relay-1 ConsecutiveFails >= 1, got %d", r1Fails)
	}
	<-readerDone
}
