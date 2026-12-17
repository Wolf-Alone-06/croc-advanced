package ddr

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPBKDF2_RFC6070Vector_And_EpochIsolation(t *testing.T) {
	// RFC 6070 / NIST vector cho PBKDF2-HMAC-SHA256:
	// P = "password", S = "salt", c = 1, dkLen = 32
	// Expected: 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
	dk1 := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	expected1 := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if got := hex.EncodeToString(dk1); got != expected1 {
		t.Fatalf("RFC PBKDF2 iter=1 mismatch: got %s, want %s", got, expected1)
	}

	// P = "password", S = "salt", c = 2, dkLen = 32
	// Expected: ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43
	dk2 := pbkdf2SHA256([]byte("password"), []byte("salt"), 2, 32)
	expected2 := "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
	if got := hex.EncodeToString(dk2); got != expected2 {
		t.Fatalf("RFC PBKDF2 iter=2 mismatch: got %s, want %s", got, expected2)
	}

	if pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 0) != nil {
		t.Fatal("keyLen=0 must return nil")
	}

	// Kiểm tra cô lập khóa theo Epoch
	pass := "secret-croc-passphrase"
	e1, a1, s1, sub1, err := DeriveDDRKeys(pass, 100)
	if err != nil {
		t.Fatalf("DeriveDDRKeys epoch 100 failed: %v", err)
	}
	e2, a2, s2, sub2, err := DeriveDDRKeys(pass, 101)
	if err != nil {
		t.Fatalf("DeriveDDRKeys epoch 101 failed: %v", err)
	}
	if bytes.Equal(e1, e2) {
		t.Fatal("encKey must differ across epochs")
	}
	if bytes.Equal(a1, a2) {
		t.Fatal("authKey must differ across epochs")
	}
	if !bytes.Equal(s1, s2) {
		t.Fatal("subKey should remain stable across epochs while subdomain rotates")
	}
	if sub1 == sub2 {
		t.Fatal("subdomain must rotate across epochs")
	}
}

func TestEncryptTicket_FixedBucketPadding_And_Failures(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	sub := "0123456789abcdef0123"

	var ctLens []int
	for relayCount := 1; relayCount <= 4; relayCount++ {
		tk := sampleTicket()
		tk.RelayAddrs = make([]string, relayCount)
		for i := 0; i < relayCount; i++ {
			tk.RelayAddrs[i] = "relay1.croc.network:443"
		}
		enc, err := EncryptTicket(tk, encKey, authKey, sub)
		if err != nil {
			t.Fatalf("EncryptTicket(%d relays) failed: %v", relayCount, err)
		}
		ctLens = append(ctLens, len(enc.Ciphertext))

		dec, err := DecryptTicket(enc, encKey, authKey, sub)
		if err != nil {
			t.Fatalf("DecryptTicket(%d relays) failed: %v", relayCount, err)
		}
		if len(dec.RelayAddrs) != relayCount {
			t.Fatalf("relay count mismatch: got %d, want %d", len(dec.RelayAddrs), relayCount)
		}
	}

	// Cả 4 vé với 1..4 relay phải có kích thước ciphertext đồng nhất trong cụm 512B -> 512 + 16 = 528 bytes
	for i, l := range ctLens {
		if l != 528 {
			t.Fatalf("relayCount=%d: expected uniform ciphertext length 528, got %d", i+1, l)
		}
	}

	// Test vé lớn rơi vào cụm 512 bytes (512 + 16 = 528 bytes)
	bigTk := sampleTicket()
	bigTk.RelayAddrs = []string{
		strings.Repeat("a", 120) + ".croc.network:443",
		strings.Repeat("b", 120) + ".croc.network:443",
	}
	encBig, err := EncryptTicket(bigTk, encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket big ticket failed: %v", err)
	}
	if len(encBig.Ciphertext) != 528 {
		t.Fatalf("expected 528B ciphertext for 512B bucket, got %d", len(encBig.Ciphertext))
	}
	if _, err := DecryptTicket(encBig, encKey, authKey, sub); err != nil {
		t.Fatalf("DecryptTicket big ticket failed: %v", err)
	}

	// Test vé vượt ngưỡng cụm 1024B nhưng <= 1384B (MaxPlaintextSize) -> 1384 + 16 = 1400 bytes
	maxTk := sampleTicket()
	maxTk.RelayAddrs = []string{
		strings.Repeat("a", 240) + ":443",
		strings.Repeat("b", 240) + ":443",
		strings.Repeat("c", 240) + ":443",
		strings.Repeat("d", 240) + ":443",
	}
	encMax, err := EncryptTicket(maxTk, encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket near-max ticket failed: %v", err)
	}
	if len(encMax.Ciphertext) != 1400 {
		t.Fatalf("expected 1400B ciphertext for MaxPlaintextSize bucket, got %d", len(encMax.Ciphertext))
	}
	if _, err := DecryptTicket(encMax, encKey, authKey, sub); err != nil {
		t.Fatalf("DecryptTicket near-max failed: %v", err)
	}

	// Kiểm tra từ chối khóa sai độ dài hoặc version lạ
	if _, err := EncryptTicket(bigTk, []byte("short"), authKey, sub); err == nil {
		t.Fatal("EncryptTicket must fail on invalid key length")
	}
	badVer := encBig
	badVer.Version = 0x02
	if _, err := DecryptTicket(badVer, encKey, authKey, sub); err == nil {
		t.Fatal("DecryptTicket must reject unknown version")
	}
	if _, err := DecryptTicket(encBig, []byte("short"), authKey, sub); err == nil {
		t.Fatal("DecryptTicket must reject short key")
	}
}

func TestTicket_ValidationAndSSRF(t *testing.T) {
	// Quá TTL tối đa (> 10 phút)
	tk := sampleTicket()
	tk.ExpiresAt = time.Now().Add(20 * time.Minute).Unix()
	if err := tk.VerifyIntegrity(time.Now()); err == nil {
		t.Fatal("VerifyIntegrity must reject TTL exceeding MaxTicketTTL")
	}

	// Các địa chỉ SSRF khi blockPrivate=true
	blockedAddrs := []string{
		"127.0.0.1:443",
		"[::1]:443",
		"10.0.0.5:443",
		"172.16.10.2:443",
		"192.168.1.100:443",
		"169.254.169.254:80",
		"100.64.0.1:443",
		"[224.0.0.1]:443",
		"[::]:443",
		"localhost:443",
		"service.local:443",
		"meta.internal:443",
		":443",
		"relay.example.com:0",
		"relay.example.com:70000",
		"no-port",
	}
	for _, addr := range blockedAddrs {
		if err := ValidateRelayAddr(addr, true); err == nil {
			t.Fatalf("ValidateRelayAddr(%q, true) should reject SSRF/invalid address", addr)
		}
	}

	// Địa chỉ công cộng hợp lệ
	if err := ValidateRelayAddr("relay1.croc.network:443", true); err != nil {
		t.Fatalf("valid public relay rejected: %v", err)
	}
	if err := ValidateRelayAddr("1.1.1.1:443", true); err != nil {
		t.Fatalf("valid public IPv4 rejected: %v", err)
	}
}

func TestSessionReplayCache(t *testing.T) {
	cache := NewSessionReplayCache(2*time.Minute, 4)
	var id1, id2 [16]byte
	rand.Read(id1[:])
	rand.Read(id2[:])

	now := time.Now()
	if !cache.CheckAndRecord(id1, now) {
		t.Fatal("first seen SessionID must succeed")
	}
	if cache.CheckAndRecord(id1, now.Add(10*time.Second)) {
		t.Fatal("replayed SessionID within TTL must fail")
	}
	// Quá TTL -> được phép lại
	if !cache.CheckAndRecord(id1, now.Add(3*time.Minute)) {
		t.Fatal("SessionID after TTL expiration should be purged and accepted")
	}

	// Bơm vượt maxEntries=4 -> bounded eviction
	for i := 0; i < 6; i++ {
		var tmp [16]byte
		binary.BigEndian.PutUint64(tmp[:], uint64(i+100))
		if !cache.CheckAndRecord(tmp, now) {
			t.Fatalf("fresh SessionID %d should succeed", i)
		}
	}
	_ = id2
}

func TestDNSTXTProvider_RRsetShadowing_And_CacheExpiry(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)

	sub := "shadowsub001"
	tk := sampleTicket()
	// Tạo vé lớn vừa đủ để tách >= 3 mảnh TXT
	tk.RelayAddrs = []string{
		strings.Repeat("r", 100) + ".croc.network:443",
		strings.Repeat("s", 100) + ".croc.network:443",
	}
	realET, err := EncryptTicket(tk, encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket failed: %v", err)
	}

	prov := NewDNSTXTProvider("ddr.croc.network", "", "127.0.0.1:53", time.Second)
	defer prov.Close()

	ctx := context.Background()
	if _, err := prov.PublishTicket(ctx, sub, realET); err != nil {
		t.Fatalf("PublishTicket failed: %v", err)
	}

	// Lấy các mảnh thật ra khỏi cache rồi trộn với 1 mảnh giả mạo tot=1 hợp chuẩn Wire
	val, _ := prov.localCache.Load(sub + ".ddr.croc.network")
	entry := val.(ttlCacheEntry)
	if len(entry.chunks) < 2 {
		t.Fatalf("expected >=2 chunks for shadowing test, got %d", len(entry.chunks))
	}

	var fakeSess [16]byte
	var fakeNonce [12]byte
	var fakeHMAC [32]byte
	rand.Read(fakeSess[:])
	rand.Read(fakeNonce[:])
	rand.Read(fakeHMAC[:])
	fakeET := EncryptedTicket{
		Version:    0x01,
		SessionID:  fakeSess,
		Nonce:      fakeNonce,
		Ciphertext: []byte("forged-wire-payload-to-shadow-tot1"),
		HMAC:       fakeHMAC,
	}
	fakeWire, _ := fakeET.MarshalWire()
	fakeHdr := byte((0 << 4) | 0) // idx=0, tot=1
	fakeChunk := base64.RawURLEncoding.EncodeToString(append([]byte{fakeHdr}, fakeWire...))

	// Đặt mảnh giả lên ĐẦU slice records (gây RRset Shadowing với tot=1!)
	poisoned := append([]string{fakeChunk}, entry.chunks...)
	prov.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{
		chunks:    poisoned,
		expiresAt: time.Now().Add(time.Minute),
	})

	// FetchVerifiedTicket phải lọc được mảnh giả và khôi phục vé thật!
	verified, err := prov.FetchVerifiedTicket(ctx, sub, authKey)
	if err != nil {
		t.Fatalf("FetchVerifiedTicket failed to survive RRset shadowing: %v", err)
	}
	if verified.SessionID != realET.SessionID || !bytes.Equal(verified.Ciphertext, realET.Ciphertext) {
		t.Fatal("FetchVerifiedTicket returned wrong ticket")
	}

	dec, err := DecryptTicket(verified, encKey, authKey, sub)
	if err != nil {
		t.Fatalf("DecryptTicket on recovered ticket failed: %v", err)
	}
	if dec.SessionID != tk.SessionID {
		t.Fatal("decrypted session mismatch")
	}

	// Kiểm tra lỗi nếu tất cả ứng viên sai HMAC
	wrongAuth := make([]byte, 32)
	if _, err := prov.FetchVerifiedTicket(ctx, sub, wrongAuth); err == nil {
		t.Fatal("FetchVerifiedTicket must fail when no candidate matches HMAC")
	}

	// Kiểm tra TTL expiry trong localCache: đặt expiresAt về quá khứ
	prov.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{
		chunks:    entry.chunks,
		expiresAt: time.Now().Add(-10 * time.Second),
	})
	prov.ResolverIP = "127.0.0.1:1" // Ép UDP lookup fail ngay nếu localCache đã bị xóa
	if _, err := prov.FetchTicket(ctx, sub); err == nil {
		t.Fatal("expired localCache entry must be evicted")
	}
}

func TestDNSTXTProvider_RFC2136_TSIG_PublishAndDelete(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp failed: %v", err)
	}
	defer pc.Close()

	tsigSecret := []byte("super-secret-tsig-hmac-sha256-key")
	tsigKeyName := "croc-update."

	var mu sync.Mutex
	var sawPublish, sawDelete bool

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for i := 0; i < 2; i++ {
			pc.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])

			if n < 12 {
				continue
			}
			// Kiểm tra OpCode = 5 (Update)
			opcode := (pkt[2] >> 3) & 0x0f
			arCount := binary.BigEndian.Uint16(pkt[10:12])
			if opcode != 5 || arCount < 2 {
				t.Errorf("unexpected DNS update packet: opcode=%d arCount=%d", opcode, arCount)
			}

			// Verify TSIG cuối gói (tìm TYPE=250 0x00FA, CLASS=ANY 0x00FF)
			// Tìm RR TSIG từ nhãn keyName đã ghi
			keyWire := new(bytes.Buffer)
			writeDNSName(keyWire, strings.ToLower(tsigKeyName))
			keyWire.Write([]byte{0x00, 0xFA, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00})
			tsigIdx := bytes.LastIndex(pkt, keyWire.Bytes())
			if tsigIdx <= 12 {
				t.Errorf("TSIG RR not found in packet")
			}

			// Phân biệt Delete RRset (CLASS=ANY 0x00FF, TYPE=TXT 0x0010, RDLEN=0) vs Publish
			deleteMarker := []byte{0x00, 0x10, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
			mu.Lock()
			if bytes.Contains(pkt[12:tsigIdx], deleteMarker) {
				sawDelete = true
			} else {
				sawPublish = true
			}
			mu.Unlock()

			// Trả DNS Update Response: echo TxID, QR=1, OpCode=5, RCODE=0, ký TSIG phản hồi RFC 8945
			resp := make([]byte, 12)
			copy(resp[0:2], pkt[0:2])
			resp[2] = 0xA8 // QR=1, OpCode=5
			resp[3] = 0x00 // RCODE=0
			signedResp, serr := appendResponseTSIG(resp, pkt, tsigKeyName, tsigSecret, time.Now())
			if serr != nil {
				t.Errorf("appendResponseTSIG failed: %v", serr)
				return
			}
			pc.WriteTo(signedResp, addr)
		}
	}()

	prov := NewDNSTXTProvider("ddr.croc.network", pc.LocalAddr().String(), "127.0.0.1:53", 2*time.Second)
	prov.BlockPrivateIPs = false
	prov.TSIGKeyName = tsigKeyName
	prov.TSIGSecret = append([]byte(nil), tsigSecret...)

	var sess [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sess[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])
	et := EncryptedTicket{
		Version:    0x01,
		SessionID:  sess,
		Nonce:      nonce,
		Ciphertext: bytes.Repeat([]byte{0x55}, 120),
		HMAC:       hmacTag,
	}

	ctx := context.Background()
	if _, err := prov.PublishTicket(ctx, "tsigsub01", et); err != nil {
		t.Fatalf("PublishTicket with TSIG failed: %v", err)
	}
	if err := prov.RevokeTicket(ctx, "tsigsub01"); err != nil {
		t.Fatalf("RevokeTicket RFC 2136 Delete failed: %v", err)
	}

	<-done
	mu.Lock()
	if !sawPublish || !sawDelete {
		t.Fatalf("expected both publish and delete RFC 2136 packets: publish=%v delete=%v", sawPublish, sawDelete)
	}
	mu.Unlock()

	if err := prov.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	for _, b := range prov.TSIGSecret {
		if b != 0 {
			t.Fatal("TSIGSecret was not zeroized on Close")
		}
	}
}

// buildDNSResponseForTest dựng gói DNS Response chứa các bản ghi TXT sử dụng con trỏ nén 0xC00C.
func buildDNSResponseForTest(txID [2]byte, qnameWire []byte, txtValues []string) []byte {
	var resp bytes.Buffer
	resp.Write(txID[:])
	resp.Write([]byte{0x81, 0x80}) // QR=1, RD=1, RA=1, RCODE=0
	resp.Write([]byte{0x00, 0x01}) // QDCOUNT=1
	var anCount [2]byte
	binary.BigEndian.PutUint16(anCount[:], uint16(len(txtValues)))
	resp.Write(anCount[:])
	resp.Write([]byte{0x00, 0x00, 0x00, 0x00}) // NSCOUNT=0, ARCOUNT=0

	// Question
	resp.Write(qnameWire)
	resp.Write([]byte{0x00, 0x10, 0x00, 0x01}) // TXT, IN

	// Answers (dùng pointer 0xC0 0x0C trỏ về Question name)
	for _, val := range txtValues {
		resp.Write([]byte{0xC0, 0x0C})
		resp.Write([]byte{0x00, 0x10})             // TXT
		resp.Write([]byte{0x00, 0x01})             // IN
		resp.Write([]byte{0x00, 0x00, 0x00, 0x3C}) // TTL=60
		b := []byte(val)
		var rdLen [2]byte
		binary.BigEndian.PutUint16(rdLen[:], uint16(1+len(b)))
		resp.Write(rdLen[:])
		resp.WriteByte(byte(len(b)))
		resp.Write(b)
	}
	return resp.Bytes()
}

func TestDNSTXTProvider_DoH_RFC8484_UDP_And_Canary(t *testing.T) {
	// Chuẩn bị 1 EncryptedTicket và phân mảnh theo đúng chuẩn PublishTicket
	var sess [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sess[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])
	et := EncryptedTicket{
		Version:    0x01,
		SessionID:  sess,
		Nonce:      nonce,
		Ciphertext: bytes.Repeat([]byte{0x77}, 220),
		HMAC:       hmacTag,
	}

	// Dùng provider tạm để đóng gói lấy chunks Base64URL
	pubProv := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	if _, err := pubProv.PublishTicket(context.Background(), "dohsub01", et); err != nil {
		t.Fatalf("PublishTicket failed: %v", err)
	}
	v, _ := pubProv.localCache.Load("dohsub01.ddr.croc.network")
	chunks := v.(ttlCacheEntry).chunks

	// Mock DoH server #1 luôn lỗi 503 để test Fallback sang DoH server #2
	dohFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusServiceUnavailable)
	}))
	defer dohFail.Close()

	dohGood := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad doh request", http.StatusBadRequest)
			return
		}
		qBytes, _ := io.ReadAll(r.Body)
		if len(qBytes) < 17 {
			http.Error(w, "short query", http.StatusBadRequest)
			return
		}
		var txID [2]byte
		copy(txID[:], qBytes[0:2])
		qEnd, err := skipDNSName(qBytes, 12)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		qnameWire := qBytes[12:qEnd]

		var txtResp []string
		if strings.Contains(string(qnameWire), "poisoned") {
			txtResp = []string{"blocked-by-censor-blockpage"}
		} else if strings.Contains(string(qnameWire), "canary") {
			txtResp = []string{"canary-ok"}
		} else {
			txtResp = chunks
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(buildDNSResponseForTest(txID, qnameWire, txtResp))
	}))
	defer dohGood.Close()

	clientProv := NewDNSTXTProvider("ddr.croc.network", "", "", 2*time.Second)
	clientProv.DoHEndpoints = []string{dohFail.URL, dohGood.URL}
	clientProv.HTTPClient = dohGood.Client() // Chấp nhận TLS tự ký của httptest.NewTLSServer

	ctx := context.Background()
	fetched, err := clientProv.FetchTicket(ctx, "dohsub01")
	if err != nil {
		t.Fatalf("DoH FetchTicket failed: %v", err)
	}
	if fetched.SessionID != et.SessionID || !bytes.Equal(fetched.Ciphertext, et.Ciphertext) {
		t.Fatal("DoH fetched ticket mismatch")
	}

	// Canary check: sạch và bị hijack
	if err := clientProv.CheckCanary(ctx, "canary.ddr.croc.network", []string{"blockpage"}); err != nil {
		t.Fatalf("clean canary failed: %v", err)
	}
	if err := clientProv.CheckCanary(ctx, "poisoned.ddr.croc.network", []string{"blockpage"}); err == nil {
		t.Fatal("hijacked canary must return error")
	}

	// Kiểm tra nhánh UDP Resolver thật trên 127.0.0.1:0
	udpSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen failed: %v", err)
	}
	defer udpSrv.Close()

	go func() {
		buf := make([]byte, 2048)
		udpSrv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, rerr := udpSrv.ReadFrom(buf)
		if rerr != nil || n < 17 {
			return
		}
		var txID [2]byte
		copy(txID[:], buf[0:2])
		qEnd, err := skipDNSName(buf[:n], 12)
		if err != nil {
			return
		}
		udpSrv.WriteTo(buildDNSResponseForTest(txID, buf[12:qEnd], chunks), addr)
	}()

	udpProv := NewDNSTXTProvider("ddr.croc.network", "", udpSrv.LocalAddr().String(), 2*time.Second)
	udpProv.BlockPrivateIPs = false
	udpFetched, err := udpProv.FetchTicket(ctx, "udpsub01")
	if err != nil {
		t.Fatalf("UDP FetchTicket failed: %v", err)
	}
	if udpFetched.SessionID != et.SessionID {
		t.Fatal("UDP fetched ticket mismatch")
	}
}

func TestCloudflareWorkerProvider_HardenedFeatures(t *testing.T) {
	storage := make(map[string][]byte)
	revokeHashes := make(map[string]string)
	var mu sync.Mutex
	var getAttempts int

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		// Kiểm tra User-Agent không để lộ Go-http-client
		if strings.Contains(r.Header.Get("User-Agent"), "Go-http-client") {
			http.Error(w, "fingerprint detected", http.StatusForbidden)
			return
		}

		sub := strings.TrimPrefix(r.URL.Path, "/ticket/")
		switch r.Method {
		case http.MethodPut:
			if sub == "redirect-test" {
				http.Redirect(w, r, "https://evil.example/", http.StatusFound)
				return
			}
			body, _ := io.ReadAll(r.Body)
			storage[sub] = body
			if h := r.Header.Get("X-DDR-Revoke-Hash"); h != "" {
				revokeHashes[sub] = h
			}
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			if r.Header.Get("X-DDR-Fetch-Auth") != "fetch-secret-ok" {
				http.Error(w, "unauthorized", http.StatusForbidden)
				return
			}
			getAttempts++
			if getAttempts == 1 {
				// Mô phỏng HTTP 502 spike trên Serverless ở lần thử đầu
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if sub == "fetchresp" {
				data, ok := storage["bin01"]
				if !ok {
					http.NotFound(w, r)
					return
				}
				var et EncryptedTicket
				_ = et.UnmarshalWire(data)
				respWire, _ := MarshalFetchResponse(0x00, 60, et)
				w.Write(respWire)
				return
			}
			if sub == "expiredjson" {
				w.Write([]byte(`{"v":1,"s":"00000000000000000000000000000000","n":"000000000000000000000000","c":"aa","h":"0000000000000000000000000000000000000000000000000000000000000000","exp":1000}`))
				return
			}
			data, ok := storage[sub]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(data)
		case http.MethodDelete:
			if expectedHash, exists := revokeHashes[sub]; exists {
				tokHex := r.Header.Get("X-DDR-Revoke-Token")
				tokBytes, err := hex.DecodeString(tokHex)
				if err != nil {
					http.Error(w, "bad token", http.StatusForbidden)
					return
				}
				sum := sha256.Sum256(tokBytes)
				if hex.EncodeToString(sum[:]) != expectedHash {
					http.Error(w, "revoke hash mismatch", http.StatusForbidden)
					return
				}
			}
			delete(storage, sub)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer goodSrv.Close()

	// Fallback server fail hoàn toàn
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer deadSrv.Close()

	cf := NewCloudflareWorkerProvider(deadSrv.URL, "writer-token")
	cf.BlockPrivateIPs = false
	cf.FallbackEndpoints = []string{goodSrv.URL}
	cf.FetchAuthToken = "fetch-secret-ok"
	cf.RevokeCapSecret = []byte("capability-master-secret")
	cf.RetryBackoff = 5 * time.Millisecond

	var sess [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sess[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])
	et := EncryptedTicket{
		Version:    0x01,
		SessionID:  sess,
		Nonce:      nonce,
		Ciphertext: []byte("binary-wire-encrypted-ticket"),
		HMAC:       hmacTag,
	}

	ctx := context.Background()
	// 1. Publish binary Wire mặc định -> fail ở deadSrv -> failover sang goodSrv
	if _, err := cf.PublishTicket(ctx, "bin01", et); err != nil {
		t.Fatalf("PublishTicket failed: %v", err)
	}
	mu.Lock()
	rawStored := storage["bin01"]
	mu.Unlock()
	if bytes.HasPrefix(bytes.TrimSpace(rawStored), []byte("{")) {
		t.Fatal("default PublishTicket must use binary Wire, not JSON")
	}

	// 2. Fetch: retry HTTP 502 và giải mã thành công binary Wire
	fetched, err := cf.FetchTicket(ctx, "bin01")
	if err != nil {
		t.Fatalf("FetchTicket after 502 retry failed: %v", err)
	}
	if fetched.SessionID != et.SessionID {
		t.Fatal("fetched binary ticket mismatch")
	}

	// 3. Fetch DDR_FETCH_RESPONSE
	fetchedResp, err := cf.FetchTicket(ctx, "fetchresp")
	if err != nil {
		t.Fatalf("FetchTicket DDR_FETCH_RESPONSE failed: %v", err)
	}
	if fetchedResp.SessionID != et.SessionID {
		t.Fatal("DDR_FETCH_RESPONSE ticket mismatch")
	}

	// 4. Từ chối vé JSON đã quá hạn exp
	if _, err := cf.FetchTicket(ctx, "expiredjson"); err == nil {
		t.Fatal("expired JSON ticket must be rejected")
	}

	// 5. Redirect bị chặn (CheckRedirect) -> không tự chạy theo Location
	cfRedirect := NewLambdaWorkerProvider(goodSrv.URL, "writer-token")
	cfRedirect.BlockPrivateIPs = false
	if cfRedirect.HTTPClient.Timeout != 15*time.Second {
		t.Fatalf("expected 15s Lambda timeout, got %v", cfRedirect.HTTPClient.Timeout)
	}
	if _, err := cfRedirect.PublishTicket(ctx, "redirect-test", et); err == nil {
		t.Fatal("redirect response must be treated as error")
	}

	goodOnly := NewCloudflareWorkerProvider(goodSrv.URL, "writer-token")
	goodOnly.BlockPrivateIPs = false
	goodOnly.FetchAuthToken = "fetch-secret-ok"

	// 6. Thử Revoke bằng capability sai -> fail; đúng -> success
	cfWrongCap := NewCloudflareWorkerProvider(goodSrv.URL, "writer-token")
	cfWrongCap.BlockPrivateIPs = false
	cfWrongCap.RevokeCapSecret = []byte("wrong-secret")
	if err := cfWrongCap.RevokeTicket(ctx, "bin01"); err == nil {
		t.Fatal("wrong revoke capability token must fail")
	}
	// Thu hồi khi một endpoint chết (deadSrv=500): RevokeTicket báo lỗi partial từ deadSrv nhưng vẫn xóa sạch trên goodSrv
	if err := cf.RevokeTicket(ctx, "bin01"); err == nil {
		t.Fatal("expected partial revoke error when primary deadSrv fails")
	}
	if _, err := goodOnly.FetchTicket(ctx, "bin01"); err == nil {
		t.Fatal("goodSrv should have deleted bin01 despite deadSrv failing")
	}
	// Đặt lại & kiểm tra RevokeTicket sạch 100% khi không có endpoint chết
	goodOnly.RevokeCapSecret = cf.RevokeCapSecret
	if _, err := goodOnly.PublishTicket(ctx, "bin02", et); err != nil {
		t.Fatalf("PublishTicket bin02 failed: %v", err)
	}
	if err := goodOnly.RevokeTicket(ctx, "bin02"); err != nil {
		t.Fatalf("valid capability RevokeTicket failed: %v", err)
	}

	// 7. Legacy JSON Publish + Fetch Roundtrip
	cf.UseLegacyJSON = true
	if _, err := cf.PublishTicket(ctx, "json01", et); err != nil {
		t.Fatalf("legacy JSON publish failed: %v", err)
	}
	if _, err := cf.FetchTicket(ctx, "json01"); err != nil {
		t.Fatalf("legacy JSON fetch failed: %v", err)
	}

	// 8. Close() zeroizes RevokeCapSecret
	_ = cf.Close()
	if cf.AuthToken != "" || cf.FetchAuthToken != "" {
		t.Fatal("tokens should be cleared on Close")
	}
}

type failingDDRProvider struct {
	err    error
	ticket *EncryptedTicket
}

func (f *failingDDRProvider) PublishTicket(ctx context.Context, subdomain string, ticket EncryptedTicket) (time.Duration, error) {
	return 0, f.err
}
func (f *failingDDRProvider) FetchTicket(ctx context.Context, subdomain string) (EncryptedTicket, error) {
	if f.ticket != nil {
		return *f.ticket, nil
	}
	return EncryptedTicket{}, f.err
}
func (f *failingDDRProvider) RevokeTicket(ctx context.Context, subdomain string) error {
	return f.err
}

func TestMultiProviderResolver(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)

	sub := "multisub01"
	tk := sampleTicket()
	validET, err := EncryptTicket(tk, encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket failed: %v", err)
	}

	// Kênh 1 trả vé giả mạo HMAC sai; Kênh 2 là DNSTXTProvider hợp lệ
	forgedET := validET
	forgedET.HMAC[0] ^= 0xFF
	badProv := &failingDDRProvider{
		err:    errors.New("publish error"),
		ticket: &forgedET,
	}
	dnsProv := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	multi := NewMultiProviderResolver(badProv, dnsProv)

	ctx := context.Background()
	if _, err := multi.PublishTicket(ctx, sub, validET); err != nil {
		t.Fatalf("MultiProviderResolver should succeed if at least 1 provider publishes: %v", err)
	}

	// FetchVerifiedTicket phải tự bỏ qua vé giả của badProv và lấy vé hợp lệ từ dnsProv
	verified, err := multi.FetchVerifiedTicket(ctx, sub, authKey)
	if err != nil {
		t.Fatalf("MultiProviderResolver.FetchVerifiedTicket failed: %v", err)
	}
	if verified.SessionID != validET.SessionID {
		t.Fatal("returned ticket mismatch")
	}

	// FetchTicket fallback khi p1 lỗi
	multi2 := NewMultiProviderResolver(&failingDDRProvider{err: errors.New("down")}, dnsProv)
	if _, err := multi2.FetchTicket(ctx, sub); err != nil {
		t.Fatalf("MultiProviderResolver.FetchTicket fallback failed: %v", err)
	}

	// RevokeTicket trả về lỗi gộp từ badProv nhưng vẫn xóa trên dnsProv
	if err := multi.RevokeTicket(ctx, sub); err == nil {
		t.Fatal("expected joined revoke error from failing provider")
	}
	if _, err := dnsProv.FetchTicket(ctx, sub); err == nil {
		t.Fatal("dnsProv ticket should have been revoked despite badProv failure")
	}

	// Kiểm tra empty resolver
	empty := NewMultiProviderResolver()
	if _, err := empty.PublishTicket(ctx, sub, validET); err == nil {
		t.Fatal("empty MultiProviderResolver must fail")
	}
	if _, err := empty.FetchTicket(ctx, sub); err == nil {
		t.Fatal("empty MultiProviderResolver must fail")
	}
	if _, err := empty.FetchVerifiedTicket(ctx, sub, authKey); err == nil {
		t.Fatal("empty MultiProviderResolver must fail")
	}
	if err := empty.RevokeTicket(ctx, sub); err == nil {
		t.Fatal("empty MultiProviderResolver must fail")
	}
	_ = hmac.New
}

func TestEdgeCases_Wire_Ticket_DNS_Worker(t *testing.T) {
	// 1. Wire & Ticket edge errors
	var badWire EncryptedTicket
	if err := badWire.UnmarshalWire([]byte{0x02}); err == nil {
		t.Fatal("must reject tiny buffer")
	}
	shortBadVer := make([]byte, 63)
	shortBadVer[0] = 0x02
	if err := badWire.UnmarshalWire(shortBadVer); err == nil {
		t.Fatal("must reject invalid version")
	}
	tooBigLen := make([]byte, 63)
	tooBigLen[0] = 0x01
	binary.BigEndian.PutUint16(tooBigLen[29:31], 1401)
	if err := badWire.UnmarshalWire(tooBigLen); err == nil {
		t.Fatal("must reject ctLen > 1400")
	}
	lenMismatch := make([]byte, 70)
	lenMismatch[0] = 0x01
	binary.BigEndian.PutUint16(lenMismatch[29:31], 10)
	if err := badWire.UnmarshalWire(lenMismatch); err == nil {
		t.Fatal("must reject length mismatch")
	}
	if _, _, _, err := UnmarshalFetchResponse(make([]byte, 10)); err == nil {
		t.Fatal("UnmarshalFetchResponse must fail on short packet")
	}

	tk := sampleTicket()
	tkEmptyRelay := tk
	tkEmptyRelay.RelayAddrs = nil
	if _, err := tkEmptyRelay.MarshalBinary(); err == nil {
		t.Fatal("empty RelayAddrs must fail")
	}
	tkEmptyPub := tk
	tkEmptyPub.RelayPubKey = [32]byte{}
	if _, err := tkEmptyPub.MarshalBinary(); err == nil {
		t.Fatal("empty RelayPubKey must fail")
	}
	tkEmptyPeer := tk
	tkEmptyPeer.PeerPubKey = [32]byte{}
	if _, err := tkEmptyPeer.MarshalBinary(); err == nil {
		t.Fatal("empty PeerPubKey must fail")
	}
	tkZeroExp := tk
	tkZeroExp.ExpiresAt = 0
	if _, err := tkZeroExp.MarshalBinary(); err == nil {
		t.Fatal("non-positive ExpiresAt must fail")
	}
	tkEmptyHash := tk
	tkEmptyHash.FileHash = [32]byte{}
	if _, err := tkEmptyHash.MarshalBinary(); err == nil {
		t.Fatal("empty FileHash must fail")
	}
	validBin, _ := tk.MarshalBinary()
	var parsed Ticket
	if err := parsed.UnmarshalBinary(append(validBin, 0x99)); err == nil {
		t.Fatal("trailing bytes in Ticket binary must fail")
	}

	// 2. Worker defaults + edge HTTP statuses (403 fetch, redirect fetch, empty endpoints, corrupt JSON)
	tokEmpty, hashEmpty := DeriveRevokeCapability(nil, "sub")
	if tokEmpty != "" || hashEmpty != "" {
		t.Fatal("empty secret must yield empty capability")
	}

	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sub := strings.TrimPrefix(r.URL.Path, "/ticket/")
		switch sub {
		case "redir":
			http.Redirect(w, r, "https://other.example/", http.StatusFound)
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "badjson":
			w.Write([]byte("{not-json"))
		case "badverjson":
			w.Write([]byte(`{"v":2,"s":"00","n":"00","c":"00","h":"00"}`))
		case "badsesshex":
			w.Write([]byte(`{"v":1,"s":"00","n":"00","c":"00","h":"00"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer edgeSrv.Close()

	// Literal struct initialization (nil HTTPClient, empty UA, zero RetryBackoff)
	litCF := &CloudflareWorkerProvider{WorkerEndpoint: edgeSrv.URL}
	ctx := context.Background()
	for _, sub := range []string{"redir", "forbidden", "badjson", "badverjson", "badsesshex"} {
		if _, err := litCF.FetchTicket(ctx, sub); err == nil {
			t.Fatalf("expected FetchTicket error for %s", sub)
		}
	}

	emptyCF := &CloudflareWorkerProvider{}
	if _, err := emptyCF.PublishTicket(ctx, "x", EncryptedTicket{}); err == nil {
		t.Fatal("expected error for empty endpoints on Publish")
	}
	if _, err := emptyCF.FetchTicket(ctx, "x"); err == nil {
		t.Fatal("expected error for empty endpoints on Fetch")
	}
	if err := emptyCF.RevokeTicket(ctx, "x"); err == nil {
		t.Fatal("expected error for empty endpoints on Revoke")
	}

	// 3. DNS provider error paths (RFC2136 bad RCODE, TxID mismatch, missing chunk, parseTXTRecords, UDP canary)
	badDNSSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen failed: %v", err)
	}
	defer badDNSSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for i := 0; i < 2; i++ {
			badDNSSrv.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, addr, rerr := badDNSSrv.ReadFrom(buf)
			if rerr != nil || n < 12 {
				return
			}
			resp := make([]byte, 12)
			copy(resp[0:2], buf[0:2])
			resp[2] = 0xA8
			if i == 0 {
				resp[3] = 0x05 // REFUSED RCODE=5
			} else {
				resp[0] ^= 0xFF // Wrong TxID
			}
			badDNSSrv.WriteTo(resp, addr)
		}
	}()

	defDNS := NewDNSTXTProvider("ddr.croc.network.", badDNSSrv.LocalAddr().String(), "", 0)
	defDNS.BlockPrivateIPs = false
	if _, err := defDNS.PublishTicket(ctx, "subfail", EncryptedTicket{
		Version: 0x01, Ciphertext: []byte("abc"),
	}); err == nil {
		t.Fatal("expected RCODE=5 rejection")
	}
	if err := defDNS.RevokeTicket(ctx, "subfail"); err == nil {
		t.Fatal("expected TxID mismatch rejection")
	}

	if _, err := defDNS.reassembleCandidates(nil); err == nil {
		t.Fatal("empty records must fail")
	}
	// Chỉ có 1/2 mảnh -> thieu manh du lieu
	halfHdr := byte((0 << 4) | 1) // idx=0, tot=2
	halfChunk := base64.RawURLEncoding.EncodeToString([]byte{halfHdr, 1, 2, 3})
	if _, err := defDNS.reassembleCandidates([]string{halfChunk}); err == nil {
		t.Fatal("incomplete chunks must fail")
	}
	// Đủ mảnh nhưng dữ liệu không phải Wire EncryptedTicket
	badWireHdr := byte(0) // idx=0, tot=1
	badWireChunk := base64.RawURLEncoding.EncodeToString(append([]byte{badWireHdr}, make([]byte, 65)...))
	if _, err := defDNS.reassembleCandidates([]string{badWireChunk}); err == nil {
		t.Fatal("corrupt wire candidate must fail")
	}

	if _, err := parseTXTRecords([]byte{1, 2, 3}, [2]byte{}); err == nil {
		t.Fatal("short DNS response must fail")
	}
	wrongTxResp := make([]byte, 12)
	wrongTxResp[0] = 0xAA
	if _, err := parseTXTRecords(wrongTxResp, [2]byte{0x01, 0x02}); err == nil {
		t.Fatal("TxID mismatch must fail")
	}
	errRcodeResp := make([]byte, 12)
	errRcodeResp[3] = 0x03 // NXDOMAIN
	if _, err := parseTXTRecords(errRcodeResp, [2]byte{}); err == nil {
		t.Fatal("RCODE!=0 must fail")
	}

	// UDP Canary test
	udpCanarySrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp canary failed: %v", err)
	}
	defer udpCanarySrv.Close()
	go func() {
		buf := make([]byte, 2048)
		udpCanarySrv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, rerr := udpCanarySrv.ReadFrom(buf)
		if rerr != nil || n < 17 {
			return
		}
		var tx [2]byte
		copy(tx[:], buf[0:2])
		qEnd, _ := skipDNSName(buf[:n], 12)
		udpCanarySrv.WriteTo(buildDNSResponseForTest(tx, buf[12:qEnd], []string{"canary-healthy"}), addr)
	}()
	udpCanaryProv := NewDNSTXTProvider("ddr.croc.network", "", udpCanarySrv.LocalAddr().String(), time.Second)
	udpCanaryProv.BlockPrivateIPs = false
	if err := udpCanaryProv.CheckCanary(ctx, "canary.ddr.croc.network", []string{"blocked"}); err != nil {
		t.Fatalf("UDP CheckCanary failed: %v", err)
	}

	// 4. Network dial retry + UnmarshalBinary truncated + MultiProviderResolver all-auth-fail + invalid DNS label
	closedSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()
	retryNetCF := NewCloudflareWorkerProvider(closedURL, "tok")
	retryNetCF.BlockPrivateIPs = false
	retryNetCF.RetryBackoff = 2 * time.Millisecond
	if _, err := retryNetCF.FetchTicket(ctx, "down"); err == nil {
		t.Fatal("expected network dial error after retry")
	}
	if _, err := retryNetCF.PublishTicket(ctx, "down", EncryptedTicket{Version: 0x01, Ciphertext: []byte("abc")}); err == nil {
		t.Fatal("expected publish dial error")
	}
	if err := retryNetCF.RevokeTicket(ctx, "down"); err == nil {
		t.Fatal("expected revoke dial error")
	}

	// MultiProviderResolver.FetchVerifiedTicket fallback khi AuthenticatedDDRProvider fail
	authBadDNS := NewDNSTXTProvider("ddr.croc.network", "", "127.0.0.1:1", 50*time.Millisecond)
	authBadDNS.BlockPrivateIPs = false
	allFailMulti := NewMultiProviderResolver(authBadDNS, &failingDDRProvider{err: errors.New("fail2")})
	if _, err := allFailMulti.FetchVerifiedTicket(ctx, "missing", make([]byte, 32)); err == nil {
		t.Fatal("expected FetchVerifiedTicket error when all providers fail")
	}

	// writeDNSName label > 63 bytes & UnmarshalBinary truncated
	var dummyBuf bytes.Buffer
	if err := writeDNSName(&dummyBuf, strings.Repeat("a", 64)+".croc.network"); err == nil {
		t.Fatal("label > 63 bytes must fail")
	}
	if _, err := appendTSIG([]byte{1, 2, 3}, "k.", []byte("s"), time.Now()); err == nil {
		t.Fatal("short packet TSIG must fail")
	}
	if _, err := appendTSIG(make([]byte, 12), ".", []byte("s"), time.Now()); err == nil {
		t.Fatal("empty TSIG key name must fail")
	}

	var truncTicket Ticket
	for _, truncLen := range []int{4, 16, 17, 19, 40, 80, 120} {
		if truncLen < len(validBin) {
			if err := truncTicket.UnmarshalBinary(validBin[:truncLen]); err == nil {
				t.Fatalf("truncated ticket at %d bytes must fail", truncLen)
			}
		}
	}
}

func splitWireIntoChunksForTot(et EncryptedTicket, tot int) []string {
	wire, _ := et.MarshalWire()
	chunks := make([]string, tot)
	// Chia wire thành tot phần (>= 1 byte mỗi phần vì wire >= 63 bytes)
	base := len(wire) / tot
	rem := len(wire) % tot
	offset := 0
	for idx := 0; idx < tot; idx++ {
		sz := base
		if idx < rem {
			sz++
		}
		hdr := byte(((idx & 0x0f) << 4) | ((tot - 1) & 0x0f))
		data := append([]byte{hdr}, wire[offset:offset+sz]...)
		chunks[idx] = base64.RawURLEncoding.EncodeToString(data)
		offset += sz
	}
	return chunks
}

func buildShadowed16CandidateRecords(validPos int, encKey, authKey []byte, sub string) ([]string, EncryptedTicket) {
	tk := sampleTicket()
	validET, _ := EncryptTicket(tk, encKey, authKey, sub)

	var allRecords []string
	for tot := 1; tot <= 16; tot++ {
		if tot-1 == validPos {
			allRecords = append(allRecords, splitWireIntoChunksForTot(validET, tot)...)
		} else {
			var fSess [16]byte
			var fNonce [12]byte
			var fHMAC [32]byte
			rand.Read(fSess[:])
			rand.Read(fNonce[:])
			rand.Read(fHMAC[:])
			fakeET := EncryptedTicket{
				Version:    0x01,
				SessionID:  fSess,
				Nonce:      fNonce,
				Ciphertext: bytes.Repeat([]byte{byte(tot)}, 528),
				HMAC:       fHMAC,
			}
			allRecords = append(allRecords, splitWireIntoChunksForTot(fakeET, tot)...)
		}
	}
	return allRecords, validET
}

func TestDNSTXTProvider_FetchVerifiedTicket_ConstantScan(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	sub := "constscansub0001"
	ctx := context.Background()

	for _, pos := range []int{0, 15} {
		recs, wantET := buildShadowed16CandidateRecords(pos, encKey, authKey, sub)
		prov := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
		prov.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{
			chunks:    recs,
			expiresAt: time.Now().Add(time.Hour),
		})
		gotET, err := prov.FetchVerifiedTicket(ctx, sub, authKey)
		if err != nil {
			t.Fatalf("pos=%d FetchVerifiedTicket failed: %v", pos, err)
		}
		if gotET.SessionID != wantET.SessionID || !bytes.Equal(gotET.Ciphertext, wantET.Ciphertext) {
			t.Fatalf("pos=%d returned wrong ticket", pos)
		}
	}
}

func BenchmarkFetchVerifiedTicket_Pos0(b *testing.B) {
	benchmarkFetchVerifiedAtPos(b, 0)
}

func BenchmarkFetchVerifiedTicket_Pos15(b *testing.B) {
	benchmarkFetchVerifiedAtPos(b, 15)
}

func benchmarkFetchVerifiedAtPos(b *testing.B, pos int) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	sub := "benchpossub00001"
	recs, _ := buildShadowed16CandidateRecords(pos, encKey, authKey, sub)
	prov := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	prov.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{
		chunks:    recs,
		expiresAt: time.Now().Add(24 * time.Hour),
	})
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := prov.FetchVerifiedTicket(ctx, sub, authKey); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDeriveDDRKeys(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		enc, auth, sub, _, err := DeriveDDRKeys("correct-horse-battery-staple", int64(i))
		if err != nil {
			b.Fatal(err)
		}
		ZeroizeMemory(enc)
		ZeroizeMemory(auth)
		ZeroizeMemory(sub)
	}
}

func BenchmarkEncryptDecryptTicket(b *testing.B) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	tk := sampleTicket()
	sub := "a1b2c3d4e5f607189900"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		et, err := EncryptTicket(tk, encKey, authKey, sub)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := DecryptTicket(et, encKey, authKey, sub); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDNSTXTProvider_RFC2136_RejectsUnsignedOrTamperedTSIGResponse(t *testing.T) {
	tsigSecret := []byte("super-secret-tsig-hmac-sha256-key")
	tsigKeyName := "croc-update."

	for _, mode := range []string{"unsigned", "tampered_mac"} {
		t.Run(mode, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen udp failed: %v", err)
			}
			defer pc.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				buf := make([]byte, 4096)
				_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil || n < 12 {
					return
				}
				pkt := buf[:n]
				resp := make([]byte, 12)
				copy(resp[0:2], pkt[0:2])
				resp[2] = 0xA8
				resp[3] = 0x00
				if mode == "tampered_mac" {
					signed, serr := appendResponseTSIG(resp, pkt, tsigKeyName, tsigSecret, time.Now())
					if serr == nil && len(signed) > 4 {
						signed[len(signed)-5] ^= 0xFF
						_, _ = pc.WriteTo(signed, addr)
					}
					return
				}
				_, _ = pc.WriteTo(resp, addr)
			}()

			prov := NewDNSTXTProvider("ddr.croc.network", pc.LocalAddr().String(), "127.0.0.1:53", time.Second)
			prov.BlockPrivateIPs = false
			prov.TSIGKeyName = tsigKeyName
			prov.TSIGSecret = append([]byte(nil), tsigSecret...)
			defer prov.Close()

			var sess [16]byte
			var nonce [12]byte
			var hmacTag [32]byte
			rand.Read(sess[:])
			rand.Read(nonce[:])
			rand.Read(hmacTag[:])
			et := EncryptedTicket{
				Version:    0x01,
				SessionID:  sess,
				Nonce:      nonce,
				Ciphertext: bytes.Repeat([]byte{0x42}, 100),
				HMAC:       hmacTag,
			}

			if _, err := prov.PublishTicket(context.Background(), "tsigbad01", et); err == nil {
				t.Fatalf("expected PublishTicket to reject %s TSIG response", mode)
			}
			<-done
		})
	}
}

func TestDNSTXTProvider_SameTotRRsetShadowing(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	sub := "sametotshadow01"

	realET, err := EncryptTicket(sampleTicket(), encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket failed: %v", err)
	}
	realChunks := splitWireIntoChunksForTot(realET, 2)

	// Chèn mảnh giả CÙNG tot=2 (idx=0 và idx=1) lên ĐẦU RRset để kiểm chứng chống same-tot shadowing.
	var poisonedRecords []string
	for k := 0; k < 3; k++ {
		var fSess [16]byte
		var fNonce [12]byte
		var fHMAC [32]byte
		rand.Read(fSess[:])
		rand.Read(fNonce[:])
		rand.Read(fHMAC[:])
		fakeET := EncryptedTicket{
			Version:    0x01,
			SessionID:  fSess,
			Nonce:      fNonce,
			Ciphertext: bytes.Repeat([]byte{byte(0x80 + k)}, 96),
			HMAC:       fHMAC,
		}
		poisonedRecords = append(poisonedRecords, splitWireIntoChunksForTot(fakeET, 2)...)
	}
	// Mảnh thật đặt sau toàn bộ các mảnh giả cùng tot=2
	poisonedRecords = append(poisonedRecords, realChunks...)

	prov := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	defer prov.Close()
	prov.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{
		chunks:    poisonedRecords,
		expiresAt: time.Now().Add(time.Minute),
	})

	gotET, err := prov.FetchVerifiedTicket(context.Background(), sub, authKey)
	if err != nil {
		t.Fatalf("FetchVerifiedTicket failed under same-tot poisoning: %v", err)
	}
	if gotET.SessionID != realET.SessionID || !bytes.Equal(gotET.Ciphertext, realET.Ciphertext) {
		t.Fatalf("recovered ticket mismatch under same-tot poisoning")
	}
}

func TestParseTXTRecords_QR_TC_RCLASS(t *testing.T) {
	txID := [2]byte{0x12, 0x34}
	qname := new(bytes.Buffer)
	writeDNSName(qname, "sub.ddr.croc.network")

	// 1. Gói QR=0 (Query giả làm Response) phải bị từ chối
	queryAsResp := buildDNSResponseForTest(txID, qname.Bytes(), []string{"ok"})
	queryAsResp[2] &= 0x7F
	if _, err := parseTXTRecords(queryAsResp, txID); err == nil {
		t.Fatal("parseTXTRecords must reject QR=0 packet")
	}

	// 2. Gói TC=1 (Truncated) phải bị từ chối
	truncResp := buildDNSResponseForTest(txID, qname.Bytes(), []string{"ok"})
	truncResp[2] |= 0x02
	if _, err := parseTXTRecords(truncResp, txID); err == nil {
		t.Fatal("parseTXTRecords must reject TC=1 truncated packet")
	}

	// 3. Answer CLASS != IN (vd: CLASS=3 CH) bị bỏ qua, chỉ lấy bản ghi CLASS=1 (IN) hợp lệ
	mixedResp := buildDNSResponseForTest(txID, qname.Bytes(), []string{"wrong-class", "valid-in"})
	// Sửa Answer #1 CLASS (sau qname + 4 bytes QTYPE/QCLASS + 2 bytes 0xC00C + 2 bytes TYPE) từ 0x0001 thành 0x0003
	classOffset := 12 + qname.Len() + 4 + 2 + 2
	binary.BigEndian.PutUint16(mixedResp[classOffset:classOffset+2], 3)
	got, err := parseTXTRecords(mixedResp, txID)
	if err != nil {
		t.Fatalf("parseTXTRecords unexpected error on mixed-class packet: %v", err)
	}
	if len(got) != 1 || got[0] != "valid-in" {
		t.Fatalf("expected only [valid-in] for IN class, got %v", got)
	}
}

func TestCloudflareWorkerProvider_MultiMirrorPublish_And_NonZeroFetchStatus(t *testing.T) {
	var mu sync.Mutex
	primaryStore := make(map[string][]byte)
	mirrorStore := make(map[string][]byte)
	failPrimaryGet := false
	forceStatusCode := 0
	forceNonZeroWireStatus := false

	makeHandler := func(store map[string][]byte, isPrimary bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()

			sub := strings.TrimPrefix(r.URL.Path, "/ticket/")
			switch r.Method {
			case http.MethodPut:
				body, _ := io.ReadAll(r.Body)
				store[sub] = body
				w.WriteHeader(http.StatusCreated)
			case http.MethodGet:
				if isPrimary && forceStatusCode != 0 {
					w.WriteHeader(forceStatusCode)
					return
				}
				if isPrimary && failPrimaryGet {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				data, ok := store[sub]
				if !ok {
					http.NotFound(w, r)
					return
				}
				if isPrimary && forceNonZeroWireStatus {
					var et EncryptedTicket
					_ = et.UnmarshalWire(data)
					respWire, _ := MarshalFetchResponse(0x02, 0, et)
					_, _ = w.Write(respWire)
					return
				}
				_, _ = w.Write(data)
			}
		}
	}

	primarySrv := httptest.NewServer(makeHandler(primaryStore, true))
	mirrorSrv := httptest.NewServer(makeHandler(mirrorStore, false))
	defer primarySrv.Close()
	defer mirrorSrv.Close()

	prov := NewCloudflareWorkerProvider(primarySrv.URL, "auth-ok")
	prov.BlockPrivateIPs = false
	prov.FetchAuthToken = "fetch-ok"
	prov.RetryBackoff = 5 * time.Millisecond
	prov.FallbackEndpoints = []string{mirrorSrv.URL}

	var sess [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sess[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])
	et := EncryptedTicket{
		Version:    0x01,
		SessionID:  sess,
		Nonce:      nonce,
		Ciphertext: bytes.Repeat([]byte{0x77}, 112),
		HMAC:       hmacTag,
	}

	ctx := context.Background()
	if _, err := prov.PublishTicket(ctx, "mirrortest01", et); err != nil {
		t.Fatalf("PublishTicket failed: %v", err)
	}

	mu.Lock()
	_, inPrimary := primaryStore["mirrortest01"]
	_, inMirror := mirrorStore["mirrortest01"]
	mu.Unlock()
	if !inPrimary || !inMirror {
		t.Fatalf("PublishTicket must push to both primary (%v) and fallback mirror (%v)", inPrimary, inMirror)
	}

	// Khi primary lỗi 500, FetchTicket tự failover sang mirror đã đồng bộ vé
	mu.Lock()
	failPrimaryGet = true
	mu.Unlock()
	got, err := prov.FetchTicket(ctx, "mirrortest01")
	if err != nil || got.SessionID != et.SessionID {
		t.Fatalf("FetchTicket failover to pre-published mirror failed: err=%v", err)
	}

	// Kiểm tra non-zero status trong DDR_FETCH_RESPONSE & HTTP 403 trên provider chỉ trỏ primary
	provPrimaryOnly := NewCloudflareWorkerProvider(primarySrv.URL, "auth-ok")
	provPrimaryOnly.BlockPrivateIPs = false
	provPrimaryOnly.FetchAuthToken = "fetch-ok"
	provPrimaryOnly.RetryBackoff = 5 * time.Millisecond
	mu.Lock()
	failPrimaryGet = false
	forceNonZeroWireStatus = true
	mu.Unlock()
	if _, err := provPrimaryOnly.FetchTicket(ctx, "mirrortest01"); err == nil {
		t.Fatal("FetchTicket must reject non-zero status in DDR_FETCH_RESPONSE")
	}

	mu.Lock()
	forceNonZeroWireStatus = false
	forceStatusCode = http.StatusForbidden
	mu.Unlock()
	if _, err := provPrimaryOnly.FetchTicket(ctx, "mirrortest01"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error, got %v", err)
	}
	_ = provPrimaryOnly.Close()

	// Đồng thời gọi Close() trong khi đọc/ghi để xác thực không data race dưới -race
	mu.Lock()
	forceStatusCode = 0
	mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_, _ = prov.FetchTicket(ctx, "mirrortest01")
			if id == 0 {
				_ = prov.Close()
			}
		}(i)
	}
	wg.Wait()
}

func BenchmarkFetchVerifiedTicket_VarLen(b *testing.B) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	sub := "benchvarlensub01"

	validET, _ := EncryptTicket(sampleTicket(), encKey, authKey, sub)
	var allRecords []string
	validPos := 7
	for tot := 1; tot <= 16; tot++ {
		if tot-1 == validPos {
			allRecords = append(allRecords, splitWireIntoChunksForTot(validET, tot)...)
			continue
		}
		var fSess [16]byte
		var fNonce [12]byte
		var fHMAC [32]byte
		rand.Read(fSess[:])
		rand.Read(fNonce[:])
		rand.Read(fHMAC[:])
		// Chuẩn hóa kích thước vé decoy về 528 B (bằng vé thật 512 B + 16 B GCM tag) để khử thiên lệch độ dài trong E1 VarLen.
		fakeET := EncryptedTicket{
			Version:    0x01,
			SessionID:  fSess,
			Nonce:      fNonce,
			Ciphertext: bytes.Repeat([]byte{byte(tot)}, 528),
			HMAC:       fHMAC,
		}
		allRecords = append(allRecords, splitWireIntoChunksForTot(fakeET, tot)...)
	}

	prov := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	defer prov.Close()
	prov.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{
		chunks:    allRecords,
		expiresAt: time.Now().Add(24 * time.Hour),
	})

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := prov.FetchVerifiedTicket(ctx, sub, authKey); err != nil {
			b.Fatal(err)
		}
	}
}

func TestDNS_ParseTXTRecords_QNameAName_And_UpdateHeader_TSIGFudge(t *testing.T) {
	txID := [2]byte{0x42, 0x24}
	targetFQDN := "sub1.ddr.croc.network."

	// 1. Cross-domain TXT injection trong Answer section phải bị lọc bỏ; Question QNAME lệch phải bị từ chối
	var pkt bytes.Buffer
	pkt.Write(txID[:])
	pkt.Write([]byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00})
	writeDNSName(&pkt, targetFQDN)
	pkt.Write([]byte{0x00, 0x10, 0x00, 0x01}) // QTYPE=TXT, QCLASS=IN

	// Answer #1: tên miền giả mạo evil.example.
	writeDNSName(&pkt, "evil.example.")
	pkt.Write([]byte{0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C})
	evilTxt := "forged-cross-domain"
	var rd [2]byte
	binary.BigEndian.PutUint16(rd[:], uint16(1+len(evilTxt)))
	pkt.Write(rd[:])
	pkt.WriteByte(byte(len(evilTxt)))
	pkt.WriteString(evilTxt)

	// Answer #2: đúng FQDN truy vấn
	writeDNSName(&pkt, targetFQDN)
	pkt.Write([]byte{0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C})
	goodTxt := "legit-record"
	binary.BigEndian.PutUint16(rd[:], uint16(1+len(goodTxt)))
	pkt.Write(rd[:])
	pkt.WriteByte(byte(len(goodTxt)))
	pkt.WriteString(goodTxt)

	recs, err := parseTXTRecordsForFQDN(pkt.Bytes(), txID, targetFQDN)
	if err != nil {
		t.Fatalf("parseTXTRecordsForFQDN failed: %v", err)
	}
	if len(recs) != 1 || recs[0] != goodTxt {
		t.Fatalf("expected only [legit-record], got %v", recs)
	}
	if _, err := parseTXTRecordsForFQDN(pkt.Bytes(), txID, "other.ddr.croc.network."); err == nil {
		t.Fatal("mismatched expectedFQDN vs Question QNAME must fail")
	}

	// 2. sendDNSUpdateWire phải kiểm tra QR=1 và OpCode=5
	for _, badByte2 := range []byte{0x28, 0x80} { // 0x28: QR=0 OpCode=5; 0x80: QR=1 OpCode=0
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("udp listen failed: %v", err)
		}
		go func(b2 byte) {
			buf := make([]byte, 2048)
			_ = pc.SetReadDeadline(time.Now().Add(time.Second))
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil || n < 12 {
				return
			}
			resp := make([]byte, 12)
			copy(resp[:2], buf[:2])
			resp[2] = b2
			resp[3] = 0x00
			_, _ = pc.WriteTo(resp, addr)
		}(badByte2)

		p := NewDNSTXTProvider("ddr.croc.network", pc.LocalAddr().String(), "", time.Second)
		p.BlockPrivateIPs = false
		if err := p.sendDNSUpdateWire(context.Background(), []byte{1, 2, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0}, [2]byte{1, 2}); err == nil {
			pc.Close()
			t.Fatalf("sendDNSUpdateWire must reject response byte2=0x%02x", badByte2)
		}
		pc.Close()
	}

	// 3. verifyResponseTSIG đọc fudge từ server (chấp nhận 60s, từ chối 600s > 300s)
	secret := []byte("tsig-fudge-key-material-32-bytes")
	keyName := "croc-fudge."
	reqRaw := make([]byte, 12)
	reqRaw[0], reqRaw[1] = 0xAA, 0xBB
	reqRaw[2] = 0x28
	signedReq, err := appendTSIG(reqRaw, keyName, secret, time.Now())
	if err != nil {
		t.Fatalf("appendTSIG failed: %v", err)
	}
	respBase := make([]byte, 12)
	respBase[0], respBase[1] = 0xAA, 0xBB
	respBase[2] = 0xA8

	signedResp60, err := appendResponseTSIGWithFudge(respBase, signedReq, keyName, secret, time.Now(), 60)
	if err != nil {
		t.Fatalf("appendResponseTSIGWithFudge(60) failed: %v", err)
	}
	if err := verifyResponseTSIG(signedResp60, signedReq, keyName, secret, time.Now()); err != nil {
		t.Fatalf("verifyResponseTSIG must accept valid server fudge=60s: %v", err)
	}

	signedResp600, err := appendResponseTSIGWithFudge(respBase, signedReq, keyName, secret, time.Now(), 600)
	if err != nil {
		t.Fatalf("appendResponseTSIGWithFudge(600) failed: %v", err)
	}
	if err := verifyResponseTSIG(signedResp600, signedReq, keyName, secret, time.Now()); err == nil {
		t.Fatal("verifyResponseTSIG must reject unsafe fudge=600s > 300s")
	}
}

func TestDNSTXTProvider_AntiDoS_Exceeding6VariantsAnd128Candidates(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	sub := "antidossub01"
	ctx := context.Background()

	makeFake := func(seed byte) EncryptedTicket {
		var s [16]byte
		var n [12]byte
		var h [32]byte
		rand.Read(s[:])
		rand.Read(n[:])
		rand.Read(h[:])
		return EncryptedTicket{
			Version:    0x01,
			SessionID:  s,
			Nonce:      n,
			Ciphertext: bytes.Repeat([]byte{seed}, 272),
			HMAC:       h,
		}
	}

	// Case A: Bơm 10 vé giả cùng tot=2 (>= 6!) lên đầu trước vé thật tot=2
	realET, err := EncryptTicket(sampleTicket(), encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket failed: %v", err)
	}
	var recordsA []string
	for i := 0; i < 10; i++ {
		recordsA = append(recordsA, splitWireIntoChunksForTot(makeFake(byte(i+1)), 2)...)
	}
	recordsA = append(recordsA, splitWireIntoChunksForTot(realET, 2)...)

	provA := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	defer provA.Close()
	provA.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{chunks: recordsA, expiresAt: time.Now().Add(time.Minute)})
	gotA, err := provA.FetchVerifiedTicket(ctx, sub, authKey)
	if err != nil || gotA.SessionID != realET.SessionID {
		t.Fatalf("FetchVerifiedTicket failed with 10 forged same-tot=2 tickets: err=%v", err)
	}

	// Case B: Bơm 140 vé giả tot=1 + tot=2 (> 128 ứng viên) trước vé thật ở tot=4
	var recordsB []string
	for i := 0; i < 40; i++ {
		recordsB = append(recordsB, splitWireIntoChunksForTot(makeFake(byte(i+20)), 1)...)
	}
	for i := 0; i < 12; i++ {
		recordsB = append(recordsB, splitWireIntoChunksForTot(makeFake(byte(i+70)), 2)...)
	}
	recordsB = append(recordsB, splitWireIntoChunksForTot(realET, 4)...)

	provB := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	defer provB.Close()
	provB.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{chunks: recordsB, expiresAt: time.Now().Add(time.Minute)})
	gotB, err := provB.FetchVerifiedTicket(ctx, sub, authKey)
	if err != nil || gotB.SessionID != realET.SessionID {
		t.Fatalf("FetchVerifiedTicket failed when >128 forged candidates preceded tot=4: err=%v", err)
	}
}

func TestCloudflareWorkerProvider_SubdomainValidation_And_ParallelPublish(t *testing.T) {
	// 1. ValidateSubdomainLabel chặn ký tự/độ dài không hợp lệ trước khi ghép URL
	badSubs := []string{"", "../admin", "foo/bar", "UpperCase", "bad_under", "-lead", "trail-", "a?x=1", strings.Repeat("a", 64)}
	cfVal := NewCloudflareWorkerProvider("https://example.invalid", "tok")
	ctx := context.Background()
	for _, bad := range badSubs {
		if _, err := cfVal.PublishTicket(ctx, bad, EncryptedTicket{Version: 0x01}); err == nil {
			t.Fatalf("PublishTicket must reject invalid subdomain %q", bad)
		}
		if _, err := cfVal.FetchTicket(ctx, bad); err == nil {
			t.Fatalf("FetchTicket must reject invalid subdomain %q", bad)
		}
		if err := cfVal.RevokeTicket(ctx, bad); err == nil {
			t.Fatalf("RevokeTicket must reject invalid subdomain %q", bad)
		}
	}

	// 2. PublishTicket chạy song song tới các mirror (2 endpoint mỗi endpoint ngủ 120ms -> tổng < 210ms)
	slowHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(http.StatusCreated)
	})
	s1 := httptest.NewServer(slowHandler)
	s2 := httptest.NewServer(slowHandler)
	defer s1.Close()
	defer s2.Close()

	cfPar := NewCloudflareWorkerProvider(s1.URL, "tok")
	cfPar.BlockPrivateIPs = false
	cfPar.FallbackEndpoints = []string{s2.URL}

	var sess [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sess[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])
	et := EncryptedTicket{Version: 0x01, SessionID: sess, Nonce: nonce, Ciphertext: []byte("parallel"), HMAC: hmacTag}

	t0 := time.Now()
	if _, err := cfPar.PublishTicket(ctx, "parallel-ok-01", et); err != nil {
		t.Fatalf("parallel PublishTicket failed: %v", err)
	}
	elapsed := time.Since(t0)
	if elapsed >= 210*time.Millisecond {
		t.Fatalf("expected parallel PublishTicket (<210ms for two 120ms endpoints), took %v", elapsed)
	}
}

func TestCrypto_BytesAPIs_ZeroizeInputsAndWorkerClose(t *testing.T) {
	pass := []byte("bytes-api-secret-phrase-2026")
	passCopy := append([]byte(nil), pass...)
	epoch := int64(54321)

	ek1, ak1, sk1, sub1, err := DeriveDDRKeysBytes(pass, epoch)
	if err != nil {
		t.Fatalf("DeriveDDRKeysBytes: %v", err)
	}
	ek2, ak2, sk2, sub2, err := DeriveDDRKeys(string(passCopy), epoch)
	if err != nil {
		t.Fatalf("DeriveDDRKeys: %v", err)
	}
	if !bytes.Equal(ek1, ek2) || !bytes.Equal(ak1, ak2) || !bytes.Equal(sk1, sk2) || sub1 != sub2 {
		t.Fatal("DeriveDDRKeysBytes diverged from DeriveDDRKeys")
	}

	ZeroizeMemory(pass)
	for i, b := range pass {
		if b != 0 {
			t.Fatalf("passphrase byte[%d] not zeroized: %d", i, b)
		}
	}

	wtBytes := []byte("wt-relay-bytes-secret-2026")
	wt1, err := DeriveWebTunnelKeyBytes(wtBytes)
	if err != nil {
		t.Fatalf("DeriveWebTunnelKeyBytes: %v", err)
	}
	wt2, err := DeriveWebTunnelKey(string(wtBytes))
	if err != nil {
		t.Fatalf("DeriveWebTunnelKey: %v", err)
	}
	if wt1 != wt2 {
		t.Fatal("DeriveWebTunnelKeyBytes mismatch")
	}

	authTok := []byte("worker-write-token-secret")
	fetchTok := []byte("worker-fetch-token-secret")
	cf := NewCloudflareWorkerProviderBytes("https://example.invalid", authTok)
	cf.SetFetchAuthTokenBytes(fetchTok)
	ZeroizeMemory(authTok)
	ZeroizeMemory(fetchTok)

	snap := cf.snapshot()
	if string(snap.authToken) != "worker-write-token-secret" || string(snap.fetchToken) != "worker-fetch-token-secret" {
		t.Fatalf("snapshot did not retain independent copies after caller zeroize")
	}
	ZeroizeMemory(snap.authToken)
	ZeroizeMemory(snap.fetchToken)

	if err := cf.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	cf.mu.RLock()
	for _, sl := range [][]byte{cf.authTokenBytes, cf.fetchAuthTokenBytes, cf.RevokeCapSecret} {
		for _, b := range sl {
			if b != 0 {
				cf.mu.RUnlock()
				t.Fatal("expected CloudflareWorkerProvider secrets zeroized on Close")
			}
		}
	}
	cf.mu.RUnlock()
}

func TestTicket_PerRelayPins_BinaryRoundtripAndMismatch(t *testing.T) {
	var sess, pk1, pk2, pk3, peerPK, fHash [16]byte
	_ = sess
	var p1, p2, p3, peer, fh [32]byte
	rand.Read(sess[:])
	rand.Read(p1[:])
	rand.Read(p2[:])
	rand.Read(p3[:])
	rand.Read(peer[:])
	rand.Read(fh[:])
	_ = pk1
	_ = pk2
	_ = pk3
	_ = peerPK
	_ = fHash

	tk := Ticket{
		SessionID:    sess,
		RelayAddrs:   []string{"relay1.croc.net:443", "relay2.croc.net:443", "relay3.croc.net:443"},
		RelayPubKeys: [][32]byte{p1, p2, p3},
		PeerPubKey:   peer,
		ExpiresAt:    time.Now().Add(time.Minute).Unix(),
		FileHash:     fh,
	}
	raw, err := tk.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	var dec Ticket
	if err := dec.UnmarshalBinary(raw); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if len(dec.RelayPubKeys) != 3 {
		t.Fatalf("expected 3 per-relay pins, got %d", len(dec.RelayPubKeys))
	}
	got1, ok1 := dec.PinForRelay("relay1.croc.net:443")
	got2, ok2 := dec.PinForRelay("relay2.croc.net:443")
	got3, ok3 := dec.PinForRelay("relay3.croc.net:443")
	if !ok1 || !ok2 || !ok3 || got1 != p1 || got2 != p2 || got3 != p3 {
		t.Fatal("PinForRelay returned wrong SPKI pins after roundtrip")
	}
	if _, ok := dec.PinForRelay("unknown.croc.net:443"); ok {
		t.Fatal("PinForRelay must return false for unlisted relay when RelayPubKeys is populated")
	}

	// VerifyIntegrity phải từ chối khi len(RelayPubKeys) != len(RelayAddrs)
	bad := dec
	bad.RelayPubKeys = [][32]byte{p1, p2}
	if err := bad.VerifyIntegrity(time.Now()); err == nil {
		t.Fatal("expected VerifyIntegrity error on RelayPubKeys length mismatch")
	}
	bad.RelayPubKeys = [][32]byte{p1, {}, p3}
	if err := bad.VerifyIntegrity(time.Now()); err == nil {
		t.Fatal("expected VerifyIntegrity error on zero RelayPubKeys entry")
	}
}

func TestTicketPadding_Uniform512WithPerRelayPins_M1To4(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	sub := "uniform512sub001"

	addrs := []string{
		"relay-edge-01.eu-central-multi-hop-gateway.example.net:443",
		"[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8443",
		"ingress-node-02.us-west-2.serverless-tunnel.example.org:443",
		"[2606:4700:4700:0000:0000:0000:0000:1111]:443",
	}
	for rc := 1; rc <= 4; rc++ {
		tk := sampleTicket()
		tk.RelayAddrs = addrs[:rc]
		tk.RelayPubKeys = make([][32]byte, rc)
		for i := 0; i < rc; i++ {
			rand.Read(tk.RelayPubKeys[i][:])
		}
		tk.RelayPubKey = tk.RelayPubKeys[0]
		et, err := EncryptTicket(tk, encKey, authKey, sub)
		if err != nil {
			t.Fatalf("EncryptTicket(%d) failed: %v", rc, err)
		}
		if len(et.Ciphertext) != 528 {
			t.Fatalf("relayCount=%d with RelayPubKeys: expected 528B uniform ciphertext, got %d", rc, len(et.Ciphertext))
		}
		dec, err := DecryptTicket(et, encKey, authKey, sub)
		if err != nil || len(dec.RelayPubKeys) != rc {
			t.Fatalf("DecryptTicket(%d) failed: err=%v pins=%d", rc, err, len(dec.RelayPubKeys))
		}
	}
}

func TestSSRF_DNSRebindingControl_And_PrivateRanges(t *testing.T) {
	disallowed := []string{
		"127.0.0.1", "127.0.1.1", "::1", "10.0.0.5", "172.16.4.2",
		"192.168.10.20", "169.254.169.254", "fe80::1", "100.64.0.1",
		"100.127.255.254", "fc00::1", "fd12:3456::1", "0.0.0.0", "::",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1",
	}
	for _, s := range disallowed {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("failed to parse IP %q", s)
		}
		if !IsDisallowedIP(ip) {
			t.Fatalf("expected IsDisallowedIP(%s) = true", s)
		}
	}
	for _, pub := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if IsDisallowedIP(net.ParseIP(pub)) {
			t.Fatalf("expected public IP %s to be allowed", pub)
		}
	}

	// Dịch vụ nội bộ giả định lắng nghe tại 127.0.0.1 + DNS rebinding trả A=127.0.0.1 cho tên miền ngoài
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			c.Close()
		}
	}()

	dnsPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp mock dns: %v", err)
	}
	defer dnsPC.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rerr := dnsPC.ReadFrom(buf)
			if rerr != nil || n < 12 {
				return
			}
			// Trả DNS Response QR=1 với A record = 127.0.0.1 cho mọi câu hỏi
			var resp bytes.Buffer
			resp.Write(buf[:2])                                         // TxID
			resp.Write([]byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0}) // 1 Q, 1 A
			// Chép nguyên QNAME + QTYPE + QCLASS từ request
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			qEnd++ // null byte
			if qEnd+4 > n {
				continue
			}
			resp.Write(buf[12 : qEnd+4])
			// Answer: pointer 0xc00c, A (1), IN (1), TTL 1, RDLEN 4, 127.0.0.1
			resp.Write([]byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 127, 0, 0, 1})
			_, _ = dnsPC.WriteTo(resp.Bytes(), addr)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if err := ValidateRelayAddr("rebind.public.example:"+port, true); err != nil {
		t.Fatalf("hostname before resolution passes ValidateRelayAddr: %v", err)
	}

	rebindDialer := NewSSRFSafeDialer(2*time.Second, false)
	rebindDialer.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "udp", dnsPC.LocalAddr().String())
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, derr := rebindDialer.DialContext(ctx, "tcp", net.JoinHostPort("rebind.public.example", port)); derr == nil {
		c.Close()
		t.Fatal("SSRFSafeDialer must block connection after DNS rebinds public hostname to 127.0.0.1")
	}

	// allowPrivate = true cho phép dial nội bộ (phục vụ test/local)
	localDialer := NewSSRFSafeDialer(2*time.Second, true)
	c2, err := localDialer.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("NewSSRFSafeDialer(allowPrivate=true) failed: %v", err)
	}
	c2.Close()
}

func TestDNSTXTProvider_DoHFailClosed_And_CanaryAbort(t *testing.T) {
	// Lắng nghe UDP giả tại loopback để kiểm tra không bao giờ rò rỉ fallback UDP/53 khi DoH lỗi
	udpTrap, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer udpTrap.Close()

	udpPackets := make(chan []byte, 4)
	go func() {
		buf := make([]byte, 512)
		for {
			n, _, rerr := udpTrap.ReadFrom(buf)
			if rerr != nil {
				return
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			select {
			case udpPackets <- cp:
			default:
			}
		}
	}()

	failingDoH := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream failure", http.StatusServiceUnavailable)
	}))
	defer failingDoH.Close()

	prov := NewDNSTXTProvider("ddr.croc.network", "", udpTrap.LocalAddr().String(), 500*time.Millisecond)
	defer prov.Close()
	prov.DoHEndpoints = []string{failingDoH.URL + "/dns-query"}
	prov.HTTPClient = failingDoH.Client()
	// AllowDoHToUDPFallback phải mặc định false
	if prov.AllowDoHToUDPFallback {
		t.Fatal("AllowDoHToUDPFallback must default to false (fail-closed)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := prov.FetchTicket(ctx, "validsublabel01"); err == nil {
		t.Fatal("expected DoH failure to fail closed without falling back to UDP")
	}
	select {
	case pkt := <-udpPackets:
		t.Fatalf("silent downgrade to plaintext UDP occurred (%d bytes sent despite AllowDoHToUDPFallback=false)", len(pkt))
	case <-time.After(120 * time.Millisecond):
	}

	// Canary detection via local cache/DoH server: trả về bản ghi chứa marker "blockpage" -> phải từ chối FetchTicket
	canaryFQDN := "canary.croc.network"
	canaryDoH := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqWire, _ := io.ReadAll(r.Body)
		if len(reqWire) < 12 {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		var resp bytes.Buffer
		resp.Write(reqWire[:2])
		resp.Write([]byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0})
		_ = writeDNSName(&resp, canaryFQDN)
		resp.Write([]byte{0x00, 0x10, 0x00, 0x01})
		_ = writeDNSName(&resp, canaryFQDN)
		txt := "isp-blockpage-sinkhole-detected"
		resp.Write([]byte{0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60})
		_ = binary.Write(&resp, binary.BigEndian, uint16(1+len(txt)))
		resp.WriteByte(byte(len(txt)))
		resp.WriteString(txt)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp.Bytes())
	}))
	defer canaryDoH.Close()

	prov.DoHEndpoints = []string{canaryDoH.URL + "/dns-query"}
	prov.HTTPClient = canaryDoH.Client()
	prov.CanaryDomain = canaryFQDN
	prov.CanaryForbidden = []string{"blockpage", "sinkhole"}
	prov.localCache.Store("subok001.ddr.croc.network", ttlCacheEntry{
		chunks:    []string{"unused"},
		expiresAt: time.Now().Add(time.Minute),
	})
	if _, err := prov.FetchTicket(ctx, "subok001"); err == nil {
		t.Fatal("FetchTicket must abort when canary FQDN reports forbidden hijacking marker")
	}
}

func TestDNSTXTProvider_PerChunkHMAC_AntiShadowing_150Forged(t *testing.T) {
	masterPRK, err := DeriveMasterPRKBytes([]byte("per-chunk-mac-passphrase-2026"))
	if err != nil {
		t.Fatalf("DeriveMasterPRKBytes: %v", err)
	}
	defer ZeroizeMemory(masterPRK)
	epoch := time.Now().Unix() / 300
	encKey, authKey, subKey, _, sub, err := DeriveDDRAndTransferKeysFromPRK(masterPRK, epoch)
	if err != nil {
		t.Fatalf("DeriveDDRAndTransferKeysFromPRK: %v", err)
	}
	defer ZeroizeMemory(encKey)
	defer ZeroizeMemory(authKey)
	defer ZeroizeMemory(subKey)

	tk := sampleTicket()
	realET, err := EncryptTicket(tk, encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket: %v", err)
	}

	prov := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	defer prov.Close()

	authCtx, cleanup := WithDDRChunkAuth(context.Background(), subKey, epoch)
	defer cleanup()

	if _, err := prov.PublishTicket(authCtx, sub, realET); err != nil {
		t.Fatalf("PublishTicket: %v", err)
	}
	val, ok := prov.localCache.Load(sub + ".ddr.croc.network")
	if !ok {
		t.Fatal("missing localCache entry")
	}
	validChunks := val.(ttlCacheEntry).chunks

	// Bơm 160 bản ghi TXT giả mạo cả v1 lẫn v2 (sai MAC / sai chunkKey) trước các mảnh hợp lệ
	wrongSubKey := make([]byte, 32)
	rand.Read(wrongSubKey)
	attackerChunkKey := DeriveChunkMACKey(wrongSubKey, epoch)
	defer ZeroizeMemory(attackerChunkKey)

	var flooded []string
	for i := 0; i < 80; i++ {
		var s [16]byte
		var n [12]byte
		var h [32]byte
		rand.Read(s[:])
		rand.Read(n[:])
		rand.Read(h[:])
		fakeET := EncryptedTicket{
			Version:    0x01,
			SessionID:  s,
			Nonce:      n,
			Ciphertext: bytes.Repeat([]byte{byte(i)}, 528),
			HMAC:       h,
		}
		// 1. Giả mạo v1 không có MAC
		v1Chunks := splitWireIntoChunksForTot(fakeET, 4)
		flooded = append(flooded, v1Chunks[i%4])
		// 2. Giả mạo v2 sai HMAC mảnh
		rawPayload := make([]byte, 170)
		rand.Read(rawPayload)
		hdr := byte(((i % 4) << 4) | 3)
		badTag := computeChunkMAC(attackerChunkKey, sub, epoch, hdr, rawPayload)
		var v2 []byte
		v2 = append(v2, chunkFormatV2Magic, hdr)
		v2 = append(v2, badTag[:]...)
		v2 = append(v2, rawPayload...)
		flooded = append(flooded, base64.RawURLEncoding.EncodeToString(v2))
	}
	flooded = append(flooded, validChunks...)

	prov.localCache.Store(sub+".ddr.croc.network", ttlCacheEntry{
		chunks:    flooded,
		expiresAt: time.Now().Add(time.Minute),
	})

	got, err := prov.FetchVerifiedTicket(authCtx, sub, authKey)
	if err != nil {
		t.Fatalf("FetchVerifiedTicket with per-chunk MAC failed under 160 forged TXT records: %v", err)
	}
	if got.SessionID != realET.SessionID || !bytes.Equal(got.Ciphertext, realET.Ciphertext) {
		t.Fatal("recovered ticket mismatch under 160 forged TXT records")
	}
}

func TestP1_SSRF_DoH_Worker_UDP_And_Redirect302_Blocked(t *testing.T) {
	// 1. CloudflareWorkerProvider với BlockPrivateIPs=true chặn kết nối tới loopback/RFC1918
	edgeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ticket/r1" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer edgeSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var sess [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sess[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])
	et := EncryptedTicket{
		Version:    0x01,
		SessionID:  sess,
		Nonce:      nonce,
		Ciphertext: bytes.Repeat([]byte("A"), 528),
		HMAC:       hmacTag,
	}

	cfStrict := NewCloudflareWorkerProvider(edgeSrv.URL, "tok")
	if !cfStrict.BlockPrivateIPs {
		t.Fatal("NewCloudflareWorkerProvider must default BlockPrivateIPs to true (fail-closed MED-04)")
	}
	if _, err := cfStrict.PublishTicket(ctx, "ssrf1", et); err == nil || !strings.Contains(err.Error(), "ssrf control") {
		t.Fatalf("expected Worker HTTP transport with BlockPrivateIPs=true to block loopback, got: %v", err)
	}

	// 2. CheckRedirect & SessionTicketsDisabled của NewHardenedHTTPClient (MED-04)
	hCli := NewHardenedHTTPClient(2*time.Second, true, nil)
	if tr, ok := hCli.Transport.(*http.Transport); !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.SessionTicketsDisabled {
		t.Fatal("NewSSRFGuardedHTTPClient must enable SessionTicketsDisabled=true (MED-04)")
	}
	for _, evilTarget := range []string{"http://127.0.0.1:8080/admin", "http://169.254.169.254/latest/meta-data/"} {
		req, _ := http.NewRequest(http.MethodGet, evilTarget, nil)
		if rerr := hCli.CheckRedirect(req, nil); rerr == nil || !strings.Contains(rerr.Error(), "ssrf redirect blocked") {
			t.Fatalf("expected CheckRedirect to block SSRF target %s, got: %v", evilTarget, rerr)
		}
	}

	// 3. DNSTXTProvider mặc định BlockPrivateIPs=true chặn DoH HTTP tới loopback lẫn UDP PrimaryDNS/ResolverIP tới loopback
	dohProv := NewDNSTXTProvider("ddr.croc.network", edgeSrv.Listener.Addr().String(), edgeSrv.Listener.Addr().String(), time.Second)
	if !dohProv.BlockPrivateIPs {
		t.Fatal("NewDNSTXTProvider must default BlockPrivateIPs to true (fail-closed MED-04)")
	}
	dohProv.DoHEndpoints = []string{edgeSrv.URL + "/dns-query"}
	if _, err := dohProv.FetchTicket(ctx, "ssrf2"); err == nil || !strings.Contains(err.Error(), "ssrf control") {
		t.Fatalf("expected DoH HTTP transport with BlockPrivateIPs=true to block loopback, got: %v", err)
	}

	dohProv.DoHEndpoints = nil
	if _, err := dohProv.FetchTicket(ctx, "ssrf3"); err == nil || !strings.Contains(err.Error(), "ssrf control") {
		t.Fatalf("expected UDP ResolverIP with BlockPrivateIPs=true to block loopback, got: %v", err)
	}
	if _, err := dohProv.PublishTicket(ctx, "ssrf4", et); err == nil || !strings.Contains(err.Error(), "ssrf control") {
		t.Fatalf("expected UDP PrimaryDNS RFC2136 with BlockPrivateIPs=true to block loopback, got: %v", err)
	}
	if err := dohProv.CheckCanary(ctx, "canary.ddr.croc.network", []string{"sinkhole"}); err == nil || !strings.Contains(err.Error(), "ssrf control") {
		t.Fatalf("expected CheckCanary UDP dialer with BlockPrivateIPs=true to block loopback, got: %v", err)
	}
}

func TestAudit_AUD_C01_OdometerBudgetCaps2Pow80CombinatorialLoop(t *testing.T) {
	p := &DNSTXTProvider{BaseDomain: "ddr.croc.network"}
	_, authKey, _, _, err := DeriveDDRKeys("audit-c01-phrase", 12345)
	if err != nil {
		t.Fatalf("DeriveDDRKeys: %v", err)
	}
	defer ZeroizeMemory(authKey)

	// 16 indices * 32 variants = 32^16 = 2^80 combinations if odometer fails to count length-mismatched skips
	groups := map[int]map[int][][]byte{16: make(map[int][][]byte)}
	for idx := 0; idx < 16; idx++ {
		for v := 0; v < 32; v++ {
			var chunk []byte
			if idx == 0 {
				// Valid header declaring ctLen = 1400 (expLen = 1463), while total chunk length = 16*20 != 1463
				chunk = make([]byte, 35)
				chunk[0] = 0x01
				chunk[29] = byte(1400 >> 8)
				chunk[30] = byte(1400 & 0xff)
				chunk[31] = byte(v)
			} else {
				chunk = []byte{byte(idx), byte(v), 0xaa, 0xbb}
			}
			groups[16][idx] = append(groups[16][idx], chunk)
		}
	}

	start := time.Now()
	_, err = p.verifyCandidateGroups(nil, groups, authKey)
	el := time.Since(start)
	if err == nil {
		t.Fatal("expected error for forged tot=16 candidate matrix")
	}
	if el > 500*time.Millisecond {
		t.Fatalf("verifyCandidateGroups exceeded odometer DoS budget: took %v (max <500ms)", el)
	}
}

func TestAudit_AUD_M01_SpecialIPs_ZoneID_HTTPSScheme_And_NilGuardFailClosed(t *testing.T) {
	// 1. Disallowed special IPv4/IPv6 ranges
	for _, s := range []string{"0.0.0.1", "198.18.0.1", "240.0.0.1", "64:ff9b::1", "::127.0.0.1"} {
		ip := net.ParseIP(s)
		if ip == nil || !IsDisallowedIP(ip) {
			t.Fatalf("expected IsDisallowedIP(%s) = true", s)
		}
	}
	// 2. Zone ID bypass and cleartext http:// scheme rejection
	for _, rawU := range []string{
		"http://[::1%25eth0]:8080/x",
		"http://8.8.8.8/dns-query",
		"https://[::1%25eth0]:8443/x",
	} {
		u, _ := url.Parse(rawU)
		if err := ValidateHTTPTargetHost(u, true); err == nil {
			t.Fatalf("expected ValidateHTTPTargetHost(%s, true) error", rawU)
		}
	}
	// 3. NewSSRFGuardedHTTPClient with nil callback must fail-closed (block private)
	cli := NewSSRFGuardedHTTPClient(time.Second, nil, nil)
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:443/", nil)
	if err := cli.CheckRedirect(req, nil); err == nil {
		t.Fatal("expected nil blockPrivateFn to default fail-closed")
	}
}

func TestDDR_AuditFixes_TSIGRaceAndZeroKeyAfterClose(t *testing.T) {
	prov := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	prov.TSIGKeyName = "key.ddr.croc.network"
	prov.TSIGSecret = bytes.Repeat([]byte{0x42}, 32)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, _, _ = prov.buildDynamicUpdatePacket("sub.ddr.croc.network", []string{"abc"}, 60, false)
		}
	}()
	go func() {
		defer wg.Done()
		_ = prov.Close()
	}()
	wg.Wait()

	if prov.TSIGSecret != nil {
		t.Fatal("expected DNSTXTProvider.Close() to nil TSIGSecret after ZeroizeMemory")
	}
	pkt, _, err := prov.buildDynamicUpdatePacket("sub.ddr.croc.network", []string{"abc"}, 60, false)
	if err != nil {
		t.Fatalf("buildDynamicUpdatePacket after Close: %v", err)
	}
	if _, err := parseLastTSIGRR(pkt); err == nil {
		t.Fatal("expected no TSIG RR signed with all-zero secret after Close()")
	}

	cf := NewCloudflareWorkerProvider("https://example.invalid", "tok")
	cf.BlockPrivateIPs = false
	cf.RevokeCapSecret = bytes.Repeat([]byte{0x77}, 32)
	_ = cf.Close()
	if cf.RevokeCapSecret != nil {
		t.Fatal("expected CloudflareWorkerProvider.Close() to nil RevokeCapSecret")
	}
}

func TestDDR_AuditFixes_DNSTCPDial_V2WithoutAuthCtx_LocalCacheOrder_SSRFCustomClient(t *testing.T) {
	if got := resolveDNSDialNetwork("tcp"); got != "tcp" {
		t.Fatalf("resolveDNSDialNetwork(tcp) = %s", got)
	}
	if got := resolveDNSDialNetwork("tcp6"); got != "tcp6" {
		t.Fatalf("resolveDNSDialNetwork(tcp6) = %s", got)
	}
	if got := resolveDNSDialNetwork("invalid"); got != "udp" {
		t.Fatalf("resolveDNSDialNetwork(invalid) = %s", got)
	}

	// 1. Vé V2 (0xC2) phát hành qua WithDDRChunkAuth phải đọc được bởi FetchVerifiedTicket kể cả khi không truyền WithDDRChunkAuth
	subKey := bytes.Repeat([]byte{0x11}, 32)
	authKey := bytes.Repeat([]byte{0x22}, 32)
	encKey := bytes.Repeat([]byte{0x33}, 32)
	epoch := int64(1000)

	tk := Ticket{
		ExpiresAt: time.Now().Add(45 * time.Second).Unix(),
		RelayAddrs: []string{
			"relay1.example:443",
			"relay2.example:443",
		},
	}
	_, _ = rand.Read(tk.SessionID[:])
	_, _ = rand.Read(tk.PeerPubKey[:])
	_, _ = rand.Read(tk.RelayPubKey[:])
	_, _ = rand.Read(tk.FileHash[:])
	et, err := EncryptTicket(tk, encKey, authKey, "abcd1234")
	if err != nil {
		t.Fatalf("EncryptTicket: %v", err)
	}

	pubCtx, pubCancel := WithDDRChunkAuth(context.Background(), subKey, epoch)
	defer pubCancel()
	prov := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	if _, err := prov.PublishTicket(pubCtx, "abcd1234", et); err != nil {
		t.Fatalf("PublishTicket V2: %v", err)
	}
	gotNoChunkAuth, err := prov.FetchVerifiedTicket(context.Background(), "abcd1234", authKey)
	if err != nil {
		t.Fatalf("FetchVerifiedTicket without chunk auth failed on V2 records: %v", err)
	}
	if gotNoChunkAuth.SessionID != et.SessionID {
		t.Fatalf("SessionID mismatch: got %x want %x", gotNoChunkAuth.SessionID, et.SessionID)
	}

	// 2. PublishTicket lỗi RFC 2136 UPDATE không được ghi vé ảo vào localCache
	failDNS := NewDNSTXTProvider("ddr.croc.network", "127.0.0.1:1", "", 150*time.Millisecond)
	failDNS.BlockPrivateIPs = false
	if _, err := failDNS.PublishTicket(context.Background(), "badpub1", et); err == nil {
		t.Fatal("expected PublishTicket with unreachable PrimaryDNS to fail")
	}
	if _, ok := failDNS.localCache.Load("badpub1.ddr.croc.network"); ok {
		t.Fatal("PublishTicket must NOT populate localCache when RFC 2136 UPDATE fails")
	}

	// 3. Fallback DNS-over-TCP khi UDP trả về cờ TC=1
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("Listen tcp same port: %v", err)
	}
	defer ln.Close()

	val, _ := prov.localCache.Load("abcd1234.ddr.croc.network")
	chunks := val.(ttlCacheEntry).chunks
	buildDNSResp := func(q []byte, truncated bool, txts []string) []byte {
		var out bytes.Buffer
		out.Write(q[:2]) // txID
		flags := uint16(0x8180)
		if truncated {
			flags |= 0x0200 // TC=1
		}
		var b2 [2]byte
		binary.BigEndian.PutUint16(b2[:], flags)
		out.Write(b2[:])
		out.Write([]byte{0x00, 0x01}) // QDCOUNT=1
		if truncated {
			out.Write([]byte{0x00, 0x00}) // ANCOUNT=0
		} else {
			binary.BigEndian.PutUint16(b2[:], uint16(len(txts)))
			out.Write(b2[:])
		}
		out.Write([]byte{0x00, 0x00, 0x00, 0x00}) // NS/AR=0
		// Copy question
		pos := 12
		for pos < len(q) && q[pos] != 0 {
			l := int(q[pos])
			pos += 1 + l
		}
		pos += 5 // null + qtype + qclass
		if pos > len(q) {
			pos = len(q)
		}
		out.Write(q[12:pos])
		if !truncated {
			for _, rec := range txts {
				out.Write([]byte{0xC0, 0x0C})             // Pointer to QNAME
				out.Write([]byte{0x00, 0x10, 0x00, 0x01}) // TXT, IN
				out.Write([]byte{0x00, 0x00, 0x00, 0x3C}) // TTL=60
				rb := []byte(rec)
				binary.BigEndian.PutUint16(b2[:], uint16(1+len(rb)))
				out.Write(b2[:])
				out.WriteByte(byte(len(rb)))
				out.Write(rb)
			}
		}
		return out.Bytes()
	}

	go func() {
		buf := make([]byte, 2048)
		n, raddr, uerr := pc.ReadFrom(buf)
		if uerr == nil && n >= 12 {
			_, _ = pc.WriteTo(buildDNSResp(buf[:n], true, nil), raddr)
		}
	}()
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		var lenBuf [2]byte
		if _, rerr := io.ReadFull(c, lenBuf[:]); rerr != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		q := make([]byte, qLen)
		if _, rerr := io.ReadFull(c, q); rerr != nil {
			return
		}
		resp := buildDNSResp(q, false, chunks)
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
		_, _ = c.Write(lenBuf[:])
		_, _ = c.Write(resp)
	}()

	tcpProv := NewDNSTXTProvider("ddr.croc.network", "", pc.LocalAddr().String(), 2*time.Second)
	tcpProv.BlockPrivateIPs = false
	tcpTicket, err := tcpProv.FetchVerifiedTicket(context.Background(), "abcd1234", authKey)
	if err != nil {
		t.Fatalf("FetchVerifiedTicket over TCP fallback failed: %v", err)
	}
	if tcpTicket.SessionID != et.SessionID {
		t.Fatalf("TCP fallback ticket SessionID mismatch")
	}

	// 4. Thay HTTPClient tùy biến nhưng giữ BlockPrivateIPs=true vẫn chặn http://169.254.169.254/
	ssrfDNS := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	ssrfDNS.HTTPClient = &http.Client{Timeout: time.Second}
	ssrfDNS.DoHEndpoints = []string{"http://169.254.169.254/latest/meta-data/"}
	if _, err := ssrfDNS.FetchTicket(context.Background(), "abcd1234"); err == nil || !strings.Contains(err.Error(), "ssrf control") {
		t.Fatalf("expected SSRF block with custom HTTPClient on DoH, got: %v", err)
	}

	ssrfCF := NewCloudflareWorkerProvider("http://169.254.169.254/latest", "tok")
	if _, err := ssrfCF.doWithRetry(context.Background(), &http.Client{Timeout: time.Second}, time.Millisecond, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	}); err == nil || !strings.Contains(err.Error(), "ssrf control") {
		t.Fatalf("expected SSRF block with custom HTTPClient on Worker, got: %v", err)
	}
}

func TestDDR_AuditFixes_SessionReplayCache_IsSeen_And_FullCapacityNoScan(t *testing.T) {
	cache := NewSessionReplayCache(5*time.Minute, 50)
	var id1 [16]byte
	id1[0] = 1
	now := time.Now()
	if cache.IsSeen(id1, now) {
		t.Fatal("IsSeen must return false before recording")
	}
	if !cache.CheckAndRecord(id1, now) {
		t.Fatal("first CheckAndRecord must succeed")
	}
	if !cache.IsSeen(id1, now) {
		t.Fatal("IsSeen must return true after CheckAndRecord")
	}
	for i := 0; i < 300; i++ {
		var id [16]byte
		binary.BigEndian.PutUint64(id[:8], uint64(i+10))
		if !cache.CheckAndRecord(id, now.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("CheckAndRecord(%d) unexpectedly failed", i)
		}
	}
	cache.mu.Lock()
	sz := len(cache.seen)
	cache.mu.Unlock()
	if sz > 50 {
		t.Fatalf("SessionReplayCache exceeded maxEntries=50: got %d", sz)
	}
}

func TestDDR_InteractionFixes_ReadOnlyDNSPublish_And_PartialRevoke(t *testing.T) {
	ctx := context.Background()
	sub := "interact01"
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	et, err := EncryptTicket(sampleTicket(), encKey, authKey, sub)
	if err != nil {
		t.Fatalf("EncryptTicket: %v", err)
	}

	// 1a. DNSTXTProvider chỉ có DoH (không có PrimaryDNS) phải từ chối PublishTicket thay vì thành công giả cục bộ.
	roDoH := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	roDoH.DoHEndpoints = []string{"https://dns.google/dns-query"}
	if _, err := roDoH.PublishTicket(ctx, sub, et); err == nil {
		t.Fatal("expected read-only DoH provider without PrimaryDNS to reject PublishTicket")
	}

	// 1b. DNSTXTProvider chỉ có ResolverIP kèm RequirePrimaryDNS=true cũng phải từ chối PublishTicket.
	roRes := NewDNSTXTProvider("ddr.croc.network", "", "1.1.1.1:53", time.Second)
	roRes.RequirePrimaryDNS = true
	if _, err := roRes.PublishTicket(ctx, sub, et); err == nil {
		t.Fatal("expected read-only ResolverIP provider with RequirePrimaryDNS to reject PublishTicket")
	}

	// 1c. Khi chạy chung MultiProviderResolver với Worker bị lỗi, không được báo PublishTicket thành công giả.
	multiRo := NewMultiProviderResolver(roDoH, &failingDDRProvider{err: errors.New("worker blocked")})
	if _, err := multiRo.PublishTicket(ctx, sub, et); err == nil {
		t.Fatal("expected MultiProviderResolver.PublishTicket to fail when DoH is read-only and Worker fails")
	}

	// 1d. Pure in-memory DNSTXTProvider (không PrimaryDNS, không DoH, không ResolverIP) vẫn hoạt động cho local tests.
	memDNS := NewDNSTXTProvider("ddr.croc.network", "", "", time.Second)
	if _, err := memDNS.PublishTicket(ctx, sub, et); err != nil {
		t.Fatalf("in-memory DNSTXTProvider.PublishTicket failed: %v", err)
	}

	// 2a. MultiProviderResolver.RevokeTicket khi 1/2 thành công -> trả *PartialRevokeError (Succeeded=1, Total=2).
	partialMulti := NewMultiProviderResolver(&failingDDRProvider{err: errors.New("censored channel")}, memDNS)
	revErr := partialMulti.RevokeTicket(ctx, sub)
	var partial *PartialRevokeError
	if !errors.As(revErr, &partial) || partial.Succeeded != 1 || partial.Total != 2 {
		t.Fatalf("expected *PartialRevokeError{1/2}, got: %v", revErr)
	}
	if !strings.Contains(partial.Error(), "1/2") || partial.Unwrap() == nil {
		t.Fatalf("unexpected PartialRevokeError formatting/unwrap: %v", partial)
	}

	// 2b. Khi tất cả provider lỗi -> KHÔNG trả *PartialRevokeError.
	allFailMulti := NewMultiProviderResolver(&failingDDRProvider{err: errors.New("down1")}, &failingDDRProvider{err: errors.New("down2")})
	allErr := allFailMulti.RevokeTicket(ctx, sub)
	var partialNone *PartialRevokeError
	if allErr == nil || errors.As(allErr, &partialNone) {
		t.Fatalf("expected non-PartialRevokeError when all providers fail, got: %v", allErr)
	}
}


// appendResponseTSIG ký phản hồi DNS Update theo RFC 8945 §4.2 dựa trên Request MAC (chỉ dùng cho kiểm thử).
func appendResponseTSIG(resp, reqPkt []byte, keyName string, secret []byte, signTime time.Time) ([]byte, error) {
	return appendResponseTSIGWithFudge(resp, reqPkt, keyName, secret, signTime, defaultTSIGFudge)
}

func parseTXTRecords(resp []byte, expectedTxID [2]byte) ([]string, error) {
	return parseTXTRecordsForFQDN(resp, expectedTxID, "")
}
