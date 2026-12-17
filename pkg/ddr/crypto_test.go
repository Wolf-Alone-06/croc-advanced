package ddr

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleTicket() Ticket {
	var sessionID, relayPubKey, peerPubKey, fileHash [32]byte
	rand.Read(sessionID[:16])
	rand.Read(relayPubKey[:])
	rand.Read(peerPubKey[:])
	rand.Read(fileHash[:])

	var sess16 [16]byte
	copy(sess16[:], sessionID[:16])

	return Ticket{
		SessionID:   sess16,
		RelayAddrs:  []string{"relay1.croc.network:443", "relay2.croc.network:443"},
		RelayPubKey: relayPubKey,
		PeerPubKey:  peerPubKey,
		ExpiresAt:   time.Now().Unix() + 300,
		FileHash:    fileHash,
	}
}

func TestDeriveDDRKeys(t *testing.T) {
	passphrase := "correct-horse-battery-staple"
	epoch := time.Now().Unix() / 300

	encKey, authKey, subKey, subdomain, err := DeriveDDRKeys(passphrase, epoch)
	if err != nil {
		t.Fatalf("DeriveDDRKeys failed: %v", err)
	}

	if len(encKey) != 32 || len(authKey) != 32 || len(subKey) != 32 {
		t.Fatalf("Keys must be 32 bytes: enc=%d, auth=%d, sub=%d", len(encKey), len(authKey), len(subKey))
	}
	if len(subdomain) != 20 {
		t.Fatalf("Subdomain should be 20 hex chars: got %s (len %d)", subdomain, len(subdomain))
	}

	// Tính tất định: cùng passphrase + epoch phải cho cùng kết quả
	e2, a2, s2, sub2, err := DeriveDDRKeys(passphrase, epoch)
	if err != nil {
		t.Fatalf("Re-derivation failed: %v", err)
	}
	if !bytes.Equal(encKey, e2) || !bytes.Equal(authKey, a2) || !bytes.Equal(subKey, s2) || subdomain != sub2 {
		t.Fatal("Derivation must be deterministic for identical inputs")
	}

	// Đổi Epoch: Subdomain phải đổi (chống theo dõi liên Epoch)
	_, _, _, subDifferentEpoch, _ := DeriveDDRKeys(passphrase, epoch+1)
	if subdomain == subDifferentEpoch {
		t.Fatal("Subdomain must change when epoch advances")
	}

	// Passphrase rỗng phải báo lỗi
	if _, _, _, _, err := DeriveDDRKeys("", epoch); err == nil {
		t.Fatal("Empty passphrase should return error")
	}
}

func TestZeroizeMemory(t *testing.T) {
	secret := []byte("highly-sensitive-key-material-2026")
	ZeroizeMemory(secret)
	for i, b := range secret {
		if b != 0 {
			t.Fatalf("Byte at index %d was not zeroized (found %d)", i, b)
		}
	}
}

func TestTicket_EncryptDecryptRoundtrip(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)

	subdomain := "a1b2c3d4e5f60718"
	origTicket := sampleTicket()

	encTicket, err := EncryptTicket(origTicket, encKey, authKey, subdomain)
	if err != nil {
		t.Fatalf("EncryptTicket failed: %v", err)
	}

	if encTicket.Version != 0x01 {
		t.Fatalf("Expected version 0x01, got 0x%02x", encTicket.Version)
	}
	if encTicket.SessionID != origTicket.SessionID {
		t.Fatal("SessionID mismatch")
	}

	// Giải mã với đúng khóa và đúng subdomain
	decrypted, err := DecryptTicket(encTicket, encKey, authKey, subdomain)
	if err != nil {
		t.Fatalf("DecryptTicket failed: %v", err)
	}
	if decrypted.SessionID != origTicket.SessionID || decrypted.ExpiresAt != origTicket.ExpiresAt ||
		decrypted.FileHash != origTicket.FileHash || len(decrypted.RelayAddrs) != len(origTicket.RelayAddrs) {
		t.Fatal("Decrypted ticket content does not match original")
	}
}

func TestTicket_SecurityProtections(t *testing.T) {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)

	subdomain := "a1b2c3d4e5f60718"
	origTicket := sampleTicket()

	encTicket, err := EncryptTicket(origTicket, encKey, authKey, subdomain)
	if err != nil {
		t.Fatalf("EncryptTicket failed: %v", err)
	}

	// 1. Chống cấy ghép liên Epoch (Cross-Epoch Transplant): đổi Subdomain
	if _, err := DecryptTicket(encTicket, encKey, authKey, "diff-subdomain-99"); err == nil {
		t.Fatal("DecryptTicket must fail when subdomain is tampered")
	}

	// 2. Chống giả mạo HMAC: đổi 1 byte trong Ciphertext
	tamperedTicket := encTicket
	tamperedTicket.Ciphertext = make([]byte, len(encTicket.Ciphertext))
	copy(tamperedTicket.Ciphertext, encTicket.Ciphertext)
	tamperedTicket.Ciphertext[0] ^= 0xff

	if _, err := DecryptTicket(tamperedTicket, encKey, authKey, subdomain); err == nil {
		t.Fatal("DecryptTicket must fail when Ciphertext is altered (HMAC check)")
	}

	// 3. Khóa sai
	wrongKey := make([]byte, 32)
	rand.Read(wrongKey)
	if _, err := DecryptTicket(encTicket, wrongKey, authKey, subdomain); err == nil {
		t.Fatal("DecryptTicket must fail with wrong encryption key")
	}
}

func TestWireFormat_MarshalUnmarshal(t *testing.T) {
	var sessionID [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sessionID[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])

	ciphertext := bytes.Repeat([]byte{0xaa}, 120)

	et := EncryptedTicket{
		Version:    0x01,
		SessionID:  sessionID,
		Nonce:      nonce,
		Ciphertext: ciphertext,
		HMAC:       hmacTag,
	}

	wireBytes, err := et.MarshalWire()
	if err != nil {
		t.Fatalf("MarshalWire failed: %v", err)
	}

	expectedLen := 1 + 16 + 12 + 2 + len(ciphertext) + 32
	if len(wireBytes) != expectedLen {
		t.Fatalf("WireBytes len mismatch: expected %d, got %d", expectedLen, len(wireBytes))
	}

	var parsed EncryptedTicket
	if err := parsed.UnmarshalWire(wireBytes); err != nil {
		t.Fatalf("UnmarshalWire failed: %v", err)
	}

	if parsed.Version != et.Version || parsed.SessionID != et.SessionID ||
		parsed.Nonce != et.Nonce || !bytes.Equal(parsed.Ciphertext, et.Ciphertext) ||
		parsed.HMAC != et.HMAC {
		t.Fatal("Parsed EncryptedTicket does not match original")
	}

	// Kiểm tra biên: dữ liệu quá ngắn
	if err := parsed.UnmarshalWire(wireBytes[:30]); err == nil {
		t.Fatal("UnmarshalWire should fail on truncated buffer (<63 bytes)")
	}
}

func TestFetchResponse_MarshalUnmarshal(t *testing.T) {
	var sessionID [16]byte
	var nonce [12]byte
	var hmacTag [32]byte
	rand.Read(sessionID[:])
	rand.Read(nonce[:])
	rand.Read(hmacTag[:])

	ciphertext := bytes.Repeat([]byte{0xbb}, 64)
	ticket := EncryptedTicket{
		Version:    0x01,
		SessionID:  sessionID,
		Nonce:      nonce,
		Ciphertext: ciphertext,
		HMAC:       hmacTag,
	}

	status := uint8(0x00) // Success
	ttl := uint32(180)    // 180 seconds

	respBytes, err := MarshalFetchResponse(status, ttl, ticket)
	if err != nil {
		t.Fatalf("MarshalFetchResponse failed: %v", err)
	}

	// 1 (Status) + 3 (TTL) + 63 (Ticket Header/HMAC) + 64 (Ciphertext) = 131 bytes
	expectedTotal := 1 + 3 + 63 + len(ciphertext)
	if len(respBytes) != expectedTotal {
		t.Fatalf("FetchResponse total bytes mismatch: expected %d, got %d", expectedTotal, len(respBytes))
	}

	pStatus, pTTL, pTicket, err := UnmarshalFetchResponse(respBytes)
	if err != nil {
		t.Fatalf("UnmarshalFetchResponse failed: %v", err)
	}

	if pStatus != status || pTTL != ttl {
		t.Fatalf("Status/TTL mismatch: got status=%d ttl=%d", pStatus, pTTL)
	}
	if pTicket.SessionID != ticket.SessionID || !bytes.Equal(pTicket.Ciphertext, ticket.Ciphertext) {
		t.Fatal("Ticket content mismatch in fetch response roundtrip")
	}
}

func TestDeriveWebTunnelKey(t *testing.T) {
	secret := "relay-production-master-secret-2026"
	key, err := DeriveWebTunnelKey(secret)
	if err != nil {
		t.Fatalf("DeriveWebTunnelKey failed: %v", err)
	}

	var zero [32]byte
	if key == zero {
		t.Fatal("Derived WebTunnel key cannot be zero")
	}

	// Tính tất định
	k2, _ := DeriveWebTunnelKey(secret)
	if key != k2 {
		t.Fatal("WebTunnel key derivation must be deterministic")
	}

	// Rỗng phải lỗi
	if _, err := DeriveWebTunnelKey(""); err == nil {
		t.Fatal("Empty relaySecret must fail")
	}
}

func TestTicket_MarshalUnmarshalBinary_AndValidation(t *testing.T) {
	orig := sampleTicket()
	bin, err := orig.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary failed: %v", err)
	}

	var parsed Ticket
	if err := parsed.UnmarshalBinary(bin); err != nil {
		t.Fatalf("UnmarshalBinary failed: %v", err)
	}

	if parsed.SessionID != orig.SessionID || parsed.ExpiresAt != orig.ExpiresAt ||
		parsed.FileHash != orig.FileHash || len(parsed.RelayAddrs) != len(orig.RelayAddrs) {
		t.Fatal("Ticket binary roundtrip mismatch")
	}

	// VerifyIntegrity
	now := time.Now()
	if err := parsed.VerifyIntegrity(now); err != nil {
		t.Fatalf("VerifyIntegrity failed on valid ticket: %v", err)
	}

	// Hết hạn
	future := now.Add(1 * time.Hour)
	if err := parsed.VerifyIntegrity(future); err == nil {
		t.Fatal("VerifyIntegrity should fail on expired ticket")
	}

	// Kiểm tra bắt lỗi SessionID rỗng
	bad := orig
	bad.SessionID = [16]byte{}
	if _, err := bad.MarshalBinary(); err == nil {
		t.Fatal("MarshalBinary should reject empty SessionID")
	}
}

func TestDNSTXTProvider_LocalCache_PublishAndFetch(t *testing.T) {
	provider := &DNSTXTProvider{
		BaseDomain: "ddr.croc.network",
		Timeout:    2 * time.Second,
	}

	var sessionID, nonce, hmacTag [32]byte
	rand.Read(sessionID[:16])
	rand.Read(nonce[:12])
	rand.Read(hmacTag[:])

	var sess16 [16]byte
	copy(sess16[:], sessionID[:16])
	var nonce12 [12]byte
	copy(nonce12[:], nonce[:12])

	et := EncryptedTicket{
		Version:    0x01,
		SessionID:  sess16,
		Nonce:      nonce12,
		Ciphertext: bytes.Repeat([]byte{0x42}, 300), // > 230 bytes để test chia ít nhất 2 chunks
		HMAC:       hmacTag,
	}

	subdomain := "subtest01"
	ctx := context.Background()

	// 1. Publish Ticket
	ttl, err := provider.PublishTicket(ctx, subdomain, et)
	if err != nil {
		t.Fatalf("PublishTicket failed: %v", err)
	}
	if ttl <= 0 {
		t.Fatalf("Expected positive TTL, got %v", ttl)
	}

	// 2. Fetch Ticket từ local cache
	fetched, err := provider.FetchTicket(ctx, subdomain)
	if err != nil {
		t.Fatalf("FetchTicket failed: %v", err)
	}

	if fetched.Version != et.Version || fetched.SessionID != et.SessionID ||
		!bytes.Equal(fetched.Ciphertext, et.Ciphertext) || fetched.HMAC != et.HMAC {
		t.Fatal("Fetched ticket content mismatch with published ticket")
	}

	// 3. Revoke Ticket
	if err := provider.RevokeTicket(ctx, subdomain); err != nil {
		t.Fatalf("RevokeTicket failed: %v", err)
	}

	// 4. Fetch lại sau Revoke -> Phải báo lỗi
	if _, err := provider.FetchTicket(ctx, subdomain); err == nil {
		t.Fatal("FetchTicket should fail after revocation")
	}
}

func TestCloudflareWorkerProvider_MockServer(t *testing.T) {
	storage := make(map[string][]byte)
	var mu sync.Mutex

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 2 || parts[0] != "ticket" {
			http.NotFound(w, r)
			return
		}
		sub := parts[1]

		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			storage[sub] = data
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			data, ok := storage[sub]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write(data)
		case http.MethodDelete:
			delete(storage, sub)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	defer ts.Close()

	cf := NewCloudflareWorkerProvider(ts.URL, "sample-token")
	cf.BlockPrivateIPs = false // Kiểm thử cục bộ httptest trên loopback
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
		Ciphertext: []byte("sample-encrypted-ticket-bytes"),
		HMAC:       hmacTag,
	}

	ctx := context.Background()
	subdomain := "cfsub01"

	// 1. Publish
	ttl, err := cf.PublishTicket(ctx, subdomain, et)
	if err != nil {
		t.Fatalf("PublishTicket to CF mock failed: %v", err)
	}
	if ttl != 60*time.Second {
		t.Fatalf("Expected 60s TTL, got %v", ttl)
	}

	// 2. Fetch
	fetched, err := cf.FetchTicket(ctx, subdomain)
	if err != nil {
		t.Fatalf("FetchTicket from CF mock failed: %v", err)
	}
	if fetched.SessionID != et.SessionID || !bytes.Equal(fetched.Ciphertext, et.Ciphertext) || fetched.HMAC != et.HMAC {
		t.Fatal("Fetched CF ticket mismatch")
	}

	// 3. Revoke
	if err := cf.RevokeTicket(ctx, subdomain); err != nil {
		t.Fatalf("RevokeTicket failed: %v", err)
	}

	// 4. Fetch sau Revoke
	if _, err := cf.FetchTicket(ctx, subdomain); err == nil {
		t.Fatal("FetchTicket should fail after deletion")
	}
}

func TestE2EE_KDF_DeriveTransferPSK_ECDH_And_SessionRevokeSecret(t *testing.T) {
	if _, err := DeriveTransferPSKBytes(nil); err == nil {
		t.Fatal("expected error for empty passphrase")
	}
	psk1, err := DeriveTransferPSKBytes([]byte("test-kdf-passphrase-2026"))
	if err != nil || len(psk1) != 32 {
		t.Fatalf("DeriveTransferPSKBytes failed: len=%d err=%v", len(psk1), err)
	}
	defer ZeroizeMemory(psk1)

	psk2, err := DeriveTransferPSKBytes([]byte("test-kdf-passphrase-2026"))
	if err != nil || !bytes.Equal(psk1, psk2) {
		t.Fatalf("DeriveTransferPSKBytes must be deterministic")
	}
	defer ZeroizeMemory(psk2)

	if DeriveSessionRevokeSecret(nil, 10) != nil {
		t.Fatal("expected nil revoke secret for empty subKey")
	}
	rev1 := DeriveSessionRevokeSecret(psk1, 100)
	rev2 := DeriveSessionRevokeSecret(psk1, 101)
	if len(rev1) != 32 || bytes.Equal(rev1, rev2) {
		t.Fatal("DeriveSessionRevokeSecret must isolate epochs and return 32B")
	}

	sPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sDH, _ := sPriv.ECDH(rPriv.PublicKey())
	rDH, _ := rPriv.ECDH(sPriv.PublicKey())
	var sPub, rPub [32]byte
	copy(sPub[:], sPriv.PublicKey().Bytes())
	copy(rPub[:], rPriv.PublicKey().Bytes())
	var sid [16]byte
	rand.Read(sid[:])

	encA, fecA, err := DeriveE2EEKeysFromECDH(sDH, psk1, sid, sPub, rPub)
	if err != nil {
		t.Fatalf("DeriveE2EEKeysFromECDH(sender): %v", err)
	}
	encB, fecB, err := DeriveE2EEKeysFromECDH(rDH, psk2, sid, sPub, rPub)
	if err != nil {
		t.Fatalf("DeriveE2EEKeysFromECDH(recv): %v", err)
	}
	if !bytes.Equal(encA, encB) || !bytes.Equal(fecA, fecB) || bytes.Equal(encA, fecA) {
		t.Fatal("ECDH session keys must match across peers and keep domain separation")
	}

	// Reject low-order all-zero DH secret & invalid key sizes
	var zero32 [32]byte
	if _, _, err := DeriveE2EEKeysFromECDH(zero32[:], psk1, sid, sPub, rPub); err == nil {
		t.Fatal("must reject all-zero X25519 secret")
	}
	if _, _, err := DeriveE2EEKeysFromECDH(sDH[:16], psk1, sid, sPub, rPub); err == nil {
		t.Fatal("must reject short dhSecret")
	}
	if _, _, err := DeriveE2EEKeysFromECDH(sDH, psk1[:16], sid, sPub, rPub); err == nil {
		t.Fatal("must reject short transferPSK")
	}
}

func TestP2_HybridPQ_KeyDerivation_RevokeCapCleanup_And_EndpointHopping(t *testing.T) {
	// 1. DeriveHybridE2EEKeys (X25519 + ML-KEM-768 + transferPSK)
	psk, err := DeriveTransferPSKBytes([]byte("pq-hybrid-passphrase-2026"))
	if err != nil {
		t.Fatalf("DeriveTransferPSKBytes: %v", err)
	}
	defer ZeroizeMemory(psk)

	sPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sDH, _ := sPriv.ECDH(rPriv.PublicKey())
	rDH, _ := rPriv.ECDH(sPriv.PublicKey())
	var sPub, rPub [32]byte
	copy(sPub[:], sPriv.PublicKey().Bytes())
	copy(rPub[:], rPriv.PublicKey().Bytes())
	var sid [16]byte
	rand.Read(sid[:])

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("mlkem.GenerateKey768: %v", err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	pqSenderSecret, ctBytes := dk.EncapsulationKey().Encapsulate()
	pqRecvSecret, err := dk.Decapsulate(ctBytes)
	if err != nil {
		t.Fatalf("dk.Decapsulate: %v", err)
	}

	encS, fecS, err := DeriveHybridE2EEKeys(sDH, pqSenderSecret, psk, sid, sPub, rPub, ekBytes, ctBytes)
	if err != nil {
		t.Fatalf("DeriveHybridE2EEKeys sender: %v", err)
	}
	encR, fecR, err := DeriveHybridE2EEKeys(rDH, pqRecvSecret, psk, sid, sPub, rPub, ekBytes, ctBytes)
	if err != nil {
		t.Fatalf("DeriveHybridE2EEKeys receiver: %v", err)
	}
	if !bytes.Equal(encS, encR) || !bytes.Equal(fecS, fecR) || bytes.Equal(encS, fecS) {
		t.Fatal("hybrid PQ derived keys must agree across peers and enforce enc/fec separation")
	}
	badCT := append([]byte(nil), ctBytes...)
	badCT[0] ^= 0xFF
	encTamper, _, err := DeriveHybridE2EEKeys(rDH, pqRecvSecret, psk, sid, sPub, rPub, ekBytes, badCT)
	if err != nil || bytes.Equal(encS, encTamper) {
		t.Fatal("DeriveHybridE2EEKeys must bind ctBytes transcript into derived keys")
	}
	var zero32 [32]byte
	if _, _, err := DeriveHybridE2EEKeys(sDH, zero32[:], psk, sid, sPub, rPub, ekBytes, ctBytes); err == nil {
		t.Fatal("must reject all-zero pqSecret")
	}
	if _, _, err := DeriveHybridE2EEKeys(sDH, pqSenderSecret, psk, sid, sPub, rPub, nil, ctBytes); err == nil {
		t.Fatal("must reject empty ekBytes")
	}

	// 2. WithRevokeCapabilitySecret / Cleanup / ZeroizeRevokeCapabilitySecret
	rawSec := []byte("cap-secret-buffer-for-zeroize-check-2026")
	ctxCap, capCleanup := WithRevokeCapabilitySecretCleanup(context.Background(), rawSec)
	gotSec := RevokeCapabilitySecretFromContext(ctxCap)
	if !bytes.Equal(gotSec, rawSec) {
		t.Fatalf("RevokeCapabilitySecretFromContext mismatch")
	}
	ZeroizeRevokeCapabilitySecret(ctxCap)
	if len(RevokeCapabilitySecretFromContext(ctxCap)) != 0 {
		t.Fatal("ZeroizeRevokeCapabilitySecret must scrub secret from context")
	}
	capCleanup()
	ctxCap2 := WithRevokeCapabilitySecret(context.Background(), rawSec)
	ZeroizeRevokeCapabilitySecret(ctxCap2)

	// 3. FaaSHopping rotation + SetAuthTokenBytes trên CloudflareWorkerProvider + MultiProviderResolver
	var mu sync.Mutex
	var fetchOrder []string
	makeEP := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			fetchOrder = append(fetchOrder, name)
			mu.Unlock()
			http.NotFound(w, r)
		}))
	}
	ep1 := makeEP("ep1")
	ep2 := makeEP("ep2")
	ep3 := makeEP("ep3")
	defer ep1.Close()
	defer ep2.Close()
	defer ep3.Close()

	cf := NewCloudflareWorkerProviderBytes(ep1.URL, []byte("initial-tok"))
	cf.BlockPrivateIPs = false
	cf.FallbackEndpoints = []string{ep2.URL, ep3.URL}
	cf.HTTPClient = ep1.Client()
	cf.SetAuthTokenBytes([]byte("rotated-write-tok"))
	cf.SetFetchAuthTokenBytes([]byte("rotated-fetch-tok"))
	mpr := NewMultiProviderResolver(cf)
	mpr.SetEndpointHopping(true)
	_, _ = mpr.FetchTicket(context.Background(), "hopsub001")
	_, _ = mpr.FetchTicket(context.Background(), "hopsub001")
	cf.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(fetchOrder) < 4 || fetchOrder[0] == fetchOrder[3] {
		t.Fatalf("expected FaaSHopping to rotate first endpoint across fetches, got order=%v", fetchOrder)
	}
}

func TestP0_SessionScopedPSK_And_PassphraseEntropy(t *testing.T) {
	if _, err := DeriveSessionPSKBytes(nil, [16]byte{1}); err == nil {
		t.Fatal("expected error for empty passphrase in DeriveSessionPSKBytes")
	}
	var sidA, sidB [16]byte
	rand.Read(sidA[:])
	rand.Read(sidB[:])
	if bytes.Equal(sidA[:], sidB[:]) {
		sidB[0] ^= 0xFF
	}
	pass := []byte("shared-passphrase-for-cross-session-test")
	pskA1, err := DeriveSessionPSKBytes(pass, sidA)
	if err != nil || len(pskA1) != 32 {
		t.Fatalf("DeriveSessionPSKBytes sidA failed: %v", err)
	}
	defer ZeroizeMemory(pskA1)
	pskA2, err := DeriveSessionPSKBytes(pass, sidA)
	if err != nil || !bytes.Equal(pskA1, pskA2) {
		t.Fatal("DeriveSessionPSKBytes must be deterministic for same SessionID")
	}
	defer ZeroizeMemory(pskA2)

	pskB, err := DeriveSessionPSKBytes(pass, sidB)
	if err != nil {
		t.Fatalf("DeriveSessionPSKBytes sidB failed: %v", err)
	}
	defer ZeroizeMemory(pskB)
	if bytes.Equal(pskA1, pskB) {
		t.Fatal("DeriveSessionPSKBytes must isolate PSK across different SessionIDs via per-session salt")
	}

	// Kiểm tra entropy của code phrase 128-bit tự sinh (>= 128 bits) vs passphrase yếu
	var raw [16]byte
	rand.Read(raw[:])
	codePhrase := fmt.Sprintf("%x-%x-%x-%x", raw[0:4], raw[4:8], raw[8:12], raw[12:16])
	if bits := MeasurePassphraseEntropyBits(codePhrase); bits < float64(MinGeneratedPassphraseEntropyBits) {
		t.Fatalf("expected auto-generated code phrase >= %d bits entropy, got %.2f (%q)", MinGeneratedPassphraseEntropyBits, bits, codePhrase)
	}
	if bits := MeasurePassphraseEntropyBits("123456"); bits >= 80 {
		t.Fatalf("weak numeric passphrase scored unexpectedly high: %.2f", bits)
	}
	if bits := MeasurePassphraseEntropyBits("aaaaaaaaaaaaaaaaaaaa"); bits != 0 {
		t.Fatalf("repeated-char passphrase expected 0 entropy, got %.2f", bits)
	}
	if bits := MeasurePassphraseEntropyBits(""); bits != 0 {
		t.Fatalf("empty passphrase expected 0 entropy, got %.2f", bits)
	}
	if bits := MeasurePassphraseEntropyBits("Strong!Passw0rd#2026"); bits < 80 {
		t.Fatalf("mixed passphrase expected >= 80 entropy, got %.2f", bits)
	}

	// Kiểm tra EncodeTicketChunksWithTotal (v1 không auth & v2 0xC2 có subKey auth)
	et, err := EncryptTicket(sampleTicket(), pskA1, pskB, "chunkhelper001")
	if err != nil {
		t.Fatalf("EncryptTicket: %v", err)
	}
	chunksV1, err := EncodeTicketChunksWithTotal(et, "chunkhelper001", nil, 0, 2)
	if err != nil || len(chunksV1) != 2 {
		t.Fatalf("EncodeTicketChunksWithTotal v1 failed: len=%d err=%v", len(chunksV1), err)
	}
	chunksV2, err := EncodeTicketChunksWithTotal(et, "chunkhelper001", pskA1, 500, 0)
	if err != nil || len(chunksV2) != 4 {
		t.Fatalf("EncodeTicketChunksWithTotal v2 expected 4 chunks for 591B wire, got %d err=%v", len(chunksV2), err)
	}
	if _, err := EncodeTicketChunksWithTotal(et, "chunkhelper001", nil, 0, 17); err == nil {
		t.Fatal("expected error for forcedTotal=17")
	}
}

func TestCrypto_HIGH03_EntropyPatternsAndContextSaltedPRK(t *testing.T) {
	for _, weak := range []string{
		"1234567890abcdef1234567890abcdef",
		"abcd1234abcd1234abcd1234abcd1234",
		"01234567890123456789012345678901",
	} {
		if bits := MeasurePassphraseEntropyBits(weak); bits >= 80 {
			t.Fatalf("predictable/repeating passphrase %q scored misleadingly high: %.2f bits", weak, bits)
		}
	}
	if bits := MeasurePassphraseEntropyBits("Strong!Passw0rd#2026"); bits < 80 {
		t.Fatalf("mixed strong passphrase scored unexpectedly low: %.2f bits", bits)
	}

	prkA, err := DeriveMasterPRKWithContextBytes([]byte("shared-context-phrase"), []byte("ddr.alpha.example"))
	if err != nil {
		t.Fatalf("DeriveMasterPRKWithContextBytes A: %v", err)
	}
	defer ZeroizeMemory(prkA)
	prkB, err := DeriveMasterPRKWithContextBytes([]byte("shared-context-phrase"), []byte("ddr.beta.example"))
	if err != nil {
		t.Fatalf("DeriveMasterPRKWithContextBytes B: %v", err)
	}
	defer ZeroizeMemory(prkB)
	if bytes.Equal(prkA, prkB) {
		t.Fatal("context-salted MasterPRK must isolate keys across distinct domains")
	}
}


