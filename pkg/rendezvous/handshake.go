package rendezvous

import (
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"croc_advanced/pkg/ddr"
)

const (
	// PQHybridVersion đánh dấu phiên bản bắt tay lai hậu lượng tử X25519 + ML-KEM-768.
	PQHybridVersion byte = 0x02
	// PQReadyPayloadLen là độ dài gói pktTypeReady mở rộng PQ: 1B version + 32B X25519 pub + 1184B ML-KEM-768 EK + 32B MAC.
	PQReadyPayloadLen = 1 + 32 + mlkem.EncapsulationKeySize768 + 32
	// PQAcceptPayloadLen là độ dài gói pktTypePQAccept: 1B version + 1088B ML-KEM-768 CT + 32B KeyConfirm MAC.
	PQAcceptPayloadLen = 1 + mlkem.CiphertextSize768 + 32
	// maxPQAcceptAttempts / maxCPaceReadyAttempts giới hạn cứng số lần thử xác thực PAKE trực tuyến trên cùng khóa tạm (Paper #10 & DoS defense).
	maxPQAcceptAttempts   = 4
	maxCPaceReadyAttempts = 4
)

type pqReadyState struct {
	dkSeed    []byte
	cpaceIS   []byte
	cpaceGen  [32]byte
	senderPub [32]byte
	recvPub   [32]byte
	ekBytes   []byte
	failCount int
}

func (s *pqReadyState) zeroize() {
	if s == nil {
		return
	}
	ddr.ZeroizeMemory(s.dkSeed)
	ddr.ZeroizeMemory(s.cpaceIS)
	ddr.ZeroizeMemory(s.cpaceGen[:])
	ddr.ZeroizeMemory(s.senderPub[:])
	ddr.ZeroizeMemory(s.recvPub[:])
	ddr.ZeroizeMemory(s.ekBytes)
	s.dkSeed = nil
	s.cpaceIS = nil
	s.ekBytes = nil
}

func computeReadyKeyConfirmMAC(readyConfirmKey []byte, sessionID [16]byte, senderPub, recvPub [32]byte) [32]byte {
	var out [32]byte
	mac := hmac.New(sha256.New, readyConfirmKey)
	mac.Write([]byte("CROC_CPACE_READY_V2:"))
	mac.Write(sessionID[:])
	mac.Write(senderPub[:])
	mac.Write(recvPub[:])
	sum := mac.Sum(nil)
	copy(out[:], sum)
	ddr.ZeroizeMemory(sum)
	return out
}

func (c *Client) deriveOrFetchMasterPRK(sessionID [16]byte, passphrase []byte) (masterPRK []byte, saltCtx []byte, err error) {
	c.mu.Lock()
	if cached := c.joinedPRKs[sessionID]; len(cached) > 0 {
		masterPRK = append([]byte(nil), cached...)
	}
	if len(c.ddrSaltContext) > 0 {
		saltCtx = append([]byte(nil), c.ddrSaltContext...)
	}
	c.mu.Unlock()
	if len(masterPRK) > 0 {
		return masterPRK, saltCtx, nil
	}
	masterPRK, err = ddr.DeriveMasterPRKWithContextBytes(passphrase, saltCtx)
	if err != nil {
		ddr.ZeroizeMemory(saltCtx)
		return nil, nil, err
	}
	return masterPRK, saltCtx, nil
}

func (c *Client) purgeInitiatorSessionLocked(sessionID [16]byte) {
	if sc, ok := c.ephemeralScalars[sessionID]; ok {
		ddr.ZeroizeMemory(sc)
		delete(c.ephemeralScalars, sessionID)
	}
	if g, ok := c.cpaceGens[sessionID]; ok {
		ddr.ZeroizeMemory(g[:])
		delete(c.cpaceGens, sessionID)
	}
	delete(c.cpaceReadyFails, sessionID)
	delete(c.classicDowngradeFails, sessionID)
}

func (c *Client) recordCPaceReadyFailLocked(sessionID [16]byte) bool {
	if c.cpaceReadyFails == nil {
		c.cpaceReadyFails = make(map[[16]byte]int)
	}
	c.cpaceReadyFails[sessionID]++
	if c.cpaceReadyFails[sessionID] >= maxCPaceReadyAttempts {
		c.purgeInitiatorSessionLocked(sessionID)
		return true
	}
	return false
}

// ResponderStartKeyExchange sinh cặp khóa vô hướng CPace Curve25519 phía Receiver từ điểm sinh Elligator2
// và tạo gói sẵn sàng 64B [RecvShare(32B) || CPaceTagR(32B)] cùng cặp khóa phiên (sessionEncKey, fecKey).
func (c *Client) ResponderStartKeyExchange(ticket ddr.Ticket, passphrase string) (readyPayload []byte, sessionEncKey []byte, fecKey []byte, err error) {
	passBytes := []byte(passphrase)
	defer ddr.ZeroizeMemory(passBytes)
	return c.ResponderStartKeyExchangeBytes(ticket, passBytes)
}

// ResponderStartKeyExchangeBytes thực hiện bắt tay Curve25519 CPace phía Receiver với passphrase []byte có thể tẩy RAM.
func (c *Client) ResponderStartKeyExchangeBytes(ticket ddr.Ticket, passphrase []byte) (readyPayload []byte, sessionEncKey []byte, fecKey []byte, err error) {
	masterPRK, saltCtx, err := c.deriveOrFetchMasterPRK(ticket.SessionID, passphrase)
	if err != nil {
		return nil, nil, nil, err
	}
	defer ddr.ZeroizeMemory(masterPRK)
	defer ddr.ZeroizeMemory(saltCtx)

	cpaceGen, err := ddr.CPaceGenerator(masterPRK, ticket.SessionID[:], saltCtx)
	if err != nil {
		return nil, nil, nil, err
	}
	defer ddr.ZeroizeMemory(cpaceGen[:])

	recvScalar, err := ddr.GenerateCPaceScalar()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sinh scalar tam thoi CPace receiver that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(recvScalar)

	recvShare, err := ddr.CPaceScalarMult(recvScalar, cpaceGen[:])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tinh chia se cong khai CPace receiver that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(recvShare)

	cpaceIS, err := ddr.CPaceScalarMult(recvScalar, ticket.PeerPubKey[:])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tinh bi mat CPace receiver that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(cpaceIS)

	var recvPub32 [32]byte
	copy(recvPub32[:], recvShare)

	readyK, err := ddr.DeriveCPaceReadyConfirmKey(cpaceIS, cpaceGen, ticket.SessionID, ticket.PeerPubKey, recvPub32)
	if err != nil {
		return nil, nil, nil, err
	}
	defer ddr.ZeroizeMemory(readyK)

	sessionEncKey, fecKey, err = ddr.DeriveCPaceClassicSessionKeys(cpaceIS, cpaceGen, ticket.SessionID, ticket.PeerPubKey, recvPub32)
	if err != nil {
		return nil, nil, nil, err
	}

	c.mu.Lock()
	if oldPRK, ok := c.joinedPRKs[ticket.SessionID]; ok {
		ddr.ZeroizeMemory(oldPRK)
		delete(c.joinedPRKs, ticket.SessionID)
	}
	c.mu.Unlock()

	macTag := computeReadyKeyConfirmMAC(readyK, ticket.SessionID, ticket.PeerPubKey, recvPub32)
	readyPayload = make([]byte, 64)
	copy(readyPayload[:32], recvPub32[:])
	copy(readyPayload[32:64], macTag[:])
	ddr.ZeroizeMemory(macTag[:])
	return readyPayload, sessionEncKey, fecKey, nil
}

// VerifyClassicReadyMAC kiểm tra thẻ MAC CPace của gói pktTypeReady cổ điển (64B) từ Receiver
// nhằm phân biệt yêu cầu hạ cấp cổ điển đã xác thực với gói giả mạo từ Relay/kẻ tấn công ngoài luồng (CRIT-02).
func (c *Client) VerifyClassicReadyMAC(sessionID [16]byte, senderPub [32]byte, recvPubAndMAC []byte, passphrase string) bool {
	passBytes := []byte(passphrase)
	defer ddr.ZeroizeMemory(passBytes)
	return c.VerifyClassicReadyMACBytes(sessionID, senderPub, recvPubAndMAC, passBytes)
}

// VerifyClassicReadyMACBytes kiểm tra thẻ MAC CPace của gói pktTypeReady cổ điển với passphrase dạng []byte.
func (c *Client) VerifyClassicReadyMACBytes(sessionID [16]byte, senderPub [32]byte, recvPubAndMAC []byte, passphrase []byte) bool {
	if len(recvPubAndMAC) != 64 {
		return false
	}
	var recvPub32 [32]byte
	copy(recvPub32[:], recvPubAndMAC[:32])

	c.mu.Lock()
	ephSc := c.ephemeralScalars[sessionID]
	var scCopy []byte
	if len(ephSc) == 32 {
		scCopy = append([]byte(nil), ephSc...)
	}
	cpaceGen, hasGen := c.cpaceGens[sessionID]
	classicFails := c.classicDowngradeFails[sessionID]
	c.mu.Unlock()
	defer ddr.ZeroizeMemory(scCopy)

	const maxClassicDowngradeChecks = 16
	if len(scCopy) != 32 || !hasGen || classicFails >= maxClassicDowngradeChecks {
		return false
	}
	cpaceIS, err := ddr.CPaceScalarMult(scCopy, recvPub32[:])
	if err != nil {
		c.mu.Lock()
		if c.classicDowngradeFails == nil {
			c.classicDowngradeFails = make(map[[16]byte]int)
		}
		c.classicDowngradeFails[sessionID]++
		c.mu.Unlock()
		return false
	}
	defer ddr.ZeroizeMemory(cpaceIS)

	readyK, err := ddr.DeriveCPaceReadyConfirmKey(cpaceIS, cpaceGen, sessionID, senderPub, recvPub32)
	if err != nil {
		return false
	}
	defer ddr.ZeroizeMemory(readyK)

	expectedMAC := computeReadyKeyConfirmMAC(readyK, sessionID, senderPub, recvPub32)
	defer ddr.ZeroizeMemory(expectedMAC[:])
	if subtle.ConstantTimeCompare(expectedMAC[:], recvPubAndMAC[32:64]) != 1 {
		c.mu.Lock()
		if c.classicDowngradeFails == nil {
			c.classicDowngradeFails = make(map[[16]byte]int)
		}
		c.classicDowngradeFails[sessionID]++
		c.mu.Unlock()
		return false
	}
	return true
}

// InitiatorCompleteKeyExchange xác thực gói sẵn sàng CPace 64B [RecvShare(32B) || CPaceTagR(32B)] từ Receiver
// và tẩy trắng ngay scalar CPace trong RAM khi hoàn tất hoặc vượt ngưỡng giới hạn dò mật khẩu trực tuyến (#10).
func (c *Client) InitiatorCompleteKeyExchange(sessionID [16]byte, senderPub [32]byte, recvPubAndMAC []byte, passphrase string) (sessionEncKey []byte, fecKey []byte, err error) {
	passBytes := []byte(passphrase)
	defer ddr.ZeroizeMemory(passBytes)
	return c.InitiatorCompleteKeyExchangeBytes(sessionID, senderPub, recvPubAndMAC, passBytes)
}

// InitiatorCompleteKeyExchangeBytes hoàn tất bắt tay Curve25519 CPace phía Sender với passphrase dạng []byte.
func (c *Client) InitiatorCompleteKeyExchangeBytes(sessionID [16]byte, senderPub [32]byte, recvPubAndMAC []byte, passphrase []byte) (sessionEncKey []byte, fecKey []byte, err error) {
	if len(recvPubAndMAC) != 64 {
		return nil, nil, fmt.Errorf("kich thuoc goi X25519 ready khong hop le (%d != 64)", len(recvPubAndMAC))
	}
	var recvPub32 [32]byte
	copy(recvPub32[:], recvPubAndMAC[:32])

	c.mu.Lock()
	ephSc := c.ephemeralScalars[sessionID]
	var scCopy []byte
	if len(ephSc) == 32 {
		scCopy = append([]byte(nil), ephSc...)
	}
	cpaceGen, hasGen := c.cpaceGens[sessionID]
	fails := c.cpaceReadyFails[sessionID]
	if fails >= maxCPaceReadyAttempts {
		c.purgeInitiatorSessionLocked(sessionID)
		c.mu.Unlock()
		ddr.ZeroizeMemory(scCopy)
		return nil, nil, errors.New("vuot qua so lan thu PAKE hop le (bounded reverse-guessing)")
	}
	c.mu.Unlock()
	defer ddr.ZeroizeMemory(scCopy)

	if len(scCopy) != 32 || !hasGen {
		return nil, nil, errors.New("khong tim thay scalar CPace cua Sender (hoac phien da hoan tat)")
	}

	cpaceIS, err := ddr.CPaceScalarMult(scCopy, recvPub32[:])
	if err != nil {
		c.mu.Lock()
		c.recordCPaceReadyFailLocked(sessionID)
		c.mu.Unlock()
		return nil, nil, fmt.Errorf("tinh bi mat CPace sender that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(cpaceIS)

	readyK, err := ddr.DeriveCPaceReadyConfirmKey(cpaceIS, cpaceGen, sessionID, senderPub, recvPub32)
	if err != nil {
		return nil, nil, err
	}
	defer ddr.ZeroizeMemory(readyK)

	expectedMAC := computeReadyKeyConfirmMAC(readyK, sessionID, senderPub, recvPub32)
	defer ddr.ZeroizeMemory(expectedMAC[:])
	if subtle.ConstantTimeCompare(expectedMAC[:], recvPubAndMAC[32:64]) != 1 {
		c.mu.Lock()
		purged := c.recordCPaceReadyFailLocked(sessionID)
		c.mu.Unlock()
		if purged {
			return nil, nil, errors.New("xac thuc MAC CPace that bai qua nguong cho phep (da huy khoa tam)")
		}
		return nil, nil, errors.New("xac thuc MAC trao doi khoa CPace that bai (sai passphrase hoac gia mao)")
	}

	sessionEncKey, fecKey, err = ddr.DeriveCPaceClassicSessionKeys(cpaceIS, cpaceGen, sessionID, senderPub, recvPub32)
	if err != nil {
		return nil, nil, err
	}

	// Tẩy trắng hoàn toàn scalar tạm thời trong RAM ngay khi hoàn tất trao đổi khóa (0 bytes còn sót trước GC)
	c.mu.Lock()
	if _, stillPending := c.ephemeralScalars[sessionID]; !stillPending {
		c.mu.Unlock()
		ddr.ZeroizeMemory(sessionEncKey)
		ddr.ZeroizeMemory(fecKey)
		return nil, nil, errors.New("phien CPace cua Sender da duoc hoan tat hoac bi huy dong thoi")
	}
	c.purgeInitiatorSessionLocked(sessionID)
	c.mu.Unlock()
	return sessionEncKey, fecKey, nil
}

func computePQReadyMAC(readyConfirmKey []byte, sessionID [16]byte, senderPub, recvPub [32]byte, ekBytes []byte) [32]byte {
	var out [32]byte
	mac := hmac.New(sha256.New, readyConfirmKey)
	mac.Write([]byte("CROC_CPACE_PQ_READY_V3:"))
	mac.Write(sessionID[:])
	mac.Write(senderPub[:])
	mac.Write(recvPub[:])
	mac.Write(ekBytes)
	sum := mac.Sum(nil)
	copy(out[:], sum)
	ddr.ZeroizeMemory(sum)
	return out
}

func computePQAcceptConfirmMAC(confirmKeyS []byte, sessionID [16]byte, senderPub, recvPub [32]byte, ctBytes []byte) [32]byte {
	var out [32]byte
	mac := hmac.New(sha256.New, confirmKeyS)
	mac.Write([]byte("CROC_CPACE_PQ_ACCEPT_V3:"))
	mac.Write(sessionID[:])
	mac.Write(senderPub[:])
	mac.Write(recvPub[:])
	mac.Write(ctBytes)
	sum := mac.Sum(nil)
	copy(out[:], sum)
	ddr.ZeroizeMemory(sum)
	return out
}

// ResponderStartHybridPQKeyExchange khởi tạo bắt tay lai hậu lượng tử (Curve25519 CPace + ML-KEM-768) phía Receiver:
// giữ bí mật ML-KEM & CPace IS tạm trong RAM chờ gói Accept và trả về gói sẵn sàng 1.249 byte gắn MAC từ khóa CPace (không còn oracle mật khẩu ngoại tuyến).
func (c *Client) ResponderStartHybridPQKeyExchange(ticket ddr.Ticket, passphrase string) ([]byte, error) {
	passBytes := []byte(passphrase)
	defer ddr.ZeroizeMemory(passBytes)
	return c.ResponderStartHybridPQKeyExchangeBytes(ticket, passBytes)
}

// ResponderStartHybridPQKeyExchangeBytes khởi tạo bắt tay lai Curve25519 CPace + ML-KEM-768 với passphrase dạng []byte.
func (c *Client) ResponderStartHybridPQKeyExchangeBytes(ticket ddr.Ticket, passphrase []byte) ([]byte, error) {
	masterPRK, saltCtx, err := c.deriveOrFetchMasterPRK(ticket.SessionID, passphrase)
	if err != nil {
		return nil, err
	}
	defer ddr.ZeroizeMemory(masterPRK)
	defer ddr.ZeroizeMemory(saltCtx)

	cpaceGen, err := ddr.CPaceGenerator(masterPRK, ticket.SessionID[:], saltCtx)
	if err != nil {
		return nil, err
	}

	recvScalar, err := ddr.GenerateCPaceScalar()
	if err != nil {
		ddr.ZeroizeMemory(cpaceGen[:])
		return nil, fmt.Errorf("sinh scalar tam thoi CPace receiver that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(recvScalar)

	recvShare, err := ddr.CPaceScalarMult(recvScalar, cpaceGen[:])
	if err != nil {
		ddr.ZeroizeMemory(cpaceGen[:])
		return nil, fmt.Errorf("tinh chia se CPace receiver that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(recvShare)

	cpaceIS, err := ddr.CPaceScalarMult(recvScalar, ticket.PeerPubKey[:])
	if err != nil {
		ddr.ZeroizeMemory(cpaceGen[:])
		return nil, fmt.Errorf("tinh bi mat CPace receiver that bai: %w", err)
	}

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		ddr.ZeroizeMemory(cpaceGen[:])
		ddr.ZeroizeMemory(cpaceIS)
		return nil, fmt.Errorf("sinh khoa tam thoi ML-KEM-768 that bai: %w", err)
	}
	dkSeed := dk.Bytes()
	ekBytes := dk.EncapsulationKey().Bytes()

	var recvPub32 [32]byte
	copy(recvPub32[:], recvShare)

	readyK, err := ddr.DeriveCPaceReadyConfirmKey(cpaceIS, cpaceGen, ticket.SessionID, ticket.PeerPubKey, recvPub32)
	if err != nil {
		ddr.ZeroizeMemory(cpaceGen[:])
		ddr.ZeroizeMemory(cpaceIS)
		ddr.ZeroizeMemory(dkSeed)
		ddr.ZeroizeMemory(ekBytes)
		return nil, err
	}
	defer ddr.ZeroizeMemory(readyK)

	st := &pqReadyState{
		dkSeed:    dkSeed,
		cpaceIS:   cpaceIS,
		cpaceGen:  cpaceGen,
		senderPub: ticket.PeerPubKey,
		recvPub:   recvPub32,
		ekBytes:   ekBytes,
	}

	c.mu.Lock()
	if c.pqPending == nil {
		c.pqPending = make(map[[16]byte]*pqReadyState)
	}
	if old := c.pqPending[ticket.SessionID]; old != nil {
		old.zeroize()
	}
	c.pqPending[ticket.SessionID] = st
	c.mu.Unlock()

	macTag := computePQReadyMAC(readyK, ticket.SessionID, ticket.PeerPubKey, recvPub32, ekBytes)
	ready := make([]byte, PQReadyPayloadLen)
	ready[0] = PQHybridVersion
	copy(ready[1:33], recvPub32[:])
	copy(ready[33:33+mlkem.EncapsulationKeySize768], ekBytes)
	copy(ready[33+mlkem.EncapsulationKeySize768:], macTag[:])
	ddr.ZeroizeMemory(macTag[:])
	return ready, nil
}

// InitiatorCompleteHybridPQKeyExchange xác thực gói PQ Ready 1.249 byte từ Receiver, đóng gói ML-KEM-768 + Curve25519 CPace
// để sinh khóa phiên (sessionEncKey, fecKey), xuất gói Accept 1.121 byte gắn MAC xác nhận và tẩy sạch scalar tạm trong RAM.
func (c *Client) InitiatorCompleteHybridPQKeyExchange(sessionID [16]byte, senderPub [32]byte, pqReadyPayload []byte, passphrase string) (acceptPayload []byte, sessionEncKey []byte, fecKey []byte, err error) {
	passBytes := []byte(passphrase)
	defer ddr.ZeroizeMemory(passBytes)
	return c.InitiatorCompleteHybridPQKeyExchangeBytes(sessionID, senderPub, pqReadyPayload, passBytes)
}

// InitiatorCompleteHybridPQKeyExchangeBytes hoàn tất bắt tay lai Curve25519 CPace + ML-KEM-768 với passphrase dạng []byte.
func (c *Client) InitiatorCompleteHybridPQKeyExchangeBytes(sessionID [16]byte, senderPub [32]byte, pqReadyPayload []byte, passphrase []byte) (acceptPayload []byte, sessionEncKey []byte, fecKey []byte, err error) {
	if len(pqReadyPayload) != PQReadyPayloadLen || pqReadyPayload[0] != PQHybridVersion {
		return nil, nil, nil, fmt.Errorf("goi PQ Ready khong hop le (len=%d)", len(pqReadyPayload))
	}
	var recvPub32 [32]byte
	copy(recvPub32[:], pqReadyPayload[1:33])
	ekOff := 33 + mlkem.EncapsulationKeySize768
	ekBytes := pqReadyPayload[33:ekOff]
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("receiver ML-KEM-768 encapsulation key khong hop le: %w", err)
	}

	c.mu.Lock()
	ephSc := c.ephemeralScalars[sessionID]
	var scCopy []byte
	if len(ephSc) == 32 {
		scCopy = append([]byte(nil), ephSc...)
	}
	cpaceGen, hasGen := c.cpaceGens[sessionID]
	fails := c.cpaceReadyFails[sessionID]
	if fails >= maxCPaceReadyAttempts {
		c.purgeInitiatorSessionLocked(sessionID)
		c.mu.Unlock()
		ddr.ZeroizeMemory(scCopy)
		return nil, nil, nil, errors.New("vuot qua so lan thu xac thuc CPace PQ Ready hop le")
	}
	c.mu.Unlock()
	defer ddr.ZeroizeMemory(scCopy)

	if len(scCopy) != 32 || !hasGen {
		return nil, nil, nil, errors.New("khong tim thay scalar CPace cua Sender")
	}

	cpaceIS, err := ddr.CPaceScalarMult(scCopy, recvPub32[:])
	if err != nil {
		c.mu.Lock()
		c.recordCPaceReadyFailLocked(sessionID)
		c.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("tinh bi mat CPace sender that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(cpaceIS)

	readyK, err := ddr.DeriveCPaceReadyConfirmKey(cpaceIS, cpaceGen, sessionID, senderPub, recvPub32)
	if err != nil {
		return nil, nil, nil, err
	}
	defer ddr.ZeroizeMemory(readyK)

	expectedMAC := computePQReadyMAC(readyK, sessionID, senderPub, recvPub32, ekBytes)
	defer ddr.ZeroizeMemory(expectedMAC[:])
	if subtle.ConstantTimeCompare(expectedMAC[:], pqReadyPayload[ekOff:]) != 1 {
		c.mu.Lock()
		purged := c.recordCPaceReadyFailLocked(sessionID)
		c.mu.Unlock()
		if purged {
			return nil, nil, nil, errors.New("xac thuc MAC CPace PQ Ready that bai qua nguong (da huy khoa tam)")
		}
		return nil, nil, nil, errors.New("xac thuc MAC goi PQ Ready that bai (sai passphrase hoac gia mao)")
	}

	pqSecret, ctBytes := ek.Encapsulate()
	defer ddr.ZeroizeMemory(pqSecret)

	var confirmKeyS []byte
	sessionEncKey, fecKey, confirmKeyS, err = ddr.DeriveCPaceHybridPQSessionKeys(cpaceIS, pqSecret, cpaceGen, sessionID, senderPub, recvPub32, ekBytes, ctBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	defer ddr.ZeroizeMemory(confirmKeyS)

	confirmMAC := computePQAcceptConfirmMAC(confirmKeyS, sessionID, senderPub, recvPub32, ctBytes)
	defer ddr.ZeroizeMemory(confirmMAC[:])
	acceptPayload = make([]byte, PQAcceptPayloadLen)
	acceptPayload[0] = PQHybridVersion
	copy(acceptPayload[1:1+mlkem.CiphertextSize768], ctBytes)
	copy(acceptPayload[1+mlkem.CiphertextSize768:], confirmMAC[:])

	// Xóa trắng toàn bộ scalar CPace trong RAM ngay sau bắt tay thành công
	c.mu.Lock()
	if _, stillPending := c.ephemeralScalars[sessionID]; !stillPending {
		c.mu.Unlock()
		ddr.ZeroizeMemory(acceptPayload)
		ddr.ZeroizeMemory(sessionEncKey)
		ddr.ZeroizeMemory(fecKey)
		return nil, nil, nil, errors.New("phien CPace PQ cua Sender da duoc hoan tat hoac bi huy dong thoi")
	}
	c.purgeInitiatorSessionLocked(sessionID)
	c.mu.Unlock()
	return acceptPayload, sessionEncKey, fecKey, nil
}

// ResponderFinishHybridPQKeyExchange giải bọc bản mã ML-KEM-768 từ gói Accept 1.121 byte phía Receiver,
// xác thực thẻ MAC xác nhận khóa gắn transcript CPace+MLKEM và chỉ xóa + tẩy trắng pqPending sau khi confirmMAC hợp lệ (hoặc vượt ngưỡng chống reverse guessing/DoS).
func (c *Client) ResponderFinishHybridPQKeyExchange(ticket ddr.Ticket, acceptPayload []byte) (sessionEncKey []byte, fecKey []byte, err error) {
	if len(acceptPayload) != PQAcceptPayloadLen || acceptPayload[0] != PQHybridVersion {
		return nil, nil, fmt.Errorf("goi PQ Accept khong hop le (len=%d)", len(acceptPayload))
	}

	c.mu.Lock()
	st := c.pqPending[ticket.SessionID]
	if st == nil {
		c.mu.Unlock()
		return nil, nil, errors.New("khong tim thay trang thai PQ Ready cua Receiver")
	}
	if st.failCount >= maxPQAcceptAttempts {
		delete(c.pqPending, ticket.SessionID)
		st.zeroize()
		if oldPRK, ok := c.joinedPRKs[ticket.SessionID]; ok {
			ddr.ZeroizeMemory(oldPRK)
			delete(c.joinedPRKs, ticket.SessionID)
		}
		c.mu.Unlock()
		return nil, nil, errors.New("vuot qua so lan thu xac thuc PQ Accept hop le")
	}
	dkSeedCopy := append([]byte(nil), st.dkSeed...)
	cpaceISCopy := append([]byte(nil), st.cpaceIS...)
	cpaceGen := st.cpaceGen
	ekCopy := append([]byte(nil), st.ekBytes...)
	senderPub := st.senderPub
	recvPub := st.recvPub
	c.mu.Unlock()

	defer ddr.ZeroizeMemory(dkSeedCopy)
	defer ddr.ZeroizeMemory(cpaceISCopy)
	defer ddr.ZeroizeMemory(cpaceGen[:])
	defer ddr.ZeroizeMemory(ekCopy)

	recordFail := func() {
		c.mu.Lock()
		if cur := c.pqPending[ticket.SessionID]; cur == st {
			st.failCount++
			if st.failCount >= maxPQAcceptAttempts {
				delete(c.pqPending, ticket.SessionID)
				st.zeroize()
				if oldPRK, ok := c.joinedPRKs[ticket.SessionID]; ok {
					ddr.ZeroizeMemory(oldPRK)
					delete(c.joinedPRKs, ticket.SessionID)
				}
			}
		}
		c.mu.Unlock()
	}

	dk, err := mlkem.NewDecapsulationKey768(dkSeedCopy)
	if err != nil {
		recordFail()
		return nil, nil, fmt.Errorf("khoi phuc khoa giai boc ML-KEM-768 that bai: %w", err)
	}
	ctOff := 1 + mlkem.CiphertextSize768
	ctBytes := acceptPayload[1:ctOff]
	pqSecret, err := dk.Decapsulate(ctBytes)
	if err != nil {
		recordFail()
		return nil, nil, fmt.Errorf("giai boc ban ma ML-KEM-768 that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(pqSecret)

	var confirmKeyS []byte
	sessionEncKey, fecKey, confirmKeyS, err = ddr.DeriveCPaceHybridPQSessionKeys(cpaceISCopy, pqSecret, cpaceGen, ticket.SessionID, senderPub, recvPub, ekCopy, ctBytes)
	if err != nil {
		recordFail()
		return nil, nil, err
	}
	defer ddr.ZeroizeMemory(confirmKeyS)

	expectedConfirm := computePQAcceptConfirmMAC(confirmKeyS, ticket.SessionID, senderPub, recvPub, ctBytes)
	defer ddr.ZeroizeMemory(expectedConfirm[:])
	if subtle.ConstantTimeCompare(expectedConfirm[:], acceptPayload[ctOff:]) != 1 {
		ddr.ZeroizeMemory(sessionEncKey)
		ddr.ZeroizeMemory(fecKey)
		recordFail()
		return nil, nil, errors.New("xac thuc MAC goi PQ Accept that bai (gia mao hoac sai khoa)")
	}

	c.mu.Lock()
	cur := c.pqPending[ticket.SessionID]
	if cur != st {
		c.mu.Unlock()
		ddr.ZeroizeMemory(sessionEncKey)
		ddr.ZeroizeMemory(fecKey)
		return nil, nil, errors.New("trang thai PQ Ready da bi thay the hoac dong truoc khi hoan tat")
	}
	delete(c.pqPending, ticket.SessionID)
	st.zeroize()
	if oldPRK, ok := c.joinedPRKs[ticket.SessionID]; ok {
		ddr.ZeroizeMemory(oldPRK)
		delete(c.joinedPRKs, ticket.SessionID)
	}
	c.mu.Unlock()
	return sessionEncKey, fecKey, nil
}
