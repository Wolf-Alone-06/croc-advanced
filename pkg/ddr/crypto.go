package ddr

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"time"
)

const (
	// DefaultPBKDF2Iterations là số vòng lặp PBKDF2-HMAC-SHA256 giúp chống vét cạn Code Phrase ngoại tuyến (chuẩn OWASP >= 600k).
	DefaultPBKDF2Iterations = 600000
	// PaddingBucketSize cố định kích thước plaintext theo bội số 512 byte để mọi vé 1..4 Relay không tràn cụm.
	PaddingBucketSize = 512
	// MinTicketPadding là độ dài phần đệm tối thiểu (tính cả 2 byte lưu padLen).
	MinTicketPadding = 16
	// MaxPlaintextSize giới hạn plaintext để sau AES-GCM tag (16B) vẫn <= 1400B giới hạn Wire.
	MaxPlaintextSize = 1384
)

var (
	ErrDecryptionFailed = errors.New("giai ma aes-gcm that bai hoac tag khong hop le")
	ErrHMACMismatch     = errors.New("xac thuc hmac toan ven khong khop")
	ErrInvalidPadding   = errors.New("dem padding ngau nhien bi sai cau truc")
)

// ZeroizeMemory xóa sạch dữ liệu bí mật khỏi bộ nhớ RAM ngay khi hoàn tất tác vụ (VULN-12).
// Gọi runtime.KeepAlive để ngăn trình biên dịch tối ưu hóa loại bỏ việc xóa bộ nhớ.
func ZeroizeMemory(data []byte) {
	for i := range data {
		data[i] = 0
	}
	runtime.KeepAlive(data)
}

// pbkdf2SHA256 dẫn xuất khóa chuẩn RFC 2898 bằng HMAC-SHA256 từ thư viện chuẩn Go (không phụ thuộc gói ngoài).
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	if iter <= 0 {
		iter = DefaultPBKDF2Iterations
	}
	if keyLen <= 0 {
		return nil
	}

	prf := hmac.New(sha256.New, password)
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	var blockBuf [4]byte

	defer ZeroizeMemory(u)
	defer ZeroizeMemory(t)

	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf.Reset()
		prf.Write(salt)
		prf.Write(blockBuf[:])
		dkBlock := prf.Sum(u[:0])
		copy(t, dkBlock)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			prf.Sum(u[:0])
			subtle.XORBytes(t, t, u)
		}
		dk = append(dk, t...)
	}

	res := make([]byte, keyLen)
	copy(res, dk[:keyLen])
	ZeroizeMemory(dk)
	return res
}

// hkdfExtract thực hiện HKDF-Extract theo RFC 5869 Section 2.2 bằng HMAC-SHA256 chuẩn.
func hkdfExtract(secret, salt []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	h := hmac.New(sha256.New, salt)
	h.Write(secret)
	return h.Sum(nil)
}

// hkdfReader thực hiện HKDF-Expand theo RFC 5869 Section 2.3 dưới dạng io.Reader.
type hkdfReader struct {
	prk     []byte
	info    []byte
	prev    []byte
	fullBuf []byte
	buf     []byte
	counter byte
}

// Zeroize xóa sạch toàn bộ trạng thái bí mật tạm (kể cả backing array của buf) bên trong hkdfReader.
func (r *hkdfReader) Zeroize() {
	ZeroizeMemory(r.prk)
	ZeroizeMemory(r.info)
	ZeroizeMemory(r.prev)
	ZeroizeMemory(r.fullBuf)
	ZeroizeMemory(r.buf)
	r.counter = 0
}

func (r *hkdfReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(r.buf) == 0 {
			if r.counter == 255 {
				return n, errors.New("hkdf: cannot expand beyond 255 blocks")
			}
			ZeroizeMemory(r.fullBuf)
			r.counter++
			h := hmac.New(sha256.New, r.prk)
			if len(r.prev) > 0 {
				h.Write(r.prev)
			}
			h.Write(r.info)
			h.Write([]byte{r.counter})
			nextPrev := h.Sum(nil)
			ZeroizeMemory(r.prev)
			r.prev = nextPrev
			r.fullBuf = make([]byte, len(r.prev))
			copy(r.fullBuf, r.prev)
			r.buf = r.fullBuf
		}
		copied := copy(p[n:], r.buf)
		r.buf = r.buf[copied:]
		n += copied
	}
	return n, nil
}

// hkdfExpandReader thực hiện HKDF-Expand theo RFC 5869 Section 2.3 với bản sao độc lập của prk/info để cho phép Zeroize an toàn.
func hkdfExpandReader(prk, info []byte) *hkdfReader {
	prkCopy := make([]byte, len(prk))
	copy(prkCopy, prk)
	infoCopy := make([]byte, len(info))
	copy(infoCopy, info)
	return &hkdfReader{
		prk:  prkCopy,
		info: infoCopy,
	}
}

// DeriveMasterPRKBytes chạy PBKDF2-HMAC-SHA256 (DefaultPBKDF2Iterations) và HKDF-Extract một lần duy nhất để sinh Master PRK.
// Cho phép hàm gọi (như Client.Join thử nhiều epoch) tái sử dụng Master PRK mà không lặp lại bước KDF tốn kém.
func DeriveMasterPRKBytes(passphrase []byte) ([]byte, error) {
	return DeriveMasterPRKWithContextBytes(passphrase, nil)
}

// DeriveMasterPRKWithContextBytes dẫn xuất Master PRK với muối gắn ngữ cảnh domainCtx (ví dụ tên miền DDR / namespace phiên).
// Khi domainCtx rỗng, dùng muối v1 cố định để bảo toàn khả năng khám phá phi tương tác khi Receiver chỉ biết (passphrase, epoch).
func DeriveMasterPRKWithContextBytes(passphrase, domainCtx []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase khong duoc de trong")
	}
	var salt []byte
	if len(domainCtx) > 0 {
		sum := sha256.Sum256(domainCtx)
		const prefix = "ddr-v2-ctx-salt:"
		salt = make([]byte, len(prefix)+len(sum))
		copy(salt, prefix)
		copy(salt[len(prefix):], sum[:])
		defer ZeroizeMemory(salt)
		defer ZeroizeMemory(sum[:])
	} else {
		salt = []byte("ddr-v1-production-salt-2026")
	}
	passCopy := make([]byte, len(passphrase))
	copy(passCopy, passphrase)
	defer ZeroizeMemory(passCopy)

	stretched := pbkdf2SHA256(passCopy, salt, DefaultPBKDF2Iterations, 32)
	defer ZeroizeMemory(stretched)

	return hkdfExtract(stretched, salt), nil
}

// DeriveDDRKeysFromPRK dẫn xuất các khóa DDR (encKey, authKey, subKey, subdomain) từ Master PRK mà không sinh transferPSK thừa.
func DeriveDDRKeysFromPRK(masterPRK []byte, epoch int64) (encKey []byte, authKey []byte, subKey []byte, subdomain string, err error) {
	encKey, authKey, subKey, _, subdomain, err = deriveDDRKeysFromPRKCore(masterPRK, epoch, false)
	return encKey, authKey, subKey, subdomain, err
}

// DeriveDDRAndTransferKeysFromPRK dẫn xuất bộ khóa DDR theo epoch và transferPSK từ Master PRK đã kéo giãn.
func DeriveDDRAndTransferKeysFromPRK(masterPRK []byte, epoch int64) (encKey []byte, authKey []byte, subKey []byte, transferPSK []byte, subdomain string, err error) {
	return deriveDDRKeysFromPRKCore(masterPRK, epoch, true)
}

func deriveDDRKeysFromPRKCore(masterPRK []byte, epoch int64, includeTransferPSK bool) (encKey []byte, authKey []byte, subKey []byte, transferPSK []byte, subdomain string, err error) {
	if len(masterPRK) != 32 {
		return nil, nil, nil, nil, "", errors.New("masterPRK phai co do dai 32 bytes")
	}
	var success bool
	defer func() {
		if !success {
			if encKey != nil {
				ZeroizeMemory(encKey)
			}
			if authKey != nil {
				ZeroizeMemory(authKey)
			}
			if subKey != nil {
				ZeroizeMemory(subKey)
			}
			if transferPSK != nil {
				ZeroizeMemory(transferPSK)
			}
		}
	}()

	var epochBytes [8]byte
	binary.BigEndian.PutUint64(epochBytes[:], uint64(epoch))

	// 2. HKDF-Expand: sinh encKey (32 bytes) cho AES-256-GCM, cô lập theo Epoch
	encInfo := append([]byte("croc-ddr-enc-key:"), epochBytes[:]...)
	encKDF := hkdfExpandReader(masterPRK, encInfo)
	defer encKDF.Zeroize()
	encKey = make([]byte, 32)
	if _, err := io.ReadFull(encKDF, encKey); err != nil {
		return nil, nil, nil, nil, "", fmt.Errorf("sinh encKey that bai: %w", err)
	}

	// 3. HKDF-Expand: sinh authKey (32 bytes) cho HMAC-SHA256, cô lập theo Epoch
	authInfo := append([]byte("croc-ddr-auth-key:"), epochBytes[:]...)
	authKDF := hkdfExpandReader(masterPRK, authInfo)
	defer authKDF.Zeroize()
	authKey = make([]byte, 32)
	if _, err := io.ReadFull(authKDF, authKey); err != nil {
		return nil, nil, nil, nil, "", fmt.Errorf("sinh authKey that bai: %w", err)
	}

	// 4. HKDF-Expand: sinh subKey (32 bytes) cho Subdomain Mapping
	subKDF := hkdfExpandReader(masterPRK, []byte("croc-ddr-subdomain-key"))
	defer subKDF.Zeroize()
	subKey = make([]byte, 32)
	if _, err := io.ReadFull(subKDF, subKey); err != nil {
		return nil, nil, nil, nil, "", fmt.Errorf("sinh subKey that bai: %w", err)
	}

	if includeTransferPSK {
		// 5. HKDF-Expand: sinh transferPSK (32 bytes) đã kéo giãn PBKDF2 dùng xác thực trao đổi khóa X25519
		pskKDF := hkdfExpandReader(masterPRK, []byte("croc-transfer-psk-v1"))
		defer pskKDF.Zeroize()
		transferPSK = make([]byte, 32)
		if _, err := io.ReadFull(pskKDF, transferPSK); err != nil {
			return nil, nil, nil, nil, "", fmt.Errorf("sinh transferPSK that bai: %w", err)
		}
	}

	// 6. Tính toán Subdomain Token theo Epoch (5 phút = 300 giây)
	// Subdomain_t = Hex(Trunc_10B(HMAC-SHA256(subKey, "CROC_MTD_SUBDOMAIN" || uint64_be(epoch))))
	h := hmac.New(sha256.New, subKey)
	h.Write([]byte("CROC_MTD_SUBDOMAIN"))
	h.Write(epochBytes[:])
	subHash := h.Sum(nil)
	defer ZeroizeMemory(subHash)
	subdomain = hex.EncodeToString(subHash[0:10]) // 10 bytes = 20 hex chars, loại bỏ oracle vét cạn passphrase

	success = true
	return encKey, authKey, subKey, transferPSK, subdomain, nil
}

// DeriveDDRKeysBytes dẫn xuất trực tiếp các khóa chuyên dụng DDR từ tham số bí mật []byte (tránh lưu string bất biến trên heap).
// Khuyến nghị mọi đường gọi nhạy cảm truyền passphrase dạng []byte và xóa trắng ngay sau khi dùng qua ZeroizeMemory.
// Lưu ý mô hình đe dọa: encKey và authKey cô lập theo từng epoch 300s (be64(epoch)), trong khi subKey dùng info tĩnh
// "croc-ddr-subdomain-key" để dẫn xuất tên miền phụ xoay vòng Sub_t = HMAC(subKey, "CROC_MTD_SUBDOMAIN" || be64(epoch))
// và được tẩy RAM ngay lập tức. Nếu lộ passphrase/masterPRK thì kẻ tấn công suy được Sub_t mọi chu kỳ, còn bảo mật
// chuyển tiếp (Forward Secrecy) của dữ liệu truyền được đảm bảo ở tầng khóa phiên tạm thời.
func DeriveDDRKeysBytes(passphrase []byte, epoch int64) (encKey []byte, authKey []byte, subKey []byte, subdomain string, err error) {
	masterPRK, err := DeriveMasterPRKBytes(passphrase)
	if err != nil {
		return nil, nil, nil, "", err
	}
	defer ZeroizeMemory(masterPRK)
	return DeriveDDRKeysFromPRK(masterPRK, epoch)
}

// DeriveTransferPSKBytes dẫn xuất trực tiếp khóa nền transferPSK đã kéo giãn PBKDF2-HMAC-SHA256 (tương thích cũ).
// Lưu ý: tầng truyền tệp hiện đại dùng DeriveSessionPSKBytes gắn muối riêng từng SessionID chống rainbow-table liên phiên.
func DeriveTransferPSKBytes(passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase khong duoc de trong")
	}
	salt := []byte("ddr-v1-production-salt-2026")
	passCopy := make([]byte, len(passphrase))
	copy(passCopy, passphrase)
	defer ZeroizeMemory(passCopy)

	stretched := pbkdf2SHA256(passCopy, salt, DefaultPBKDF2Iterations, 32)
	defer ZeroizeMemory(stretched)

	masterPRK := hkdfExtract(stretched, salt)
	defer ZeroizeMemory(masterPRK)

	pskKDF := hkdfExpandReader(masterPRK, []byte("croc-transfer-psk-v1"))
	defer pskKDF.Zeroize()
	transferPSK := make([]byte, 32)
	if _, err := io.ReadFull(pskKDF, transferPSK); err != nil {
		ZeroizeMemory(transferPSK)
		return nil, fmt.Errorf("sinh transferPSK that bai: %w", err)
	}
	return transferPSK, nil
}

// MinGeneratedPassphraseEntropyBits định mức entropy tối thiểu (bit) cho passphrase tự sinh.
const MinGeneratedPassphraseEntropyBits = 128

// MeasurePassphraseEntropyBits ước lượng entropy (theo bit) của passphrase dựa trên tập ký tự hiệu dụng,
// entropy Shannon thực nghiệm H(X) = -sum(p_i log2 p_i) và bộ phạt chuỗi tuần tự/lặp vòng (như "1234567890abcdef" hay "abcd1234abcd1234").
// Đối với code phrase tự sinh ngẫu nhiên 128-bit (32 ký tự hex từ crypto/rand), kết quả đạt >= 128.0 bit.
func MeasurePassphraseEntropyBits(passphrase string) float64 {
	if len(passphrase) == 0 {
		return 0
	}
	// Xử lý định dạng code phrase tự sinh chuẩn hex ngăn cách bởi '-' (32 ký tự hex -> 128 bit)
	hasLowerHex, hasUpper, hasDigit, hasOther, hasNonHexLower := false, false, false, false, false
	var stripped []rune
	seen := make(map[rune]int)
	for _, r := range passphrase {
		if r == '-' && len(stripped) > 0 {
			continue
		}
		stripped = append(stripped, r)
		seen[r]++
		switch {
		case (r >= '0' && r <= '9'):
			hasDigit = true
		case (r >= 'a' && r <= 'f'):
			hasLowerHex = true
		case (r >= 'g' && r <= 'z'):
			hasNonHexLower = true
		case (r >= 'A' && r <= 'Z'):
			hasUpper = true
		default:
			hasOther = true
		}
	}
	effLen := len(stripped)
	if effLen == 0 || len(seen) <= 1 {
		return 0
	}
	alphabetSize := 0
	switch {
	case !hasNonHexLower && !hasUpper && !hasOther && (hasDigit || hasLowerHex):
		if hasLowerHex {
			alphabetSize = 16
		} else {
			alphabetSize = 10
		}
	default:
		if hasDigit {
			alphabetSize += 10
		}
		if hasLowerHex || hasNonHexLower {
			alphabetSize += 26
		}
		if hasUpper {
			alphabetSize += 26
		}
		if hasOther {
			alphabetSize += 32
		}
	}
	if alphabetSize <= 1 {
		return 0
	}

	bits := float64(effLen) * math.Log2(float64(alphabetSize))

	// Entropy Shannon thực nghiệm H = -sum(p_i * log2(p_i)) để phát hiện phân bố lệch hoặc ký tự lặp chi phối
	var shannonPerRune float64
	fLen := float64(effLen)
	for _, cnt := range seen {
		p := float64(cnt) / fLen
		shannonPerRune -= p * math.Log2(p)
	}
	shannonBits := fLen * shannonPerRune

	// Phát hiện chuyển tiếp tuần tự (delta in {-1, 0, +1}) và lặp mẫu nửa/chu kỳ ngắn
	seqCount := 0
	for i := 1; i < effLen; i++ {
		d := stripped[i] - stripped[i-1]
		if d >= -1 && d <= 1 {
			seqCount++
		}
	}
	seqRatio := 0.0
	if effLen > 1 {
		seqRatio = float64(seqCount) / float64(effLen-1)
	}

	repeatCycle := false
	for pLen := 1; pLen <= effLen/2; pLen++ {
		if effLen%pLen != 0 {
			continue
		}
		allMatch := true
		for i := pLen; i < effLen; i++ {
			if stripped[i] != stripped[i%pLen] {
				allMatch = false
				break
			}
		}
		if allMatch {
			repeatCycle = true
			shannonBits = float64(pLen) * shannonPerRune
			break
		}
	}

	diversity := float64(len(seen)) / fLen
	if effLen >= 16 && diversity < 0.25 {
		bits *= diversity * 4.0
	}
	if repeatCycle {
		if shannonBits < bits {
			bits = shannonBits
		}
	} else if seqRatio >= 0.45 {
		// Giảm mạnh điểm nếu hơn 45% bước chuyển ký tự là tuần tự tăng/giảm/giữ nguyên (ví dụ 1234567890abcdef)
		penalty := 1.0 - seqRatio
		if penalty < 0.15 {
			penalty = 0.15
		}
		bits = math.Min(bits, shannonBits) * penalty
	} else if shannonPerRune < 0.55*math.Log2(float64(alphabetSize)) {
		bits = shannonBits
	}
	return bits
}

// DeriveSessionPSKFromPRK dẫn xuất khóa nền phiên truyền tệp (transferPSK) cô lập theo từng SessionID
// từ Master PRK đã kéo giãn PBKDF2-HMAC-SHA256 trước đó (loại bỏ chạy lặp PBKDF2 600k lần thứ hai trong Announce/JoinBytes).
func DeriveSessionPSKFromPRK(masterPRK []byte, sessionID [16]byte) ([]byte, error) {
	if len(masterPRK) != 32 {
		return nil, errors.New("masterPRK phai co do dai 32 bytes")
	}
	info := make([]byte, len("croc-transfer-psk-v2:")+len(sessionID))
	copy(info, "croc-transfer-psk-v2:")
	copy(info[len("croc-transfer-psk-v2:"):], sessionID[:])
	defer ZeroizeMemory(info)

	pskKDF := hkdfExpandReader(masterPRK, info)
	defer pskKDF.Zeroize()
	transferPSK := make([]byte, 32)
	if _, err := io.ReadFull(pskKDF, transferPSK); err != nil {
		ZeroizeMemory(transferPSK)
		return nil, fmt.Errorf("sinh session transferPSK that bai: %w", err)
	}
	return transferPSK, nil
}

// DeriveSessionPSKBytes dẫn xuất khóa nền transferPSK cô lập theo từng SessionID từ passphrase thô.
func DeriveSessionPSKBytes(passphrase []byte, sessionID [16]byte) ([]byte, error) {
	return DeriveSessionPSKWithContextBytes(passphrase, nil, sessionID)
}

// DeriveSessionPSKWithContextBytes dẫn xuất transferPSK cô lập theo cả (domainCtx, SessionID).
func DeriveSessionPSKWithContextBytes(passphrase, domainCtx []byte, sessionID [16]byte) ([]byte, error) {
	masterPRK, err := DeriveMasterPRKWithContextBytes(passphrase, domainCtx)
	if err != nil {
		return nil, err
	}
	defer ZeroizeMemory(masterPRK)
	return DeriveSessionPSKFromPRK(masterPRK, sessionID)
}

// DeriveChunkMACKey dẫn xuất khóa HMAC riêng cho từng mảnh DNS TXT gắn chặt với subKey và epoch 300s.
func DeriveChunkMACKey(subKey []byte, epoch int64) []byte {
	if len(subKey) == 0 {
		return nil
	}
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], uint64(epoch))
	mac := hmac.New(sha256.New, subKey)
	mac.Write([]byte("CROC_DDR_CHUNK_MAC_V1:"))
	mac.Write(epBuf[:])
	return mac.Sum(nil)
}

// DeriveE2EEKeysFromECDH kết hợp bí mật trao đổi khóa tạm thời X25519 (dhSecret) với khóa nền đã kéo giãn (transferPSK)
// qua HKDF-SHA256 để sinh cặp khóa phiên (sessionEncKey, fecKey) đảm bảo cả xác thực lẫn Forward Secrecy.
//
// Deprecated: Use DeriveCPaceClassicSessionKeys or DeriveCPaceHybridPQSessionKeys instead.
func DeriveE2EEKeysFromECDH(dhSecret, transferPSK []byte, sessionID [16]byte, senderPub, recvPub [32]byte) (sessionEncKey []byte, fecKey []byte, err error) {
	if len(dhSecret) != 32 || len(transferPSK) != 32 {
		return nil, nil, errors.New("dhSecret va transferPSK phai dung 32 bytes")
	}
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(dhSecret, zero32[:]) == 1 {
		return nil, nil, errors.New("tu choi bi mat ECDH X25519 toan 0 (low-order point)")
	}

	ikm := make([]byte, 64)
	defer ZeroizeMemory(ikm)
	copy(ikm[:32], dhSecret)
	copy(ikm[32:], transferPSK)

	prk := hkdfExtract(ikm, sessionID[:])
	defer ZeroizeMemory(prk)

	ctxInfo := make([]byte, 0, 21+16+32+32)
	ctxInfo = append(ctxInfo, []byte("CROC_E2EE_SESSION_V1:")...)
	ctxInfo = append(ctxInfo, sessionID[:]...)
	ctxInfo = append(ctxInfo, senderPub[:]...)
	ctxInfo = append(ctxInfo, recvPub[:]...)
	defer ZeroizeMemory(ctxInfo)

	encInfo := append([]byte("enc:"), ctxInfo...)
	defer ZeroizeMemory(encInfo)
	encKDF := hkdfExpandReader(prk, encInfo)
	defer encKDF.Zeroize()
	sessionEncKey = make([]byte, 32)
	if _, err := io.ReadFull(encKDF, sessionEncKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		return nil, nil, fmt.Errorf("sinh sessionEncKey that bai: %w", err)
	}

	fecInfo := append([]byte("fec:"), ctxInfo...)
	defer ZeroizeMemory(fecInfo)
	fecKDF := hkdfExpandReader(prk, fecInfo)
	defer fecKDF.Zeroize()
	fecKey = make([]byte, 32)
	if _, err := io.ReadFull(fecKDF, fecKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		ZeroizeMemory(fecKey)
		return nil, nil, fmt.Errorf("sinh fecKey that bai: %w", err)
	}

	return sessionEncKey, fecKey, nil
}

// DeriveHybridE2EEKeys kết hợp đồng thời bí mật ECDH X25519 (dhSecret), bí mật KEM hậu lượng tử ML-KEM-768 (pqSecret)
// và transferPSK đã kéo giãn qua HKDF-SHA256, ràng buộc bản sao khóa công khai + bản mã ML-KEM (transcript binding)
// để bảo đảm Forward Secrecy trước cả kẻ thù cổ điển lẫn lượng tử.
//
// Deprecated: Use DeriveCPaceHybridPQSessionKeys instead.
func DeriveHybridE2EEKeys(dhSecret, pqSecret, transferPSK []byte, sessionID [16]byte, senderPub, recvPub [32]byte, ekBytes, ctBytes []byte) (sessionEncKey []byte, fecKey []byte, err error) {
	if len(dhSecret) != 32 || len(pqSecret) != 32 || len(transferPSK) != 32 {
		return nil, nil, errors.New("dhSecret, pqSecret va transferPSK phai dung 32 bytes")
	}
	if len(ekBytes) == 0 || len(ctBytes) == 0 {
		return nil, nil, errors.New("ekBytes va ctBytes ML-KEM khong duoc de trong")
	}
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(dhSecret, zero32[:]) == 1 {
		return nil, nil, errors.New("tu choi bi mat ECDH X25519 toan 0 (low-order point)")
	}
	if subtle.ConstantTimeCompare(pqSecret, zero32[:]) == 1 {
		return nil, nil, errors.New("tu choi bi mat ML-KEM toan 0")
	}

	ikm := make([]byte, 96)
	defer ZeroizeMemory(ikm)
	copy(ikm[0:32], dhSecret)
	copy(ikm[32:64], pqSecret)
	copy(ikm[64:96], transferPSK)

	prk := hkdfExtract(ikm, sessionID[:])
	defer ZeroizeMemory(prk)

	ekHash := sha256.Sum256(ekBytes)
	ctHash := sha256.Sum256(ctBytes)
	ctxInfo := make([]byte, 0, 16+16+32+32+32+32)
	ctxInfo = append(ctxInfo, []byte("CROC_E2EE_PQ_V2:")...)
	ctxInfo = append(ctxInfo, sessionID[:]...)
	ctxInfo = append(ctxInfo, senderPub[:]...)
	ctxInfo = append(ctxInfo, recvPub[:]...)
	ctxInfo = append(ctxInfo, ekHash[:]...)
	ctxInfo = append(ctxInfo, ctHash[:]...)
	defer ZeroizeMemory(ctxInfo)

	encInfo := append([]byte("enc:"), ctxInfo...)
	defer ZeroizeMemory(encInfo)
	encKDF := hkdfExpandReader(prk, encInfo)
	defer encKDF.Zeroize()
	sessionEncKey = make([]byte, 32)
	if _, err := io.ReadFull(encKDF, sessionEncKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		return nil, nil, fmt.Errorf("sinh sessionEncKey PQ that bai: %w", err)
	}

	fecInfo := append([]byte("fec:"), ctxInfo...)
	defer ZeroizeMemory(fecInfo)
	fecKDF := hkdfExpandReader(prk, fecInfo)
	defer fecKDF.Zeroize()
	fecKey = make([]byte, 32)
	if _, err := io.ReadFull(fecKDF, fecKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		ZeroizeMemory(fecKey)
		return nil, nil, fmt.Errorf("sinh fecKey PQ that bai: %w", err)
	}

	return sessionEncKey, fecKey, nil
}

// DeriveCPaceReadyConfirmKey dẫn xuất khóa xác nhận Tag_R (32 byte) từ bí mật chung CPace (IS = x_s * y_r * G)
// ràng buộc điểm sinh G_cpace, SessionID, Ya và Yb -> triệt tiêu hoàn toàn oracle brute-force ngoại tuyến trên dây Relay.
func DeriveCPaceReadyConfirmKey(cpaceIS []byte, genU [32]byte, sessionID [16]byte, senderPub, recvPub [32]byte) ([]byte, error) {
	if len(cpaceIS) != 32 {
		return nil, errors.New("cpaceIS phai dung 32 bytes")
	}
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(cpaceIS, zero32[:]) == 1 {
		return nil, errors.New("tu choi cpaceIS toan 0")
	}

	saltH := sha256.New()
	saltH.Write([]byte("CROC_CPACE_READY_SALT_V1:"))
	saltH.Write(sessionID[:])
	saltH.Write(genU[:])
	saltH.Write(senderPub[:])
	saltH.Write(recvPub[:])
	salt := saltH.Sum(nil)
	defer ZeroizeMemory(salt)

	prk := hkdfExtract(cpaceIS, salt)
	defer ZeroizeMemory(prk)

	info := make([]byte, 0, 24+16+32+32+32)
	info = append(info, []byte("CROC_CPACE_READY_MAC_V1:")...)
	info = append(info, sessionID[:]...)
	info = append(info, genU[:]...)
	info = append(info, senderPub[:]...)
	info = append(info, recvPub[:]...)
	defer ZeroizeMemory(info)

	r := hkdfExpandReader(prk, info)
	defer r.Zeroize()
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		ZeroizeMemory(out)
		return nil, fmt.Errorf("dan xuat CPace ready key that bai: %w", err)
	}
	return out, nil
}

// DeriveCPaceClassicSessionKeys dẫn xuất (sessionEncKey, fecKey) chỉ từ bí mật CPace IS và bản sao CPace (không dùng PBKDF2 PSK tĩnh).
func DeriveCPaceClassicSessionKeys(cpaceIS []byte, genU [32]byte, sessionID [16]byte, senderPub, recvPub [32]byte) (sessionEncKey []byte, fecKey []byte, err error) {
	if len(cpaceIS) != 32 {
		return nil, nil, errors.New("cpaceIS phai dung 32 bytes")
	}
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(cpaceIS, zero32[:]) == 1 {
		return nil, nil, errors.New("tu choi cpaceIS toan 0")
	}

	trH := sha256.New()
	trH.Write([]byte("CROC_CPACE_CLASSIC_TR_V1:"))
	trH.Write(sessionID[:])
	trH.Write(genU[:])
	trH.Write(senderPub[:])
	trH.Write(recvPub[:])
	salt := trH.Sum(nil)
	defer ZeroizeMemory(salt)

	prk := hkdfExtract(cpaceIS, salt)
	defer ZeroizeMemory(prk)

	encKDF := hkdfExpandReader(prk, []byte("enc:CROC_CPACE_CLASSIC_V1"))
	defer encKDF.Zeroize()
	sessionEncKey = make([]byte, 32)
	if _, err := io.ReadFull(encKDF, sessionEncKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		return nil, nil, fmt.Errorf("sinh CPace sessionEncKey that bai: %w", err)
	}

	fecKDF := hkdfExpandReader(prk, []byte("fec:CROC_CPACE_CLASSIC_V1"))
	defer fecKDF.Zeroize()
	fecKey = make([]byte, 32)
	if _, err := io.ReadFull(fecKDF, fecKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		ZeroizeMemory(fecKey)
		return nil, nil, fmt.Errorf("sinh CPace fecKey that bai: %w", err)
	}
	return sessionEncKey, fecKey, nil
}

// DeriveCPaceHybridPQSessionKeys kết hợp Dual-PRF HKDF-Extract trên (cpaceIS || pqSecret) gắn salt = H(transcript)
// để sinh (sessionEncKey, fecKey, confirmKeyS) an toàn ngay cả khi 1 trong 2 giả định (CDH hoặc ML-KEM) đứng vững.
func DeriveCPaceHybridPQSessionKeys(cpaceIS, pqSecret []byte, genU [32]byte, sessionID [16]byte, senderPub, recvPub [32]byte, ekBytes, ctBytes []byte) (sessionEncKey, fecKey, confirmKeyS []byte, err error) {
	if len(cpaceIS) != 32 || len(pqSecret) != 32 {
		return nil, nil, nil, errors.New("cpaceIS va pqSecret phai dung 32 bytes")
	}
	if len(ekBytes) == 0 || len(ctBytes) == 0 {
		return nil, nil, nil, errors.New("ekBytes va ctBytes ML-KEM khong duoc de trong")
	}
	var zero32 [32]byte
	if subtle.ConstantTimeCompare(cpaceIS, zero32[:]) == 1 || subtle.ConstantTimeCompare(pqSecret, zero32[:]) == 1 {
		return nil, nil, nil, errors.New("tu choi bi mat lai toan 0")
	}

	ikm := make([]byte, 64)
	defer ZeroizeMemory(ikm)
	copy(ikm[0:32], cpaceIS)
	copy(ikm[32:64], pqSecret)

	ekHash := sha256.Sum256(ekBytes)
	ctHash := sha256.Sum256(ctBytes)
	trH := sha256.New()
	trH.Write([]byte("CROC_CPACE_PQ_TRANSCRIPT_V1:"))
	trH.Write(sessionID[:])
	trH.Write(genU[:])
	trH.Write(senderPub[:])
	trH.Write(recvPub[:])
	trH.Write(ekHash[:])
	trH.Write(ctHash[:])
	transcriptHash := trH.Sum(nil)
	defer ZeroizeMemory(transcriptHash)

	prk := hkdfExtract(ikm, transcriptHash)
	defer ZeroizeMemory(prk)

	encKDF := hkdfExpandReader(prk, []byte("enc:CROC_CPACE_HYBRID_PQ_V1"))
	defer encKDF.Zeroize()
	sessionEncKey = make([]byte, 32)
	if _, err := io.ReadFull(encKDF, sessionEncKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		return nil, nil, nil, fmt.Errorf("sinh CPace PQ sessionEncKey that bai: %w", err)
	}

	fecKDF := hkdfExpandReader(prk, []byte("fec:CROC_CPACE_HYBRID_PQ_V1"))
	defer fecKDF.Zeroize()
	fecKey = make([]byte, 32)
	if _, err := io.ReadFull(fecKDF, fecKey); err != nil {
		ZeroizeMemory(sessionEncKey)
		ZeroizeMemory(fecKey)
		return nil, nil, nil, fmt.Errorf("sinh CPace PQ fecKey that bai: %w", err)
	}

	confKDF := hkdfExpandReader(prk, []byte("conf:CROC_CPACE_HYBRID_PQ_V1"))
	defer confKDF.Zeroize()
	confirmKeyS = make([]byte, 32)
	if _, err := io.ReadFull(confKDF, confirmKeyS); err != nil {
		ZeroizeMemory(sessionEncKey)
		ZeroizeMemory(fecKey)
		ZeroizeMemory(confirmKeyS)
		return nil, nil, nil, fmt.Errorf("sinh CPace PQ confirmKeyS that bai: %w", err)
	}
	return sessionEncKey, fecKey, confirmKeyS, nil
}

// DeriveDDRKeys là hàm bọc tương thích string cho DeriveDDRKeysBytes; ưu tiên DeriveDDRKeysBytes khi quản lý bí mật []byte.
func DeriveDDRKeys(passphrase string, epoch int64) (encKey []byte, authKey []byte, subKey []byte, subdomain string, err error) {
	passBytes := []byte(passphrase)
	defer ZeroizeMemory(passBytes)
	return DeriveDDRKeysBytes(passBytes, epoch)
}

// DeriveSessionRevokeSecret dẫn xuất khóa capability thu hồi vé gắn với (subKey, epoch) để đồng bộ giữa Sender Announce và Receiver AutoRevokeOnJoin.
func DeriveSessionRevokeSecret(subKey []byte, epoch int64) []byte {
	if len(subKey) == 0 {
		return nil
	}
	var epBytes [8]byte
	binary.BigEndian.PutUint64(epBytes[:], uint64(epoch))
	mac := hmac.New(sha256.New, subKey)
	mac.Write([]byte("CROC_DDR_SESSION_REVOKE:"))
	mac.Write(epBytes[:])
	return mac.Sum(nil)
}

// DeriveWebTunnelKeyBytes dẫn xuất khóa bí mật 32 byte dùng riêng cho xác thực WebTunnel từ []byte (tẩy sạch sau dùng).
// Khóa này độc lập với Passphrase người dùng nhằm duy trì triệt để Zero-Knowledge của Relay.
func DeriveWebTunnelKeyBytes(relaySecret []byte) ([32]byte, error) {
	if len(relaySecret) == 0 {
		return [32]byte{}, errors.New("webtunnel relay secret khong duoc de trong")
	}

	secretBytes := make([]byte, len(relaySecret))
	copy(secretBytes, relaySecret)
	defer ZeroizeMemory(secretBytes)

	salt := []byte("ddr-webtunnel-salt-2026")
	prk := hkdfExtract(secretBytes, salt)
	defer ZeroizeMemory(prk)

	kdf := hkdfExpandReader(prk, []byte("croc-webtunnel-auth-key"))
	defer kdf.Zeroize()

	var key [32]byte
	if _, err := io.ReadFull(kdf, key[:]); err != nil {
		return [32]byte{}, fmt.Errorf("dan xuat webtunnel key that bai: %w", err)
	}
	return key, nil
}

// DeriveWebTunnelKey là hàm bọc tương thích string cho DeriveWebTunnelKeyBytes.
func DeriveWebTunnelKey(relaySecret string) ([32]byte, error) {
	secretBytes := []byte(relaySecret)
	defer ZeroizeMemory(secretBytes)
	return DeriveWebTunnelKeyBytes(secretBytes)
}

// BuildAAD tạo chuỗi Additional Authenticated Data ràng buộc Version, SessionID và Subdomain (VULN-03).
// Ngăn chặn triệt để tấn công cấy ghép vé liên Epoch (Cross-Epoch Ticket Transplant).
func BuildAAD(version uint8, sessionID [16]byte, subdomain string) []byte {
	subBytes := []byte(subdomain)
	aad := make([]byte, 1+16+len(subBytes))
	aad[0] = version
	copy(aad[1:17], sessionID[:])
	copy(aad[17:], subBytes)
	return aad
}

// EncryptTicket mã hóa toàn phần vé hẹn với đệm cố định theo cụm 512 byte và AES-256-GCM.
// HMAC-SHA256 bao trùm cả Version || SessionID || Nonce || CiphertextLen || Ciphertext (khớp 100% Wire Format).
func EncryptTicket(ticket Ticket, encKey []byte, authKey []byte, subdomain string) (EncryptedTicket, error) {
	var encTicket EncryptedTicket

	if len(encKey) != 32 || len(authKey) != 32 {
		return encTicket, errors.New("encKey va authKey bat buoc phai co do dai dung 32 bytes")
	}

	encTicket.Version = 0x01
	encTicket.SessionID = ticket.SessionID

	// Sinh ngẫu nhiên Nonce 12 byte
	if _, err := io.ReadFull(rand.Reader, encTicket.Nonce[:]); err != nil {
		return encTicket, fmt.Errorf("sinh nonce that bai: %w", err)
	}

	// Tuần tự hóa Ticket thô
	ticketBytes, err := ticket.MarshalBinary()
	if err != nil {
		return encTicket, fmt.Errorf("marshal ticket that bai: %w", err)
	}
	defer ZeroizeMemory(ticketBytes) // Tẩy sạch ticketBytes thô trong RAM (VULN-12)

	// Đệm plaintext lên bội số cố định 512 bytes (tối thiểu 16B, che giấu số lượng Relay 1..4)
	minNeeded := len(ticketBytes) + MinTicketPadding
	targetLen := ((minNeeded + PaddingBucketSize - 1) / PaddingBucketSize) * PaddingBucketSize
	if targetLen > 1024 {
		if minNeeded <= MaxPlaintextSize {
			targetLen = MaxPlaintextSize
		} else {
			return encTicket, fmt.Errorf("ticket (%d bytes) vuot qua gioi han plaintext sau padding (%d bytes)", len(ticketBytes), MaxPlaintextSize)
		}
	}

	padLen := targetLen - len(ticketBytes)
	// Cấp phát sẵn toàn bộ dung lượng backing array để tránh append re-allocation làm rò rỉ RAM
	plainBuf := make([]byte, targetLen)
	defer ZeroizeMemory(plainBuf)
	copy(plainBuf, ticketBytes)

	if padLen > 2 {
		if _, err := io.ReadFull(rand.Reader, plainBuf[len(ticketBytes):targetLen-2]); err != nil {
			return encTicket, fmt.Errorf("sinh dem ngau nhien that bai: %w", err)
		}
	}
	binary.BigEndian.PutUint16(plainBuf[targetLen-2:], uint16(padLen))

	// Khởi tạo AES-256-GCM
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return encTicket, fmt.Errorf("khoi tao cipher aes that bai: %w", err)
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return encTicket, fmt.Errorf("khoi tao gcm that bai: %w", err)
	}

	// Dữ liệu bổ sung AAD ràng buộc Version || SessionID || Subdomain (VULN-03)
	aad := BuildAAD(encTicket.Version, encTicket.SessionID, subdomain)
	defer ZeroizeMemory(aad)
	encTicket.Ciphertext = aesGCM.Seal(nil, encTicket.Nonce[:], plainBuf, aad)

	if len(encTicket.Ciphertext) > 1400 {
		return encTicket, fmt.Errorf("ciphertext (%d bytes) vuot qua gioi han wire 1400 bytes", len(encTicket.Ciphertext))
	}

	// Tính toán HMAC-SHA256 toàn vẹn ngoài theo chuẩn Section 8.1/8.2 (VULN-02):
	// Version (1B) || SessionID (16B) || Nonce (12B) || CiphertextLen (2B BigEndian) || Ciphertext (NB)
	var ctLenBytes [2]byte
	binary.BigEndian.PutUint16(ctLenBytes[:], uint16(len(encTicket.Ciphertext)))

	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte{encTicket.Version})
	mac.Write(encTicket.SessionID[:])
	mac.Write(encTicket.Nonce[:])
	mac.Write(ctLenBytes[:])
	mac.Write(encTicket.Ciphertext)
	expectedMAC := mac.Sum(nil)
	defer ZeroizeMemory(expectedMAC)
	copy(encTicket.HMAC[:], expectedMAC)

	return encTicket, nil
}

// VerifyTicketHMAC kiểm tra HMAC-SHA256 bên ngoài của EncryptedTicket theo thời gian hằng.
// Cho phép lọc các bản ghi giả mạo (RRset Shadowing) trước khi giải mã AES-GCM.
func VerifyTicketHMAC(encTicket EncryptedTicket, authKey []byte) bool {
	if encTicket.Version != 0x01 || len(authKey) != 32 || len(encTicket.Ciphertext) > 1400 {
		return false
	}

	var ctLenBytes [2]byte
	binary.BigEndian.PutUint16(ctLenBytes[:], uint16(len(encTicket.Ciphertext)))

	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte{encTicket.Version})
	mac.Write(encTicket.SessionID[:])
	mac.Write(encTicket.Nonce[:])
	mac.Write(ctLenBytes[:])
	mac.Write(encTicket.Ciphertext)
	computedMAC := mac.Sum(nil)
	defer ZeroizeMemory(computedMAC)

	return subtle.ConstantTimeCompare(encTicket.HMAC[:], computedMAC) == 1
}

// DecryptTicket giải mã và kiểm tra toàn vẹn của EncryptedTicket (VULN-02/03/12).
func DecryptTicket(encTicket EncryptedTicket, encKey []byte, authKey []byte, subdomain string) (Ticket, error) {
	var ticket Ticket

	if encTicket.Version != 0x01 {
		return ticket, fmt.Errorf("phien ban ddr khong duoc ho tro: 0x%02x", encTicket.Version)
	}
	if len(encKey) != 32 || len(authKey) != 32 {
		return ticket, errors.New("encKey va authKey bat buoc phai co do dai dung 32 bytes")
	}
	if len(encTicket.Ciphertext) > 1400 {
		return ticket, errors.New("ciphertext vuot qua nguong trần 1400 bytes")
	}

	// Kiểm tra HMAC xác thực TRƯỚC KHI thực hiện bất kỳ thao tác giải mã nào (VULN-02)
	if !VerifyTicketHMAC(encTicket, authKey) {
		return ticket, ErrHMACMismatch
	}

	// Khởi tạo AES-256-GCM
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return ticket, fmt.Errorf("khoi tao cipher that bai: %w", err)
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return ticket, fmt.Errorf("khoi tao gcm that bai: %w", err)
	}

	// AAD xác thực: Version || SessionID || Subdomain khớp chính xác với lúc EncryptTicket (VULN-03)
	aad := BuildAAD(encTicket.Version, encTicket.SessionID, subdomain)
	defer ZeroizeMemory(aad)
	plainData, err := aesGCM.Open(nil, encTicket.Nonce[:], encTicket.Ciphertext, aad)
	if err != nil {
		return ticket, ErrDecryptionFailed
	}
	defer ZeroizeMemory(plainData)

	// Kiểm tra định dạng cụm padding cố định 512 byte (hoặc trần 1384 byte)
	if len(plainData) < MinTicketPadding+2 {
		return ticket, ErrInvalidPadding
	}
	if len(plainData)%PaddingBucketSize != 0 && len(plainData) != MaxPlaintextSize {
		return ticket, ErrInvalidPadding
	}
	padLen := int(binary.BigEndian.Uint16(plainData[len(plainData)-2:]))
	if padLen < MinTicketPadding || padLen > len(plainData) {
		return ticket, ErrInvalidPadding
	}
	ticketBytes := plainData[:len(plainData)-padLen]

	// Giải mã cấu trúc Ticket
	if err := ticket.UnmarshalBinary(ticketBytes); err != nil {
		return ticket, fmt.Errorf("unmarshal du lieu ticket that bai: %w", err)
	}

	// Kiểm tra SessionID nội tại khớp với SessionID trong EncryptedTicket
	if ticket.SessionID != encTicket.SessionID {
		return ticket, errors.New("session_id noi tai trong ticket khong khop voi session_id ngoai")
	}

	// Xác thực hạn sử dụng và tính toàn vẹn của các trường
	if err := ticket.VerifyIntegrity(time.Now()); err != nil {
		return ticket, err
	}

	return ticket, nil
}
