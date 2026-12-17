package ddr

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ValidateSubdomainLabel kiểm tra nghiêm ngặt nhãn tên miền con DNS hợp lệ ([a-z0-9-], dài 1..63, không '-' đầu/cuối)
// nhằm chặn URL/path injection trước khi ghép vào FQDN hoặc endpoint Worker.
func ValidateSubdomainLabel(subdomain string) error {
	if len(subdomain) == 0 || len(subdomain) > 63 {
		return fmt.Errorf("do dai subdomain khong hop le (%d): yeu cau 1..63 ky tu", len(subdomain))
	}
	if subdomain[0] == '-' || subdomain[len(subdomain)-1] == '-' {
		return fmt.Errorf("subdomain khong duoc bat dau hoac ket thuc bang '-': %q", subdomain)
	}
	for i := 0; i < len(subdomain); i++ {
		c := subdomain[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return fmt.Errorf("subdomain chua ky tu khong hop le tai vi tri %d: %q", i, subdomain)
		}
	}
	return nil
}

type revokeCapCtxKey struct{}

type revokeCapHolder struct {
	mu     sync.Mutex
	secret []byte
}

func (h *revokeCapHolder) zeroize() {
	if h == nil {
		return
	}
	h.mu.Lock()
	ZeroizeMemory(h.secret)
	h.secret = nil
	h.mu.Unlock()
}

// WithRevokeCapabilitySecret gắn bí mật capability thu hồi vé theo phiên vào context (bọc trong holder có thể tẩy RAM qua ZeroizeRevokeCapabilitySecret).
func WithRevokeCapabilitySecret(ctx context.Context, secret []byte) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(secret) == 0 {
		return ctx
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return context.WithValue(ctx, revokeCapCtxKey{}, &revokeCapHolder{secret: cp})
}

// WithRevokeCapabilitySecretCleanup gắn bí mật capability vào context và trả về hàm cleanup xóa trắng RAM ngay sau khi hoàn tất RPC.
func WithRevokeCapabilitySecretCleanup(ctx context.Context, secret []byte) (context.Context, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(secret) == 0 {
		return ctx, func() {}
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	holder := &revokeCapHolder{secret: cp}
	return context.WithValue(ctx, revokeCapCtxKey{}, holder), holder.zeroize
}

// ZeroizeRevokeCapabilitySecret xóa trắng bí mật capability nằm trong context nếu có.
func ZeroizeRevokeCapabilitySecret(ctx context.Context) {
	if ctx == nil {
		return
	}
	if holder, ok := ctx.Value(revokeCapCtxKey{}).(*revokeCapHolder); ok {
		holder.zeroize()
	}
}

// RevokeCapabilitySecretFromContext rút trích bản sao độc lập bí mật capability từ context (người gọi cần gọi ZeroizeMemory sau khi dùng).
func RevokeCapabilitySecretFromContext(ctx context.Context) []byte {
	if ctx == nil {
		return nil
	}
	holder, ok := ctx.Value(revokeCapCtxKey{}).(*revokeCapHolder)
	if !ok || holder == nil {
		return nil
	}
	holder.mu.Lock()
	defer holder.mu.Unlock()
	if len(holder.secret) == 0 {
		return nil
	}
	cp := make([]byte, len(holder.secret))
	copy(cp, holder.secret)
	return cp
}

// MaxTicketTTL giới hạn trần thời gian sống tối đa của vé hẹn (10 phút) để chống vé lơ lửng vô hạn.
const MaxTicketTTL = 10 * time.Minute

// DDRProvider định nghĩa giao diện chuẩn cho các hạ tầng Dead Drop Resolver.
type DDRProvider interface {
	// PublishTicket mã hóa vé hẹn lên DDR endpoint và trả về TTL thực tế của bản ghi.
	PublishTicket(ctx context.Context, subdomain string, ticket EncryptedTicket) (ttl time.Duration, err error)
	// FetchTicket tra cứu và tái cấu trúc vé hẹn từ DDR endpoint thông qua subdomain.
	FetchTicket(ctx context.Context, subdomain string) (ticket EncryptedTicket, err error)
	// RevokeTicket xóa sổ vé hẹn khỏi DDR endpoint ngay sau khi phiên kết nối hoàn tất.
	RevokeTicket(ctx context.Context, subdomain string) error
}

// AuthenticatedDDRProvider mở rộng DDRProvider với khả năng kiểm tra HMAC khi ghép/lọc nhiều ứng viên vé
// (nhằm triệt tiêu tấn công RRset Shadowing chèn mảnh giả hợp chuẩn Wire Format).
type AuthenticatedDDRProvider interface {
	DDRProvider
	FetchVerifiedTicket(ctx context.Context, subdomain string, authKey []byte) (EncryptedTicket, error)
}

// EncryptedTicket đại diện cho gói vé hẹn đã mã hóa bảo vệ toàn vẹn trên đường truyền.
type EncryptedTicket struct {
	Version    uint8    // 1 byte — Phiên bản giao thức DDR (mặc định = 0x01)
	SessionID  [16]byte // 16 byte — Định danh duy nhất phiên truyền tệp (UUID v4) dùng cho AAD
	Nonce      [12]byte // 12 byte — Số ngẫu nhiên dùng một lần của AES-GCM
	Ciphertext []byte   // N byte — Dữ liệu Ticket thô đã mã hóa AES-256-GCM kèm Padding (tối đa 1400 bytes)
	HMAC       [32]byte // 32 byte — HMAC-SHA256(bytes[0..30+N], authKey) bảo vệ Version..Ciphertext
}

// MarshalWire đóng gói EncryptedTicket thành chuỗi byte nhị phân liên tục chuẩn Section 8.1/8.2.
// Định dạng: Version (1B) || SessionID (16B) || Nonce (12B) || CiphertextLen (2B BigEndian) || Ciphertext (NB) || HMAC (32B)
// Tổng kích thước: 63 + len(Ciphertext) bytes.
func (et *EncryptedTicket) MarshalWire() ([]byte, error) {
	if et.Version != 0x01 {
		return nil, fmt.Errorf("phien ban ddr khong hop le: 0x%02x", et.Version)
	}
	ctLen := len(et.Ciphertext)
	if ctLen > 1400 {
		return nil, fmt.Errorf("do dai ciphertext (%d) vuot qua gioi han toi da 1400 bytes", ctLen)
	}

	totalLen := 1 + 16 + 12 + 2 + ctLen + 32
	buf := make([]byte, totalLen)

	buf[0] = et.Version
	copy(buf[1:17], et.SessionID[:])
	copy(buf[17:29], et.Nonce[:])
	binary.BigEndian.PutUint16(buf[29:31], uint16(ctLen))
	copy(buf[31:31+ctLen], et.Ciphertext)
	copy(buf[31+ctLen:31+ctLen+32], et.HMAC[:])

	return buf, nil
}

// UnmarshalWire giải mã chuỗi byte nhị phân thành EncryptedTicket với kiểm tra biên nghiêm ngặt.
func (et *EncryptedTicket) UnmarshalWire(data []byte) error {
	if len(data) < 63 {
		return fmt.Errorf("goi tin wire nho hon kich thuoc toi thieu 63 bytes (nhan %d bytes)", len(data))
	}

	et.Version = data[0]
	if et.Version != 0x01 {
		return fmt.Errorf("phien ban ddr khong hop le: 0x%02x", et.Version)
	}

	copy(et.SessionID[:], data[1:17])
	copy(et.Nonce[:], data[17:29])

	ctLen := int(binary.BigEndian.Uint16(data[29:31]))
	if ctLen > 1400 {
		return fmt.Errorf("do dai ciphertext trong tieu de (%d) vuot qua gioi han toi da 1400 bytes", ctLen)
	}

	expectedLen := 31 + ctLen + 32
	if len(data) != expectedLen {
		return fmt.Errorf("kich thuoc goi tin wire (%d bytes) khong khop voi tieu de ctLen va hmac (%d bytes)", len(data), expectedLen)
	}

	et.Ciphertext = make([]byte, ctLen)
	copy(et.Ciphertext, data[31:31+ctLen])
	copy(et.HMAC[:], data[31+ctLen:31+ctLen+32])

	return nil
}

// MarshalFetchResponse đóng gói DDR_FETCH_RESPONSE wire packet (Section 8.2):
// Status (1B) || TTL (3B BigEndian) || EncryptedTicket Wire Bytes (63+N bytes).
func MarshalFetchResponse(status uint8, ttl uint32, ticket EncryptedTicket) ([]byte, error) {
	ticketWire, err := ticket.MarshalWire()
	if err != nil {
		return nil, fmt.Errorf("dong goi ticket wire that bai: %w", err)
	}

	resp := make([]byte, 4+len(ticketWire))
	resp[0] = status
	resp[1] = byte(ttl >> 16)
	resp[2] = byte(ttl >> 8)
	resp[3] = byte(ttl)
	copy(resp[4:], ticketWire)

	return resp, nil
}

// UnmarshalFetchResponse giải mã DDR_FETCH_RESPONSE wire packet (Section 8.2).
func UnmarshalFetchResponse(data []byte) (status uint8, ttl uint32, ticket EncryptedTicket, err error) {
	if len(data) < 67 {
		return 0, 0, ticket, fmt.Errorf("goi tin ddr fetch response nho hon kich thuoc toi thieu 67 bytes (nhan %d bytes)", len(data))
	}

	status = data[0]
	ttl = uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
	if err := ticket.UnmarshalWire(data[4:]); err != nil {
		return 0, 0, ticket, fmt.Errorf("giai ma encrypted ticket trong fetch response that bai: %w", err)
	}

	return status, ttl, ticket, nil
}

// Ticket chứa toàn bộ tham số cần thiết để thiết lập phiên truyền tệp và xác minh bảo mật.
type Ticket struct {
	SessionID    [16]byte   // 16 byte — Định danh duy nhất phiên truyền tệp (UUID v4)
	RelayAddrs   []string   // Danh sách địa chỉ máy chủ trung chuyển (Tối đa 4 địa chỉ)
	RelayPubKey  [32]byte   // 32 byte — SPKI SHA-256 mặc định/tương thích ngược khi Relay dùng chung pin hoặc Relay đầu tiên
	RelayPubKeys [][32]byte // Danh sách SPKI SHA-256 riêng cho từng Relay tương ứng 1:1 với RelayAddrs (tùy chọn, 1..4)
	PeerPubKey   [32]byte   // 32 byte — Khóa công khai X25519 của Sender để Receiver xác minh
	ExpiresAt    int64      // 8 byte — Mốc thời gian Unix Epoch (giây) hết hạn vé
	FileHash     [32]byte   // 32 byte — Mã băm SHA-256 toàn văn của tệp dữ liệu
}

// PinForRelay trả về SPKI SHA-256 pin cho địa chỉ Relay tương ứng (ưu tiên RelayPubKeys[i], fallback RelayPubKey khi RelayPubKeys rỗng).
func (t *Ticket) PinForRelay(addr string) ([32]byte, bool) {
	var zeroKey [32]byte
	if len(t.RelayPubKeys) > 0 {
		if len(t.RelayPubKeys) != len(t.RelayAddrs) {
			return zeroKey, false
		}
		for i, a := range t.RelayAddrs {
			if a == addr {
				if subtle.ConstantTimeCompare(t.RelayPubKeys[i][:], zeroKey[:]) == 1 {
					return zeroKey, false
				}
				return t.RelayPubKeys[i], true
			}
		}
		return zeroKey, false
	}
	if subtle.ConstantTimeCompare(t.RelayPubKey[:], zeroKey[:]) == 1 {
		return zeroKey, false
	}
	return t.RelayPubKey, true
}

// MarshalBinary tuần tự hóa cấu trúc Ticket thành chuỗi byte nhị phân chuẩn xác định.
func (t *Ticket) MarshalBinary() ([]byte, error) {
	buf := new(bytes.Buffer)

	// 1. Ghi SessionID (16 bytes)
	var zeroSession [16]byte
	if subtle.ConstantTimeCompare(t.SessionID[:], zeroSession[:]) == 1 {
		return nil, errors.New("session_id khong duoc phep mang gia tri rong khi marshal ticket")
	}
	if _, err := buf.Write(t.SessionID[:]); err != nil {
		return nil, fmt.Errorf("ghi session_id that bai: %w", err)
	}

	// 2. Ghi RelayAddrs: Số lượng địa chỉ (1 byte) + từng địa chỉ (1 byte length + data)
	if len(t.RelayAddrs) == 0 || len(t.RelayAddrs) > 4 {
		return nil, errors.New("danh sach relay_addrs phai co tu 1 den toi da 4 dia chi")
	}
	buf.WriteByte(uint8(len(t.RelayAddrs)))
	for _, addr := range t.RelayAddrs {
		addrBytes := []byte(addr)
		if len(addrBytes) == 0 || len(addrBytes) > 255 {
			return nil, errors.New("do dai dia chi relay khong hop le (phai tu 1 den 255 bytes)")
		}
		buf.WriteByte(uint8(len(addrBytes)))
		buf.Write(addrBytes)
	}

	// 3. Ghi RelayPubKey (32 bytes); tự động suy từ RelayPubKeys[0] nếu RelayPubKey đang rỗng
	var zeroKey [32]byte
	primaryPin := t.RelayPubKey
	if len(t.RelayPubKeys) > 0 {
		if len(t.RelayPubKeys) != len(t.RelayAddrs) {
			return nil, errors.New("so luong relay_pub_keys phai khop 1:1 voi relay_addrs")
		}
		for i, pk := range t.RelayPubKeys {
			if subtle.ConstantTimeCompare(pk[:], zeroKey[:]) == 1 {
				return nil, fmt.Errorf("relay_pub_keys[%d] khong duoc phep mang gia tri rong", i)
			}
		}
		if subtle.ConstantTimeCompare(primaryPin[:], zeroKey[:]) == 1 {
			primaryPin = t.RelayPubKeys[0]
		}
	}
	if subtle.ConstantTimeCompare(primaryPin[:], zeroKey[:]) == 1 {
		return nil, errors.New("relay_pub_key khong duoc phep mang gia tri rong khi marshal ticket")
	}
	if _, err := buf.Write(primaryPin[:]); err != nil {
		return nil, fmt.Errorf("ghi relay_pub_key that bai: %w", err)
	}

	// 4. Ghi PeerPubKey (32 bytes)
	if subtle.ConstantTimeCompare(t.PeerPubKey[:], zeroKey[:]) == 1 {
		return nil, errors.New("peer_pub_key khong duoc phep mang gia tri rong khi marshal ticket")
	}
	if _, err := buf.Write(t.PeerPubKey[:]); err != nil {
		return nil, fmt.Errorf("ghi peer_pub_key that bai: %w", err)
	}

	// 5. Ghi ExpiresAt (8 bytes Big-Endian)
	if t.ExpiresAt <= 0 {
		return nil, errors.New("expires_at phai mang gia tri unix timestamp duong")
	}
	if err := binary.Write(buf, binary.BigEndian, t.ExpiresAt); err != nil {
		return nil, fmt.Errorf("ghi expires_at that bai: %w", err)
	}

	// 6. Ghi FileHash (32 bytes)
	if subtle.ConstantTimeCompare(t.FileHash[:], zeroKey[:]) == 1 {
		return nil, errors.New("file_hash khong duoc phep mang gia tri rong khi marshal ticket")
	}
	if _, err := buf.Write(t.FileHash[:]); err != nil {
		return nil, fmt.Errorf("ghi file_hash that bai: %w", err)
	}

	// 7. Phần mở rộng tương thích ngược: nếu có RelayPubKeys thì ghi [1B count][count * 32B]
	if len(t.RelayPubKeys) > 0 {
		buf.WriteByte(uint8(len(t.RelayPubKeys)))
		for _, pk := range t.RelayPubKeys {
			if _, err := buf.Write(pk[:]); err != nil {
				return nil, fmt.Errorf("ghi relay_pub_keys that bai: %w", err)
			}
		}
	}

	return buf.Bytes(), nil
}

// UnmarshalBinary giải mã chuỗi byte nhị phân thành cấu trúc Ticket hoàn chỉnh với kiểm tra an toàn.
func (t *Ticket) UnmarshalBinary(data []byte) error {
	buf := bytes.NewReader(data)

	// Đọc SessionID (16 bytes)
	if _, err := io.ReadFull(buf, t.SessionID[:]); err != nil {
		return fmt.Errorf("doc session_id that bai: %w", err)
	}
	var zeroSession [16]byte
	if subtle.ConstantTimeCompare(t.SessionID[:], zeroSession[:]) == 1 {
		return errors.New("session_id trong binary bi rong")
	}

	// Đọc RelayAddrs
	addrCount, err := buf.ReadByte()
	if err != nil {
		return fmt.Errorf("doc addr_count that bai: %w", err)
	}
	if addrCount == 0 || addrCount > 4 {
		return fmt.Errorf("addr_count khong hop le (%d, phai tu 1 den 4)", addrCount)
	}
	t.RelayAddrs = make([]string, addrCount)
	for i := 0; i < int(addrCount); i++ {
		addrLen, err := buf.ReadByte()
		if err != nil {
			return fmt.Errorf("doc addr_len tai vi tri %d that bai: %w", i, err)
		}
		if addrLen == 0 {
			return fmt.Errorf("dia chi relay tai vi tri %d co do dai 0", i)
		}
		addrBytes := make([]byte, addrLen)
		if _, err := io.ReadFull(buf, addrBytes); err != nil {
			return fmt.Errorf("doc dia chi relay tai vi tri %d that bai: %w", i, err)
		}
		t.RelayAddrs[i] = string(addrBytes)
	}

	// Đọc RelayPubKey (32 bytes)
	if _, err := io.ReadFull(buf, t.RelayPubKey[:]); err != nil {
		return fmt.Errorf("doc relay_pub_key that bai: %w", err)
	}
	var zeroKey [32]byte
	if subtle.ConstantTimeCompare(t.RelayPubKey[:], zeroKey[:]) == 1 {
		return errors.New("relay_pub_key trong binary bi rong")
	}

	// Đọc PeerPubKey (32 bytes)
	if _, err := io.ReadFull(buf, t.PeerPubKey[:]); err != nil {
		return fmt.Errorf("doc peer_pub_key that bai: %w", err)
	}
	if subtle.ConstantTimeCompare(t.PeerPubKey[:], zeroKey[:]) == 1 {
		return errors.New("peer_pub_key trong binary bi rong")
	}

	// Đọc ExpiresAt (8 bytes)
	if err := binary.Read(buf, binary.BigEndian, &t.ExpiresAt); err != nil {
		return fmt.Errorf("doc expires_at that bai: %w", err)
	}

	// Đọc FileHash (32 bytes)
	if _, err := io.ReadFull(buf, t.FileHash[:]); err != nil {
		return fmt.Errorf("doc file_hash that bai: %w", err)
	}
	if subtle.ConstantTimeCompare(t.FileHash[:], zeroKey[:]) == 1 {
		return errors.New("file_hash trong binary bi rong")
	}

	// Đọc RelayPubKeys mở rộng (nếu có) và kiểm tra không có byte thừa bất thường ở cuối gói tin
	t.RelayPubKeys = nil
	if buf.Len() > 0 {
		pinCount, err := buf.ReadByte()
		if err != nil {
			return fmt.Errorf("doc pin_count that bai: %w", err)
		}
		if int(pinCount) != int(addrCount) {
			return fmt.Errorf("pin_count (%d) khong khop addr_count (%d) hoac du byte thua", pinCount, addrCount)
		}
		t.RelayPubKeys = make([][32]byte, pinCount)
		for i := 0; i < int(pinCount); i++ {
			if _, err := io.ReadFull(buf, t.RelayPubKeys[i][:]); err != nil {
				return fmt.Errorf("doc relay_pub_keys[%d] that bai: %w", i, err)
			}
			if subtle.ConstantTimeCompare(t.RelayPubKeys[i][:], zeroKey[:]) == 1 {
				return fmt.Errorf("relay_pub_keys[%d] trong binary bi rong", i)
			}
		}
	}
	if buf.Len() != 0 {
		return errors.New("du lieu ticket co byte thua bat thuong o cuoi binary")
	}

	return nil
}

// VerifyIntegrity kiểm tra tính toàn vẹn của vé và thời gian hiệu lực (VULN-01/03/07).
func (t *Ticket) VerifyIntegrity(now time.Time) error {
	var zeroSession [16]byte
	if subtle.ConstantTimeCompare(t.SessionID[:], zeroSession[:]) == 1 {
		return errors.New("session_id khong duoc phep mang gia tri rong (chong gia mao ve)")
	}

	if len(t.RelayAddrs) == 0 || len(t.RelayAddrs) > 4 {
		return errors.New("danh sach relay_addrs trong ve hen phai co tu 1 den 4 dia chi")
	}

	var zeroKey [32]byte
	if len(t.RelayPubKeys) > 0 {
		if len(t.RelayPubKeys) != len(t.RelayAddrs) {
			return errors.New("so luong relay_pub_keys phai khop voi relay_addrs")
		}
		for i, pk := range t.RelayPubKeys {
			if subtle.ConstantTimeCompare(pk[:], zeroKey[:]) == 1 {
				return fmt.Errorf("relay_pub_keys[%d] khong duoc phep mang gia tri rong", i)
			}
		}
	} else if subtle.ConstantTimeCompare(t.RelayPubKey[:], zeroKey[:]) == 1 {
		return errors.New("relay_pub_key khong duoc phep mang gia tri rong (bat buoc cho TLS Key Pinning)")
	}

	if subtle.ConstantTimeCompare(t.PeerPubKey[:], zeroKey[:]) == 1 {
		return errors.New("peer_pub_key khong duoc phep mang gia tri rong")
	}

	if subtle.ConstantTimeCompare(t.FileHash[:], zeroKey[:]) == 1 {
		return errors.New("file_hash khong duoc phep mang gia tri rong")
	}

	if t.ExpiresAt <= now.Unix() {
		return fmt.Errorf("ve hen da het han su dung (expires_at=%d, current=%d)", t.ExpiresAt, now.Unix())
	}
	if t.ExpiresAt > now.Unix()+int64(MaxTicketTTL.Seconds()) {
		return fmt.Errorf("thoi han ve hen vuot qua gioi han toi da %v (expires_at=%d)", MaxTicketTTL, t.ExpiresAt)
	}
	for _, addr := range t.RelayAddrs {
		if err := ValidateRelayAddr(addr, false); err != nil {
			return fmt.Errorf("dia chi relay khong hop le (%s): %w", addr, err)
		}
	}

	return nil
}

// ValidateRelayAddr kiểm tra cú pháp host:port của Relay và tùy chọn chặn IP nội bộ/loopback (chống SSRF).
func ValidateRelayAddr(addr string, blockPrivate bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("sai dinh dang host:port: %w", err)
	}
	if host == "" {
		return errors.New("host khong duoc de trong")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("cong port khong hop le: %s", portStr)
	}

	if !blockPrivate {
		return nil
	}

	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".local") || strings.HasSuffix(lowerHost, ".internal") {
		return fmt.Errorf("tu choi dia chi noi bo/cuc bo: %s", host)
	}

	ipHost := host
	if zoneIdx := strings.IndexByte(ipHost, '%'); zoneIdx >= 0 {
		ipHost = ipHost[:zoneIdx]
	}
	if ip := net.ParseIP(ipHost); ip != nil {
		if IsDisallowedIP(ip) {
			return fmt.Errorf("tu choi ip noi bo hoac danh rieng: %s", host)
		}
	}
	return nil
}

// IsDisallowedIP kiểm tra mọi dải IP nội bộ/đặc biệt cần chặn để chống SSRF và DNS Rebinding:
// loopback, RFC1918, link-local, multicast, unspecified, CGNAT 100.64.0.0/10, IPv6 ULA fc00::/7 và IPv4-mapped IPv6.
func IsDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		!ip.IsGlobalUnicast() || isCarrierGradeNAT(ip) {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() ||
			ip4.IsLinkLocalMulticast() || ip4.IsMulticast() || ip4.IsUnspecified() ||
			!ip4.IsGlobalUnicast() || isCarrierGradeNAT(ip4) ||
			ip4[0] == 0 || (ip4[0] == 198 && (ip4[1]&0xfe) == 18) || ip4[0] >= 240 {
			return true
		}
	} else if ip16 := ip.To16(); ip16 != nil {
		// IPv6 ULA fc00::/7 (RFC 4193)
		if (ip16[0] & 0xfe) == 0xfc {
			return true
		}
		// NAT64 64:ff9b::/96 (RFC 6052) hoặc IPv4-compatible IPv6 ::w.x.y.z
		if ip16[0] == 0x00 && ip16[1] == 0x64 && ip16[2] == 0xff && ip16[3] == 0x9b {
			isNat64 := true
			for idx := 4; idx < 12; idx++ {
				if ip16[idx] != 0 {
					isNat64 = false
					break
				}
			}
			if isNat64 {
				return true
			}
		}
		allZeroPrefix := true
		for idx := 0; idx < 12; idx++ {
			if ip16[idx] != 0 {
				allZeroPrefix = false
				break
			}
		}
		if allZeroPrefix {
			return true
		}
	}
	return false
}

// SSRFSafeDialControl trả về hàm net.Dialer.Control kiểm tra IP thực tế sau khi phân giải DNS (chống DNS Rebinding).
// Chỉ miễn trừ khi allowPrivate == true tường minh cho kiểm thử/local.
func SSRFSafeDialControl(allowPrivate bool) func(network, address string, c syscall.RawConn) error {
	if allowPrivate {
		return nil
	}
	return func(_ string, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("ssrf control: dia chi dich khong hop le %q: %w", address, err)
		}
		if zoneIdx := strings.IndexByte(host, '%'); zoneIdx >= 0 {
			host = host[:zoneIdx]
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return fmt.Errorf("ssrf control: tu choi dia chi khong phan giai duoc IP %q", host)
		}
		if IsDisallowedIP(ip) {
			return fmt.Errorf("ssrf control: tu choi IP noi bo/danh rieng sau DNS (%s)", ip.String())
		}
		return nil
	}
}

// NewSSRFSafeDialer khởi tạo net.Dialer tích hợp SSRFSafeDialControl chống DNS Rebinding.
func NewSSRFSafeDialer(timeout time.Duration, allowPrivate bool) *net.Dialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout: timeout,
		Control: SSRFSafeDialControl(allowPrivate),
	}
}

// ValidateHTTPTargetHost kiểm tra URL đích/redirect nhằm chặn SSRF tới loopback, metadata 169.254.169.254 hoặc dải RFC1918.
func ValidateHTTPTargetHost(target *url.URL, blockPrivate bool) error {
	if !blockPrivate || target == nil {
		return nil
	}
	host := target.Hostname()
	if host == "" {
		return errors.New("ssrf redirect blocked: host rong")
	}
	if zoneIdx := strings.IndexByte(host, '%'); zoneIdx >= 0 {
		host = host[:zoneIdx]
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".local") || strings.HasSuffix(lowerHost, ".internal") {
		return fmt.Errorf("ssrf redirect blocked: host noi bo (%s)", host)
	}
	if ip := net.ParseIP(host); ip != nil && IsDisallowedIP(ip) {
		return fmt.Errorf("ssrf redirect blocked: IP cam (%s)", ip.String())
	}
	if !strings.EqualFold(target.Scheme, "https") {
		return fmt.Errorf("ssrf redirect blocked: yeu cau scheme https (%s)", target.Scheme)
	}
	return nil
}

// NewSSRFGuardedHTTPClient dựng http.Client TLS 1.3 kèm SSRF DialContext động và kiểm tra redirect chống 302 -> 127.0.0.1/169.254.169.254.
func NewSSRFGuardedHTTPClient(timeout time.Duration, blockPrivateFn func() bool, rootCAs *x509.CertPool) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	isBlocked := func() bool {
		if blockPrivateFn != nil {
			return blockPrivateFn()
		}
		return true
	}
	dialerTimeout := timeout
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return NewSSRFSafeDialer(dialerTimeout, !isBlocked()).DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{
				RootCAs:                rootCAs,
				MinVersion:             tls.VersionTLS13,
				SessionTicketsDisabled: true,
			},
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if err := ValidateHTTPTargetHost(req.URL, isBlocked()); err != nil {
				return err
			}
			return http.ErrUseLastResponse
		},
	}
}

// NewHardenedHTTPClient dựng http.Client TLS 1.3 kèm SSRF guard tĩnh theo cờ blockPrivate.
func NewHardenedHTTPClient(timeout time.Duration, blockPrivate bool, rootCAs *x509.CertPool) *http.Client {
	return NewSSRFGuardedHTTPClient(timeout, func() bool { return blockPrivate }, rootCAs)
}

func isCarrierGradeNAT(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// 100.64.0.0/10 (RFC 6598)
	return ip4[0] == 100 && (ip4[1]&0xC0) == 64
}

// ReplayEntry đại diện một khóa chống phát lại gắn mốc thời gian quan sát trong hàng đợi FIFO.
type ReplayEntry[K comparable] struct {
	Key    K
	SeenAt time.Time
}

// FIFOReplayState quản lý hàng đợi FIFO + dọn TTL chu kỳ theo O(1) cho map khóa chống phát lại,
// dùng chung giữa SessionReplayCache và WebTunnelServer để tránh quét toàn bộ map O(N) khi chạm trần.
type FIFOReplayState[K comparable] struct {
	queue     []ReplayEntry[K]
	head      int
	lastPurge time.Time
}

// IsSeen kiểm tra khóa có đang tồn tại và còn trong cửa sổ TTL hay không (không ghi nhận mới).
func (f *FIFOReplayState[K]) IsSeen(seen map[K]time.Time, key K, now time.Time, ttl time.Duration) bool {
	if seen == nil {
		return false
	}
	seenAt, ok := seen[key]
	return ok && now.Sub(seenAt) <= ttl
}

// CheckAndRecord kiểm tra phát lại theo FIFO + TTL (chỉ thu hồi mục hết hạn đầu hàng đợi và quét định kỳ mỗi phút).
func (f *FIFOReplayState[K]) CheckAndRecord(seen *map[K]time.Time, key K, now time.Time, ttl time.Duration, maxEntries int) bool {
	if *seen == nil {
		*seen = make(map[K]time.Time)
	}
	if ttl <= 0 {
		ttl = MaxTicketTTL
	}
	if maxEntries <= 0 {
		maxEntries = 10000
	}

	m := *seen
	for f.head < len(f.queue) {
		head := f.queue[f.head]
		if now.Sub(head.SeenAt) <= ttl {
			break
		}
		if curTS, ok := m[head.Key]; ok && curTS.Equal(head.SeenAt) {
			delete(m, head.Key)
		}
		var zeroKey K
		f.queue[f.head].Key = zeroKey
		f.head++
	}
	if now.Sub(f.lastPurge) > time.Minute {
		for k, seenAt := range m {
			if now.Sub(seenAt) > ttl {
				delete(m, k)
			}
		}
		f.lastPurge = now
	}

	if seenAt, ok := m[key]; ok && now.Sub(seenAt) <= ttl {
		return false
	}

	for len(m) >= maxEntries {
		evicted := false
		for f.head < len(f.queue) {
			head := f.queue[f.head]
			var zeroKey K
			f.queue[f.head].Key = zeroKey
			f.head++
			if curTS, ok := m[head.Key]; ok && curTS.Equal(head.SeenAt) {
				delete(m, head.Key)
				evicted = true
				break
			}
		}
		if !evicted {
			var oldestKey K
			var oldestTS time.Time
			first := true
			for k, ts := range m {
				if first || ts.Before(oldestTS) {
					oldestKey = k
					oldestTS = ts
					first = false
				}
			}
			if !first {
				delete(m, oldestKey)
			} else {
				break
			}
		}
	}

	m[key] = now
	f.queue = append(f.queue, ReplayEntry[K]{Key: key, SeenAt: now})
	if f.head >= 1024 && f.head*2 >= len(f.queue) {
		rem := copy(f.queue, f.queue[f.head:])
		var zeroEntry ReplayEntry[K]
		for i := rem; i < len(f.queue); i++ {
			f.queue[i] = zeroEntry
		}
		f.queue = f.queue[:rem]
		f.head = 0
	}
	return true
}

// SessionReplayCache lưu trữ giới hạn các SessionID đã sử dụng nhằm chặn tấn công phát lại vé DDR.
type SessionReplayCache struct {
	mu         sync.Mutex
	seen       map[[16]byte]time.Time
	fifo       FIFOReplayState[[16]byte]
	ttl        time.Duration
	maxEntries int
}

// NewSessionReplayCache khởi tạo bộ nhớ đệm chống phát lại SessionID có giới hạn dung lượng.
func NewSessionReplayCache(ttl time.Duration, maxEntries int) *SessionReplayCache {
	if ttl <= 0 {
		ttl = MaxTicketTTL
	}
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	return &SessionReplayCache{
		seen:       make(map[[16]byte]time.Time),
		ttl:        ttl,
		maxEntries: maxEntries,
	}
}

// IsSeen kiểm tra SessionID đã từng được ghi nhận và còn hiệu lực hay chưa mà không ghi đè cache.
func (c *SessionReplayCache) IsSeen(sessionID [16]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := c.ttl
	if ttl <= 0 {
		ttl = MaxTicketTTL
	}
	return c.fifo.IsSeen(c.seen, sessionID, now, ttl)
}

// CheckAndRecord trả về true nếu SessionID chưa từng xuất hiện và ghi nhận nó; trả về false nếu phát hiện Replay.
// Xóa các mục hết hạn trước, nếu vẫn đầy thì xóa nghiêm ngặt theo thứ tự cũ nhất (FIFO) để không mở cửa sổ phát lại.
func (c *SessionReplayCache) CheckAndRecord(sessionID [16]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fifo.CheckAndRecord(&c.seen, sessionID, now, c.ttl, c.maxEntries)
}

// MultiProviderResolver điều phối đa kênh DDR (DNS TXT + DoH + Serverless KV) để chống lỗi điểm đơn.
type MultiProviderResolver struct {
	Providers []DDRProvider
}

// NewMultiProviderResolver khởi tạo MultiProviderResolver từ danh sách các DDRProvider theo thứ tự ưu tiên.
func NewMultiProviderResolver(providers ...DDRProvider) *MultiProviderResolver {
	filtered := make([]DDRProvider, 0, len(providers))
	for _, p := range providers {
		if p != nil {
			filtered = append(filtered, p)
		}
	}
	return &MultiProviderResolver{Providers: filtered}
}

// PublishTicket phân phối vé đồng thời lên mọi kênh DDR bằng goroutine; thành công nếu có ít nhất 1 kênh ghi nhận hợp lệ.
func (m *MultiProviderResolver) PublishTicket(ctx context.Context, subdomain string, ticket EncryptedTicket) (time.Duration, error) {
	if len(m.Providers) == 0 {
		return 0, errors.New("khong co ddr provider nao duoc cau hinh")
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var minTTL time.Duration
	var errs []error
	successCount := 0

	for idx, p := range m.Providers {
		wg.Add(1)
		go func(i int, prov DDRProvider) {
			defer wg.Done()
			ttl, err := prov.PublishTicket(ctx, subdomain, ticket)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("provider[%d]: %w", i, err))
				return
			}
			successCount++
			if ttl > 0 && (minTTL == 0 || ttl < minTTL) {
				minTTL = ttl
			}
		}(idx, p)
	}
	wg.Wait()

	if successCount == 0 {
		return 0, fmt.Errorf("tat ca %d ddr provider deu publish that bai: %w", len(m.Providers), errors.Join(errs...))
	}
	if minTTL == 0 {
		minTTL = 60 * time.Second
	}
	return minTTL, nil
}

// FetchTicket lần lượt tra cứu qua các kênh DDR và trả về kết quả hợp lệ đầu tiên.
func (m *MultiProviderResolver) FetchTicket(ctx context.Context, subdomain string) (EncryptedTicket, error) {
	if len(m.Providers) == 0 {
		return EncryptedTicket{}, errors.New("khong co ddr provider nao duoc cau hinh")
	}

	var errs []error
	for idx, p := range m.Providers {
		t, err := p.FetchTicket(ctx, subdomain)
		if err == nil {
			return t, nil
		}
		errs = append(errs, fmt.Errorf("provider[%d]: %w", idx, err))
	}
	return EncryptedTicket{}, fmt.Errorf("khong lay duoc ve tu %d ddr provider: %w", len(m.Providers), errors.Join(errs...))
}

// FetchVerifiedTicket tra cứu đa kênh kết hợp kiểm tra HMAC-SHA256 nhằm loại bỏ vé giả mạo trước khi giải mã.
func (m *MultiProviderResolver) FetchVerifiedTicket(ctx context.Context, subdomain string, authKey []byte) (EncryptedTicket, error) {
	if len(m.Providers) == 0 {
		return EncryptedTicket{}, errors.New("khong co ddr provider nao duoc cau hinh")
	}

	var errs []error
	for idx, p := range m.Providers {
		if authProv, ok := p.(AuthenticatedDDRProvider); ok {
			t, err := authProv.FetchVerifiedTicket(ctx, subdomain, authKey)
			if err == nil {
				return t, nil
			}
			errs = append(errs, fmt.Errorf("provider[%d]: %w", idx, err))
			continue
		}

		t, err := p.FetchTicket(ctx, subdomain)
		if err != nil {
			errs = append(errs, fmt.Errorf("provider[%d]: %w", idx, err))
			continue
		}
		if !VerifyTicketHMAC(t, authKey) {
			errs = append(errs, fmt.Errorf("provider[%d]: %w", idx, ErrHMACMismatch))
			continue
		}
		return t, nil
	}
	return EncryptedTicket{}, fmt.Errorf("khong xac thuc duoc ve tu %d ddr provider: %w", len(m.Providers), errors.Join(errs...))
}

// PartialRevokeError biểu thị thao tác thu hồi vé đa kênh chỉ thành công trên một phần provider.
type PartialRevokeError struct {
	Succeeded int
	Total     int
	Err       error
}

func (e *PartialRevokeError) Error() string {
	return fmt.Sprintf("thu hoi ve mot phan (%d/%d provider thanh cong): %v", e.Succeeded, e.Total, e.Err)
}

func (e *PartialRevokeError) Unwrap() error {
	return e.Err
}

// RevokeTicket phát lệnh thu hồi vé trên tất cả các kênh DDR hiện có.
// Nếu có >= 1 provider thu hồi thành công và một số provider khác lỗi, trả về *PartialRevokeError.
func (m *MultiProviderResolver) RevokeTicket(ctx context.Context, subdomain string) error {
	if len(m.Providers) == 0 {
		return errors.New("khong co ddr provider nao duoc cau hinh")
	}

	successCount := 0
	var errs []error
	for idx, p := range m.Providers {
		if err := p.RevokeTicket(ctx, subdomain); err != nil {
			errs = append(errs, fmt.Errorf("provider[%d]: %w", idx, err))
		} else {
			successCount++
		}
	}
	if len(errs) == 0 {
		return nil
	}
	joined := errors.Join(errs...)
	if successCount > 0 {
		return &PartialRevokeError{
			Succeeded: successCount,
			Total:     len(m.Providers),
			Err:       joined,
		}
	}
	return joined
}

// SetEndpointHopping truyền cấu hình luân chuyển FaaS endpoint tới mọi provider hỗ trợ bên trong MultiProviderResolver.
func (m *MultiProviderResolver) SetEndpointHopping(enable bool) {
	type hopper interface {
		SetEndpointHopping(bool)
	}
	for _, p := range m.Providers {
		if h, ok := p.(hopper); ok {
			h.SetEndpointHopping(enable)
		}
	}
}
