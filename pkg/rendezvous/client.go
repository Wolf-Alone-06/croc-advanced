package rendezvous

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"croc_advanced/pkg/ddr"
)

// bufferedConn bọc kết nối mạng net.Conn với io.Reader chứa phần dữ liệu đã đọc trước bởi bufio.Reader.
// Giúp bảo toàn 100% dữ liệu binary đã nằm trong buffer sau khi bắt tay HTTP Upgrade hoàn tất (VULN-11).
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// Client quản lý kênh báo hiệu đám mây với phòng thủ chống nghe lén và dò quét.

// AnnounceConfig cấu hình đăng ký phiên truyền tệp phía Sender.
type AnnounceConfig struct {
	Passphrase      string        // Code phrase của phiên P2P Group PAKE
	PassphraseBytes []byte        // Tùy chọn Passphrase dạng []byte (ưu tiên hơn string để tránh chuỗi bất biến trong RAM)
	FileHash        [32]byte      // Mã băm SHA-256 toàn văn của tệp tin
	RelayAddrs      []string      // Danh sách địa chỉ máy chủ Relay (1..4 địa chỉ)
	RelayPubKey     [32]byte      // Khóa công khai Relay mặc định (SPKI SHA-256 Pin) khi dùng 1 pin chung hoặc Relay đầu tiên
	RelayPubKeys    [][32]byte    // Danh sách SPKI SHA-256 riêng cho từng Relay trong RelayAddrs (khuyến nghị khi M >= 2 Relay)
	WebTunnelKey    [32]byte      // Khóa xác thực kênh ngụy trang WebTunnel với Relay (VULN-01)
	TTL             time.Duration // Thời gian sống của vé hẹn (mặc định 60s, trần tối đa 60s)
	FaaSHopping     bool          // Bật chế độ luân chuyển IP qua Serverless
}

// RelayTunnel đại diện cho một đường hầm WebTunnel TLS 1.3 đã thiết lập thành công tới một Relay.
type RelayTunnel struct {
	RelayAddr string
	Conn      net.Conn
	RTT       time.Duration
}

// Client hiện thực hóa giao diện RendezvousClient với phòng thủ chống nghe lén và dò quét.
type Client struct {
	provider             ddr.DDRProvider
	tlsConfig            *tls.Config
	relayAddrs           []string
	webTunnelKey         [32]byte
	hasKey               bool
	endpointPath         string // Đường dẫn endpoint WebTunnel (mặc định "/api/v1/telemetry/stream")
	userAgent            string
	useDynamicPath       bool
	autoRevokeOnJoin     bool
	blockPrivateRelays   bool
	unlinkableSessionIDs bool
	relayPins            map[string][32]byte
	relayPinSets         map[string][][32]byte
	revokedPins          map[[32]byte]struct{}
	replayCache          *ddr.SessionReplayCache
	shaperEnabled        bool
	shaperConfig         ShaperConfig
	ephemeralScalars     map[[16]byte][]byte
	cpaceGens            map[[16]byte][32]byte
	cpaceReadyFails       map[[16]byte]int
	classicDowngradeFails map[[16]byte]int
	joinedPRKs           map[[16]byte][]byte
	pqPending            map[[16]byte]*pqReadyState
	ddrSaltContext       []byte
	mu                   sync.Mutex
}

// NewClient khởi tạo thể hiện Client Rendezvous với TLS 1.3 và các bảo vệ an toàn mặc định đồng bộ với CLI:
// SessionTicketsDisabled=true, unlinkableSessionIDs=true, useDynamicPath=true, autoRevokeOnJoin=true,
// blockPrivateRelays=true (chặn SSRF/DNS rebinding; tắt qua SetAllowPrivateAddrs(true) cho loopback), shaperEnabled=true.
func NewClient(provider ddr.DDRProvider, relayAddrs []string) *Client {
	return &Client{
		provider: provider,
		tlsConfig: &tls.Config{
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true, // Chống theo dõi xuyên IP qua TLS Session Ticket (Paper 05 QASM §3.2/§6)
			CurvePreferences: []tls.CurveID{
				tls.X25519,
				tls.CurveP256,
			},
		},
		relayAddrs:           relayAddrs,
		endpointPath:         "/api/v1/telemetry/stream",
		userAgent:            "croc-advanced-wt/2.1 (Native-TLS1.3)",
		useDynamicPath:       true,
		autoRevokeOnJoin:     true,
		blockPrivateRelays:   true,
		unlinkableSessionIDs: true,
		relayPins:            make(map[string][32]byte),
		relayPinSets:         make(map[string][][32]byte),
		revokedPins:          make(map[[32]byte]struct{}),
		shaperEnabled:        true,
		shaperConfig:         DefaultShaperConfig(),
		ephemeralScalars:     make(map[[16]byte][]byte),
		cpaceGens:            make(map[[16]byte][32]byte),
		cpaceReadyFails:       make(map[[16]byte]int),
		classicDowngradeFails: make(map[[16]byte]int),
		joinedPRKs:           make(map[[16]byte][]byte),
		pqPending:            make(map[[16]byte]*pqReadyState),
	}
}

// SetFaaSHopping bật hoặc tắt luân chuyển ưu tiên Serverless/Worker endpoint (FaaSHopping) trên provider hỗ trợ.
func (c *Client) SetFaaSHopping(enable bool) {
	c.mu.Lock()
	prov := c.provider
	c.mu.Unlock()
	type faasHopper interface {
		SetEndpointHopping(bool)
	}
	if h, ok := prov.(faasHopper); ok {
		h.SetEndpointHopping(enable)
	}
}

// SetTrafficShaping bật hoặc tắt lớp định hình cell 512B ShapedConn trên Dial / DialMesh.
func (c *Client) SetTrafficShaping(enable bool, cfg ...ShaperConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.shaperEnabled = enable
	if len(cfg) > 0 {
		c.shaperConfig = cfg[0]
	} else if c.shaperConfig.CellSize < 64 {
		c.shaperConfig = DefaultShaperConfig()
	}
}

// SetUseDynamicPath bật cơ chế đường dẫn WebTunnel xoay vòng theo Epoch 5 phút.
func (c *Client) SetUseDynamicPath(enable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.useDynamicPath = enable
}

// SetDDRSaltContext gắn muối ngữ cảnh theo tên miền/môi trường triển khai (Domain/Namespace) cho tầng DDR MasterPRK.
func (c *Client) SetDDRSaltContext(domainCtx string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ddr.ZeroizeMemory(c.ddrSaltContext)
	if domainCtx != "" {
		c.ddrSaltContext = []byte(domainCtx)
	} else {
		c.ddrSaltContext = nil
	}
}

// SetAutoRevokeOnJoin bật tự động gọi RevokeTicket ngay sau khi Receiver Join thành công.
func (c *Client) SetAutoRevokeOnJoin(enable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.autoRevokeOnJoin = enable
}

// SetBlockPrivateRelays bật lọc chặn địa chỉ IP nội bộ/loopback/metadata chống SSRF (kể cả DNS Rebinding).
func (c *Client) SetBlockPrivateRelays(enable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.blockPrivateRelays = enable
}

// SetAllowPrivateAddrs cho phép (true) hoặc từ chối (false) kết nối tới dải IP riêng/loopback sau phân giải DNS.
// Mặc định trong chế độ an toàn là false; chỉ bật true tường minh cho kiểm thử hoặc mạng cục bộ.
func (c *Client) SetAllowPrivateAddrs(allow bool) {
	c.SetBlockPrivateRelays(!allow)
}

// SetUnlinkableSessionIDs bật dẫn xuất X-Croc-Session tách biệt theo từng Relay và Epoch 300s (Paper 05 QASM §6).
func (c *Client) SetUnlinkableSessionIDs(enable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unlinkableSessionIDs = enable
}

// DeriveRelaySessionID dẫn xuất định danh phiên không liên kết theo từng Relay và chu kỳ Epoch 300s.
func DeriveRelaySessionID(wtKey [32]byte, sessionID [16]byte, relayAddr string, epoch int64) string {
	mac := hmac.New(sha256.New, wtKey[:])
	mac.Write([]byte("CROC_RELAY_SID:"))
	mac.Write(sessionID[:])
	mac.Write([]byte(":"))
	mac.Write([]byte(relayAddr))
	mac.Write([]byte(":"))
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], uint64(epoch))
	mac.Write(epBuf[:])
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// ResolveRelaySessionEpoch chọn Epoch ổn định gắn chặt với vé hẹn cho toàn bộ phiên truyền tệp:
// neo cố định theo ticketExpiresAt để mọi lần quay số lại (redial) giữa chừng dù kéo dài vẫn ghép đúng phòng RelayRoomHub.
func ResolveRelaySessionEpoch(ticketExpiresAt, nowUnix int64) int64 {
	if ticketExpiresAt > 0 {
		return ticketExpiresAt / 300
	}
	return nowUnix / 300
}

// DeriveRelaySessionIDWindow trả về định danh phiên hiện tại cùng định danh chu kỳ kế cận trong cửa sổ chuyển giao 30s quanh ranh giới Epoch 300s.
func DeriveRelaySessionIDWindow(wtKey [32]byte, sessionID [16]byte, relayAddr string, nowUnix int64) []string {
	ep := nowUnix / 300
	primary := DeriveRelaySessionID(wtKey, sessionID, relayAddr, ep)
	rem := nowUnix % 300
	if rem < 30 {
		return []string{primary, DeriveRelaySessionID(wtKey, sessionID, relayAddr, ep-1)}
	}
	if rem >= 270 {
		return []string{primary, DeriveRelaySessionID(wtKey, sessionID, relayAddr, ep+1)}
	}
	return []string{primary}
}

// SetRelayPins gán ánh xạ khóa công khai SPKI SHA-256 riêng cho từng địa chỉ Relay.
func (c *Client) SetRelayPins(pins map[string][32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.relayPins = make(map[string][32]byte, len(pins))
	for addr, pin := range pins {
		c.relayPins[addr] = pin
	}
}

// SetRelayPinSets cấu hình danh sách nhiều SPKI Pin cho phép (pin hiện tại + pin dự phòng xoay vòng khóa) theo từng Relay.
func (c *Client) SetRelayPinSets(pinSets map[string][][32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.relayPinSets = make(map[string][][32]byte, len(pinSets))
	for addr, pins := range pinSets {
		cp := make([][32]byte, len(pins))
		copy(cp, pins)
		c.relayPinSets[addr] = cp
	}
}

// RevokeRelayPin đưa một dấu vân tay SPKI SHA-256 bị xâm phạm vào danh sách thu hồi (từ chối ngay cả khi có trong vé DDR).
func (c *Client) RevokeRelayPin(pin [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revokedPins == nil {
		c.revokedPins = make(map[[32]byte]struct{})
	}
	c.revokedPins[pin] = struct{}{}
}

// ClearRevokedPins xóa sạch danh sách SPKI Pin bị thu hồi.
func (c *Client) ClearRevokedPins() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revokedPins = make(map[[32]byte]struct{})
}

// SetReplayCache gắn bộ nhớ đệm SessionID chống phát lại vé DDR khi gọi Join.
func (c *Client) SetReplayCache(cache *ddr.SessionReplayCache) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.replayCache = cache
}

// SetRootCAs cấu hình tập chứng chỉ CA tin cậy (hữu ích khi kiểm thử TLS cục bộ kèm SPKI Pinning).
func (c *Client) SetRootCAs(pool *x509.CertPool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tlsConfig.RootCAs = pool
}

// SetWebTunnelKey thiết lập khóa bí mật xác thực kênh WebTunnel (VULN-01).
func (c *Client) SetWebTunnelKey(key [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.webTunnelKey = key
	c.hasKey = true
}

// SetEndpointPath cấu hình đường dẫn ngụy trang WebTunnel (VULN-08).
func (c *Client) SetEndpointPath(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if path != "" {
		c.endpointPath = path
	}
}

// Announce đăng ký phiên truyền tệp lên DDR (Phía Sender gọi) (VULN-01/03/07/12).
func (c *Client) Announce(ctx context.Context, cfg AnnounceConfig) (ddr.Ticket, error) {
	var ticket ddr.Ticket

	if len(cfg.PassphraseBytes) == 0 && cfg.Passphrase == "" {
		return ticket, errors.New("passphrase khong duoc de trong khi announce")
	}

	var zeroKey [32]byte
	if len(cfg.RelayPubKeys) == 0 && subtle.ConstantTimeCompare(cfg.RelayPubKey[:], zeroKey[:]) == 1 {
		return ticket, errors.New("relay_pub_key bat buoc phai co de thuc hien TLS key pinning (VULN-07)")
	}
	if subtle.ConstantTimeCompare(cfg.FileHash[:], zeroKey[:]) == 1 {
		return ticket, errors.New("file_hash khong duoc phep mang gia tri rong")
	}

	// 1. Sinh UUID v4 ngẫu nhiên cho phiên
	if _, err := io.ReadFull(rand.Reader, ticket.SessionID[:]); err != nil {
		return ticket, fmt.Errorf("sinh session_id that bai: %w", err)
	}

	// 2. Thiết lập RelayAddrs và RelayPubKey/RelayPubKeys dưới khóa đồng bộ
	c.mu.Lock()
	blockPrivate := c.blockPrivateRelays
	defaultRelays := append([]string(nil), c.relayAddrs...)
	c.mu.Unlock()

	if len(cfg.RelayAddrs) > 0 {
		ticket.RelayAddrs = append([]string(nil), cfg.RelayAddrs...)
	} else {
		ticket.RelayAddrs = defaultRelays
	}
	if len(ticket.RelayAddrs) == 0 {
		return ticket, errors.New("khong co dia chi relay nao duoc cung cap")
	}
	for _, addr := range ticket.RelayAddrs {
		if err := ddr.ValidateRelayAddr(addr, blockPrivate); err != nil {
			return ticket, fmt.Errorf("dia chi relay khong hop le khi announce (%s): %w", addr, err)
		}
	}
	if len(cfg.RelayPubKeys) > 0 {
		if len(cfg.RelayPubKeys) != len(ticket.RelayAddrs) {
			return ticket, fmt.Errorf("so luong relay_pub_keys (%d) khong khop relay_addrs (%d)", len(cfg.RelayPubKeys), len(ticket.RelayAddrs))
		}
		for i, pk := range cfg.RelayPubKeys {
			if subtle.ConstantTimeCompare(pk[:], zeroKey[:]) == 1 {
				return ticket, fmt.Errorf("relay_pub_keys[%d] khong duoc de trong", i)
			}
		}
		ticket.RelayPubKeys = append([][32]byte(nil), cfg.RelayPubKeys...)
		ticket.RelayPubKey = cfg.RelayPubKeys[0]
	} else {
		ticket.RelayPubKey = cfg.RelayPubKey
	}

	// 3. Thiết lập thời gian hết hạn và FileHash đồng bộ với TTL của bản ghi DDR (1s..60s) (VULN-03)
	if cfg.TTL < time.Second || cfg.TTL > 60*time.Second {
		cfg.TTL = 60 * time.Second
	}
	ticket.ExpiresAt = time.Now().Add(cfg.TTL).Unix()
	ticket.FileHash = cfg.FileHash

	// 4. Dẫn xuất PRK DDR theo Epoch hiện tại (5 phút = 300s) + transferPSK kéo giãn PBKDF2 trước,
	// sau đó ánh xạ G_cpace = Elligator2(H(masterPRK, SessionID, saltCtx)) và tính Ya = x_s * G_cpace (Curve25519 CPace PAKE).
	var passBytes []byte
	if len(cfg.PassphraseBytes) > 0 {
		passBytes = append([]byte(nil), cfg.PassphraseBytes...)
	} else {
		passBytes = []byte(cfg.Passphrase)
	}
	defer ddr.ZeroizeMemory(passBytes)

	epoch := time.Now().Unix() / 300
	c.mu.Lock()
	var saltCtxCopy []byte
	if len(c.ddrSaltContext) > 0 {
		saltCtxCopy = append([]byte(nil), c.ddrSaltContext...)
	}
	c.mu.Unlock()
	defer ddr.ZeroizeMemory(saltCtxCopy)

	masterPRK, err := ddr.DeriveMasterPRKWithContextBytes(passBytes, saltCtxCopy)
	if err != nil {
		return ticket, fmt.Errorf("dan xuat master PRK that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(masterPRK)

	cpaceGen, err := ddr.CPaceGenerator(masterPRK, ticket.SessionID[:], saltCtxCopy)
	if err != nil {
		return ticket, fmt.Errorf("sinh diem sinh CPace that bai: %w", err)
	}
	ephScalar, err := ddr.GenerateCPaceScalar()
	if err != nil {
		return ticket, fmt.Errorf("sinh scalar tam thoi CPace that bai: %w", err)
	}
	yaBytes, err := ddr.CPaceScalarMult(ephScalar, cpaceGen[:])
	if err != nil {
		ddr.ZeroizeMemory(ephScalar)
		return ticket, fmt.Errorf("tinh khoa cong khai CPace Ya that bai: %w", err)
	}
	copy(ticket.PeerPubKey[:], yaBytes)
	ddr.ZeroizeMemory(yaBytes)

	encKey, authKey, subKey, subdomain, err := ddr.DeriveDDRKeysFromPRK(masterPRK, epoch)
	if err != nil {
		ddr.ZeroizeMemory(ephScalar)
		return ticket, fmt.Errorf("dan xuat khoa ddr that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(encKey)
	defer ddr.ZeroizeMemory(authKey)
	defer ddr.ZeroizeMemory(subKey) // VULN-12: Tẩy sạch subKey trong RAM

	c.mu.Lock()
	if c.ephemeralScalars == nil {
		c.ephemeralScalars = make(map[[16]byte][]byte)
	}
	if c.cpaceGens == nil {
		c.cpaceGens = make(map[[16]byte][32]byte)
	}
	if oldSc, ok := c.ephemeralScalars[ticket.SessionID]; ok {
		ddr.ZeroizeMemory(oldSc)
	}
	c.ephemeralScalars[ticket.SessionID] = ephScalar
	c.cpaceGens[ticket.SessionID] = cpaceGen
	if c.cpaceReadyFails != nil {
		delete(c.cpaceReadyFails, ticket.SessionID)
	}
	if c.classicDowngradeFails != nil {
		delete(c.classicDowngradeFails, ticket.SessionID)
	}
	c.mu.Unlock()

	sessionCapSecret := ddr.DeriveSessionRevokeSecret(subKey, epoch)
	defer ddr.ZeroizeMemory(sessionCapSecret)

	// 6. Cấu hình WebTunnelKey nếu được chỉ định
	if subtle.ConstantTimeCompare(cfg.WebTunnelKey[:], zeroKey[:]) != 1 {
		c.SetWebTunnelKey(cfg.WebTunnelKey)
	}

	// 7. Mã hóa Ticket với AAD ràng buộc subdomain/epoch (VULN-03)
	encTicket, err := ddr.EncryptTicket(ticket, encKey, authKey, subdomain)
	if err != nil {
		c.mu.Lock()
		c.purgeInitiatorSessionLocked(ticket.SessionID)
		c.mu.Unlock()
		return ticket, fmt.Errorf("ma hoa ticket that bai: %w", err)
	}

	// 8. Đăng ký vé lên hạ tầng DDR kèm capability token theo phiên và khóa xác thực per-chunk (tẩy sạch RAM sau Publish)
	if cfg.FaaSHopping {
		c.SetFaaSHopping(true)
	}
	pubCtx, capCleanup := ddr.WithRevokeCapabilitySecretCleanup(ctx, sessionCapSecret)
	defer capCleanup()
	pubCtx, chunkCleanup := ddr.WithDDRChunkAuth(pubCtx, subKey, epoch)
	defer chunkCleanup()
	if _, err := c.provider.PublishTicket(pubCtx, subdomain, encTicket); err != nil {
		c.mu.Lock()
		c.purgeInitiatorSessionLocked(ticket.SessionID)
		c.mu.Unlock()
		return ticket, fmt.Errorf("dang ky ticket len ddr that bai: %w", err)
	}

	return ticket, nil
}

// Join tra cứu và xác nhận phiên từ DDR (Phía Receiver gọi) (VULN-03/12).
func (c *Client) Join(ctx context.Context, passphrase string) (ddr.Ticket, error) {
	passBytes := []byte(passphrase)
	defer ddr.ZeroizeMemory(passBytes)
	return c.JoinBytes(ctx, passBytes)
}

// JoinBytes tra cứu và xác nhận phiên từ DDR dùng passphrase dạng []byte và tẩy sạch bản sao RAM ngay sau dẫn xuất PRK/PSK.
func (c *Client) JoinBytes(ctx context.Context, passphrase []byte) (ddr.Ticket, error) {
	var ticket ddr.Ticket
	if len(passphrase) == 0 {
		return ticket, errors.New("passphrase khong duoc de trong khi join")
	}

	c.mu.Lock()
	blockPrivate := c.blockPrivateRelays
	autoRevoke := c.autoRevokeOnJoin
	replayCache := c.replayCache
	var saltCtxCopy []byte
	if len(c.ddrSaltContext) > 0 {
		saltCtxCopy = append([]byte(nil), c.ddrSaltContext...)
	}
	c.mu.Unlock()
	defer ddr.ZeroizeMemory(saltCtxCopy)

	passBytes := append([]byte(nil), passphrase...)
	defer ddr.ZeroizeMemory(passBytes)
	masterPRK, err := ddr.DeriveMasterPRKWithContextBytes(passBytes, saltCtxCopy)
	if err != nil {
		return ticket, fmt.Errorf("dan xuat master PRK that bai: %w", err)
	}
	defer ddr.ZeroizeMemory(masterPRK)

	currentEpoch := time.Now().Unix() / 300
	epochsToTry := []int64{currentEpoch, currentEpoch - 1, currentEpoch + 1}

	var lastErr error
	for _, ep := range epochsToTry {
		encKey, authKey, subKey, subdomain, err := ddr.DeriveDDRKeysFromPRK(masterPRK, ep)
		if err != nil {
			lastErr = err
			continue
		}

		var encTicket ddr.EncryptedTicket
		if authProv, ok := c.provider.(ddr.AuthenticatedDDRProvider); ok {
			fetchCtx, chunkCleanup := ddr.WithDDRChunkAuth(ctx, subKey, ep)
			encTicket, err = authProv.FetchVerifiedTicket(fetchCtx, subdomain, authKey)
			chunkCleanup()
		} else {
			encTicket, err = c.provider.FetchTicket(ctx, subdomain)
		}
		if err != nil {
			ddr.ZeroizeMemory(encKey)
			ddr.ZeroizeMemory(authKey)
			ddr.ZeroizeMemory(subKey)
			lastErr = err
			continue
		}

		// Giải mã Ticket với AAD ràng buộc subdomain/epoch (VULN-03)
		ticket, err = ddr.DecryptTicket(encTicket, encKey, authKey, subdomain)
		ddr.ZeroizeMemory(encKey)
		ddr.ZeroizeMemory(authKey)
		var revCapSecret []byte
		if err == nil && autoRevoke {
			revCapSecret = ddr.DeriveSessionRevokeSecret(subKey, ep)
		}
		ddr.ZeroizeMemory(subKey)

		if err == nil {
			for _, addr := range ticket.RelayAddrs {
				if addrErr := ddr.ValidateRelayAddr(addr, blockPrivate); addrErr != nil {
					ddr.ZeroizeMemory(revCapSecret)
					return ddr.Ticket{}, fmt.Errorf("dia chi relay trong ve hen vi pham ssrf/validation (%s): %w", addr, addrErr)
				}
			}
			if replayCache != nil && replayCache.IsSeen(ticket.SessionID, time.Now()) {
				ddr.ZeroizeMemory(revCapSecret)
				return ddr.Ticket{}, errors.New("phat hien ve hen bi phat lai (session_id replay)")
			}
			if autoRevoke {
				revCtx, capCleanup := ddr.WithRevokeCapabilitySecretCleanup(ctx, revCapSecret)
				revErr := c.provider.RevokeTicket(revCtx, subdomain)
				capCleanup()
				ddr.ZeroizeMemory(revCapSecret)
				if revErr != nil {
					var partial *ddr.PartialRevokeError
					if !errors.As(revErr, &partial) || partial.Succeeded == 0 {
						return ddr.Ticket{}, fmt.Errorf("auto-revoke ve hen ddr that bai: %w", revErr)
					}
				}
			}
			if replayCache != nil && !replayCache.CheckAndRecord(ticket.SessionID, time.Now()) {
				return ddr.Ticket{}, errors.New("phat hien ve hen bi phat lai (session_id replay)")
			}
			c.mu.Lock()
			if c.joinedPRKs == nil {
				c.joinedPRKs = make(map[[16]byte][]byte)
			}
			if oldPRK, ok := c.joinedPRKs[ticket.SessionID]; ok {
				ddr.ZeroizeMemory(oldPRK)
			}
			prkCopy := append([]byte(nil), masterPRK...)
			c.joinedPRKs[ticket.SessionID] = prkCopy
			c.mu.Unlock()
			return ticket, nil
		}
		ddr.ZeroizeMemory(revCapSecret)
		lastErr = err
	}

	return ticket, fmt.Errorf("tra cuu ve hen ddr that bai sau khi thu cac epoch: %w", lastErr)
}

type dialSnapshot struct {
	hasKey               bool
	wtKey                [32]byte
	endpointPath         string
	blockPrivateRelays   bool
	unlinkableSessionIDs bool
	userAgent            string
	baseTLS              *tls.Config
	pinsCopy             map[string][32]byte
	pinSetsCopy          map[string][][32]byte
	revokedCopy          map[[32]byte]struct{}
	shaperEnabled        bool
	shaperConfig         ShaperConfig
}

func (c *Client) snapshotDialConfig() (dialSnapshot, error) {
	c.mu.Lock()
	hasKey := c.hasKey
	wtKey := c.webTunnelKey
	endpointPath := c.endpointPath
	useDynPath := c.useDynamicPath
	blockPrivate := c.blockPrivateRelays
	unlinkable := c.unlinkableSessionIDs
	userAgent := c.userAgent
	shaperOn := c.shaperEnabled
	shaperCfg := c.shaperConfig
	baseTLS := c.tlsConfig.Clone()
	pinsCopy := make(map[string][32]byte, len(c.relayPins))
	for k, v := range c.relayPins {
		pinsCopy[k] = v
	}
	pinSetsCopy := make(map[string][][32]byte, len(c.relayPinSets))
	for k, list := range c.relayPinSets {
		cp := make([][32]byte, len(list))
		copy(cp, list)
		pinSetsCopy[k] = cp
	}
	revokedCopy := make(map[[32]byte]struct{}, len(c.revokedPins))
	for k := range c.revokedPins {
		revokedCopy[k] = struct{}{}
	}
	c.mu.Unlock()

	if !hasKey {
		return dialSnapshot{}, errors.New("chua co khoa webtunnel: can cau hinh WebTunnelKey truoc khi Dial (VULN-01)")
	}
	if useDynPath {
		endpointPath = DeriveDynamicEndpointPath(wtKey[:], time.Now().Unix()/300)
	}
	return dialSnapshot{
		hasKey:               hasKey,
		wtKey:                wtKey,
		endpointPath:         endpointPath,
		blockPrivateRelays:   blockPrivate,
		unlinkableSessionIDs: unlinkable,
		userAgent:            userAgent,
		baseTLS:              baseTLS,
		pinsCopy:             pinsCopy,
		pinSetsCopy:          pinSetsCopy,
		revokedCopy:          revokedCopy,
		shaperEnabled:        shaperOn,
		shaperConfig:         shaperCfg,
	}, nil
}

func (c *Client) dialSingleRelay(ctx context.Context, snap dialSnapshot, addr string, ticket ddr.Ticket, unlinkable bool) (net.Conn, error) {
	if err := ddr.ValidateRelayAddr(addr, snap.blockPrivateRelays); err != nil {
		return nil, fmt.Errorf("tu choi dia chi relay %s: %w", addr, err)
	}

	var allowedPins [][32]byte
	if set, ok := snap.pinSetsCopy[addr]; ok && len(set) > 0 {
		allowedPins = set
	} else if perRelayPin, ok := snap.pinsCopy[addr]; ok {
		allowedPins = [][32]byte{perRelayPin}
	} else if tkPin, ok := ticket.PinForRelay(addr); ok {
		allowedPins = [][32]byte{tkPin}
	}

	// Chỉ bật InsecureSkipVerify khi có allowedPins và không cấu hình RootCAs (pin-only self-signed).
	// Tuyệt đối không bật InsecureSkipVerify nếu len(allowedPins) == 0 (tránh MITM khi chỉ có revokedPins).
	tlsConf := snap.baseTLS.Clone()
	if snap.shaperEnabled {
		// MUFFLER / Snowflake §5.3: tắt dynamic record sizing để giữ đồng nhất 1:1 kích thước record TLS 1.3 theo cell ShapedConn 512B.
		tlsConf.DynamicRecordSizingDisabled = true
	}
	if len(allowedPins) > 0 && tlsConf.RootCAs == nil {
		tlsConf.InsecureSkipVerify = true
	}
	if len(allowedPins) > 0 || len(snap.revokedCopy) > 0 {
		pinsForConn := allowedPins
		revokedForConn := snap.revokedCopy
		tlsConf.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("relay khong cung cap chung chi tls")
			}
			cert := cs.PeerCertificates[0]
			now := time.Now()
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return fmt.Errorf("chung chi relay khong nam trong thoi han hieu luc (%s .. %s)",
					cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
			}

			spkiBytes, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
			if err != nil {
				return fmt.Errorf("marshal spki that bai: %w", err)
			}
			pin := sha256.Sum256(spkiBytes)

			// Kiểm tra danh sách SPKI bị thu hồi trước (kể cả khi vé DDR cũ vẫn chứa pin này)
			if _, isRevoked := revokedForConn[pin]; isRevoked {
				return errors.New("relay public key da bi thu hoi (revoked spki pin)")
			}

			if len(pinsForConn) == 0 {
				return nil
			}
			matched := 0
			for _, target := range pinsForConn {
				matched |= subtle.ConstantTimeCompare(target[:], pin[:])
			}
			if matched != 1 {
				return errors.New("relay public key khong khop voi spki pin duoc phep (key pinning mismatch)")
			}
			return nil
		}
	}

	dialer := tls.Dialer{
		NetDialer: ddr.NewSSRFSafeDialer(10*time.Second, !snap.blockPrivateRelays),
		Config:    tlsConf,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ket noi tls toi %s that bai: %w", addr, err)
	}

	tunnelConn, err := c.negotiateWebTunnel(ctx, rawConn, addr, ticket, snap.wtKey, snap.endpointPath, snap.userAgent, unlinkable)
	if err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("bat tay webtunnel toi %s that bai: %w", addr, err)
	}
	if snap.shaperEnabled {
		sc := NewShapedConn(tunnelConn, snap.shaperConfig)
		if snap.shaperConfig.ChaffInterval > 0 {
			sc.StartChaff(context.Background(), snap.shaperConfig.ChaffInterval)
		}
		return sc, nil
	}
	return tunnelConn, nil
}

// DialRelay thiết lập (hoặc quay số lại) một đường hầm WebTunnel TLS 1.3 tới đúng địa chỉ addr chỉ định,
// giữ nguyên định danh phiên X-Croc-Session đồng nhất với DialMesh để khôi phục phiên mượt sau rớt kết nối.
func (c *Client) DialRelay(ctx context.Context, ticket ddr.Ticket, addr string) (net.Conn, error) {
	snap, err := c.snapshotDialConfig()
	if err != nil {
		return nil, err
	}
	defer ddr.ZeroizeMemory(snap.wtKey[:])

	unlinkable := snap.unlinkableSessionIDs || len(ticket.RelayAddrs) > 1
	return c.dialSingleRelay(ctx, snap, addr, ticket, unlinkable)
}

// Dial thiết lập kênh báo hiệu Probe-Resistant WebTunnel tới Relay với TLS Key Pinning (VULN-07).
func (c *Client) Dial(ctx context.Context, ticket ddr.Ticket) (net.Conn, error) {
	snap, err := c.snapshotDialConfig()
	if err != nil {
		return nil, err
	}
	defer ddr.ZeroizeMemory(snap.wtKey[:])

	var lastErr error
	for _, addr := range ticket.RelayAddrs {
		tunnelConn, err := c.dialSingleRelay(ctx, snap, addr, ticket, snap.unlinkableSessionIDs)
		if err != nil {
			lastErr = err
			continue
		}
		return tunnelConn, nil
	}

	return nil, fmt.Errorf("khong the ket noi WebTunnel toi bat ky relay nao trong ve hen: %w", lastErr)
}

// DialMesh thiết lập song song M >= minRelays đường hầm WebTunnel TLS 1.3 tới nhiều Relay trong vé hẹn.
// Mỗi đường hầm tự động dùng X-Croc-Session dẫn xuất tách biệt theo (wtKey, SessionID, addr, epoch) chống tương quan.
func (c *Client) DialMesh(ctx context.Context, ticket ddr.Ticket, minRelays int) ([]RelayTunnel, error) {
	if minRelays <= 0 {
		minRelays = 1
	}
	if len(ticket.RelayAddrs) < minRelays {
		return nil, fmt.Errorf("ve hen chi co %d relay, khong du minRelays=%d", len(ticket.RelayAddrs), minRelays)
	}

	snap, err := c.snapshotDialConfig()
	if err != nil {
		return nil, err
	}
	defer ddr.ZeroizeMemory(snap.wtKey[:])

	unlinkable := snap.unlinkableSessionIDs || len(ticket.RelayAddrs) > 1
	type result struct {
		tunnel RelayTunnel
		err    error
	}
	ch := make(chan result, len(ticket.RelayAddrs))
	var wg sync.WaitGroup
	for _, addr := range ticket.RelayAddrs {
		wg.Add(1)
		go func(relayAddr string) {
			defer wg.Done()
			start := time.Now()
			conn, derr := c.dialSingleRelay(ctx, snap, relayAddr, ticket, unlinkable)
			ch <- result{
				tunnel: RelayTunnel{
					RelayAddr: relayAddr,
					Conn:      conn,
					RTT:       time.Since(start),
				},
				err: derr,
			}
		}(addr)
	}
	wg.Wait()
	close(ch)

	tunnels := make([]RelayTunnel, 0, len(ticket.RelayAddrs))
	var errs []string
	for res := range ch {
		if res.err != nil {
			errs = append(errs, res.err.Error())
			continue
		}
		tunnels = append(tunnels, res.tunnel)
	}

	if len(tunnels) < minRelays {
		for _, t := range tunnels {
			_ = t.Conn.Close()
		}
		return nil, fmt.Errorf("dial mesh chi mo duoc %d/%d relay (yeu cau >= %d): %s",
			len(tunnels), len(ticket.RelayAddrs), minRelays, strings.Join(errs, "; "))
	}
	return tunnels, nil
}

// negotiateWebTunnel thực hiện quy trình HTTP Upgrade chuẩn RFC 6455 và xác thực Probe-Resistant đồng bộ 16B Nonce.
func (c *Client) negotiateWebTunnel(ctx context.Context, conn net.Conn, addr string, ticket ddr.Ticket, wtKey [32]byte, path, userAgent string, unlinkable bool) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	// 1. Sinh Nonce 16 byte (khớp WebTunnelServer.probeCheck) và Sec-WebSocket-Key 16 byte
	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("sinh nonce that bai: %w", err)
	}
	nonceStr := base64.RawURLEncoding.EncodeToString(nonce[:])

	var wsKeyBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, wsKeyBytes[:]); err != nil {
		return nil, fmt.Errorf("sinh ws key that bai: %w", err)
	}
	wsKey := base64.StdEncoding.EncodeToString(wsKeyBytes[:])

	if path == "" {
		path = "/api/v1/telemetry/stream"
	}

	// 2. Tính toán HMAC Token chuẩn ComputeWebTunnelToken:
	// HMAC-SHA256(wtKey, SecretPath_ASCII || ":" || Timestamp30s_DecimalASCII || ":" || Nonce_B64URL)
	now := time.Now().Unix()
	tokenHex := ComputeWebTunnelToken(wtKey[:], path, now/30, nonceStr)
	var sessionUUID string
	if unlinkable {
		sessionEpoch := ResolveRelaySessionEpoch(ticket.ExpiresAt, now)
		sessionUUID = DeriveRelaySessionID(wtKey, ticket.SessionID, addr, sessionEpoch)
	} else {
		sessionUUID = hex.EncodeToString(ticket.SessionID[:])
	}

	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}

	ua := userAgent
	if ua == "" {
		ua = "croc-advanced-wt/2.1 (Native-TLS1.3)"
	}

	// 3. Gửi HTTP Upgrade Request với đường dẫn chuẩn hóa (VULN-08)
	reqStr := fmt.Sprintf("GET %s HTTP/1.1\r\n"+
		"Host: %s\r\n"+
		"User-Agent: %s\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\n"+
		"Sec-WebSocket-Version: 13\r\n"+
		"X-Croc-Nonce: %s\r\n"+
		"X-Croc-Token: %s\r\n"+
		"X-Croc-Session: %s\r\n\r\n",
		path, host, ua, wsKey, nonceStr, tokenHex, sessionUUID)

	if _, err := conn.Write([]byte(reqStr)); err != nil {
		return nil, fmt.Errorf("gui yeu cau upgrade that bai: %w", err)
	}

	// 4. Đọc và kiểm tra phản hồi HTTP 101 Switching Protocols
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil {
		return nil, fmt.Errorf("doc phan hoi upgrade that bai: %w", err)
	}
	if resp.Body != nil {
		resp.Body.Close()
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("relay tu choi upgrade voi ma trang thai %d", resp.StatusCode)
	}

	// 5. Kiểm tra Sec-WebSocket-Accept theo chuẩn RFC 6455
	expectedAccept := computeAcceptKey(wsKey)
	actualAccept := resp.Header.Get("Sec-WebSocket-Accept")
	if actualAccept != expectedAccept {
		return nil, fmt.Errorf("sec-websocket-accept khong hop le: nhan %s, mong doi %s", actualAccept, expectedAccept)
	}

	// Xóa deadline bắt tay để tunnel sẵn sàng truyền tải dài hạn
	_ = conn.SetDeadline(time.Time{})

	// 6. Đóng gói bufferedConn để bảo toàn toàn bộ byte đã nằm trong bufio.Reader (VULN-11)
	return &bufferedConn{
		Conn: conn,
		r:    reader,
	}, nil
}

// computeAcceptKey tính toán Sec-WebSocket-Accept theo chuẩn RFC 6455 §4.2.2.
func computeAcceptKey(challengeKey string) string {
	h := sha1.New()
	h.Write([]byte(strings.TrimSpace(challengeKey)))
	h.Write([]byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Close xóa sạch khóa WebTunnel và các bí mật phiên tạm thời khỏi RAM khi kết thúc phiên hoạt động (VULN-12).
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	ddr.ZeroizeMemory(c.webTunnelKey[:])
	c.hasKey = false
	for sid, sc := range c.ephemeralScalars {
		ddr.ZeroizeMemory(sc)
		delete(c.ephemeralScalars, sid)
	}
	for sid, g := range c.cpaceGens {
		ddr.ZeroizeMemory(g[:])
		delete(c.cpaceGens, sid)
	}
	for sid, prk := range c.joinedPRKs {
		ddr.ZeroizeMemory(prk)
		delete(c.joinedPRKs, sid)
	}
	for sid := range c.cpaceReadyFails {
		delete(c.cpaceReadyFails, sid)
	}
	for sid := range c.classicDowngradeFails {
		delete(c.classicDowngradeFails, sid)
	}
	ddr.ZeroizeMemory(c.ddrSaltContext)
	c.ddrSaltContext = nil
	for sid, st := range c.pqPending {
		st.zeroize()
		delete(c.pqPending, sid)
	}
	return nil
}
