package ddr

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultDoHUserAgent     = "croc-advanced-ddr/2.1 (Native-TLS1.3)"
	defaultTSIGFudge        = uint16(300)
	maxTSIGFudge            = uint16(300)
	maxVariantsPerChunk     = 32
	maxReassembleCandidates = 128
	maxDNSRecordsProcessed  = 4096
	maxRawDNSRecords        = 4096
	maxVerifiedChecksPerTot = 1024
	maxOdometerStepsPerTot  = 4096
	maxVerifiedChecksTotal  = 16384
	chunkFormatV2Magic      = byte(0xC2)
	chunkMACLen             = 16
)

type chunkAuthCtxKey struct{}

type chunkAuthHolder struct {
	mu     sync.Mutex
	subKey []byte
	epoch  int64
}

func (h *chunkAuthHolder) zeroize() {
	if h == nil {
		return
	}
	h.mu.Lock()
	ZeroizeMemory(h.subKey)
	h.subKey = nil
	h.epoch = 0
	h.mu.Unlock()
}

// WithDDRChunkAuth gắn (subKey, epoch) vào context để DNSTXTProvider ký và xác thực per-chunk HMAC trong O(N).
func WithDDRChunkAuth(ctx context.Context, subKey []byte, epoch int64) (context.Context, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(subKey) == 0 {
		return ctx, func() {}
	}
	cp := make([]byte, len(subKey))
	copy(cp, subKey)
	holder := &chunkAuthHolder{subKey: cp, epoch: epoch}
	return context.WithValue(ctx, chunkAuthCtxKey{}, holder), holder.zeroize
}

func deriveChunkMACKeyFromContext(ctx context.Context) ([]byte, int64, bool) {
	if ctx == nil {
		return nil, 0, false
	}
	holder, ok := ctx.Value(chunkAuthCtxKey{}).(*chunkAuthHolder)
	if !ok || holder == nil {
		return nil, 0, false
	}
	holder.mu.Lock()
	defer holder.mu.Unlock()
	if len(holder.subKey) == 0 {
		return nil, 0, false
	}
	key := DeriveChunkMACKey(holder.subKey, holder.epoch)
	return key, holder.epoch, len(key) > 0
}

func computeChunkMAC(chunkKey []byte, subdomain string, epoch int64, hdr byte, payload []byte) [chunkMACLen]byte {
	var out [chunkMACLen]byte
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], uint64(epoch))
	h := hmac.New(sha256.New, chunkKey)
	h.Write([]byte("CROC_CHUNK_MAC_V1:"))
	h.Write([]byte(subdomain))
	h.Write([]byte{':'})
	h.Write(epBuf[:])
	h.Write([]byte{hdr})
	h.Write(payload)
	sum := h.Sum(nil)
	copy(out[:], sum[:chunkMACLen])
	ZeroizeMemory(sum)
	return out
}

type ttlCacheEntry struct {
	chunks    []string
	expiresAt time.Time
}

// DNSTXTProvider hiện thực hóa giao diện DDRProvider trên hạ tầng DNS TXT Anycast, DoH RFC 8484 và RFC 2136/8945.
type DNSTXTProvider struct {
	BaseDomain            string        // Tên miền gốc (ví dụ: "ddr.croc.network")
	PrimaryDNS            string        // Địa chỉ Primary Authoritative DNS hỗ trợ RFC 2136 (ví dụ: "ns1.croc.network:53")
	ResolverIP            string        // Địa chỉ DNS Resolver UDP tường minh (không mặc định fallback plaintext 1.1.1.1:53)
	AllowDoHToUDPFallback bool          // Mặc định false (fail-closed khi DoH thất bại); chỉ fallback UDP khi bật tường minh
	DoHEndpoints          []string      // Danh sách endpoint DoH RFC 8484 (HTTPS POST application/dns-message)
	CanaryDomain          string        // Tên miền canary tùy chọn kiểm tra hijacking resolver trước khi tra cứu (E-DoH §7.2)
	CanaryForbidden       []string      // Dấu hiệu blockpage/hijack cần từ chối trong TXT của CanaryDomain
	HTTPClient            *http.Client  // HTTP Client tối ưu cho DoH (TLS 1.3 + HTTP/2 connection reuse)
	TSIGKeyName           string        // Tên khóa RFC 8945 TSIG dùng xác thực RFC 2136 Update/Delete
	TSIGSecret            []byte        // Bí mật HMAC-SHA256 cho TSIG (được xóa sạch RAM qua Close)
	UserAgent             string        // Chuỗi User-Agent đồng bộ TLS Go (không giả mạo Chrome/Firefox)
	Timeout               time.Duration // Thời gian chờ tối đa của truy vấn
	BlockPrivateIPs       bool          // Bật SSRF DialContext/Redirect guard cho HTTP DoH & UDP DNS (CLI mặc định true)
	RequirePrimaryDNS     bool          // Khi true (hoặc có DoHEndpoints), PublishTicket từ chối fallback localCache nếu thiếu PrimaryDNS
	localCache            sync.Map      // Bộ nhớ đệm Authoritative cục bộ kèm TTL
	mu                    sync.RWMutex
	defaultHTTPCli        *http.Client
}

// NewDNSTXTProvider tạo mới một thể hiện DNS TXT Provider với cấu hình an toàn (không âm thầm fallback UDP/53).
func NewDNSTXTProvider(baseDomain, primaryDNS, resolverIP string, timeout time.Duration) *DNSTXTProvider {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	p := &DNSTXTProvider{
		BaseDomain:      strings.TrimSuffix(baseDomain, "."),
		PrimaryDNS:      primaryDNS,
		ResolverIP:      resolverIP,
		UserAgent:       defaultDoHUserAgent,
		Timeout:         timeout,
		BlockPrivateIPs: true, // Fail-closed chống SSRF/DNS Rebinding mặc định (MED-04)
	}
	p.HTTPClient = p.newHardenedDoHClient(timeout)
	return p
}

func (d *DNSTXTProvider) newHardenedDoHClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return NewSSRFGuardedHTTPClient(timeout, func() bool { return d.BlockPrivateIPs }, nil)
}

func (d *DNSTXTProvider) httpClient() *http.Client {
	if d.HTTPClient != nil {
		return d.HTTPClient
	}
	d.mu.RLock()
	cli := d.defaultHTTPCli
	d.mu.RUnlock()
	if cli != nil {
		return cli
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.defaultHTTPCli == nil {
		d.defaultHTTPCli = d.newHardenedDoHClient(d.Timeout)
	}
	return d.defaultHTTPCli
}

func (d *DNSTXTProvider) effectiveTimeout() time.Duration {
	if d.Timeout <= 0 {
		return 5 * time.Second
	}
	return d.Timeout
}

// Close xóa sạch bí mật TSIG trong bộ nhớ RAM khi kết thúc sử dụng provider.
func (d *DNSTXTProvider) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	ZeroizeMemory(d.TSIGSecret)
	d.TSIGSecret = nil
	return nil
}

// PublishTicket đóng gói vé hẹn và cập nhật bản ghi TXT lên hạ tầng DNS Anycast qua RFC 2136 / Local Authoritative.
func (d *DNSTXTProvider) PublishTicket(ctx context.Context, subdomain string, ticket EncryptedTicket) (time.Duration, error) {
	if err := ValidateSubdomainLabel(subdomain); err != nil {
		return 0, err
	}
	ttl := 60 * time.Second

	// 1. Đóng gói EncryptedTicket thành chuỗi byte liên tục theo chuẩn Wire Format (Section 8.1/8.2)
	rawBytes, err := ticket.MarshalWire()
	if err != nil {
		return 0, fmt.Errorf("marshal wire ticket that bai: %w", err)
	}

	// 2. Phân mảnh dữ liệu theo giới hạn RFC 1035 (mỗi chuỗi Base64URL <= 255 bytes).
	// Khi có chunkKey từ context (subKey, epoch), gắn per-chunk HMAC 16B để lọc mảnh giả ở O(N).
	chunkKey, chunkEpoch, hasChunkAuth := deriveChunkMACKeyFromContext(ctx)
	if hasChunkAuth {
		defer ZeroizeMemory(chunkKey)
	}
	maxChunkPayload := 180
	if hasChunkAuth {
		maxChunkPayload = 170 // 1B magic + 1B hdr + 16B MAC + 170B = 188B -> 251 chars <= 255B
	}
	totalChunks := (len(rawBytes) + maxChunkPayload - 1) / maxChunkPayload
	if totalChunks <= 0 || totalChunks > 16 {
		return 0, fmt.Errorf("tong so manh (%d) vuot qua gioi han cho phep tu 1 den 16 manh", totalChunks)
	}

	txtChunks := make([]string, totalChunks)
	for i := 0; i < totalChunks; i++ {
		start := i * maxChunkPayload
		end := start + maxChunkPayload
		if end > len(rawBytes) {
			end = len(rawBytes)
		}

		// Header 1 byte: 4 bit index (0..15) || 4 bit (totalChunks - 1) (0..15) (VULN-05)
		// Tránh hoàn toàn lỗi tràn số nguyên khi totalChunks == 16: (16 - 1) & 0x0f = 15
		hdr := byte(((i & 0x0f) << 4) | ((totalChunks - 1) & 0x0f))
		payload := rawBytes[start:end]
		var chunkData []byte
		if hasChunkAuth {
			macTag := computeChunkMAC(chunkKey, subdomain, chunkEpoch, hdr, payload)
			chunkData = make([]byte, 0, 2+chunkMACLen+len(payload))
			chunkData = append(chunkData, chunkFormatV2Magic, hdr)
			chunkData = append(chunkData, macTag[:]...)
			chunkData = append(chunkData, payload...)
		} else {
			chunkData = append([]byte{hdr}, payload...)
		}
		txtChunks[i] = base64.RawURLEncoding.EncodeToString(chunkData)
	}

	fqdn := fmt.Sprintf("%s.%s", subdomain, d.BaseDomain)

	// 3. Nếu có Primary Authoritative DNS Server, gửi bản tin RFC 2136 trước khi ghi localCache (tránh vé ảo khi UPDATE lỗi).
	// Khi RequirePrimaryDNS == true hoặc có DoHEndpoints mà thiếu PrimaryDNS, từ chối publish giả cục bộ.
	if d.PrimaryDNS != "" {
		if err := d.sendDynamicUpdate(ctx, fqdn, txtChunks, uint32(ttl.Seconds())); err != nil {
			return 0, fmt.Errorf("gui rfc 2136 dynamic dns update that bai: %w", err)
		}
	} else if d.RequirePrimaryDNS || len(d.DoHEndpoints) > 0 {
		return 0, errors.New("khong co PrimaryDNS (RFC 2136) de publish ban ghi DNS TXT; cau hinh chi doc DoH/Resolver")
	}

	now := time.Now()
	d.localCache.Range(func(k, v any) bool {
		if entry, ok := v.(ttlCacheEntry); ok && !now.Before(entry.expiresAt) {
			d.localCache.Delete(k)
		}
		return true
	})

	// 4. Lưu trữ vào bộ nhớ Authoritative cục bộ kèm thời hạn TTL sau khi xuất bản thành công
	d.localCache.Store(fqdn, ttlCacheEntry{
		chunks:    txtChunks,
		expiresAt: now.Add(ttl),
	})

	return ttl, nil
}

// EncodeTicketChunksWithTotal phân mảnh vé mã hóa thành danh sách chuỗi Base64URL cho DNS TXT (tùy chọn forcedTotal 1..16).
// Khi truyền subKey hợp lệ, tự động gắn khung xác thực mảnh 0xC2 + MAC 16B đồng nhất với PublishTicket.
func EncodeTicketChunksWithTotal(ticket EncryptedTicket, subdomain string, subKey []byte, epoch int64, forcedTotal int) ([]string, error) {
	rawBytes, err := ticket.MarshalWire()
	if err != nil {
		return nil, fmt.Errorf("marshal wire ticket that bai: %w", err)
	}
	var chunkKey []byte
	hasAuth := len(subKey) > 0
	if hasAuth {
		chunkKey = DeriveChunkMACKey(subKey, epoch)
		defer ZeroizeMemory(chunkKey)
	}
	totalChunks := forcedTotal
	if totalChunks <= 0 {
		maxPay := 180
		if hasAuth {
			maxPay = 170
		}
		totalChunks = (len(rawBytes) + maxPay - 1) / maxPay
	}
	if totalChunks <= 0 || totalChunks > 16 {
		return nil, fmt.Errorf("tong so manh khong hop le: %d", totalChunks)
	}

	base := len(rawBytes) / totalChunks
	rem := len(rawBytes) % totalChunks
	txtChunks := make([]string, totalChunks)
	off := 0
	for i := 0; i < totalChunks; i++ {
		sz := base
		if i < rem {
			sz++
		}
		hdr := byte(((i & 0x0f) << 4) | ((totalChunks - 1) & 0x0f))
		payload := rawBytes[off : off+sz]
		off += sz
		var chunkData []byte
		if hasAuth {
			macTag := computeChunkMAC(chunkKey, subdomain, epoch, hdr, payload)
			chunkData = make([]byte, 0, 2+chunkMACLen+len(payload))
			chunkData = append(chunkData, chunkFormatV2Magic, hdr)
			chunkData = append(chunkData, macTag[:]...)
			chunkData = append(chunkData, payload...)
		} else {
			chunkData = append([]byte{hdr}, payload...)
		}
		txtChunks[i] = base64.RawURLEncoding.EncodeToString(chunkData)
	}
	return txtChunks, nil
}

func (d *DNSTXTProvider) sendDNSUpdateWire(ctx context.Context, pkt []byte, txID [2]byte) error {
	timeout := d.effectiveTimeout()
	dialer := NewSSRFSafeDialer(timeout, !d.BlockPrivateIPs)
	conn, err := dialer.DialContext(ctx, "udp", d.PrimaryDNS)
	if err != nil {
		return fmt.Errorf("ket noi primary dns %s that bai: %w", d.PrimaryDNS, err)
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(timeout)
	}
	conn.SetDeadline(deadline)

	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("ghi goi tin dns update that bai: %w", err)
	}

	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		return fmt.Errorf("doc phan hoi dns update that bai: %w", err)
	}
	if n < 12 {
		return errors.New("phan hoi dns update bi thieu kich thuoc tieu de (it hon 12 bytes)")
	}
	if respBuf[0] != txID[0] || respBuf[1] != txID[1] {
		return errors.New("transaction id trong phan hoi dns update khong khop")
	}
	if (respBuf[2] & 0x80) == 0 {
		return errors.New("phan hoi dns update khong mang co QR=1")
	}
	if opcode := (respBuf[2] >> 3) & 0x0f; opcode != 5 {
		return fmt.Errorf("phan hoi dns update sai opcode=%d (mong doi 5)", opcode)
	}

	rcode := respBuf[3] & 0x0f
	if rcode != 0 {
		return fmt.Errorf("dns server tu choi update voi rcode=%d", rcode)
	}

	d.mu.RLock()
	tsigKey := d.TSIGKeyName
	tsigSecret := d.TSIGSecret
	if tsigKey != "" && len(tsigSecret) > 0 {
		err = verifyResponseTSIG(respBuf[:n], pkt, tsigKey, tsigSecret, time.Now())
	}
	d.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("xac thuc rfc 8945 tsig phan hoi that bai: %w", err)
	}
	return nil
}

// sendDynamicUpdate gửi bản tin RFC 2136 Dynamic Update và chờ xác nhận phản hồi từ DNS Server (VULN-13).
func (d *DNSTXTProvider) sendDynamicUpdate(ctx context.Context, fqdn string, records []string, ttlSec uint32) error {
	pkt, txID, err := d.buildDynamicUpdatePacket(fqdn, records, ttlSec, false)
	if err != nil {
		return err
	}
	return d.sendDNSUpdateWire(ctx, pkt, txID)
}

// sendDynamicDelete gửi bản tin RFC 2136 Delete RRset (CLASS=ANY, TYPE=TXT) để thu hồi vé tức thì trên DNS.
func (d *DNSTXTProvider) sendDynamicDelete(ctx context.Context, fqdn string) error {
	pkt, txID, err := d.buildDynamicUpdatePacket(fqdn, nil, 0, true)
	if err != nil {
		return err
	}
	return d.sendDNSUpdateWire(ctx, pkt, txID)
}

func (d *DNSTXTProvider) queryDoHEndpoint(ctx context.Context, endpoint, fqdn string) ([]string, error) {
	if d.BlockPrivateIPs {
		parsed, perr := url.Parse(endpoint)
		if perr != nil {
			return nil, fmt.Errorf("ssrf control: url doh khong hop le %q: %w", endpoint, perr)
		}
		if !strings.EqualFold(parsed.Scheme, "https") {
			return nil, fmt.Errorf("ssrf control: doh yeu cau https khi BlockPrivateIPs=true (%s)", endpoint)
		}
		if ip := net.ParseIP(parsed.Hostname()); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
			return nil, fmt.Errorf("ssrf control: tu choi IP link-local/metadata (%s)", ip.String())
		}
	}
	queryWire, txID, err := buildTXTQuery(fqdn)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(queryWire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	ua := d.UserAgent
	if ua == "" {
		ua = defaultDoHUserAgent
	}
	req.Header.Set("User-Agent", ua)

	resp, err := d.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh endpoint %s tra ve http %d", endpoint, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(body) > 65535 {
		return nil, errors.New("phan hoi doh vuot gioi han 65535 byte")
	}
	return parseTXTRecordsForFQDN(body, txID, fqdn)
}

func (d *DNSTXTProvider) fetchTXTDoH(ctx context.Context, fqdn string) ([]string, error) {
	var errs []error
	for _, ep := range d.DoHEndpoints {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		recs, err := d.queryDoHEndpoint(ctx, ep, fqdn)
		if err == nil && len(recs) > 0 {
			return recs, nil
		}
		if err == nil {
			err = errors.New("doh tra ve danh sach ban ghi txt rong")
		}
		errs = append(errs, fmt.Errorf("%s: %w", ep, err))
	}
	return nil, fmt.Errorf("tat ca doh endpoints deu that bai: %w", errors.Join(errs...))
}

func resolveDNSDialNetwork(network string) string {
	switch network {
	case "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6":
		return network
	default:
		return "udp"
	}
}

func (d *DNSTXTProvider) newCustomDNSResolver(resolverAddr string, timeout time.Duration) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialer := NewSSRFSafeDialer(timeout, !d.BlockPrivateIPs)
			return dialer.DialContext(ctx, resolveDNSDialNetwork(network), resolverAddr)
		},
	}
}

// CheckCanary thực hiện kiểm tra miền chim hoàng yến qua DoH/UDP nhằm phát hiện resolver bị chiếm quyền (E-DoH §7.2).
func (d *DNSTXTProvider) CheckCanary(ctx context.Context, canaryDomain string, forbiddenMarkers []string) error {
	var recs []string
	var err error
	if len(d.DoHEndpoints) > 0 {
		recs, err = d.fetchTXTDoH(ctx, canaryDomain)
	} else {
		resolverAddr := strings.TrimSpace(d.ResolverIP)
		if resolverAddr == "" {
			return fmt.Errorf("kiem tra canary %s that bai: khong co DoH endpoint hoac UDP ResolverIP duoc cau hinh", canaryDomain)
		}
		timeout := d.effectiveTimeout()
		r := d.newCustomDNSResolver(resolverAddr, timeout)
		ctxTimeout, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		recs, err = r.LookupTXT(ctxTimeout, canaryDomain)
	}
	if err != nil {
		return fmt.Errorf("kiem tra canary %s that bai: %w", canaryDomain, err)
	}
	for _, rec := range recs {
		for _, marker := range forbiddenMarkers {
			if marker != "" && strings.Contains(strings.ToLower(rec), strings.ToLower(marker)) {
				return fmt.Errorf("phat hien dau hieu chiem quyen dns tai canary %s", canaryDomain)
			}
		}
	}
	return nil
}

func (d *DNSTXTProvider) fetchRawRecords(ctx context.Context, fqdn string) ([]string, error) {
	// 1. Kiểm tra bộ nhớ đệm cục bộ kèm hạn TTL
	if val, ok := d.localCache.Load(fqdn); ok {
		entry, isTTL := val.(ttlCacheEntry)
		if isTTL {
			if time.Now().Before(entry.expiresAt) {
				return entry.chunks, nil
			}
			d.localCache.Delete(fqdn)
		} else if legacyChunks, ok := val.([]string); ok {
			return legacyChunks, nil
		}
	}

	// 2. Ưu tiên tra cứu qua DoH RFC 8484 nếu đã cấu hình DoHEndpoints (fail-closed: không âm thầm fallback sang UDP/53)
	if len(d.DoHEndpoints) > 0 {
		recs, err := d.fetchTXTDoH(ctx, fqdn)
		if err == nil {
			return recs, nil
		}
		if !d.AllowDoHToUDPFallback || strings.TrimSpace(d.ResolverIP) == "" {
			return nil, fmt.Errorf("doh tra cuu that bai (fail-closed, khong fallback UDP/53): %w", err)
		}
	}

	// 3. Tra cứu UDP chỉ khi người dùng cấu hình ResolverIP tường minh
	resolverAddr := strings.TrimSpace(d.ResolverIP)
	if resolverAddr == "" {
		return nil, errors.New("khong co DoH endpoint hoac UDP ResolverIP nao duoc cau hinh")
	}
	timeout := d.effectiveTimeout()
	r := d.newCustomDNSResolver(resolverAddr, timeout)

	ctxTimeout, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	records, err := r.LookupTXT(ctxTimeout, fqdn)
	if err != nil {
		return nil, fmt.Errorf("lookup dns txt cho %s that bai: %w", fqdn, err)
	}
	return records, nil
}

// FetchTicket tra cứu bản ghi DNS TXT Anycast/DoH và ghép nối thành EncryptedTicket.
func (d *DNSTXTProvider) FetchTicket(ctx context.Context, subdomain string) (EncryptedTicket, error) {
	if err := ValidateSubdomainLabel(subdomain); err != nil {
		return EncryptedTicket{}, err
	}
	if strings.TrimSpace(d.CanaryDomain) != "" {
		if err := d.CheckCanary(ctx, d.CanaryDomain, d.CanaryForbidden); err != nil {
			return EncryptedTicket{}, err
		}
	}
	fqdn := fmt.Sprintf("%s.%s", subdomain, d.BaseDomain)
	records, err := d.fetchRawRecords(ctx, fqdn)
	if err != nil {
		return EncryptedTicket{}, err
	}
	return d.reassembleTicket(records)
}

// FetchVerifiedTicket tra cứu DNS TXT và kiểm tra HMAC-SHA256 trực tiếp trên các tổ hợp mảnh hợp lệ
// nhằm triệt tiêu tấn công RRset Shadowing (cả Multi-tot lẫn Same-tot >= 6 mảnh giả) và tránh tràn ngưỡng sớm.
// Khi context có DDRChunkAuth (từ subKey, epoch), xác thực per-chunk MAC trước ở O(N) để loại sạch mảnh giả trước khi tổ hợp.
func (d *DNSTXTProvider) FetchVerifiedTicket(ctx context.Context, subdomain string, authKey []byte) (EncryptedTicket, error) {
	if err := ValidateSubdomainLabel(subdomain); err != nil {
		return EncryptedTicket{}, err
	}
	if strings.TrimSpace(d.CanaryDomain) != "" {
		if err := d.CheckCanary(ctx, d.CanaryDomain, d.CanaryForbidden); err != nil {
			return EncryptedTicket{}, err
		}
	}
	fqdn := fmt.Sprintf("%s.%s", subdomain, d.BaseDomain)
	records, err := d.fetchRawRecords(ctx, fqdn)
	if err != nil {
		return EncryptedTicket{}, err
	}
	chunkKey, chunkEpoch, hasChunkAuth := deriveChunkMACKeyFromContext(ctx)
	if hasChunkAuth {
		defer ZeroizeMemory(chunkKey)
		return d.reassembleVerifiedTicketWithChunkMAC(subdomain, records, authKey, chunkKey, chunkEpoch)
	}
	return d.reassembleVerifiedTicket(records, authKey)
}

type parsedTXTChunk struct {
	idx     int
	tot     int
	hdr     byte
	payload []byte
	isV2    bool
	macTag  []byte
}

func parseTXTChunkRecord(rec string) (parsedTXTChunk, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(rec)
	if err != nil || len(raw) < 2 {
		return parsedTXTChunk{}, false
	}
	var out parsedTXTChunk
	if raw[0] == chunkFormatV2Magic {
		if len(raw) < 2+chunkMACLen+1 {
			return parsedTXTChunk{}, false
		}
		out.isV2 = true
		out.hdr = raw[1]
		out.macTag = raw[2 : 2+chunkMACLen]
		out.payload = raw[2+chunkMACLen:]
	} else {
		out.hdr = raw[0]
		out.payload = raw[1:]
	}
	out.idx = int((out.hdr >> 4) & 0x0f)
	out.tot = int(out.hdr&0x0f) + 1
	if out.tot <= 0 || out.tot > 16 || out.idx >= out.tot {
		return parsedTXTChunk{}, false
	}
	if !isPlausibleChunk(out.idx, out.tot, out.payload) {
		return parsedTXTChunk{}, false
	}
	return out, true
}

func appendUniqueChunk(tot1Payloads *[][]byte, groups map[int]map[int][][]byte, idx, tot int, payload []byte) {
	if tot == 1 && tot1Payloads != nil {
		for _, ex := range *tot1Payloads {
			if bytes.Equal(ex, payload) {
				return
			}
		}
		*tot1Payloads = append(*tot1Payloads, payload)
		return
	}
	if groups[tot] == nil {
		groups[tot] = make(map[int][][]byte)
	}
	for _, existing := range groups[tot][idx] {
		if bytes.Equal(existing, payload) {
			return
		}
	}
	if len(groups[tot][idx]) < maxVariantsPerChunk {
		groups[tot][idx] = append(groups[tot][idx], payload)
	}
}

func (d *DNSTXTProvider) reassembleVerifiedTicketWithChunkMAC(subdomain string, records []string, authKey, chunkKey []byte, epoch int64) (EncryptedTicket, error) {
	if len(records) == 0 {
		return EncryptedTicket{}, errors.New("ban ghi dns txt bi rong")
	}

	var tot1Payloads [][]byte
	groups := make(map[int]map[int][][]byte)
	rawScanned := 0

	// Lọc mảnh giả trong O(N) bằng per-chunk HMAC gắn (subKey, epoch, subdomain, hdr, payload) trước khi đưa vào tổ hợp.
	for _, rec := range records {
		if rawScanned >= maxRawDNSRecords {
			break
		}
		rawScanned++
		ch, ok := parseTXTChunkRecord(rec)
		if !ok || !ch.isV2 {
			continue
		}
		expectedMAC := computeChunkMAC(chunkKey, subdomain, epoch, ch.hdr, ch.payload)
		if subtle.ConstantTimeCompare(expectedMAC[:], ch.macTag) != 1 {
			continue
		}
		appendUniqueChunk(&tot1Payloads, groups, ch.idx, ch.tot, ch.payload)
	}

	if len(tot1Payloads) == 0 && len(groups) == 0 {
		return EncryptedTicket{}, errors.New("khong tim thay manh nao vuot qua per-chunk MAC")
	}
	return d.verifyCandidateGroups(tot1Payloads, groups, authKey)
}

func isPlausibleChunk(idx, tot int, payload []byte) bool {
	if len(payload) == 0 || len(payload) > 1463 {
		return false
	}
	if idx == 0 {
		if payload[0] != 0x01 {
			return false
		}
		if len(payload) >= 31 {
			ctLen := int(binary.BigEndian.Uint16(payload[29:31]))
			if ctLen > 1400 {
				return false
			}
			if tot == 1 && len(payload) != 63+ctLen {
				return false
			}
		} else if tot == 1 {
			return false
		}
	}
	return true
}

func expectedWireLenFromChunk0(chunk0 []byte) int {
	if len(chunk0) < 31 {
		return -1
	}
	ctLen := int(binary.BigEndian.Uint16(chunk0[29:31]))
	if ctLen > 1400 {
		return -1
	}
	return 63 + ctLen
}

func (d *DNSTXTProvider) reassembleVerifiedTicket(records []string, authKey []byte) (EncryptedTicket, error) {
	if len(records) == 0 {
		return EncryptedTicket{}, errors.New("ban ghi dns txt bi rong")
	}

	var tot1Payloads [][]byte
	groups := make(map[int]map[int][][]byte)
	processed := 0

	for _, rec := range records {
		if processed >= maxDNSRecordsProcessed {
			break
		}
		processed++
		ch, ok := parseTXTChunkRecord(rec)
		if !ok {
			continue
		}
		appendUniqueChunk(&tot1Payloads, groups, ch.idx, ch.tot, ch.payload)
	}

	if len(tot1Payloads) == 0 && len(groups) == 0 {
		return EncryptedTicket{}, errors.New("khong tim thay manh hop le trong ban ghi txt")
	}

	return d.verifyCandidateGroups(tot1Payloads, groups, authKey)
}

func (d *DNSTXTProvider) verifyCandidateGroups(tot1Payloads [][]byte, groups map[int]map[int][][]byte, authKey []byte) (EncryptedTicket, error) {
	var matched EncryptedTicket
	found := false
	totalWireChecked := 0
	var maxFoundTot, maxFoundCount int
	var lastWireErr error

	// 1. Quét toàn bộ nhóm tot == 1 (không bị trần 6 biến thể, tránh bị 6 vé giả tot=1 đẩy mất vé thật)
	if len(tot1Payloads) > 0 {
		maxFoundTot = 1
		maxFoundCount = 1
	}
	for _, p := range tot1Payloads {
		if totalWireChecked >= maxVerifiedChecksTotal {
			break
		}
		var cand EncryptedTicket
		if err := cand.UnmarshalWire(p); err != nil {
			lastWireErr = err
			continue
		}
		totalWireChecked++
		if VerifyTicketHMAC(cand, authKey) && !found {
			matched = cand
			found = true
		}
	}

	// 2. Quét từng nhóm tot = 2..16 với ngân sách riêng cho mỗi tot và lọc độ dài Wire sớm trước khi băm HMAC
	for tot := 2; tot <= 16; tot++ {
		chunkMap, exists := groups[tot]
		if !exists {
			continue
		}
		if len(chunkMap) > maxFoundCount {
			maxFoundCount = len(chunkMap)
			maxFoundTot = tot
		}
		if len(chunkMap) != tot {
			continue
		}
		complete := true
		for i := 0; i < tot; i++ {
			if len(chunkMap[i]) == 0 {
				complete = false
				break
			}
		}
		if !complete {
			continue
		}

		indices := make([]int, tot)
		checksThisTot := 0
		odometerSteps := 0
		for odometerSteps < maxOdometerStepsPerTot && checksThisTot < maxVerifiedChecksPerTot && totalWireChecked < maxVerifiedChecksTotal {
			odometerSteps++
			c0 := chunkMap[0][indices[0]]
			expLen := expectedWireLenFromChunk0(c0)
			sumLen := 0
			for i := 0; i < tot; i++ {
				sumLen += len(chunkMap[i][indices[i]])
			}

			if sumLen >= 63 && sumLen <= 1463 && (expLen < 0 || sumLen == expLen) {
				fullPayload := make([]byte, 0, sumLen)
				for i := 0; i < tot; i++ {
					fullPayload = append(fullPayload, chunkMap[i][indices[i]]...)
				}
				var cand EncryptedTicket
				if err := cand.UnmarshalWire(fullPayload); err != nil {
					lastWireErr = err
				} else {
					checksThisTot++
					totalWireChecked++
					if VerifyTicketHMAC(cand, authKey) && !found {
						matched = cand
						found = true
					}
				}
			}

			pos := tot - 1
			for pos >= 0 {
				indices[pos]++
				if indices[pos] < len(chunkMap[pos]) {
					break
				}
				indices[pos] = 0
				pos--
			}
			if pos < 0 {
				break
			}
		}
	}

	if found {
		return matched, nil
	}
	if totalWireChecked == 0 {
		if lastWireErr != nil {
			return EncryptedTicket{}, fmt.Errorf("giai ma wire packet sau khi ghep manh that bai: %w", lastWireErr)
		}
		return EncryptedTicket{}, fmt.Errorf("thieu manh du lieu: nhan %d/%d manh", maxFoundCount, maxFoundTot)
	}
	return EncryptedTicket{}, fmt.Errorf("khong co ung vien ve nao trong %d nhom khop HMAC: %w", totalWireChecked, ErrHMACMismatch)
}

// reassembleCandidates giải mã toàn bộ các tổ hợp mảnh đủ 0..tot-1 hợp chuẩn Wire Format,
// hỗ trợ nhiều biến thể cùng (tot, idx) với tiền lọc header/kích thước trước khi chạm giới hạn biến thể.
func (d *DNSTXTProvider) reassembleCandidates(records []string) ([]EncryptedTicket, error) {
	if len(records) == 0 {
		return nil, errors.New("ban ghi dns txt bi rong")
	}

	groups := make(map[int]map[int][][]byte)
	processed := 0
	for _, rec := range records {
		if processed >= maxDNSRecordsProcessed {
			break
		}
		processed++
		ch, ok := parseTXTChunkRecord(rec)
		if !ok {
			continue
		}
		appendUniqueChunk(nil, groups, ch.idx, ch.tot, ch.payload)
	}

	if len(groups) == 0 {
		return nil, errors.New("khong tim thay manh hop le trong ban ghi txt")
	}

	var candidates []EncryptedTicket
	var maxFoundTot int
	var maxFoundCount int
	var lastWireErr error

	// Duyệt xác định theo tot từ 1..16
	for tot := 1; tot <= 16 && len(candidates) < maxReassembleCandidates; tot++ {
		chunkMap, exists := groups[tot]
		if !exists {
			continue
		}
		if len(chunkMap) > maxFoundCount {
			maxFoundCount = len(chunkMap)
			maxFoundTot = tot
		}
		if len(chunkMap) != tot {
			continue
		}

		complete := true
		for i := 0; i < tot; i++ {
			if len(chunkMap[i]) == 0 {
				complete = false
				break
			}
		}
		if !complete {
			continue
		}

		// Tổ hợp các biến thể tại từng vị trí idx = 0..tot-1 (giới hạn maxReassembleCandidates chống nổ CPU)
		indices := make([]int, tot)
		combosTried := 0
		for combosTried < maxReassembleCandidates*4 && len(candidates) < maxReassembleCandidates {
			combosTried++
			c0 := chunkMap[0][indices[0]]
			expLen := expectedWireLenFromChunk0(c0)
			sumLen := 0
			for i := 0; i < tot; i++ {
				sumLen += len(chunkMap[i][indices[i]])
			}
			if sumLen >= 63 && sumLen <= 1463 && (expLen < 0 || sumLen == expLen) {
				fullPayload := make([]byte, 0, sumLen)
				for i := 0; i < tot; i++ {
					fullPayload = append(fullPayload, chunkMap[i][indices[i]]...)
				}

				var cand EncryptedTicket
				if err := cand.UnmarshalWire(fullPayload); err != nil {
					lastWireErr = err
				} else {
					candidates = append(candidates, cand)
				}
			}

			// Tăng bộ đếm tổ hợp (odometer across 0..tot-1)
			pos := tot - 1
			for pos >= 0 {
				indices[pos]++
				if indices[pos] < len(chunkMap[pos]) {
					break
				}
				indices[pos] = 0
				pos--
			}
			if pos < 0 {
				break
			}
		}
	}

	if len(candidates) == 0 {
		if lastWireErr != nil {
			return nil, fmt.Errorf("giai ma wire packet sau khi ghep manh that bai: %w", lastWireErr)
		}
		return nil, fmt.Errorf("thieu manh du lieu: nhan %d/%d manh", maxFoundCount, maxFoundTot)
	}

	return candidates, nil
}

// reassembleTicket xử lý tập bản ghi DNS (RRset) ngoài thứ tự, khử trùng lặp và ghép mảnh (VULN-05/06).
func (d *DNSTXTProvider) reassembleTicket(records []string) (EncryptedTicket, error) {
	candidates, err := d.reassembleCandidates(records)
	if err != nil {
		return EncryptedTicket{}, err
	}
	return candidates[0], nil
}

// RevokeTicket xóa bỏ bản ghi khỏi bộ nhớ đệm Authoritative và phát RFC 2136 Delete RRset nếu có PrimaryDNS.
func (d *DNSTXTProvider) RevokeTicket(ctx context.Context, subdomain string) error {
	if err := ValidateSubdomainLabel(subdomain); err != nil {
		return err
	}
	fqdn := fmt.Sprintf("%s.%s", subdomain, d.BaseDomain)
	d.localCache.Delete(fqdn)
	if d.PrimaryDNS != "" {
		if err := d.sendDynamicDelete(ctx, fqdn); err != nil {
			return fmt.Errorf("xoa ban ghi dns qua rfc 2136 that bai: %w", err)
		}
	}
	return nil
}
