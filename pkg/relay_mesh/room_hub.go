package relay_mesh

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// RelayRoomHubConfig cấu hình giới hạn chống OOM DoS, TTL thu hồi phòng và timeout chống treo kết nối.
type RelayRoomHubConfig struct {
	MaxRooms                int
	MaxRoomsPerIP           int
	MaxPendingFramesPerRoom int
	MaxPendingBytesPerRoom  int
	MaxPeersPerRoom         int
	RoomIdleTTL             time.Duration
	WaitingRoomTTL          time.Duration
	EmptyRoomTTL            time.Duration
	ReadTimeout             time.Duration
	WriteTimeout            time.Duration
	PeerSendQueueLen        int
	MaxPeerSendBytes        int
}

// DefaultRelayRoomHubConfig trả về tham số giới hạn an toàn cho RelayRoomHub.
func DefaultRelayRoomHubConfig() RelayRoomHubConfig {
	return RelayRoomHubConfig{
		MaxRooms:                1024,
		MaxRoomsPerIP:           64,
		MaxPendingFramesPerRoom: 64,
		MaxPendingBytesPerRoom:  4 * 1024 * 1024, // Trần 4 MiB/phòng thay vì 64 * 16 MiB = 1 GiB
		MaxPeersPerRoom:         16,
		RoomIdleTTL:             5 * time.Minute,
		WaitingRoomTTL:          15 * time.Second, // Phòng đơn chờ quá lâu được thu hồi ưu tiên trước phòng đã ghép cặp
		EmptyRoomTTL:            30 * time.Second,
		ReadTimeout:             60 * time.Second,
		WriteTimeout:            5 * time.Second,
		PeerSendQueueLen:        128,
		MaxPeerSendBytes:        4 * 1024 * 1024, // Trần byte/peer trong sendCh chống khuếch đại OOM 30 GiB/phòng
	}
}

func normalizeRelayRoomHubConfig(cfg RelayRoomHubConfig) RelayRoomHubConfig {
	def := DefaultRelayRoomHubConfig()
	if cfg.MaxRooms <= 0 {
		cfg.MaxRooms = def.MaxRooms
	}
	if cfg.MaxRoomsPerIP <= 0 {
		cfg.MaxRoomsPerIP = def.MaxRoomsPerIP
	}
	if cfg.MaxPendingFramesPerRoom <= 0 {
		cfg.MaxPendingFramesPerRoom = def.MaxPendingFramesPerRoom
	}
	if cfg.MaxPendingBytesPerRoom <= 0 {
		cfg.MaxPendingBytesPerRoom = def.MaxPendingBytesPerRoom
	}
	if cfg.MaxPeersPerRoom <= 0 {
		cfg.MaxPeersPerRoom = def.MaxPeersPerRoom
	}
	if cfg.RoomIdleTTL <= 0 {
		cfg.RoomIdleTTL = def.RoomIdleTTL
	}
	if cfg.WaitingRoomTTL <= 0 {
		cfg.WaitingRoomTTL = def.WaitingRoomTTL
	}
	if cfg.EmptyRoomTTL <= 0 {
		cfg.EmptyRoomTTL = def.EmptyRoomTTL
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = def.ReadTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = def.WriteTimeout
	}
	if cfg.PeerSendQueueLen <= 0 {
		cfg.PeerSendQueueLen = def.PeerSendQueueLen
	}
	if cfg.MaxPeerSendBytes <= 0 {
		cfg.MaxPeerSendBytes = def.MaxPeerSendBytes
	}
	return cfg
}

// RelayRoomHub quản lý định tuyến khung meshFrameData giữa Sender và Receiver kết nối cùng X-Croc-Session.
type RelayRoomHub struct {
	mu            sync.Mutex
	cfg           RelayRoomHubConfig
	rooms         map[string]*relayRoom
	roomsByIP     map[string]int
	closed        bool
	janitorCancel context.CancelFunc
	janitorWg     sync.WaitGroup
}

type outMeshFrame struct {
	frameType byte
	queueQ    float64
	payload   []byte
}

type roomPeer struct {
	conn           net.Conn
	pongCh         chan outMeshFrame
	prioCh         chan outMeshFrame
	sendCh         chan outMeshFrame
	doneCh         chan struct{}
	closeOnce      sync.Once
	dlMu           sync.Mutex
	dataDeadline   time.Time
	prioDeadline   time.Time
	queuedBytes    atomic.Int64
	maxQueuedBytes int64
}

func (p *roomPeer) close() {
	p.closeOnce.Do(func() {
		close(p.doneCh)
		_ = p.conn.Close()
	})
}

func (p *roomPeer) enqueuePong(frame outMeshFrame) bool {
	if p.pongCh == nil {
		return p.enqueuePriority(frame)
	}
	select {
	case <-p.doneCh:
		return false
	default:
	}
	select {
	case p.pongCh <- frame:
		return true
	case <-p.doneCh:
		return false
	default:
		// Chỉ xả PONG cũ nhất trong pongCh riêng biệt, không chạm vào prioCh chứa ACK/Done.
		select {
		case <-p.pongCh:
		default:
		}
		select {
		case p.pongCh <- frame:
			return true
		case <-p.doneCh:
			return false
		default:
			return true
		}
	}
}

func (p *roomPeer) enqueuePriority(frame outMeshFrame) bool {
	if frame.frameType == meshFramePong && p.pongCh != nil {
		return p.enqueuePong(frame)
	}
	select {
	case <-p.doneCh:
		return false
	default:
	}
	select {
	case p.prioCh <- frame:
		return true
	case <-p.doneCh:
		return false
	default:
		// Với khung dữ liệu ưu tiên (BlockAck/Done), không xả prioCh; chuyển tiếp an toàn qua sendCh.
		return p.enqueue(frame)
	}
}

func (p *roomPeer) enqueue(frame outMeshFrame) bool {
	select {
	case <-p.doneCh:
		return false
	default:
	}
	frameLen := int64(len(frame.payload))
	maxBytes := p.maxQueuedBytes
	if maxBytes <= 0 {
		maxBytes = 4 * 1024 * 1024
	}
	if frameLen > 0 {
		for {
			cur := p.queuedBytes.Load()
			if cur+frameLen > maxBytes {
				return false
			}
			if p.queuedBytes.CompareAndSwap(cur, cur+frameLen) {
				break
			}
		}
	}
	select {
	case p.sendCh <- frame:
		return true
	case <-p.doneCh:
		if frameLen > 0 {
			p.queuedBytes.Add(-frameLen)
		}
		return false
	default:
		if frameLen > 0 {
			p.queuedBytes.Add(-frameLen)
		}
		// Xả tải có kiểm soát (graceful drop): không vội cắt socket làm mất phiên FEC;
		// để độ đầy hàng đợi q = 1.0 kích hoạt MARS giảm tốc và FEC phục hồi, chỉ ngắt khi vượt ReadTimeout/WriteTimeout.
		return false
	}
}

type relayRoom struct {
	peers        map[net.Conn]*roomPeer
	pending      [][]byte
	pendingBytes int
	lastActive   time.Time
	emptySince   time.Time
	matched      bool
	creatorIP    string
}

func roomIPBucket(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	raw := addr.String()
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	v6 := ip.To16()
	masked := make(net.IP, net.IPv6len)
	copy(masked[:8], v6[:8])
	return masked.String() + "/64"
}

// NewRelayRoomHub khởi tạo bộ định tuyến phòng Relay cho WebTunnelServer với giới hạn mặc định chống OOM và HoL.
func NewRelayRoomHub() *RelayRoomHub {
	return NewRelayRoomHubWithConfig(DefaultRelayRoomHubConfig())
}

// NewRelayRoomHubWithConfig khởi tạo RelayRoomHub với cấu hình giới hạn tùy chỉnh.
func NewRelayRoomHubWithConfig(cfg RelayRoomHubConfig) *RelayRoomHub {
	return &RelayRoomHub{
		cfg:       normalizeRelayRoomHubConfig(cfg),
		rooms:     make(map[string]*relayRoom),
		roomsByIP: make(map[string]int),
	}
}

func (h *RelayRoomHub) deleteRoomLocked(sid string, rm *relayRoom) {
	for _, p := range rm.peers {
		p.close()
	}
	clearPendingSlices(rm)
	delete(h.rooms, sid)
	if rm.creatorIP != "" && h.roomsByIP != nil {
		if cnt := h.roomsByIP[rm.creatorIP]; cnt <= 1 {
			delete(h.roomsByIP, rm.creatorIP)
		} else {
			h.roomsByIP[rm.creatorIP] = cnt - 1
		}
	}
}

func (h *RelayRoomHub) evictOldestStaleWaitingRoomLocked(now time.Time) bool {
	var oldestSID string
	var oldestRM *relayRoom
	for sid, rm := range h.rooms {
		if rm.matched || len(rm.peers) > 1 {
			continue
		}
		if now.Sub(rm.lastActive) < h.cfg.WaitingRoomTTL {
			continue
		}
		if oldestRM == nil || rm.lastActive.Before(oldestRM.lastActive) {
			oldestSID = sid
			oldestRM = rm
		}
	}
	if oldestRM == nil {
		return false
	}
	h.deleteRoomLocked(oldestSID, oldestRM)
	return true
}

func clearPendingSlices(rm *relayRoom) {
	for i := range rm.pending {
		for j := range rm.pending[i] {
			rm.pending[i][j] = 0
		}
		rm.pending[i] = nil
	}
	rm.pending = nil
	rm.pendingBytes = 0
}

func (h *RelayRoomHub) purgeExpiredLocked(now time.Time) int {
	evicted := 0
	for sid, rm := range h.rooms {
		if len(rm.peers) == 0 {
			idleExpired := !rm.emptySince.IsZero() && now.Sub(rm.emptySince) >= h.cfg.EmptyRoomTTL
			if idleExpired || now.Sub(rm.lastActive) >= h.cfg.RoomIdleTTL {
				h.deleteRoomLocked(sid, rm)
				evicted++
			}
			continue
		}
		if now.Sub(rm.lastActive) >= h.cfg.RoomIdleTTL {
			h.deleteRoomLocked(sid, rm)
			evicted++
		}
	}
	return evicted
}

// PurgeExpired dọn sạch các phòng quá hạn TTL (kể cả khi còn khung chờ pending) và trả về số phòng đã thu hồi.
func (h *RelayRoomHub) PurgeExpired() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.purgeExpiredLocked(time.Now())
}

// StartJanitor khởi chạy vòng quét định kỳ PurgeExpired ở nền; không tự khởi chạy trong constructor để tránh rò goroutine khi caller không gọi Close().
func (h *RelayRoomHub) StartJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	if h.janitorCancel != nil {
		prev := h.janitorCancel
		h.janitorCancel = nil
		h.mu.Unlock()
		prev()
		h.janitorWg.Wait()
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return
		}
	}
	jCtx, cancel := context.WithCancel(ctx)
	h.janitorCancel = cancel
	h.janitorWg.Add(1)
	h.mu.Unlock()

	go func() {
		defer h.janitorWg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-jCtx.Done():
				return
			case <-ticker.C:
				h.PurgeExpired()
			}
		}
	}()
}

// Close đóng toàn bộ phòng và kết nối WebTunnel đã hijack đang hoạt động, dừng janitor và từ chối kết nối mới.
func (h *RelayRoomHub) Close() error {
	h.mu.Lock()
	cancel := h.janitorCancel
	h.janitorCancel = nil
	if !h.closed {
		h.closed = true
		for sid, rm := range h.rooms {
			h.deleteRoomLocked(sid, rm)
		}
	}
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	h.janitorWg.Wait()
	return nil
}

func (h *RelayRoomHub) evictRoomIfStale(sessionID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	rm, ok := h.rooms[sessionID]
	if !ok {
		return
	}
	now := time.Now()
	if len(rm.peers) == 0 && ((!rm.emptySince.IsZero() && now.Sub(rm.emptySince) >= h.cfg.EmptyRoomTTL) || now.Sub(rm.lastActive) >= h.cfg.RoomIdleTTL) {
		h.deleteRoomLocked(sessionID, rm)
	}
}

// RoomCount trả về số lượng phòng đang mở trong hub (sau khi dọn phòng hết hạn).
func (h *RelayRoomHub) RoomCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.purgeExpiredLocked(time.Now())
	return len(h.rooms)
}

// RoomPendingBytes trả về dung lượng byte đang chờ trong phòng sessionID.
func (h *RelayRoomHub) RoomPendingBytes(sessionID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if rm, ok := h.rooms[sessionID]; ok {
		return rm.pendingBytes
	}
	return 0
}

func (h *RelayRoomHub) computeRoomQueueOccupancy(sessionID string, conn net.Conn) float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	q := 0.0
	if cur, exists := h.rooms[sessionID]; exists {
		if cur.matched && len(cur.peers) >= 2 {
			cur.lastActive = time.Now()
		}
		qf := float64(len(cur.pending)) / float64(h.cfg.MaxPendingFramesPerRoom)
		qb := float64(cur.pendingBytes) / float64(h.cfg.MaxPendingBytesPerRoom)
		maxPeerSendChRatio := 0.0
		for peerConn, pr := range cur.peers {
			if peerConn == conn {
				continue
			}
			if cap(pr.sendCh) > 0 {
				ratio := float64(len(pr.sendCh)) / float64(cap(pr.sendCh))
				if ratio > maxPeerSendChRatio {
					maxPeerSendChRatio = ratio
				}
			}
			maxBytes := pr.maxQueuedBytes
			if maxBytes <= 0 {
				maxBytes = int64(h.cfg.MaxPeerSendBytes)
				if maxBytes <= 0 {
					maxBytes = 4 * 1024 * 1024
				}
			}
			if byteRatio := float64(pr.queuedBytes.Load()) / float64(maxBytes); byteRatio > maxPeerSendChRatio {
				maxPeerSendChRatio = byteRatio
			}
		}
		q = qf
		if qb > q {
			q = qb
		}
		if maxPeerSendChRatio > q {
			q = maxPeerSendChRatio
		}
		if q > 1.0 {
			q = 1.0
		}
	}
	return q
}

func clampPingEchoPayload(payload []byte) []byte {
	if len(payload) == 0 {
		return nil
	}
	if len(payload) > 16 {
		payload = payload[:16]
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	return cp
}

func (h *RelayRoomHub) forwardDataFrame(sessionID string, sender net.Conn, payload []byte, preferPriority bool) {
	var targets []*roomPeer
	h.mu.Lock()
	if cur, exists := h.rooms[sessionID]; exists {
		if cur.matched && len(cur.peers) >= 2 {
			cur.lastActive = time.Now()
		}
		for peerConn, pr := range cur.peers {
			if peerConn != sender {
				targets = append(targets, pr)
			}
		}
		if len(targets) == 0 && len(cur.pending) < h.cfg.MaxPendingFramesPerRoom && cur.pendingBytes+len(payload) <= h.cfg.MaxPendingBytesPerRoom {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			cur.pending = append(cur.pending, cp)
			cur.pendingBytes += len(cp)
		}
	}
	h.mu.Unlock()
	if len(targets) == 0 {
		return
	}
	shared := make([]byte, len(payload))
	copy(shared, payload)
	for _, tg := range targets {
		qFwd := h.computeRoomQueueOccupancy(sessionID, tg.conn)
		if preferPriority {
			if _, tgPrio := tg.conn.(priorityConn); tgPrio {
				_ = tg.enqueuePriority(outMeshFrame{frameType: meshFrameData, queueQ: qFwd, payload: shared})
				continue
			}
		}
		_ = tg.enqueue(outMeshFrame{frameType: meshFrameData, queueQ: qFwd, payload: shared})
	}
}

func (h *RelayRoomHub) startPeerWriters(conn net.Conn, peer *roomPeer, backlog [][]byte, writerWg *sync.WaitGroup) {
	_, hasPrioLane := conn.(priorityConn)
	if hasPrioLane {
		// Tách hẳn 2 goroutine ghi: làn ưu tiên (pongCh + prioCh) ghi thẳng WritePriority không bị kẹt sau WriteMeshFrame đang pace cell.
		writerWg.Add(2)
		go func() {
			defer writerWg.Done()
			defer peer.close()
			for {
				var frame outMeshFrame
				select {
				case <-peer.doneCh:
					return
				case frame = <-peer.pongCh:
				default:
					select {
					case <-peer.doneCh:
						return
					case frame = <-peer.pongCh:
					case frame = <-peer.prioCh:
					}
				}
				updateSharedWriteDeadline(conn, &peer.dlMu, &peer.dataDeadline, &peer.prioDeadline, true, time.Now().Add(h.cfg.WriteTimeout))
				err := writeMeshFramePriority(conn, frame.frameType, frame.queueQ, frame.payload)
				updateSharedWriteDeadline(conn, &peer.dlMu, &peer.dataDeadline, &peer.prioDeadline, true, time.Time{})
				if err != nil {
					return
				}
			}
		}()
		go func() {
			defer writerWg.Done()
			defer peer.close()
			for _, pkt := range backlog {
				updateSharedWriteDeadline(conn, &peer.dlMu, &peer.dataDeadline, &peer.prioDeadline, false, time.Now().Add(h.cfg.WriteTimeout))
				err := WriteMeshFrame(conn, meshFrameData, 0, pkt)
				updateSharedWriteDeadline(conn, &peer.dlMu, &peer.dataDeadline, &peer.prioDeadline, false, time.Time{})
				if err != nil {
					return
				}
			}
			for {
				var frame outMeshFrame
				select {
				case <-peer.doneCh:
					return
				case frame = <-peer.sendCh:
					if n := len(frame.payload); n > 0 {
						peer.queuedBytes.Add(-int64(n))
					}
				}
				updateSharedWriteDeadline(conn, &peer.dlMu, &peer.dataDeadline, &peer.prioDeadline, false, time.Now().Add(h.cfg.WriteTimeout))
				err := WriteMeshFrame(conn, frame.frameType, frame.queueQ, frame.payload)
				updateSharedWriteDeadline(conn, &peer.dlMu, &peer.dataDeadline, &peer.prioDeadline, false, time.Time{})
				if err != nil {
					return
				}
			}
		}()
		return
	}
	writerWg.Add(1)
	go func() {
		defer writerWg.Done()
		defer peer.close()
		for _, pkt := range backlog {
			_ = conn.SetWriteDeadline(time.Now().Add(h.cfg.WriteTimeout))
			err := WriteMeshFrame(conn, meshFrameData, 0, pkt)
			_ = conn.SetWriteDeadline(time.Time{})
			if err != nil {
				return
			}
		}
		for {
			var frame outMeshFrame
			fromSendCh := false
			select {
			case <-peer.doneCh:
				return
			case frame = <-peer.pongCh:
			default:
				select {
				case <-peer.doneCh:
					return
				case frame = <-peer.pongCh:
				case frame = <-peer.prioCh:
				default:
					select {
					case <-peer.doneCh:
						return
					case frame = <-peer.pongCh:
					case frame = <-peer.prioCh:
					case frame = <-peer.sendCh:
						fromSendCh = true
					}
				}
			}
			if fromSendCh && len(frame.payload) > 0 {
				peer.queuedBytes.Add(-int64(len(frame.payload)))
			}
			_ = conn.SetWriteDeadline(time.Now().Add(h.cfg.WriteTimeout))
			var err error
			if frame.frameType == meshFramePong {
				err = writeMeshFramePriority(conn, frame.frameType, frame.queueQ, frame.payload)
			} else {
				err = WriteMeshFrame(conn, frame.frameType, frame.queueQ, frame.payload)
			}
			_ = conn.SetWriteDeadline(time.Time{})
			if err != nil {
				return
			}
		}
	}()
}

// Handler trả về callback OnUpgrade cho WebTunnelServer: đáp ứng PING/PONG kèm độ đầy hàng đợi
// và chuyển tiếp hai chiều không HoL blocking giữa các đầu cuối trong cùng sessionID (có giới hạn phòng, byte đệm và deadline).
func (h *RelayRoomHub) Handler() func(net.Conn, string) {
	return func(conn net.Conn, sessionID string) {
		var backlog [][]byte
		now := time.Now()

		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			_ = conn.Close()
			return
		}
		h.purgeExpiredLocked(now)
		rm, ok := h.rooms[sessionID]
		if !ok {
			if len(h.rooms) >= h.cfg.MaxRooms {
				h.evictOldestStaleWaitingRoomLocked(now)
			}
			if len(h.rooms) >= h.cfg.MaxRooms {
				h.mu.Unlock()
				_ = conn.Close()
				return
			}
			ipBucket := roomIPBucket(conn.RemoteAddr())
			if ipBucket != "" && h.cfg.MaxRoomsPerIP > 0 && h.roomsByIP != nil && h.roomsByIP[ipBucket] >= h.cfg.MaxRoomsPerIP {
				h.mu.Unlock()
				_ = conn.Close()
				return
			}
			rm = &relayRoom{
				peers:      make(map[net.Conn]*roomPeer),
				lastActive: now,
				creatorIP:  ipBucket,
			}
			h.rooms[sessionID] = rm
			if ipBucket != "" {
				if h.roomsByIP == nil {
					h.roomsByIP = make(map[string]int)
				}
				h.roomsByIP[ipBucket]++
			}
		}
		if len(rm.peers) >= h.cfg.MaxPeersPerRoom {
			h.mu.Unlock()
			_ = conn.Close()
			return
		}
		peer := &roomPeer{
			conn:           conn,
			pongCh:         make(chan outMeshFrame, 1),
			prioCh:         make(chan outMeshFrame, 64),
			sendCh:         make(chan outMeshFrame, h.cfg.PeerSendQueueLen),
			doneCh:         make(chan struct{}),
			maxQueuedBytes: int64(h.cfg.MaxPeerSendBytes),
		}
		rm.peers[conn] = peer
		rm.lastActive = now
		rm.emptySince = time.Time{}
		if len(rm.peers) >= 2 {
			rm.matched = true
		}
		if len(rm.peers) >= 2 && len(rm.pending) > 0 {
			backlog = rm.pending
			rm.pending = nil
			rm.pendingBytes = 0
		}
		h.mu.Unlock()

		var writerWg sync.WaitGroup
		h.startPeerWriters(conn, peer, backlog, &writerWg)

		defer func() {
			peer.close()
			writerWg.Wait()

			leaveAt := time.Now()
			h.mu.Lock()
			if cur, exists := h.rooms[sessionID]; exists {
				delete(cur.peers, conn)
				if len(cur.peers) == 0 {
					if len(cur.pending) == 0 {
						h.deleteRoomLocked(sessionID, cur)
					} else {
						cur.emptySince = leaveAt
						time.AfterFunc(h.cfg.EmptyRoomTTL, func() {
							h.evictRoomIfStale(sessionID)
						})
					}
				}
			}
			h.mu.Unlock()
		}()

		if pc, ok := conn.(priorityConn); ok {
			pc.SetPriorityHandler(func(raw []byte) {
				fType, _, msgPayload, ok := parsePriorityMeshFrame(raw)
				if !ok {
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(h.cfg.ReadTimeout))
				switch fType {
				case meshFramePing:
					q := h.computeRoomQueueOccupancy(sessionID, conn)
					_ = peer.enqueuePong(outMeshFrame{frameType: meshFramePong, queueQ: q, payload: clampPingEchoPayload(msgPayload)})
				case meshFrameData:
					h.forwardDataFrame(sessionID, conn, msgPayload, true)
				}
			})
		}

		for {
			_ = conn.SetReadDeadline(time.Now().Add(h.cfg.ReadTimeout))
			fType, _, payload, err := ReadMeshFrame(conn)
			if err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Time{})

			switch fType {
			case meshFramePing:
				q := h.computeRoomQueueOccupancy(sessionID, conn)
				if !peer.enqueuePong(outMeshFrame{frameType: meshFramePong, queueQ: q, payload: clampPingEchoPayload(payload)}) {
					return
				}
			case meshFrameData:
				h.forwardDataFrame(sessionID, conn, payload, false)
			}
		}
	}
}

// NewRelayMeshServerHandler tạo hàm xử lý phía WebTunnelServer nhận khung PING/DATA chuẩn RelayMesh.
func NewRelayMeshServerHandler(localQueueFn func() float64, onData func(sessionID string, payload []byte)) func(net.Conn, string) {
	return func(conn net.Conn, sessionID string) {
		defer conn.Close()
		var writeMu sync.Mutex
		var dlMu sync.Mutex
		var dataDL, prioDL time.Time
		_, hasPrio := conn.(priorityConn)
		if pc, ok := conn.(priorityConn); ok {
			pc.SetPriorityHandler(func(raw []byte) {
				fType, _, msgPayload, ok := parsePriorityMeshFrame(raw)
				if !ok {
					return
				}
				switch fType {
				case meshFramePing:
					q := 0.0
					if localQueueFn != nil {
						q = localQueueFn()
					}
					echo := clampPingEchoPayload(msgPayload)
					updateSharedWriteDeadline(conn, &dlMu, &dataDL, &prioDL, true, time.Now().Add(2*time.Second))
					_ = writeMeshFramePriority(conn, meshFramePong, q, echo)
					updateSharedWriteDeadline(conn, &dlMu, &dataDL, &prioDL, true, time.Time{})
				case meshFrameData:
					if onData != nil && len(msgPayload) > 0 {
						cp := append([]byte(nil), msgPayload...)
						onData(sessionID, cp)
					}
				}
			})
		}
		for {
			fType, _, payload, err := ReadMeshFrame(conn)
			if err != nil {
				return
			}
			switch fType {
			case meshFramePing:
				q := 0.0
				if localQueueFn != nil {
					q = localQueueFn()
				}
				echo := clampPingEchoPayload(payload)
				var werr error
				if hasPrio {
					updateSharedWriteDeadline(conn, &dlMu, &dataDL, &prioDL, true, time.Now().Add(2*time.Second))
					werr = writeMeshFramePriority(conn, meshFramePong, q, echo)
					updateSharedWriteDeadline(conn, &dlMu, &dataDL, &prioDL, true, time.Time{})
				} else {
					writeMu.Lock()
					werr = writeMeshFramePriority(conn, meshFramePong, q, echo)
					writeMu.Unlock()
				}
				if werr != nil {
					return
				}
			case meshFrameData:
				if onData != nil {
					onData(sessionID, payload)
				}
			}
		}
	}
}
