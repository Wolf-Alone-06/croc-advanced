package relay_mesh

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"croc_advanced/pkg/rendezvous"
)

const (
	meshFramePing byte = 0x01
	meshFramePong byte = 0x02
	meshFrameData byte = 0x03

	maxMeshFramePayload = 16 * 1024 * 1024 // 16 MiB bound against OOM
)

type pongSignal struct {
	q         float64
	at        time.Time
	pingID    [8]byte
	hasPingID bool
}

func makePongSignal(qVal float64, payload []byte) pongSignal {
	sig := pongSignal{q: qVal, at: time.Now()}
	if len(payload) >= 8 {
		copy(sig.pingID[:], payload[:8])
		sig.hasPingID = true
	}
	return sig
}

type priorityWriter interface {
	WritePriority(p []byte) (int, error)
}

type priorityConn interface {
	SetPriorityHandler(fn func([]byte))
}

type priorityFrameLimiter interface {
	MaxPriorityPayload() int
}

func maxPriorityFrameForConn(dst io.Writer, hint int) int {
	if limiter, ok := dst.(priorityFrameLimiter); ok {
		if m := limiter.MaxPriorityPayload(); m > 0 {
			return m
		}
	}
	if hint > 0 {
		return hint
	}
	return 510
}

func parsePriorityMeshFrame(raw []byte) (frameType byte, queueQ float64, payload []byte, ok bool) {
	if len(raw) < 7 {
		return 0, 0, nil, false
	}
	pLen := int(binary.BigEndian.Uint32(raw[3:7]))
	if pLen < 0 || 7+pLen != len(raw) {
		return 0, 0, nil, false
	}
	return raw[0], float64(binary.BigEndian.Uint16(raw[1:3])) / 65535.0, raw[7:], true
}

func updateSharedWriteDeadline(conn net.Conn, mu *sync.Mutex, dataDL, prioDL *time.Time, isPrio bool, dl time.Time) {
	mu.Lock()
	if isPrio {
		*prioDL = dl
	} else {
		*dataDL = dl
	}
	var eff time.Time
	if !dataDL.IsZero() && !prioDL.IsZero() {
		eff = *dataDL
		if prioDL.After(eff) {
			eff = *prioDL
		}
	} else if !dataDL.IsZero() {
		eff = *dataDL
	} else if !prioDL.IsZero() {
		eff = *prioDL
	}
	_ = conn.SetWriteDeadline(eff)
	mu.Unlock()
}

func pushPongSignal(ch chan pongSignal, sig pongSignal) {
	select {
	case ch <- sig:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- sig:
		default:
		}
	}
}

type wtConnEntry struct {
	writeMu      sync.Mutex
	ctrlWriteMu  sync.Mutex
	readMu       sync.Mutex
	dlMu         sync.Mutex
	dataDeadline time.Time
	prioDeadline time.Time
	prioWaiting  atomic.Int32
	conn         net.Conn
	hasReader    bool
	pongCh       chan pongSignal
	closedCh     chan struct{}
}

// WebTunnelMeshTransport triển khai RelayTransporter trên các kết nối TLS 1.3 WebTunnel được làm ấm sẵn (Proactive Mode).
// Bản tin PING/PONG cõng thêm 2 byte độ đầy hàng đợi chuẩn hóa (Paper 13 §III-A) không phát sinh gói điều khiển phụ.
type WebTunnelMeshTransport struct {
	mu            sync.Mutex
	entries       map[string]*wtConnEntry
	remoteQ       map[string]float64
	dialFunc      func(ctx context.Context, addr string) (net.Conn, error)
	onData        func(addr string, payload []byte)
	shaperEnabled bool
	shaperCfg     rendezvous.ShaperConfig
	boundMesh     *RelayMesh
	hbCancel      context.CancelFunc
	readerWg      sync.WaitGroup
	closed        bool
}

// NewWebTunnelMeshTransport khởi tạo giao vận RelayMesh từ tập đường hầm TLS 1.3 WebTunnel đã thiết lập trước.
func NewWebTunnelMeshTransport(tunnels []rendezvous.RelayTunnel) *WebTunnelMeshTransport {
	wt := &WebTunnelMeshTransport{
		entries:   make(map[string]*wtConnEntry, len(tunnels)),
		remoteQ:   make(map[string]float64, len(tunnels)),
		shaperCfg: rendezvous.DefaultShaperConfig(),
	}
	wt.PreWarmTunnels(tunnels)
	return wt
}

// NewWebTunnelMeshTransportWithHandler khởi tạo WebTunnelMeshTransport kèm callback nhận khung DATA hai chiều (ACK/Ready/Shard).
func NewWebTunnelMeshTransportWithHandler(tunnels []rendezvous.RelayTunnel, onData func(addr string, payload []byte)) *WebTunnelMeshTransport {
	wt := &WebTunnelMeshTransport{
		entries:   make(map[string]*wtConnEntry, len(tunnels)),
		remoteQ:   make(map[string]float64, len(tunnels)),
		onData:    onData,
		shaperCfg: rendezvous.DefaultShaperConfig(),
	}
	wt.PreWarmTunnels(tunnels)
	return wt
}

func (w *WebTunnelMeshTransport) newEntryLocked(addr string, conn net.Conn) *wtConnEntry {
	wrapped := w.wrapConnLocked(conn)
	e := &wtConnEntry{
		conn:     wrapped,
		closedCh: make(chan struct{}),
	}
	if w.onData != nil {
		e.hasReader = true
		e.pongCh = make(chan pongSignal, 4)
		handler := w.onData
		if pc, ok := wrapped.(priorityConn); ok {
			pc.SetPriorityHandler(func(raw []byte) {
				fType, qVal, msgPayload, ok := parsePriorityMeshFrame(raw)
				if !ok {
					return
				}
				switch fType {
				case meshFramePong:
					pushPongSignal(e.pongCh, makePongSignal(qVal, msgPayload))
				case meshFrameData:
					w.mu.Lock()
					w.remoteQ[addr] = qVal
					w.mu.Unlock()
					if len(msgPayload) > 0 {
						cp := append([]byte(nil), msgPayload...)
						handler(addr, cp)
					}
				}
			})
		}
		w.readerWg.Add(1)
		go func(ent *wtConnEntry, targetAddr string) {
			defer w.readerWg.Done()
			defer func() {
				close(ent.closedCh)
				w.removeEntryIfMatch(targetAddr, ent)
			}()
			for {
				fType, qVal, payload, err := ReadMeshFrame(ent.conn)
				if err != nil {
					return
				}
				switch fType {
				case meshFramePong:
					pushPongSignal(ent.pongCh, makePongSignal(qVal, payload))
				case meshFrameData:
					w.mu.Lock()
					w.remoteQ[targetAddr] = qVal
					w.mu.Unlock()
					handler(targetAddr, payload)
				}
			}
		}(e, addr)
	}
	return e
}

// SetShaperConfig bật/tắt định hình lưu lượng cell cố định trên các kết nối WebTunnel trong bể (bỏ qua nếu đã bọc ShapedConn).
func (w *WebTunnelMeshTransport) SetShaperConfig(enable bool, cfg rendezvous.ShaperConfig) {
	w.mu.Lock()
	w.shaperEnabled = enable
	w.shaperCfg = cfg
	w.mu.Unlock()
}

// BindMesh gắn RelayMesh vào vòng đời WebTunnelMeshTransport và tự động khởi chạy StartHeartbeat (dừng sạch khi Close).
func (w *WebTunnelMeshTransport) BindMesh(ctx context.Context, mesh *RelayMesh) error {
	if mesh == nil {
		return errors.New("mesh khong duoc nil")
	}
	hbCtx, cancel := context.WithCancel(ctx)
	w.mu.Lock()
	if w.hbCancel != nil {
		prev := w.hbCancel
		w.hbCancel = nil
		w.mu.Unlock()
		prev()
		w.mu.Lock()
	}
	w.boundMesh = mesh
	w.hbCancel = cancel
	w.mu.Unlock()
	if err := mesh.StartHeartbeat(hbCtx); err != nil {
		cancel()
		return err
	}
	return nil
}

func (w *WebTunnelMeshTransport) wrapConnLocked(conn net.Conn) net.Conn {
	if conn == nil || !w.shaperEnabled {
		return conn
	}
	if _, already := conn.(*rendezvous.ShapedConn); already {
		return conn
	}
	return rendezvous.NewShapedConn(conn, w.shaperCfg)
}

// PreWarmTunnels đưa các đường hầm WebTunnel sẵn sàng vào bể kết nối (Paper 05 Proactive Mode).
func (w *WebTunnelMeshTransport) PreWarmTunnels(tunnels []rendezvous.RelayTunnel) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	for _, t := range tunnels {
		if t.Conn == nil {
			continue
		}
		if old, exists := w.entries[t.RelayAddr]; exists && old.conn != nil {
			_ = old.conn.Close()
		}
		w.entries[t.RelayAddr] = w.newEntryLocked(t.RelayAddr, t.Conn)
	}
}

// SetDialFunc cấu hình hàm quay số dự phòng khi đường hầm tới một Relay chưa tồn tại hoặc đã ngắt.
func (w *WebTunnelMeshTransport) SetDialFunc(fn func(ctx context.Context, addr string) (net.Conn, error)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dialFunc = fn
}

// LastQueueOccupancy trả về độ đầy hàng đợi gần nhất Relay báo cáo qua gói PONG.
func (w *WebTunnelMeshTransport) LastQueueOccupancy(addr string) (float64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	q, ok := w.remoteQ[addr]
	return q, ok
}

func (w *WebTunnelMeshTransport) removeEntryIfMatch(addr string, target *wtConnEntry) {
	w.mu.Lock()
	if cur, ok := w.entries[addr]; ok && cur == target {
		delete(w.entries, addr)
	}
	w.mu.Unlock()
}

func (w *WebTunnelMeshTransport) getOrDialEntry(ctx context.Context, addr string) (*wtConnEntry, error) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil, net.ErrClosed
	}
	entry := w.entries[addr]
	if entry != nil && entry.hasReader {
		select {
		case <-entry.closedCh:
			delete(w.entries, addr)
			entry = nil
		default:
		}
	}
	dialFn := w.dialFunc
	w.mu.Unlock()

	if entry != nil {
		return entry, nil
	}
	if dialFn == nil {
		return nil, fmt.Errorf("khong co ket noi WebTunnel toi %s", addr)
	}
	conn, err := dialFn(ctx, addr)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if existing := w.entries[addr]; existing != nil {
		w.mu.Unlock()
		_ = conn.Close()
		return existing, nil
	}
	entry = w.newEntryLocked(addr, conn)
	w.entries[addr] = entry
	w.mu.Unlock()
	return entry, nil
}

func (w *WebTunnelMeshTransport) dropEntry(addr string, target *wtConnEntry) {
	w.mu.Lock()
	if cur, ok := w.entries[addr]; ok && cur == target {
		delete(w.entries, addr)
	}
	w.mu.Unlock()
	if target != nil && target.conn != nil {
		_ = target.conn.Close()
	}
}

func (w *WebTunnelMeshTransport) maxPriorityFrameBytes() int {
	w.mu.Lock()
	cellSize := w.shaperCfg.CellSize
	w.mu.Unlock()
	if cellSize < 64 {
		cellSize = rendezvous.DefaultShaperConfig().CellSize
	}
	if cellSize > 32768 {
		cellSize = 32768
	}
	maxFrame := cellSize - 2
	if maxFrame <= 7 {
		return 0
	}
	return maxFrame
}

func (w *WebTunnelMeshTransport) maxPriorityFrameBytesForConn(conn net.Conn) int {
	if limiter, ok := conn.(priorityFrameLimiter); ok {
		if m := limiter.MaxPriorityPayload(); m > 7 {
			return m
		}
	}
	return w.maxPriorityFrameBytes()
}

// WriteMeshFrame ghi một khung nhị phân [1B type][2B q_quantized][4B len][payload] ra kết nối trong một lần Write
// để tránh lãng phí thêm 1 cell ShapedConn 512B cho tiêu đề 7B.
func WriteMeshFrame(dst io.Writer, frameType byte, queueQ float64, payload []byte) error {
	return writeMeshFrame(dst, frameType, queueQ, payload, false, 0)
}

func writeMeshFramePriority(dst io.Writer, frameType byte, queueQ float64, payload []byte) error {
	return writeMeshFrame(dst, frameType, queueQ, payload, true, 0)
}

func writeMeshFrame(dst io.Writer, frameType byte, queueQ float64, payload []byte, priority bool, maxPrioHint int) error {
	if len(payload) > maxMeshFramePayload {
		return errors.New("payload vuot qua kich thuoc toi da")
	}
	if queueQ < 0 {
		queueQ = 0
	} else if queueQ > 1 {
		queueQ = 1
	}
	qVal := uint16(queueQ * 65535.0)
	var hdr [7]byte
	hdr[0] = frameType
	binary.BigEndian.PutUint16(hdr[1:3], qVal)
	binary.BigEndian.PutUint32(hdr[3:7], uint32(len(payload)))

	if len(payload) == 0 {
		if priority {
			if pw, ok := dst.(priorityWriter); ok {
				_, err := pw.WritePriority(hdr[:])
				return err
			}
		}
		_, err := dst.Write(hdr[:])
		return err
	}

	// Ghép chung 7B header + payload cho khung thông thường (<= 256 KiB) để chỉ tốn 1 lần đóng cell ShapedConn.
	if len(payload) <= 256*1024 {
		frameBuf := make([]byte, 7+len(payload))
		copy(frameBuf[:7], hdr[:])
		copy(frameBuf[7:], payload)
		maxPrioFrame := maxPriorityFrameForConn(dst, maxPrioHint)
		if priority && len(frameBuf) <= maxPrioFrame {
			if pw, ok := dst.(priorityWriter); ok {
				_, err := pw.WritePriority(frameBuf)
				return err
			}
		}
		written := 0
		for written < len(frameBuf) {
			n, err := dst.Write(frameBuf[written:])
			written += n
			if err != nil {
				return err
			}
		}
		return nil
	}

	if _, err := dst.Write(hdr[:]); err != nil {
		return err
	}
	written := 0
	for written < len(payload) {
		n, err := dst.Write(payload[written:])
		written += n
		if err != nil {
			return err
		}
	}
	return nil
}

// ReadMeshFrame đọc và giải mã một khung nhị phân giao thức RelayMesh từ kết nối.
func ReadMeshFrame(src io.Reader) (frameType byte, queueQ float64, payload []byte, err error) {
	var hdr [7]byte
	if _, err = io.ReadFull(src, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	frameType = hdr[0]
	queueQ = float64(binary.BigEndian.Uint16(hdr[1:3])) / 65535.0
	pLen := binary.BigEndian.Uint32(hdr[3:7])
	if pLen > maxMeshFramePayload {
		return 0, 0, nil, errors.New("khung mesh co chieu dai vuot gioi han")
	}
	if pLen > 0 {
		payload = make([]byte, pLen)
		if _, err = io.ReadFull(src, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	return frameType, queueQ, payload, nil
}

func boundCtxDeadline(ctx context.Context, maxDur time.Duration) time.Time {
	capped := time.Now().Add(maxDur)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(capped) {
		return deadline
	}
	return capped
}

func withMaxTimeout(ctx context.Context, maxDur time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= maxDur {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, maxDur)
}

func pingAttemptDeadline(ctx context.Context, attempt int, canRedial bool) time.Time {
	maxWait := 2 * time.Second
	if attempt == 0 && canRedial {
		maxWait = 1200 * time.Millisecond
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if attempt == 0 && canRedial {
			cut := (rem * 3) / 4
			if rem >= 400*time.Millisecond && cut < 350*time.Millisecond {
				cut = 350 * time.Millisecond
			}
			if cut < maxWait {
				maxWait = cut
			}
		} else if rem < maxWait {
			maxWait = rem
		}
	}
	if maxWait < 10*time.Millisecond {
		maxWait = 10 * time.Millisecond
	}
	return time.Now().Add(maxWait)
}

// Ping đo RTT tới trạm Relay qua đường hầm TLS 1.3 hiện hữu và nhận độ đầy hàng đợi cõng trên PONG.
// Tích hợp phát hiện hố đen TCP im lặng theo read deadline PONG (tự đóng socket chết & redial 1 lần qua dialFunc giống TurboTunnel).
func (w *WebTunnelMeshTransport) Ping(ctx context.Context, address string) (time.Duration, error) {
	w.mu.Lock()
	canRedial := w.dialFunc != nil
	w.mu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		entry, err := w.getOrDialEntry(ctx, address)
		if err != nil {
			return 0, err
		}
		rtt, qVal, perr := w.pingOnce(ctx, address, entry, pingAttemptDeadline(ctx, attempt, canRedial))
		if perr == nil {
			w.mu.Lock()
			w.remoteQ[address] = qVal
			w.mu.Unlock()
			return rtt, nil
		}
		if !canRedial || attempt == 1 || ctx.Err() != nil {
			return 0, perr
		}
	}
	return 0, errors.New("ping webtunnel that bai sau redial")
}

func (w *WebTunnelMeshTransport) pingOnce(ctx context.Context, address string, entry *wtConnEntry, attemptDL time.Time) (time.Duration, float64, error) {
	entry.readMu.Lock()
	defer entry.readMu.Unlock()

	if entry.hasReader {
		for {
			select {
			case <-entry.pongCh:
			default:
				goto drained
			}
		}
	drained:
	} else {
		_ = entry.conn.SetReadDeadline(attemptDL)
		defer func() { _ = entry.conn.SetReadDeadline(time.Time{}) }()
	}

	var expectedPingID [8]byte
	_, _ = rand.Read(expectedPingID[:])

	_, hasPriorityLane := entry.conn.(priorityConn)
	usePrioPing := hasPriorityLane && entry.hasReader
	pingWriteDL := boundCtxDeadline(ctx, 800*time.Millisecond)
	if attemptDL.Before(pingWriteDL) {
		pingWriteDL = attemptDL
	}
	entry.prioWaiting.Add(1)
	var start time.Time
	var werr error
	if usePrioPing {
		// Tách hẳn khóa ghi ưu tiên khỏi entry.writeMu để Ping không bị HoL blocking sau SendMessage đang pace cell.
		entry.ctrlWriteMu.Lock()
		entry.prioWaiting.Add(-1)
		updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, true, pingWriteDL)
		start = time.Now()
		werr = writeMeshFramePriority(entry.conn, meshFramePing, 0, expectedPingID[:])
		updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, true, time.Time{})
		entry.ctrlWriteMu.Unlock()
	} else {
		entry.writeMu.Lock()
		entry.prioWaiting.Add(-1)
		updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, true, pingWriteDL)
		start = time.Now()
		werr = WriteMeshFrame(entry.conn, meshFramePing, 0, expectedPingID[:])
		updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, true, time.Time{})
		entry.writeMu.Unlock()
	}
	if werr != nil {
		w.dropEntry(address, entry)
		return 0, 0, werr
	}

	if entry.hasReader {
		waitDur := time.Until(attemptDL)
		if waitDur <= 0 {
			waitDur = time.Millisecond
		}
		timer := time.NewTimer(waitDur)
		defer timer.Stop()
		for {
			select {
			case sig := <-entry.pongCh:
				if sig.at.Before(start) {
					continue
				}
				if sig.hasPingID && sig.pingID != expectedPingID {
					continue
				}
				return sig.at.Sub(start), sig.q, nil
			case <-entry.closedCh:
				w.dropEntry(address, entry)
				return 0, 0, errors.New("ket noi WebTunnel da dong khi cho PONG")
			case <-ctx.Done():
				w.dropEntry(address, entry)
				return 0, 0, ctx.Err()
			case <-timer.C:
				// Hố đen TCP im lặng: quá hạn đọc PONG -> hủy kết nối treo để kích hoạt redial
				w.dropEntry(address, entry)
				return 0, 0, errors.New("het thoi gian cho PONG (nghi ngo ho den TCP)")
			}
		}
	}

	for {
		fType, qv, pongPayload, err := ReadMeshFrame(entry.conn)
		if err != nil || fType != meshFramePong {
			w.dropEntry(address, entry)
			if err != nil {
				return 0, 0, err
			}
			return 0, 0, errors.New("phan hoi khong phai khung PONG hop le")
		}
		if len(pongPayload) >= 8 {
			var gotID [8]byte
			copy(gotID[:], pongPayload[:8])
			if gotID != expectedPingID {
				continue
			}
		}
		rtt := time.Since(start)
		if rtt < 0 {
			rtt = 0
		}
		return rtt, qv, nil
	}
}

// SendPriorityMessage gửi khung điều khiển nhỏ (<= 503B, ví dụ ACK/Done) qua làn ưu tiên 0x8000 của ShapedConn
// để vượt qua hàng đợi pacing dữ liệu mà không làm rách khung luồng dữ liệu chính.
func (w *WebTunnelMeshTransport) SendPriorityMessage(ctx context.Context, address string, payload []byte) error {
	w.mu.Lock()
	canRedial := w.dialFunc != nil
	w.mu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		dialCtx, dialCancel := withMaxTimeout(ctx, 600*time.Millisecond)
		entry, err := w.getOrDialEntry(dialCtx, address)
		dialCancel()
		if err != nil {
			return err
		}
		_, hasPriorityLane := entry.conn.(priorityConn)
		maxPrio := w.maxPriorityFrameBytesForConn(entry.conn)
		dl := boundCtxDeadline(ctx, 800*time.Millisecond)
		var werr error
		if hasPriorityLane && maxPrio > 0 && 7+len(payload) <= maxPrio {
			entry.ctrlWriteMu.Lock()
			updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, true, dl)
			werr = writeMeshFrame(entry.conn, meshFrameData, 0, payload, true, maxPrio)
			updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, true, time.Time{})
			entry.ctrlWriteMu.Unlock()
		} else {
			entry.writeMu.Lock()
			updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, false, dl)
			werr = WriteMeshFrame(entry.conn, meshFrameData, 0, payload)
			updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, false, time.Time{})
			entry.writeMu.Unlock()
		}
		if werr == nil {
			return nil
		}
		w.dropEntry(address, entry)
		if !canRedial || attempt == 1 || ctx.Err() != nil {
			return werr
		}
	}
	return nil
}

// SendMessage gửi tải trọng qua đường hầm WebTunnel TLS 1.3 giữ kết nối sẵn mà không bị Ping RTT chặn đầu dòng.
// Hỗ trợ tự quay số lại một lần kiểu TurboTunnel nếu có dialFunc khi kết nối nền vừa đứt.
func (w *WebTunnelMeshTransport) SendMessage(ctx context.Context, address string, payload []byte) error {
	w.mu.Lock()
	canRedial := w.dialFunc != nil
	w.mu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		dialCtx, dialCancel := withMaxTimeout(ctx, 1500*time.Millisecond)
		entry, err := w.getOrDialEntry(dialCtx, address)
		dialCancel()
		if err != nil {
			return err
		}
		if entry.prioWaiting.Load() > 0 {
			runtime.Gosched()
		}
		entry.writeMu.Lock()
		updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, false, boundCtxDeadline(ctx, 2*time.Second))
		werr := WriteMeshFrame(entry.conn, meshFrameData, 0, payload)
		updateSharedWriteDeadline(entry.conn, &entry.dlMu, &entry.dataDeadline, &entry.prioDeadline, false, time.Time{})
		entry.writeMu.Unlock()
		if werr == nil {
			return nil
		}
		w.dropEntry(address, entry)
		if !canRedial || attempt == 1 || ctx.Err() != nil {
			return werr
		}
	}
	return nil
}

// Close đóng toàn bộ đường hầm WebTunnel trong bể kết nối và dừng vòng lặp StartHeartbeat nếu có.
func (w *WebTunnelMeshTransport) Close() error {
	w.mu.Lock()
	w.closed = true
	hbCancel := w.hbCancel
	boundMesh := w.boundMesh
	w.hbCancel = nil
	w.boundMesh = nil
	entries := make([]*wtConnEntry, 0, len(w.entries))
	for k, e := range w.entries {
		entries = append(entries, e)
		delete(w.entries, k)
	}
	w.mu.Unlock()
	if hbCancel != nil {
		hbCancel()
	}
	for _, e := range entries {
		// Đóng socket trước để giải phóng mọi Ping/ReadMeshFrame đang chờ trước khi chờ boundMesh.Close().
		if e.conn != nil {
			_ = e.conn.Close()
		}
	}
	if boundMesh != nil {
		boundMesh.Close()
	}
	w.readerWg.Wait()
	return nil
}
