package rendezvous

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// ShaperConfig cấu hình lớp đóng khung kích thước cố định, điều tốc virtual-time token-bucket và nhiễu thời gian (Papers 07 & 14).
type ShaperConfig struct {
	CellSize      int           // Tổng kích thước cố định mỗi khung trên đường truyền (mặc định 512 bytes, >= 64 bytes)
	BytesPerSec   int           // Giới hạn băng thông token-bucket bytes/s (mặc định 2 MiB/s; <= 0 = không bóp tốc độ)
	JitterMax     time.Duration // Độ trễ nhiễu ngẫu nhiên tối đa quanh lịch gửi cell (không cộng dồn làm tụt thông lượng)
	ChaffInterval time.Duration // Chu kỳ gửi khung đệm chaff khi nhàn rỗi (0 = tắt background chaff)
	BurstCells    int           // Số cell tín dụng bùng phát tối đa cho token bucket (mặc định 8)
}

// DefaultShaperConfig trả về cấu hình định hình mặc định phù hợp đóng khung che giấu kích thước WebTunnel.
func DefaultShaperConfig() ShaperConfig {
	return ShaperConfig{
		CellSize:      512,
		BytesPerSec:   2 * 1024 * 1024,
		JitterMax:     2 * time.Millisecond,
		ChaffInterval: 0,
		BurstCells:    8,
	}
}

const cellPriorityMask uint16 = 0x8000

// ShapedConn bọc net.Conn để biến lưu lượng thành các cell kích thước cố định kèm virtual-time pacing không giữ lock khi sleep.
// Khung wire: [2B payloadLen (big-endian; bit 0x8000 đánh dấu khung ưu tiên khi CellSize <= 32768)][payload][crypto/rand padding tới đủ CellSize].
// Khung có payloadLen == 0 là chaff frame tự động bị bỏ qua khi Read().
type ShapedConn struct {
	net.Conn
	cfg         ShaperConfig
	readMu      sync.Mutex
	readCell    []byte
	writeCell   []byte
	prioWriteMu sync.Mutex
	prioCell    []byte
	chaffCellMu sync.Mutex
	chaffCell   []byte
	readOff     int
	readEnd     int
	streamSem   chan struct{}
	paceMu      sync.Mutex
	ioMu        sync.Mutex
	prioMu      sync.RWMutex
	prioHandler func([]byte)
	nextSlot    time.Time
	lastTxAt    time.Time
	chaffMu     sync.Mutex
	chaffStop   context.CancelFunc
	chaffClosed bool
	chaffWg     sync.WaitGroup
	closeOnce   sync.Once
	closedCh    chan struct{}
}

// SetPriorityHandler đăng ký bộ xử lý riêng cho các khung ưu tiên (0x8000) để không chèn xen vào luồng dữ liệu Read.
func (s *ShapedConn) SetPriorityHandler(fn func([]byte)) {
	s.prioMu.Lock()
	s.prioHandler = fn
	s.prioMu.Unlock()
}

// NewShapedConn khởi tạo kết nối định hình lưu lượng chống nhận diện kích thước và watermark thời gian.
func NewShapedConn(conn net.Conn, cfg ShaperConfig) *ShapedConn {
	if cfg.CellSize < 64 {
		cfg.CellSize = 512
	}
	if cfg.CellSize > 32768 {
		cfg.CellSize = 32768
	}
	if cfg.BurstCells <= 0 {
		cfg.BurstCells = 8
	}
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	now := time.Now()
	return &ShapedConn{
		Conn:      conn,
		cfg:       cfg,
		readCell:  make([]byte, cfg.CellSize),
		writeCell: make([]byte, cfg.CellSize),
		prioCell:  make([]byte, cfg.CellSize),
		chaffCell: make([]byte, cfg.CellSize),
		streamSem: sem,
		nextSlot:  now,
		lastTxAt:  now,
		closedCh:  make(chan struct{}),
	}
}

func (s *ShapedConn) maxPayload() int {
	return s.cfg.CellSize - 2
}

// MaxPriorityPayload trả về kích thước tải trọng tối đa được phép đi qua làn ưu tiên WritePriority của cell hiện tại.
func (s *ShapedConn) MaxPriorityPayload() int {
	return s.maxPayload()
}

func (s *ShapedConn) randomJitter() (time.Duration, error) {
	if s.cfg.JitterMax <= 0 {
		return 0, nil
	}
	var rb [8]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return 0, fmt.Errorf("sinh jitter ngau nhien that bai: %w", err)
	}
	span := uint64(s.cfg.JitterMax) + 1
	return time.Duration(binary.BigEndian.Uint64(rb[:]) % span), nil
}

// reserveSendTime tính mốc thời gian gửi ảo dưới paceMu trong vài nano giây và KHÔNG giữ lock khi ngủ.
func (s *ShapedConn) reserveSendTime(cellBytes int) (time.Time, error) {
	jitter, err := s.randomJitter()
	if err != nil {
		return time.Time{}, err
	}

	now := time.Now()
	s.paceMu.Lock()
	if s.cfg.BytesPerSec <= 0 {
		s.lastTxAt = now
		s.paceMu.Unlock()
		if jitter > 0 {
			return now.Add(jitter), nil
		}
		return time.Time{}, nil
	}

	cellInterval := time.Duration(float64(cellBytes) / float64(s.cfg.BytesPerSec) * float64(time.Second))
	if cellInterval < time.Nanosecond {
		cellInterval = time.Nanosecond
	}
	burstWindow := time.Duration(s.cfg.BurstCells) * cellInterval
	minSlot := now.Add(-burstWindow)
	if s.nextSlot.Before(minSlot) {
		s.nextSlot = minSlot
	}
	target := s.nextSlot
	// Lịch ảo tịnh tiến đúng theo cellInterval để giữ tốc độ trung bình đạt BytesPerSec, không cộng dồn jitter vào nextSlot.
	s.nextSlot = s.nextSlot.Add(cellInterval)
	s.lastTxAt = now
	s.paceMu.Unlock()

	if jitter > 0 {
		target = target.Add(jitter)
	}
	if !target.After(now) {
		return time.Time{}, nil
	}
	return target, nil
}

func (s *ShapedConn) sleepUntil(target time.Time) error {
	if target.IsZero() {
		return nil
	}
	wait := time.Until(target)
	if wait <= 0 {
		return nil
	}
	// Không sleep khi dưới 200 µs để tránh chi phí OS timer làm tụt trần băng thông 2+ MiB/s; nextSlot vẫn giữ pacing tổng thể.
	if wait < 200*time.Microsecond {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-s.closedCh:
		return net.ErrClosed
	}
}

func (s *ShapedConn) writeCellBuf(cell, payload []byte, pace bool, priority bool) error {
	if len(payload) > s.maxPayload() {
		return errors.New("payload vuot qua kich thuoc toi da cua cell")
	}
	hdr := uint16(len(payload))
	if priority && s.cfg.CellSize <= 32768 {
		hdr |= cellPriorityMask
	}
	binary.BigEndian.PutUint16(cell[:2], hdr)
	if len(payload) > 0 {
		copy(cell[2:2+len(payload)], payload)
	}
	if padOff := 2 + len(payload); padOff < len(cell) {
		if _, err := io.ReadFull(rand.Reader, cell[padOff:]); err != nil {
			return fmt.Errorf("sinh dem ngau nhien shaped cell that bai: %w", err)
		}
	}

	if pace {
		target, err := s.reserveSendTime(len(cell))
		if err != nil {
			return err
		}
		if err := s.sleepUntil(target); err != nil {
			return err
		}
	} else {
		s.paceMu.Lock()
		s.lastTxAt = time.Now()
		s.paceMu.Unlock()
	}

	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	written := 0
	for written < len(cell) {
		n, werr := s.Conn.Write(cell[written:])
		written += n
		if werr != nil {
			return werr
		}
	}
	return nil
}

// Write chia dữ liệu thành các cell kích thước cố định CellSize (0 allocs/op với CellSize=512).
// Khóa ioMu chỉ giữ quanh lệnh ghi socket từng cell (nhả trước khi sleepUntil) để WritePriority xen ngay giữa các cell mà không tắc HoL.
func (s *ShapedConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-s.closedCh:
		return 0, net.ErrClosed
	case <-s.streamSem:
	}
	defer func() {
		s.streamSem <- struct{}{}
	}()

	if len(s.writeCell) != s.cfg.CellSize {
		s.writeCell = make([]byte, s.cfg.CellSize)
	}
	cell := s.writeCell
	maxPay := s.maxPayload()
	offset := 0
	for offset < len(p) {
		end := offset + maxPay
		if end > len(p) {
			end = len(p)
		}
		if err := s.writeCellBuf(cell, p[offset:end], true, false); err != nil {
			return offset, err
		}
		offset = end
	}
	return len(p), nil
}

// WritePriority gửi khung điều khiển ngắn (như PING/PONG) vẫn đóng khung đủ CellSize (MI = 0),
// bỏ qua trễ token-bucket/jitter và streamSem để không bị chặn HoL bởi các lệnh Write khối 64 KiB đang điều tốc.
func (s *ShapedConn) WritePriority(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > s.maxPayload() {
		return s.Write(p)
	}
	select {
	case <-s.closedCh:
		return 0, net.ErrClosed
	default:
	}

	s.prioWriteMu.Lock()
	defer s.prioWriteMu.Unlock()
	if len(s.prioCell) != s.cfg.CellSize {
		s.prioCell = make([]byte, s.cfg.CellSize)
	}
	if err := s.writeCellBuf(s.prioCell, p, false, true); err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteChaff gửi một khung đệm rỗng (payloadLen = 0) giữ nhịp lưu lượng đều khi nhàn rỗi mà không bị streamSem của Write chặn.
func (s *ShapedConn) WriteChaff() error {
	select {
	case <-s.closedCh:
		return net.ErrClosed
	default:
	}
	s.chaffCellMu.Lock()
	defer s.chaffCellMu.Unlock()
	if len(s.chaffCell) != s.cfg.CellSize {
		s.chaffCell = make([]byte, s.cfg.CellSize)
	}
	return s.writeCellBuf(s.chaffCell, nil, true, false)
}

// Read giải đóng gói cell kích thước cố định, bỏ qua chaff frame và phân luồng ưu tiên nếu đã gắn PriorityHandler.
func (s *ShapedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if len(s.readCell) != s.cfg.CellSize {
		s.readCell = make([]byte, s.cfg.CellSize)
	}
	for s.readOff >= s.readEnd {
		if _, err := io.ReadFull(s.Conn, s.readCell); err != nil {
			return 0, err
		}
		rawHdr := binary.BigEndian.Uint16(s.readCell[:2])
		isPrio := s.cfg.CellSize <= 32768 && (rawHdr&cellPriorityMask) != 0
		payloadLen := int(rawHdr)
		if isPrio {
			payloadLen = int(rawHdr & ^cellPriorityMask)
		}
		if payloadLen > s.maxPayload() {
			return 0, errors.New("khung cell co payload_len vuot gioi han")
		}
		if payloadLen == 0 {
			continue // Bỏ qua khung chaff
		}
		if isPrio {
			s.prioMu.RLock()
			fn := s.prioHandler
			s.prioMu.RUnlock()
			if fn != nil {
				msg := make([]byte, payloadLen)
				copy(msg, s.readCell[2:2+payloadLen])
				fn(msg)
				continue
			}
		}
		s.readOff = 0
		s.readEnd = payloadLen
	}

	n := copy(p, s.readCell[2+s.readOff:2+s.readEnd])
	s.readOff += n
	return n, nil
}

// StartChaff khởi chạy goroutine nền gửi khung chaff 512B chỉ khi kết nối nhàn rỗi quá interval cho tới khi ctx hủy hoặc Close().
func (s *ShapedConn) StartChaff(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	subCtx, cancel := context.WithCancel(ctx)
	s.chaffMu.Lock()
	if s.chaffClosed {
		s.chaffMu.Unlock()
		cancel()
		return
	}
	if s.chaffStop != nil {
		prev := s.chaffStop
		s.chaffStop = nil
		s.chaffMu.Unlock()
		prev()
		s.chaffWg.Wait()
		s.chaffMu.Lock()
		if s.chaffClosed {
			s.chaffMu.Unlock()
			cancel()
			return
		}
	}
	s.chaffStop = cancel
	s.chaffWg.Add(1)
	s.chaffMu.Unlock()

	go func() {
		defer s.chaffWg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-s.closedCh:
				return
			case <-ticker.C:
				s.paceMu.Lock()
				idleDur := time.Since(s.lastTxAt)
				s.paceMu.Unlock()
				if idleDur < interval {
					continue
				}
				if err := s.WriteChaff(); err != nil {
					return
				}
			}
		}
	}()
}

// Close dừng ngay mọi sleep/chaff đang chờ và đóng kết nối nền.
func (s *ShapedConn) Close() error {
	s.closeOnce.Do(func() {
		close(s.closedCh)
	})
	s.chaffMu.Lock()
	s.chaffClosed = true
	cancel := s.chaffStop
	s.chaffStop = nil
	s.chaffMu.Unlock()
	if cancel != nil {
		cancel()
	}
	err := s.Conn.Close()
	s.chaffWg.Wait()
	return err
}
