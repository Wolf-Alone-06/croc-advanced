package relay_mesh

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"
	"time"
)

var (
	ErrNoRelayAvailable   = errors.New("relay_mesh: no healthy relay available")
	ErrRelayNotFound      = errors.New("relay_mesh: relay node not found")
	ErrInsufficientRelays = errors.New("relay_mesh: at least 2 relays required for multi-relay mesh")
)

// RelayStatus defines the operational health state of a relay node.
type RelayStatus int

const (
	RelayHealthy RelayStatus = iota
	RelayDegraded
	RelayOffline
)

func (s RelayStatus) String() string {
	switch s {
	case RelayHealthy:
		return "HEALTHY"
	case RelayDegraded:
		return "DEGRADED"
	case RelayOffline:
		return "OFFLINE"
	default:
		return "UNKNOWN"
	}
}

// RelayTransporter defines the communication interface for relay probing and message forwarding.
type RelayTransporter interface {
	Ping(ctx context.Context, address string) (time.Duration, error)
	SendMessage(ctx context.Context, address string, payload []byte) error
}

// QueueAwareTransporter mở rộng RelayTransporter để cung cấp độ đầy hàng đợi Relay báo cáo qua PONG.
type QueueAwareTransporter interface {
	RelayTransporter
	LastQueueOccupancy(address string) (float64, bool)
}

type lossSample struct {
	ts     time.Time
	failed float64
}

type qsfSample struct {
	ts time.Time
	q  float64
}

// RelayNode represents an individual relay server in the mesh.
type RelayNode struct {
	ID                  string        `json:"id"`
	Address             string        `json:"address"`
	RTT                 time.Duration `json:"rtt"`
	ProbeRTT            time.Duration `json:"probe_rtt"` // RTT đo thuần bằng PING/PONG (không bị nhiễu hóa serialization khối dữ liệu)
	SRTT                time.Duration `json:"srtt"`
	RTTVar              time.Duration `json:"rtt_var"`
	RTO                 time.Duration `json:"rto"`
	PacketLossRate      float64       `json:"packet_loss_rate"` // 0.0 to 1.0 (Sliding Window W=20 + decay)
	QueueOccupancy      float64       `json:"queue_occupancy"`  // Normalized [0.0, 1.0] (MARS §III-A)
	QueueSlope          float64       `json:"queue_slope"`      // Temporal queue slope
	EstimatedBW         float64       `json:"estimated_bw"`     // Trend-aware smoothed goodput (bytes/sec)
	LastGoodput         float64       `json:"last_goodput"`     // Goodput quan sát gần nhất từ ACK thực
	TransportKind       string        `json:"transport_kind"`   // "quic", "tcp-bbr", "tcp-cubic", "tcp"
	IsForwarder         bool          `json:"is_forwarder"`     // Vai trò forwarder MARS độc lập (tách khỏi TransportKind)
	ASNGroup            string        `json:"asn_group"`        // Nhà cung cấp / AS để tránh tương quan sự cố
	QuarantinedUntil    time.Time     `json:"quarantined_until"`
	LastDataActivity    time.Time     `json:"last_data_activity"`
	ConsecutiveFails    int           `json:"consecutive_fails"`
	Status              RelayStatus   `json:"status"`
	LastHeartbeatTime   time.Time     `json:"last_heartbeat_time"`
	TotalProbes         int           `json:"total_probes"`
	FailedProbes        int           `json:"failed_probes"`
	probeHistory        []bool        // Lịch sử kết quả thăm dò (W=20) cho sliding window PLR
	lossSamples         []lossSample  // Chuỗi mẫu mất gói gắn timestamp cho tương quan theo cửa sổ thời gian
	qsfSamples          []qsfSample   // Cửa sổ mẫu độ đầy hàng đợi gần nhất cho hồi quy tuyến tính trọng số mũ MARS
	bwHistory           []float64     // 3 mẫu goodput gần nhất để phân loại xu hướng MARS (dtBwObsLimit = 3)
	cleanDeliveryStreak int           // Số lần truyền sạch liên tiếp để suy giảm quán tính PLR
	byzantineScore      float64       // Điểm EWMA nghi ngờ báo cáo hàng đợi sai lệch
	quarantineStrikes   int           // Số lần bị cách ly liên tiếp để tăng backoff theo cấp số nhân
	forceTelemetryProbe bool          // Kích hoạt thăm dò q/PONG ngay lập tức khi phát hiện tụt goodput hoặc mất gói bất thường
}

const (
	marsQsfSampleLimit = 4
	marsBwObsLimit     = 3
	marsSlopeTauRatio  = 1.0 / 3.0
)

// updateQueueSlopeMARS tính độ dốc hàng đợi bằng hồi quy tuyến tính trọng số mũ w_i = exp((x_i - 1)/tau)
// (tau = 1/3 theo MARS multipath.go / consumer.go) để lọc nhiễu bước đơn và đo đúng xu hướng tăng/xả hàng đợi.
func updateQueueSlopeMARS(rn *RelayNode, effectiveQ float64, now time.Time) {
	rn.qsfSamples = append(rn.qsfSamples, qsfSample{ts: now, q: effectiveQ})
	if len(rn.qsfSamples) > marsQsfSampleLimit {
		rn.qsfSamples = rn.qsfSamples[len(rn.qsfSamples)-marsQsfSampleLimit:]
	}
	n := len(rn.qsfSamples)
	if n < 2 {
		rn.QueueSlope = effectiveQ - rn.QueueOccupancy
		rn.QueueOccupancy = effectiveQ
		return
	}

	firstTS := rn.qsfSamples[0].ts
	lastTS := rn.qsfSamples[n-1].ts
	span := lastTS.Sub(firstTS)
	useTime := span >= 5*time.Millisecond

	xs := make([]float64, n)
	for i := 0; i < n; i++ {
		if useTime {
			xs[i] = rn.qsfSamples[i].ts.Sub(firstTS).Seconds() / span.Seconds()
		} else {
			xs[i] = float64(i) / float64(n-1)
		}
	}

	var sumW, sumWX, sumWY, sumWXX, sumWXY float64
	for i := 0; i < n; i++ {
		x := xs[i]
		y := rn.qsfSamples[i].q
		w := math.Exp((x - 1.0) / marsSlopeTauRatio)
		sumW += w
		sumWX += w * x
		sumWY += w * y
		sumWXX += w * x * x
		sumWXY += w * x * y
	}
	den := sumW*sumWXX - sumWX*sumWX
	var totalRise float64
	if math.Abs(den) < 1e-12 {
		totalRise = effectiveQ - rn.QueueOccupancy
	} else {
		slopePerWindow := (sumW*sumWXY - sumWX*sumWY) / den
		// Quy đổi nhẹ sang độ dốc trên mỗi bước quan sát gần nhất khi mẫu > 2 để cùng thang [0..1] với sThres=0.10.
		if n > 2 {
			totalRise = slopePerWindow / float64(n-1)
		} else {
			totalRise = slopePerWindow
		}
	}
	rn.QueueSlope = totalRise
	rn.QueueOccupancy = effectiveQ
}

func classifyBWTrendMARS(hist []float64) int {
	if len(hist) < 2 {
		return 0
	}
	inc, dec := true, true
	for i := 1; i < len(hist); i++ {
		if hist[i] <= hist[i-1] {
			inc = false
		}
		if hist[i] >= hist[i-1] {
			dec = false
		}
	}
	if inc {
		return 1
	}
	if dec {
		return -1
	}
	return 0
}

// MeshConfig holds configurable parameters for the Multi-Relay mesh.
type MeshConfig struct {
	HeartbeatInterval           time.Duration
	ProbeTimeout                time.Duration
	MaxConsecutiveFailures      int
	LossThreshold               float64 // e.g., 0.05 (5%)
	HeartbeatJitter             float64 // Biên độ nhiễu ngẫu nhiên quanh HeartbeatInterval (e.g., 0.20 = ±20%, 0 = tắt)
	SuppressHeartbeatWhenActive bool          // Giảm ping dư thừa trên đường đang có dữ liệu hoạt động, vẫn giữ chu kỳ thưa <= 2*HeartbeatInterval cho MARS & Byzantine (HIGH-02)
	ActiveTelemetryInterval     time.Duration // Chu kỳ probe thưa tối đa khi đường đang truyền dữ liệu (mặc định 2*HeartbeatInterval khi <= 0)
	CorrelationBucket           time.Duration // Độ rộng cửa sổ thời gian đồng bộ mẫu mất gói (mặc định 100ms)
	ByzantineScoreThreshold     float64       // Ngưỡng điểm EWMA cách ly Byzantine (mặc định 0.38 khi <= 0)
	ByzantineEWMAFloor          float64       // Ngưỡng discrepancy tối thiểu để tích lũy EWMA (mặc định 0.25 khi <= 0)
	DisableSevereByzantine      bool          // Tắt nhánh cắt nhanh severeByzantine (mặc định false; chỉ dùng khi quét ROC thuần EWMA)
}

// DefaultMeshConfig returns recommended defaults for sub-second failover with anti-fingerprinting jitter.
func DefaultMeshConfig() MeshConfig {
	return MeshConfig{
		HeartbeatInterval:           1 * time.Second,
		ProbeTimeout:                500 * time.Millisecond,
		MaxConsecutiveFailures:      3,
		LossThreshold:               0.05,
		HeartbeatJitter:             0.20,
		SuppressHeartbeatWhenActive: true,
		CorrelationBucket:           100 * time.Millisecond,
		ByzantineScoreThreshold:     0.38,
		ByzantineEWMAFloor:          0.25,
	}
}

// FailoverEvent records when and why a relay failover occurred.
type FailoverEvent struct {
	Timestamp   time.Time
	PreviousID  string
	NewID       string
	Reason      string
	PreviousRTT time.Duration
	NewRTT      time.Duration
}

type corrPairKey struct {
	a, b string
}

// RelayMesh manages concurrent connections and active-active failover across M >= 2 relays.
type RelayMesh struct {
	mu           sync.RWMutex
	config       MeshConfig
	transport    RelayTransporter
	relays       []*RelayNode
	activeIndex  int
	cancelLoop   context.CancelFunc
	onFailover   func(event FailoverEvent)
	probeWakeCh  chan struct{}
	wg           sync.WaitGroup
	isClosed     bool
	corrVersion  uint64
	corrCacheVer uint64
	corrCache    map[corrPairKey]float64
}

// NewRelayMesh initializes a multi-relay mesh with at least 2 relays.
func NewRelayMesh(config MeshConfig, transport RelayTransporter, onFailover func(FailoverEvent)) *RelayMesh {
	return &RelayMesh{
		config:      config,
		transport:   transport,
		relays:      make([]*RelayNode, 0),
		activeIndex: -1,
		onFailover:  onFailover,
		probeWakeCh: make(chan struct{}, 1),
	}
}

// AddRelay registers a new relay server into the mesh with default neutral transport metadata.
func (m *RelayMesh) AddRelay(id, address string) {
	m.AddRelayWithMeta(id, address, "tcp", "")
}

// AddRelayWithMeta đăng ký một trạm Relay kèm loại giao vận ("quic", "tcp-bbr", "tcp-cubic", "tcp") và nhóm AS.
func (m *RelayMesh) AddRelayWithMeta(id, address, transportKind, asnGroup string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if transportKind == "" {
		transportKind = "tcp"
	}
	node := &RelayNode{
		ID:            id,
		Address:       address,
		TransportKind: transportKind,
		IsForwarder:   transportKind == "quic",
		ASNGroup:      asnGroup,
		Status:        RelayHealthy,
	}
	m.relays = append(m.relays, node)
	if m.activeIndex == -1 {
		m.activeIndex = 0
	}
}

// SetRelayForwarder cấu hình tách biệt vai trò Forwarder cho thuật toán MARS (không đồng nhất cứng với TransportKind).
func (m *RelayMesh) SetRelayForwarder(id string, isForwarder bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rn := range m.relays {
		if rn.ID == id {
			rn.IsForwarder = isForwarder
			return
		}
	}
}

func nextHeartbeatDelay(base time.Duration, jitterRatio float64) time.Duration {
	if base <= 0 {
		base = time.Second
	}
	if jitterRatio <= 0 {
		return base
	}
	if jitterRatio > 0.8 {
		jitterRatio = 0.8
	}
	deltaMax := int64(float64(base) * jitterRatio)
	if deltaMax <= 0 {
		return base
	}
	n, err := rand.Int(rand.Reader, big.NewInt(2*deltaMax+1))
	if err != nil {
		return base
	}
	delay := base - time.Duration(deltaMax) + time.Duration(n.Int64())
	if delay < 10*time.Millisecond {
		return 10 * time.Millisecond
	}
	return delay
}

// StartHeartbeat begins background concurrent probing of all relays using stochastic jitter.
func (m *RelayMesh) StartHeartbeat(ctx context.Context) error {
	m.mu.Lock()
	if m.cancelLoop != nil {
		prevCancel := m.cancelLoop
		m.cancelLoop = nil
		m.mu.Unlock()
		prevCancel()
		m.wg.Wait()
		m.mu.Lock()
	}
	if len(m.relays) < 2 {
		m.mu.Unlock()
		return ErrInsufficientRelays
	}
	subCtx, cancel := context.WithCancel(ctx)
	m.cancelLoop = cancel
	m.isClosed = false
	baseInterval := m.config.HeartbeatInterval
	jitterRatio := m.config.HeartbeatJitter
	initDone := make(chan struct{})
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		m.ProbeAll(subCtx)
		close(initDone)

		timer := time.NewTimer(nextHeartbeatDelay(baseInterval, jitterRatio))
		defer timer.Stop()

		minWakeInterval := 50 * time.Millisecond
		if baseInterval > 0 && baseInterval/4 < minWakeInterval {
			minWakeInterval = baseInterval / 4
		}
		var lastWake time.Time

		for {
			select {
			case <-subCtx.Done():
				return
			case <-m.probeWakeCh:
				now := time.Now()
				if lastWake.IsZero() || now.Sub(lastWake) >= minWakeInterval {
					m.ProbeAll(subCtx)
					lastWake = time.Now()
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(nextHeartbeatDelay(baseInterval, jitterRatio))
				}
			case <-timer.C:
				m.ProbeAll(subCtx)
				timer.Reset(nextHeartbeatDelay(baseInterval, jitterRatio))
			}
		}
	}()

	<-initDone
	return nil
}

func updateRTTStats(rn *RelayNode, rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	rn.RTT = rtt
	if rn.SRTT == 0 {
		rn.SRTT = rtt
		rn.RTTVar = rtt / 2
	} else {
		diff := rtt - rn.SRTT
		if diff < 0 {
			diff = -diff
		}
		rn.RTTVar = (3*rn.RTTVar + diff) / 4
		rn.SRTT = (7*rn.SRTT + rtt) / 8
	}
	rto := rn.SRTT + 4*rn.RTTVar
	if rto < 20*time.Millisecond {
		rto = 20 * time.Millisecond
	}
	rn.RTO = rto
}

func appendLossOutcomeAt(rn *RelayNode, failed bool, at time.Time) {
	val := 0.0
	if failed {
		val = 1.0
	}
	rn.lossSamples = append(rn.lossSamples, lossSample{ts: at, failed: val})
	if len(rn.lossSamples) > 512 {
		rn.lossSamples = rn.lossSamples[len(rn.lossSamples)-512:]
	}

	rn.probeHistory = append(rn.probeHistory, failed)
	if len(rn.probeHistory) > 20 {
		rn.probeHistory = rn.probeHistory[len(rn.probeHistory)-20:]
	}
	failedInWindow := 0
	for _, f := range rn.probeHistory {
		if f {
			failedInWindow++
		}
	}
	windowPLR := float64(failedInWindow) / float64(len(rn.probeHistory))
	if failed {
		rn.cleanDeliveryStreak = 0
		rn.PacketLossRate = windowPLR
		return
	}
	rn.cleanDeliveryStreak++
	if windowPLR > rn.PacketLossRate {
		rn.PacketLossRate = windowPLR
	}
	// Sau quán tính ngắn 4 mẫu sạch chống đứt burst giả, áp dụng hồi phục EWMA theo MARS (alpha=0.25) / Tsubaki §IV-C
	// để rút từ 1.0 xuống <0.05 trong ~23 mẫu sạch thay vì ~140 mẫu, nhưng không hạ thấp hơn windowPLR hiện hành.
	if rn.cleanDeliveryStreak >= 5 && rn.PacketLossRate > windowPLR {
		rn.PacketLossRate = 0.75*rn.PacketLossRate + 0.25*windowPLR
		if rn.PacketLossRate < windowPLR {
			rn.PacketLossRate = windowPLR
		}
		if rn.PacketLossRate < 0.001 && windowPLR == 0 {
			rn.PacketLossRate = 0
		}
	}
}

func pickBestFallbackRelay(nodes []*RelayNode) *RelayNode {
	var best *RelayNode
	for _, rn := range nodes {
		if rn == nil || rn.Status == RelayOffline {
			continue
		}
		if best == nil {
			best = rn
			continue
		}
		if rn.PacketLossRate != best.PacketLossRate {
			if rn.PacketLossRate < best.PacketLossRate {
				best = rn
			}
			continue
		}
		if rn.LastGoodput != best.LastGoodput {
			if rn.LastGoodput > best.LastGoodput {
				best = rn
			}
			continue
		}
		if relayBaseScore(rn) < relayBaseScore(best) {
			best = rn
		}
	}
	return best
}

// ProbeAll concurrently pings relays (skipping recently active data paths when configured) and triggers failover if required.
func (m *RelayMesh) ProbeAll(ctx context.Context) {
	m.mu.RLock()
	nodes := make([]*RelayNode, len(m.relays))
	copy(nodes, m.relays)
	suppressActive := m.config.SuppressHeartbeatWhenActive
	hbInterval := m.config.HeartbeatInterval
	activeTelInterval := m.config.ActiveTelemetryInterval
	if activeTelInterval <= 0 && hbInterval > 0 {
		activeTelInterval = 2 * hbInterval
	}
	m.mu.RUnlock()

	type probeOutcome struct {
		rn      *RelayNode
		skipped bool
		rtt     time.Duration
		err     error
		qVal    float64
		hasQ    bool
		at      time.Time
	}

	now := time.Now()
	outcomes := make([]probeOutcome, len(nodes))
	var wg sync.WaitGroup
	for idx, node := range nodes {
		m.mu.RLock()
		activeRecently := suppressActive && hbInterval > 0 && !node.LastDataActivity.IsZero() && now.Sub(node.LastDataActivity) < hbInterval
		recentlyProbed := activeTelInterval > 0 && !node.LastHeartbeatTime.IsZero() && now.Sub(node.LastHeartbeatTime) < activeTelInterval
		skipProbe := activeRecently && recentlyProbed && !node.forceTelemetryProbe && node.Status == RelayHealthy
		m.mu.RUnlock()
		if skipProbe {
			// Dù bỏ qua PING để tiết kiệm băng thông, vẫn thu thập q đã cõng từ dữ liệu cho pha đánh giá đồng bộ.
			var qVal float64
			var hasQ bool
			if qa, ok := m.transport.(QueueAwareTransporter); ok {
				qVal, hasQ = qa.LastQueueOccupancy(node.Address)
			}
			outcomes[idx] = probeOutcome{
				rn:      node,
				skipped: true,
				qVal:    qVal,
				hasQ:    hasQ,
				at:      time.Now(),
			}
			continue
		}

		wg.Add(1)
		go func(slot int, rn *RelayNode) {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, m.config.ProbeTimeout)
			defer cancel()

			rtt, err := m.transport.Ping(probeCtx, rn.Address)
			var qVal float64
			var hasQ bool
			if err == nil {
				if qa, ok := m.transport.(QueueAwareTransporter); ok {
					qVal, hasQ = qa.LastQueueOccupancy(rn.Address)
				}
			}
			outcomes[slot] = probeOutcome{
				rn:   rn,
				rtt:  rtt,
				err:  err,
				qVal: qVal,
				hasQ: hasQ,
				at:   time.Now(),
			}
		}(idx, node)
	}

	wg.Wait()

	// Pha 2: Áp dụng kết quả probe & phản hồi Byzantine tuần tự dưới một khóa m.mu duy nhất (loại bỏ race chọn nút cách ly).
	m.mu.Lock()
	for _, o := range outcomes {
		rn := o.rn
		if rn == nil {
			continue
		}
		if o.skipped {
			if o.hasQ {
				measuredGoodput := -1.0
				if !rn.LastDataActivity.IsZero() && rn.EstimatedBW > 0 && rn.LastGoodput > 0 {
					measuredGoodput = rn.LastGoodput
				}
				_ = m.reportQueueFeedbackLocked(rn, o.qVal, measuredGoodput, o.at)
			}
			continue
		}

		rn.TotalProbes++
		rn.LastHeartbeatTime = o.at
		rn.forceTelemetryProbe = false
		appendLossOutcomeAt(rn, o.err != nil, o.at)
		m.corrVersion++

		if o.err != nil {
			rn.FailedProbes++
			rn.ConsecutiveFails++
			if rn.ConsecutiveFails >= m.config.MaxConsecutiveFailures {
				rn.Status = RelayOffline
			} else {
				rn.Status = RelayDegraded
			}
			continue
		}

		wasOffline := rn.Status == RelayOffline || rn.ConsecutiveFails >= m.config.MaxConsecutiveFailures
		rn.ConsecutiveFails = 0
		if rn.ProbeRTT <= 0 {
			rn.ProbeRTT = o.rtt
		} else {
			rn.ProbeRTT = time.Duration(0.75*float64(rn.ProbeRTT) + 0.25*float64(o.rtt))
		}
		updateRTTStats(rn, o.rtt)
		if o.hasQ {
			measuredGoodput := -1.0
			if !wasOffline && !rn.LastDataActivity.IsZero() && rn.EstimatedBW > 0 && rn.LastGoodput > 0 {
				measuredGoodput = rn.LastGoodput
			}
			_ = m.reportQueueFeedbackLocked(rn, o.qVal, measuredGoodput, o.at)
		}
	}

	nowCheck := time.Now()
	usable := 0
	for _, cand := range m.relays {
		if cand.Status == RelayOffline {
			continue
		}
		if cand.QuarantinedUntil.IsZero() || !nowCheck.Before(cand.QuarantinedUntil) {
			usable++
		}
	}
	var rescued *RelayNode
	if usable == 0 {
		// Không tự khóa chết mọi nút còn liên lạc được: giải cứu nút ít mất gói / goodput tốt nhất một cách tất định.
		if best := pickBestFallbackRelay(m.relays); best != nil {
			best.QuarantinedUntil = time.Time{}
			best.Status = RelayDegraded
			if best.QueueOccupancy < 1.0 {
				best.QueueOccupancy = 1.0
			}
			rescued = best
		}
	}
	for _, rn := range m.relays {
		if rn.Status == RelayOffline {
			continue
		}
		if rn == rescued {
			rn.Status = RelayDegraded
		} else if !rn.QuarantinedUntil.IsZero() && nowCheck.Before(rn.QuarantinedUntil) {
			rn.Status = RelayDegraded
		} else if rn.PacketLossRate > m.config.LossThreshold {
			rn.Status = RelayDegraded
		} else {
			rn.Status = RelayHealthy
		}
	}
	m.mu.Unlock()

	// Evaluate failover need
	m.evaluateActiveRelay()
}

// TriggerProbe đánh dấu toàn bộ Relay chưa Offline cần thăm dò Ping/PONG ở vòng lặp gần nhất và đánh thức bộ đo nền.
func (m *RelayMesh) TriggerProbe() {
	m.mu.Lock()
	for _, rn := range m.relays {
		if rn.Status != RelayOffline {
			rn.forceTelemetryProbe = true
		}
	}
	wakeCh := m.probeWakeCh
	m.mu.Unlock()
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
}

// RecordDataOutcomeByAddr tìm Relay theo địa chỉ mạng và ghi nhận kết quả giao vận (hữu ích tại phía Receiver gửi ACK/Done).
func (m *RelayMesh) RecordDataOutcomeByAddr(addr string, delivered bool, rtt time.Duration, payloadBytes int) {
	if addr == "" {
		return
	}
	m.mu.RLock()
	var relayID string
	for _, rn := range m.relays {
		if rn.Address == addr {
			relayID = rn.ID
			break
		}
	}
	m.mu.RUnlock()
	if relayID != "" {
		m.RecordDataOutcome(relayID, delivered, rtt, payloadBytes)
	}
}

// RecordAmbiguousTimeout ghi nhận một lần hết hạn ACK toàn khối ở tầng trên mà chưa xác định được Relay cụ thể nào mất gói.
// Khác với RecordBatchOutcome(acked=0), hàm này KHÔNG tăng ConsecutiveFails hay đánh RelayOffline hàng loạt,
// mà chỉ cập nhật nhẹ xác suất mất gói cho Adaptive-FEC và đánh thức ProbeAll để cô lập chính xác nút chết.
func (m *RelayMesh) RecordAmbiguousTimeout(id string, sampleCount int) {
	m.RecordAmbiguousTimeoutAt(id, sampleCount, time.Now())
}

// RecordAmbiguousTimeoutAt là biến thể của RecordAmbiguousTimeout với timestamp chỉ định.
func (m *RelayMesh) RecordAmbiguousTimeoutAt(id string, sampleCount int, now time.Time) {
	if sampleCount <= 0 {
		sampleCount = 1
	}
	if sampleCount > 2 {
		sampleCount = 2
	}
	m.mu.Lock()
	var wakeCh chan struct{}
	for _, rn := range m.relays {
		if rn.ID != id {
			continue
		}
		for i := 0; i < sampleCount; i++ {
			appendLossOutcomeAt(rn, true, now)
		}
		m.corrVersion++
		if rn.Status != RelayOffline {
			rn.forceTelemetryProbe = true
			if rn.PacketLossRate > m.config.LossThreshold && rn.Status == RelayHealthy {
				rn.Status = RelayDegraded
			}
			wakeCh = m.probeWakeCh
		}
		break
	}
	m.mu.Unlock()
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
}

// RecordDataOutcome cập nhật telemetry trực tiếp từ luồng dữ liệu thực (in-band ACK/loss, Paper 01 §IV.C & Paper 13 §III-C).
func (m *RelayMesh) RecordDataOutcome(id string, delivered bool, rtt time.Duration, payloadBytes int) {
	m.RecordDataOutcomeAt(id, delivered, rtt, payloadBytes, time.Now())
}

// RecordDataOutcomeAt cho phép ghi nhận sự kiện dữ liệu kèm timestamp chỉ định (dùng cho tương quan theo cửa sổ thời gian).
func (m *RelayMesh) RecordDataOutcomeAt(id string, delivered bool, rtt time.Duration, payloadBytes int, now time.Time) {
	if delivered {
		m.RecordBatchOutcomeAt(id, 1, 0, rtt, payloadBytes, now)
	} else {
		m.RecordBatchOutcomeAt(id, 0, 1, rtt, 0, now)
	}
}

// RecordBatchOutcome cập nhật telemetry theo lô shard (FEC block ACK) của một Relay:
// từng shard mất/thành công cập nhật cửa sổ trượt PacketLossRate, nhưng chỉ khi TOÀN BỘ lô trên Relay mất sạch
// (ackedCount == 0 && dropCount > 0) mới tăng ConsecutiveFails tránh ngắt nhầm Relay khỏe đang có mất gói lẻ.
func (m *RelayMesh) RecordBatchOutcome(id string, ackedCount, dropCount int, rtt time.Duration, totalDeliveredBytes int) {
	m.RecordBatchOutcomeAt(id, ackedCount, dropCount, rtt, totalDeliveredBytes, time.Now())
}

// RecordBatchOutcomeAt cho phép ghi nhận lô kết quả kèm timestamp chỉ định.
func (m *RelayMesh) RecordBatchOutcomeAt(id string, ackedCount, dropCount int, rtt time.Duration, totalDeliveredBytes int, now time.Time) {
	if ackedCount <= 0 && dropCount <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, rn := range m.relays {
		if rn.ID != id {
			continue
		}
		rn.LastDataActivity = now
		// Trải đều dropCount và ackedCount trong cửa sổ 20 mẫu (Bresenham interleaving) để ack cuối lô không xóa sạch dấu vết drop.
		totalOutcomes := ackedCount + dropCount
		dropErrAcc := 0
		for i := 0; i < totalOutcomes; i++ {
			dropErrAcc += dropCount
			if dropErrAcc >= totalOutcomes {
				dropErrAcc -= totalOutcomes
				appendLossOutcomeAt(rn, true, now)
			} else {
				appendLossOutcomeAt(rn, false, now)
			}
		}
		if totalOutcomes > 0 {
			m.corrVersion++
		}

		if ackedCount == 0 {
			rn.ConsecutiveFails++
			rn.LastGoodput *= 0.50
			if rn.ConsecutiveFails >= m.config.MaxConsecutiveFailures {
				rn.LastGoodput = 0
				rn.Status = RelayOffline
			} else {
				rn.Status = RelayDegraded
			}
			return
		}

		rn.ConsecutiveFails = 0
		updateRTTStats(rn, rtt)
		if rtt > 0 && totalDeliveredBytes > 0 {
			effRTT := rtt
			if effRTT < time.Millisecond {
				effRTT = time.Millisecond // Chống nhiễu lượng tử bộ định thời sub-ms trên loopback làm vọt EstimatedBW
			}
			sampleBW := float64(totalDeliveredBytes) / effRTT.Seconds()
			rn.bwHistory = append(rn.bwHistory, sampleBW)
			if len(rn.bwHistory) > marsBwObsLimit {
				rn.bwHistory = rn.bwHistory[len(rn.bwHistory)-marsBwObsLimit:]
			}
			if rn.LastGoodput <= 0 {
				rn.LastGoodput = sampleBW
			} else if sampleBW >= rn.LastGoodput {
				rn.LastGoodput = 0.70*rn.LastGoodput + 0.30*sampleBW
			} else if rn.SRTT > 0 && effRTT <= 2*rn.SRTT+5*time.Millisecond && dropCount == 0 {
				// Đường truyền vẫn giữ RTT ổn định và 0 rớt gói (chỉ ít shard được phân bổ ở block hiện tại): giữ nguyên LastGoodput.
			} else {
				// Suy giảm thông lượng kèm đội RTT hoặc rớt gói: cập nhật nhanh LastGoodput để vòng cross-check Byzantine nhận diện tức thời.
				rn.LastGoodput = 0.50*rn.LastGoodput + 0.50*sampleBW
			}
			if rn.EstimatedBW <= 0 {
				rn.EstimatedBW = sampleBW
			} else {
				trend := classifyBWTrendMARS(rn.bwHistory)
				cappedSample := sampleBW
				// Bảo vệ kẹp đỉnh bùng phát 1.3x theo MaxBWSafetyRatio của MARS khi xu hướng chưa xác lập tăng liên tục.
				maxAllowed := rn.EstimatedBW * 1.30
				if trend != 1 && cappedSample > maxAllowed {
					cappedSample = maxAllowed
				}
				alpha := 0.08
				if cappedSample < rn.EstimatedBW && rn.SRTT > 0 && effRTT <= 2*rn.SRTT+5*time.Millisecond && dropCount == 0 {
					alpha = 0.05
				} else if cappedSample > rn.EstimatedBW && (len(rn.bwHistory) < 2 || trend >= 0) {
					alpha = 0.25 // Trend-aware gain (MARS Alg. 1 + dtBwObsLimit=3)
				}
				rn.EstimatedBW = (1-alpha)*rn.EstimatedBW + alpha*cappedSample
			}
		}
		if rn.EstimatedBW > 0 && (dropCount > 0 || rn.LastGoodput < 0.70*rn.EstimatedBW) {
			rn.forceTelemetryProbe = true
			if m.probeWakeCh != nil {
				select {
				case m.probeWakeCh <- struct{}{}:
				default:
				}
			}
		}
		if rn.QuarantinedUntil.IsZero() || !now.Before(rn.QuarantinedUntil) {
			if rn.PacketLossRate > m.config.LossThreshold {
				rn.Status = RelayDegraded
			} else {
				rn.Status = RelayHealthy
			}
		}
		return
	}
}

// recordShadowDropOutcomeAt chốt mất gói trễ từ cửa sổ shadow-loss.
// Nếu Relay đã giao thành công ít nhất 1 shard trong cùng khối (relayHadAck == true), chỉ cập nhật tỷ lệ mất gói
// thay vì tăng ConsecutiveFails hay đánh sập LastGoodput như trường hợp Relay im lặng hoàn toàn.
func (m *RelayMesh) recordShadowDropOutcomeAt(id string, dropCount int, relayHadAck bool, now time.Time) {
	if dropCount <= 0 {
		return
	}
	if !relayHadAck {
		m.RecordBatchOutcomeAt(id, 0, dropCount, 0, 0, now)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, rn := range m.relays {
		if rn.ID != id {
			continue
		}
		rn.LastDataActivity = now
		for i := 0; i < dropCount; i++ {
			appendLossOutcomeAt(rn, true, now)
		}
		m.corrVersion++
		if rn.QuarantinedUntil.IsZero() || !now.Before(rn.QuarantinedUntil) {
			if rn.PacketLossRate > m.config.LossThreshold {
				rn.Status = RelayDegraded
			}
		}
		return
	}
}

// GetActiveRelay returns the currently active relay node.
func (m *RelayMesh) GetActiveRelay() (*RelayNode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if len(m.relays) == 0 || m.activeIndex < 0 || m.activeIndex >= len(m.relays) {
		return nil, ErrNoRelayAvailable
	}
	active := m.relays[m.activeIndex]
	if active.Status == RelayOffline {
		return nil, ErrNoRelayAvailable
	}
	// Return a copy to avoid caller mutation
	copyNode := *active
	return &copyNode, nil
}

// SendOverMesh forwards data using the current active relay, retrying on backup if active fails.
//
// Deprecated: Use MultipathSession.SendBlock for scheduled multipath FEC transmission.
func (m *RelayMesh) SendOverMesh(ctx context.Context, payload []byte) error {
	m.mu.RLock()
	if len(m.relays) == 0 || m.activeIndex < 0 {
		m.mu.RUnlock()
		return ErrNoRelayAvailable
	}
	activeAddr := m.relays[m.activeIndex].Address
	m.mu.RUnlock()

	err := m.transport.SendMessage(ctx, activeAddr, payload)
	if err == nil {
		return nil
	}

	// If sending failed, force immediate probe and failover retry
	m.ProbeAll(ctx)

	m.mu.RLock()
	newActiveAddr := m.relays[m.activeIndex].Address
	m.mu.RUnlock()

	if newActiveAddr == activeAddr {
		return fmt.Errorf("active relay failed and no viable failover candidate: %w", err)
	}

	// Retry once on the newly selected relay
	return m.transport.SendMessage(ctx, newActiveAddr, payload)
}

// GetAllRelays returns a snapshot copy of all relays in the mesh.
func (m *RelayMesh) GetAllRelays() []RelayNode {
	m.mu.RLock()
	defer m.mu.RUnlock()

	snapshot := make([]RelayNode, len(m.relays))
	for i, r := range m.relays {
		snapshot[i] = *r
	}
	return snapshot
}

// Close gracefully stops the heartbeat probe goroutine.
func (m *RelayMesh) Close() {
	m.mu.Lock()
	if m.isClosed {
		m.mu.Unlock()
		return
	}
	m.isClosed = true
	if m.cancelLoop != nil {
		m.cancelLoop()
	}
	m.mu.Unlock()

	m.wg.Wait()
}
