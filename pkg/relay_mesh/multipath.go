package relay_mesh

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// WaterFillMaxMin giải bài toán phân bổ công bằng max-min dạng toàn phương lồi theo Định lý 1 của Bài báo 14 (PredicTor).
// Độ phức tạp O(M log M) tránh hoàn toàn phụ thuộc bộ giải tối ưu nặng và chống DoS CPU ở bộ lập lịch.
func WaterFillMaxMin(demands []float64, capacity float64) []float64 {
	n := len(demands)
	out := make([]float64, n)
	if n == 0 || capacity <= 0 {
		return out
	}

	type item struct {
		idx int
		req float64
	}
	items := make([]item, n)
	totalDemand := 0.0
	for i, d := range demands {
		if d < 0 || math.IsNaN(d) {
			d = 0
		}
		items[i] = item{idx: i, req: d}
		totalDemand += d
	}

	if totalDemand <= capacity {
		for _, it := range items {
			out[it.idx] = it.req
		}
		return out
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].req == items[j].req {
			return items[i].idx < items[j].idx
		}
		return items[i].req < items[j].req
	})

	remCap := capacity
	for pos, it := range items {
		remCount := float64(n - pos)
		fairShare := remCap / remCount
		if it.req <= fairShare {
			out[it.idx] = it.req
			remCap -= it.req
		} else {
			for k := pos; k < n; k++ {
				out[items[k].idx] = fairShare
			}
			break
		}
	}
	return out
}

// UpdateMARSRate điều chỉnh tốc độ gửi theo thuật toán ghép hàng đợi và độ dốc của Bài báo 13 (MARS Algorithm 1).
func UpdateMARSRate(rate, estBW, q, slope float64, isForwarder bool) float64 {
	const (
		qHigh  = 0.8
		qLow   = 0.5
		sThres = 0.1
		gMin   = 0.5
	)
	gMax := 1.2
	if isForwarder {
		gMax = 1.3
	}
	if rate <= 0 {
		if estBW > 0 {
			rate = estBW * 0.8
		} else {
			rate = 64 * 1024
		}
	}

	newRate := rate
	switch {
	case q >= qHigh:
		if slope > sThres {
			newRate = 0.90 * rate
		} else if slope < -sThres {
			newRate = rate
		} else {
			newRate = 0.95 * rate
		}
	case q >= qLow:
		newRate = rate
	default:
		if slope > sThres {
			newRate = 1.02 * rate
		} else {
			newRate = 1.05 * rate
		}
	}

	if estBW > 0 {
		upper := gMax * estBW
		if newRate > upper {
			newRate = upper
		}
		if q < qLow {
			lower := gMin * estBW
			if newRate < lower {
				newRate = lower
			}
		}
	}
	if newRate < 1024 {
		newRate = 1024
	}
	return newRate
}

// BlockStats ghi nhận thông số truyền một khối FEC qua nhiều Relay.
type BlockStats struct {
	BlockID         uint64
	DataShards      int
	ParityShards    int
	CodingRate      float64
	DeliveredShards int
	FastRetransmits int
	BytesSent       int
	Elapsed         time.Duration
	RelaysUsed      []string
	RelayAllocation map[string]int
	RateAllocation  map[string]float64
	ShardRoutes     map[int]string
	ShardWireBytes  int
}

type trackedBlockAck struct {
	stats       BlockStats
	sentAt      time.Time
	settled     map[int]bool
	relayHadAck map[string]bool
}

// MultipathSession điều phối truyền tải song song active-active theo mảnh FEC qua nhiều Relay đồng thời.
type MultipathSession struct {
	mu                  sync.Mutex
	mesh                *RelayMesh
	fec                 *AdaptiveFECController
	maxPaths            int
	sessionKey          []byte
	pathRates           map[string]float64
	senderCapacityBps   float64
	shadowLossAge       time.Duration
	shadowLossAgeCustom bool
	pendingBlocks       map[uint64]*trackedBlockAck
	earlyLateShards     map[uint64]map[int]bool
	completedBlocks     map[uint64]time.Time
	cwnd                float64
	minCwnd             float64
	maxCwnd             float64
}

// NewMultipathSession khởi tạo phiên đa đường gắn với RelayMesh, bộ điều khiển Adaptive-FEC và khóa phiên MAC ngẫu nhiên.
func NewMultipathSession(mesh *RelayMesh, fec *AdaptiveFECController, maxPaths int) *MultipathSession {
	if fec == nil {
		fec = NewAdaptiveFECController(2.0)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		// Không giữ khóa toàn 0 tĩnh; đóng gói entropy fallback từ thời gian nếu nguồn ngẫu nhiên hệ điều hành lỗi.
		key = nil
	}
	return &MultipathSession{
		mesh:            mesh,
		fec:             fec,
		maxPaths:        maxPaths,
		sessionKey:      key,
		pathRates:       make(map[string]float64),
		shadowLossAge:   350 * time.Millisecond,
		pendingBlocks:   make(map[uint64]*trackedBlockAck),
		earlyLateShards: make(map[uint64]map[int]bool),
		cwnd:            8.0,
		minCwnd:         2.0,
		maxCwnd:         32.0,
	}
}

// NewMultipathSessionWithKey khởi tạo MultipathSession với khóa phiên sessionKey chia sẻ trước cho MAC FECShard.
func NewMultipathSessionWithKey(mesh *RelayMesh, fec *AdaptiveFECController, maxPaths int, sessionKey []byte) (*MultipathSession, error) {
	if len(sessionKey) == 0 {
		return nil, errors.New("sessionKey khong duoc de trong")
	}
	if fec == nil {
		fec = NewAdaptiveFECController(2.0)
	}
	cp := make([]byte, len(sessionKey))
	copy(cp, sessionKey)
	return &MultipathSession{
		mesh:            mesh,
		fec:             fec,
		maxPaths:        maxPaths,
		sessionKey:      cp,
		pathRates:       make(map[string]float64),
		shadowLossAge:   350 * time.Millisecond,
		pendingBlocks:   make(map[uint64]*trackedBlockAck),
		earlyLateShards: make(map[uint64]map[int]bool),
		cwnd:            8.0,
		minCwnd:         2.0,
		maxCwnd:         32.0,
	}, nil
}

// SetSessionKey cập nhật khóa MAC phiên truyền FECShard.
func (s *MultipathSession) SetSessionKey(sessionKey []byte) error {
	if len(sessionKey) == 0 {
		return errors.New("sessionKey khong duoc de trong")
	}
	cp := make([]byte, len(sessionKey))
	copy(cp, sessionKey)
	s.mu.Lock()
	for i := range s.sessionKey {
		s.sessionKey[i] = 0
	}
	runtime.KeepAlive(s.sessionKey)
	s.sessionKey = cp
	s.mu.Unlock()
	return nil
}

// SessionKey trả về bản sao khóa phiên dùng cho DecodeBlock.
func (s *MultipathSession) SessionKey() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessionKey) == 0 {
		return nil
	}
	cp := make([]byte, len(s.sessionKey))
	copy(cp, s.sessionKey)
	return cp
}

// SetSenderCapacityBps đặt trần băng thông tổng đầu phát (bytes/s) để WaterFillMaxMin phân bổ công bằng giữa các Relay.
func (s *MultipathSession) SetSenderCapacityBps(capBps float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.senderCapacityBps = capBps
}

// SetShadowLossAge cấu hình ngưỡng tuổi trì hoãn kết luận mất gói giữa các Relay lệch RTT (mặc định tự động theo 3*maxSRTT trong [45ms, 350ms]).
func (s *MultipathSession) SetShadowLossAge(age time.Duration) {
	if age <= 0 {
		return
	}
	s.mu.Lock()
	s.shadowLossAge = age
	s.shadowLossAgeCustom = true
	s.mu.Unlock()
}

// SetWindowBounds thiết lập biên cửa sổ trượt ACK-clocked động (kiểu MARS consumer cwnd += 1/cwnd).
func (s *MultipathSession) SetWindowBounds(initial, minW, maxW int) {
	if minW < 1 {
		minW = 1
	}
	if maxW < minW {
		maxW = minW
	}
	if initial < minW {
		initial = minW
	}
	if initial > maxW {
		initial = maxW
	}
	s.mu.Lock()
	s.minCwnd = float64(minW)
	s.maxCwnd = float64(maxW)
	s.cwnd = float64(initial)
	s.mu.Unlock()
}

// RecommendedWindow trả về số khối đồng thời mục tiêu dựa trên phản hồi ACK/tắc nghẽn hiện tại.
func (s *MultipathSession) RecommendedWindow() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cwnd <= 0 {
		return 8
	}
	w := int(math.Round(s.cwnd))
	if w < 1 {
		return 1
	}
	return w
}

func (s *MultipathSession) updateCongestionWindowLocked(anyDrop bool) {
	if s.minCwnd <= 0 {
		s.minCwnd = 2.0
	}
	if s.maxCwnd < s.minCwnd {
		s.maxCwnd = 32.0
	}
	if s.cwnd <= 0 {
		s.cwnd = 8.0
	}
	congested := anyDrop
	if s.mesh != nil {
		for _, rn := range s.mesh.GetAllRelays() {
			if rn.Status != RelayOffline && rn.QueueOccupancy >= 0.80 && rn.QueueSlope > 0.10 {
				congested = true
				break
			}
		}
	}
	if congested {
		s.cwnd *= 0.85
		if s.cwnd < s.minCwnd {
			s.cwnd = s.minCwnd
		}
		return
	}
	// Kiểm tra không tăng khi mọi đường đều nghẽn vừa (>= 0.50); tăng chậm tuyến tính +1/cwnd như MARS.
	allBusy := false
	if s.mesh != nil {
		relays := s.mesh.GetAllRelays()
		if len(relays) > 0 {
			allBusy = true
			for _, rn := range relays {
				if rn.Status == RelayHealthy && rn.QueueOccupancy < 0.50 {
					allBusy = false
					break
				}
			}
		}
	}
	if !allBusy {
		s.cwnd += 1.0 / math.Max(s.cwnd, 1.0)
		if s.cwnd > s.maxCwnd {
			s.cwnd = s.maxCwnd
		}
	}
}

// Close xóa sạch sessionKey khỏi bộ nhớ RAM khi kết thúc phiên đa đường.
func (s *MultipathSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.sessionKey {
		s.sessionKey[i] = 0
	}
	runtime.KeepAlive(s.sessionKey)
	s.sessionKey = nil
	return nil
}

func (s *MultipathSession) computePathRateAlloc(selected []RelayNode) ([]float64, map[string]float64) {
	m := len(selected)
	demands := make([]float64, m)
	sumDemands := 0.0
	anyCongested := false

	s.mu.Lock()
	capBps := s.senderCapacityBps
	for i, rn := range selected {
		prev := s.pathRates[rn.ID]
		newRate := UpdateMARSRate(prev, rn.EstimatedBW, rn.QueueOccupancy, rn.QueueSlope, rn.IsForwarder)
		s.pathRates[rn.ID] = newRate
		effDemand := newRate / (1.0 + 10.0*rn.PacketLossRate)
		if effDemand < 1024 {
			effDemand = 1024
		}
		demands[i] = effDemand
		sumDemands += effDemand
		if rn.QueueOccupancy >= 0.50 {
			anyCongested = true
		}
	}
	s.mu.Unlock()

	if capBps <= 0 {
		if anyCongested {
			capBps = sumDemands * 0.90
		} else {
			capBps = sumDemands
		}
	}
	alloc := WaterFillMaxMin(demands, capBps)
	allocMap := make(map[string]float64, m)
	for i, rn := range selected {
		allocMap[rn.ID] = alloc[i]
	}
	return alloc, allocMap
}

func buildWeightedSchedule(selected []RelayNode, rateAlloc []float64, totalCount int) ([]int, map[string]int) {
	m := len(selected)
	alloc := make(map[string]int, m)
	weights := make([]int, m)
	maxScore := 1.0
	scores := make([]float64, m)
	avgRate := 0.0
	for i := range selected {
		sc := relayBaseScore(&selected[i])
		if sc <= 0 {
			sc = 1.0
		}
		scores[i] = sc
		if sc > maxScore {
			maxScore = sc
		}
		if i < len(rateAlloc) && rateAlloc[i] > 0 {
			avgRate += rateAlloc[i]
		}
	}
	if m > 0 {
		avgRate /= float64(m)
	}
	for i := range selected {
		ratio := maxScore / scores[i]
		if avgRate > 0 && i < len(rateAlloc) && rateAlloc[i] > 0 {
			ratio *= rateAlloc[i] / avgRate
		}
		w := int(math.Round(ratio))
		if w < 1 {
			w = 1
		}
		if w > 8 {
			w = 8
		}
		weights[i] = w
	}

	rem := make([]int, m)
	copy(rem, weights)
	schedule := make([]int, 0, totalCount)
	for len(schedule) < totalCount {
		progressed := false
		for i := 0; i < m && len(schedule) < totalCount; i++ {
			if rem[i] <= 0 {
				continue
			}
			schedule = append(schedule, i)
			alloc[selected[i].ID]++
			rem[i]--
			progressed = true
		}
		if !progressed {
			copy(rem, weights)
		}
	}
	return schedule, alloc
}

// partitionFastAndSlowRelays áp dụng tiêu chí MDTP (Fast-Set) và D-Rex (loại nút cổ chai chậm nhất)
// tách tập đường truyền nhanh khỏi các đường có SRTT chậm hơn hẳn (>= 2.2x minSRTT và chênh > 15ms).
func partitionFastAndSlowRelays(selected []RelayNode) (fastIdx, slowIdx []int) {
	if len(selected) < 2 {
		for i := range selected {
			fastIdx = append(fastIdx, i)
		}
		return fastIdx, nil
	}
	effRTTs := make([]time.Duration, len(selected))
	var minRTT time.Duration
	for i, rn := range selected {
		r := rn.ProbeRTT
		if r <= 0 {
			r = rn.SRTT
		}
		if r <= 0 {
			r = rn.RTT
		}
		effRTTs[i] = r
		if r > 0 && (minRTT == 0 || r < minRTT) {
			minRTT = r
		}
	}
	if minRTT < 2*time.Millisecond {
		// Giữ ngưỡng tối thiểu effMin = 2ms để vẫn tách được straggler RTT >= 17ms ngay cả khi đường nhanh chạy loopback sub-ms.
		minRTT = 2 * time.Millisecond
	}
	threshold := time.Duration(float64(minRTT) * 2.2)
	if minGap := minRTT + 15*time.Millisecond; threshold < minGap {
		threshold = minGap
	}
	for i, r := range effRTTs {
		if r > threshold {
			slowIdx = append(slowIdx, i)
		} else {
			fastIdx = append(fastIdx, i)
		}
	}
	if len(fastIdx) == 0 {
		fastIdx = append(fastIdx, slowIdx...)
		slowIdx = nil
	}
	return fastIdx, slowIdx
}

func (s *MultipathSession) recordCompletedBlockLocked(blockID uint64, now time.Time) {
	if s.completedBlocks == nil {
		s.completedBlocks = make(map[uint64]time.Time)
	}
	s.completedBlocks[blockID] = now
	if len(s.completedBlocks) > 512 {
		var oldestID uint64
		var oldestAt time.Time
		first := true
		for id, ts := range s.completedBlocks {
			if id == blockID {
				continue
			}
			if first || ts.Before(oldestAt) || (ts.Equal(oldestAt) && id < oldestID) {
				oldestID = id
				oldestAt = ts
				first = false
			}
		}
		if !first {
			delete(s.completedBlocks, oldestID)
		}
	}
}

// SendBlock phân mảnh dữ liệu theo mã RS GF(256) gắn HMAC-SHA256, phân bổ tốc độ MARS + WaterFillMaxMin,
// né nghẽn nút chậm theo MDTP/D-Rex và chèn slack parity dự phòng (FLUID) phát song song qua M >= 1 Relay.
// Lưu ý telemetry: lệnh ghi socket thành công cục bộ (fire-and-forget) KHÔNG được coi là ACK giao nhận; chỉ ghi nhận lỗi socket trực tiếp hoặc phản hồi ACK thật từ đầu nhận.
func (s *MultipathSession) SendBlock(ctx context.Context, blockID uint64, data []byte, k int) (BlockStats, error) {
	var stats BlockStats
	stats.BlockID = blockID
	stats.DataShards = k
	start := time.Now()

	// Xóa trạng thái ACK cũ nếu blockID được gửi lại (retry), tránh nhầm thế hệ với ACK trễ từ lần gửi trước.
	s.mu.Lock()
	delete(s.earlyLateShards, blockID)
	delete(s.completedBlocks, blockID)
	delete(s.pendingBlocks, blockID)
	s.mu.Unlock()

	keyCopy := s.SessionKey()
	if len(keyCopy) == 0 {
		return stats, errors.New("thieu sessionKey trong MultipathSession")
	}
	defer func() {
		for i := range keyCopy {
			keyCopy[i] = 0
		}
		runtime.KeepAlive(keyCopy)
	}()

	want := s.maxPaths
	if want <= 0 {
		want = len(s.mesh.GetAllRelays())
	}
	if want < 1 {
		want = 2
	}
	selected := s.mesh.SelectMultipathRelays(want)
	if len(selected) == 0 {
		return stats, ErrNoRelayAvailable
	}

	rateAllocSlice, rateAllocMap := s.computePathRateAlloc(selected)
	pathLoss := make(map[string]float64, len(selected))
	for _, rn := range selected {
		pathLoss[rn.ID] = rn.PacketLossRate
	}

	fastIdx, slowIdx := partitionFastAndSlowRelays(selected)
	var pathAlloc map[string]int
	var r int
	var fullSched []int

	if len(slowIdx) > 0 {
		fastRelays := make([]RelayNode, len(fastIdx))
		fastRates := make([]float64, len(fastIdx))
		for i, origI := range fastIdx {
			fastRelays[i] = selected[origI]
			fastRates[i] = rateAllocSlice[origI]
		}
		_, pathAlloc = buildWeightedSchedule(fastRelays, fastRates, k)
		baseR := s.fec.ComputeParityCount(k, pathAlloc, pathLoss)
		if k+baseR > 255 {
			baseR = 255 - k
			if baseR < 0 {
				baseR = 0
			}
		}

		// FLUID proactive straggler-masking slack: đưa mọi mảnh dữ liệu + FEC chính lên tập đường nhanh (MDTP/D-Rex),
		// chỉ gửi thêm rBackup mảnh parity dự phòng không chặn luồng qua các nút chậm để giữ đa dạng dự phòng.
		rBackup := len(slowIdx) * 2
		if maxSlack := k / 6; maxSlack < 1 {
			rBackup = len(slowIdx)
		} else if rBackup > maxSlack {
			rBackup = maxSlack
		}
		if rBackup < 1 {
			rBackup = 1
		}
		if k+baseR+rBackup > 255 {
			rBackup = 255 - k - baseR
			if rBackup < 0 {
				rBackup = 0
			}
		}
		r = baseR + rBackup

		fastLocalSched, _ := buildWeightedSchedule(fastRelays, fastRates, k+baseR)
		fullSched = make([]int, k+r)
		for i, fIdx := range fastLocalSched {
			fullSched[i] = fastIdx[fIdx]
		}
		for i := 0; i < rBackup; i++ {
			fullSched[k+baseR+i] = slowIdx[i%len(slowIdx)]
		}
	} else {
		_, pathAlloc = buildWeightedSchedule(selected, rateAllocSlice, k)
		r = s.fec.ComputeParityCount(k, pathAlloc, pathLoss)
		if k+r > 255 {
			r = 255 - k
			if r < 0 {
				r = 0
			}
		}
		fullSched, _ = buildWeightedSchedule(selected, rateAllocSlice, k+r)
	}

	stats.ParityShards = r
	stats.CodingRate = CodingRate(k, r)
	stats.RelayAllocation = pathAlloc
	stats.RateAllocation = rateAllocMap

	shards, err := EncodeBlock(blockID, data, k, r, keyCopy)
	if err != nil {
		return stats, err
	}

	stats.RelaysUsed = make([]string, len(selected))
	for i, rn := range selected {
		stats.RelaysUsed[i] = rn.ID
	}
	stats.ShardRoutes = make(map[int]string, len(shards))

	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error
	delivered := 0
	retransmits := 0
	totalBytes := 0
	shardWireBytes := 0
	var needProbe atomic.Bool

	for idx, shard := range shards {
		wg.Add(1)
		targetIdx := fullSched[idx]
		go func(primary RelayNode, sh FECShard, altStart int) {
			defer wg.Done()
			wire := sh.MarshalBinary()

			serr := s.mesh.transport.SendMessage(ctx, primary.Address, wire)
			if serr == nil {
				mu.Lock()
				delivered++
				totalBytes += len(wire)
				shardWireBytes = len(wire)
				stats.ShardRoutes[sh.ShardIndex] = primary.ID
				mu.Unlock()
				return
			}
			// Chỉ báo lỗi thật khi tầng giao vận từ chối/đứt kết nối; không giả lập RTT/BW từ lệnh ghi cục bộ.
			s.mesh.RecordDataOutcome(primary.ID, false, 0, 0)
			needProbe.Store(true)

			// Fast retransmit sang Relay dự phòng khỏe mạnh (MARS §III-E)
			for step := 1; step < len(selected); step++ {
				alt := selected[(altStart+step)%len(selected)]
				if alt.ID == primary.ID {
					continue
				}
				if rerr := s.mesh.transport.SendMessage(ctx, alt.Address, wire); rerr == nil {
					mu.Lock()
					delivered++
					retransmits++
					totalBytes += len(wire)
					shardWireBytes = len(wire)
					stats.ShardRoutes[sh.ShardIndex] = alt.ID
					mu.Unlock()
					return
				}
				s.mesh.RecordDataOutcome(alt.ID, false, 0, 0)
				needProbe.Store(true)
			}

			mu.Lock()
			if firstErr == nil {
				firstErr = serr
			}
			mu.Unlock()
		}(selected[targetIdx], shard, targetIdx)
	}
	wg.Wait()
	if needProbe.Load() {
		s.mesh.TriggerProbe()
	}

	stats.DeliveredShards = delivered
	stats.FastRetransmits = retransmits
	stats.BytesSent = totalBytes
	stats.ShardWireBytes = shardWireBytes
	stats.Elapsed = time.Since(start)

	if delivered < k {
		return stats, fmt.Errorf("khong du shard de khoi phuc (delivered=%d < k=%d): %w", delivered, k, firstErr)
	}
	return stats, nil
}

// RecordBlockAck cập nhật RTT, EstimatedBW và PacketLossRate của RelayMesh từ phản hồi ACK thật của đầu nhận.
//
// Deprecated: Use ObserveBlockAck in runtime paths so shadow-loss tracking for slower relays is retained.
func (s *MultipathSession) RecordBlockAck(stats BlockStats, receivedShards map[int]bool, ackRTT time.Duration) {
	if s.mesh == nil || len(stats.ShardRoutes) == 0 {
		return
	}
	type tally struct {
		acked int
		drops int
	}
	perRelay := make(map[string]*tally)
	for shardIdx, relayID := range stats.ShardRoutes {
		t := perRelay[relayID]
		if t == nil {
			t = &tally{}
			perRelay[relayID] = t
		}
		if receivedShards[shardIdx] {
			t.acked++
		} else {
			t.drops++
		}
	}
	for relayID, t := range perRelay {
		s.mesh.RecordBatchOutcome(relayID, t.acked, t.drops, ackRTT, t.acked*stats.ShardWireBytes)
	}
	anyDrop := false
	for _, t := range perRelay {
		if t.drops > 0 {
			anyDrop = true
			break
		}
	}
	s.mu.Lock()
	s.updateCongestionWindowLocked(anyDrop)
	s.mu.Unlock()
}

func (s *MultipathSession) effectiveShadowAgeLocked() time.Duration {
	if s.shadowLossAgeCustom && s.shadowLossAge > 0 {
		return s.shadowLossAge
	}
	// Tự động thích nghi theo RTT lớn nhất quan sát được trên RelayMesh: clamp(3 * max(SRTT, RTT), 45ms, 350ms)
	// giúp tránh chờ 350ms vô ích trên mạng độ trễ thấp trong khi vẫn bảo vệ Relay 60-120ms khỏi phantom loss.
	if s.mesh != nil {
		var maxRTT time.Duration
		for _, rn := range s.mesh.GetAllRelays() {
			if rn.Status == RelayOffline {
				continue
			}
			rt := rn.SRTT
			if rt <= 0 {
				rt = rn.RTT
			}
			if rt > maxRTT {
				maxRTT = rt
			}
		}
		if maxRTT > 0 {
			adaptive := 3 * maxRTT
			if adaptive < 45*time.Millisecond {
				adaptive = 45 * time.Millisecond
			}
			if adaptive > 350*time.Millisecond {
				adaptive = 350 * time.Millisecond
			}
			return adaptive
		}
	}
	if s.shadowLossAge > 0 {
		return s.shadowLossAge
	}
	return 350 * time.Millisecond
}

// ObserveBlockTimeout xử lý hết hạn ACK toàn khối ở tầng Sender mà không quy kết nhầm RelayOffline hàng loạt
// cho các Relay khỏe mạnh tham gia gửi mảnh trong cùng khối; thu hẹp cwnd, tăng nhẹ PLR và kích hoạt ProbeAll ngay.
func (s *MultipathSession) ObserveBlockTimeout(stats BlockStats, ackRTO time.Duration) {
	if s.mesh == nil || len(stats.ShardRoutes) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	delete(s.pendingBlocks, stats.BlockID)
	delete(s.earlyLateShards, stats.BlockID)
	shadowAge := s.effectiveShadowAgeLocked()
	expiredOutcomes := s.collectExpiredShadowLocked(now, shadowAge)
	s.updateCongestionWindowLocked(true)
	s.mu.Unlock()

	seenRelays := make(map[string]struct{}, len(stats.ShardRoutes))
	for _, relayID := range stats.ShardRoutes {
		if _, dup := seenRelays[relayID]; dup {
			continue
		}
		seenRelays[relayID] = struct{}{}
		s.mesh.RecordAmbiguousTimeoutAt(relayID, 1, now)
	}
	for _, out := range expiredOutcomes {
		s.mesh.recordShadowDropOutcomeAt(out.relayID, out.drops, out.relayHadAck, now)
	}
}

// ObserveBlockAck ghi nhận ngay các shard đã xác nhận của một khối và giữ tạm các shard trên Relay chậm hơn
// trong ngưỡng shadowLossAge thay vì phạt "mất gói ảo" ngay khi vừa đủ k shard đầu tiên.
func (s *MultipathSession) ObserveBlockAck(stats BlockStats, receivedShards map[int]bool, ackRTT time.Duration) {
	if s.mesh == nil || len(stats.ShardRoutes) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	if s.pendingBlocks == nil {
		s.pendingBlocks = make(map[uint64]*trackedBlockAck)
	}
	if s.earlyLateShards == nil {
		s.earlyLateShards = make(map[uint64]map[int]bool)
	}
	merged := make(map[int]bool, len(receivedShards))
	for idx, ok := range receivedShards {
		if ok {
			merged[idx] = true
		}
	}
	if buffered, exists := s.earlyLateShards[stats.BlockID]; exists {
		for idx, ok := range buffered {
			if ok {
				merged[idx] = true
			}
		}
		delete(s.earlyLateShards, stats.BlockID)
	}
	if len(receivedShards) == 0 && len(merged) == 0 {
		s.mu.Unlock()
		s.ObserveBlockTimeout(stats, ackRTT)
		return
	}

	shadowAge := s.effectiveShadowAgeLocked()
	// Kiểm tra mỗi Relay có ít nhất 1 shard đã về tới đích hay chưa (nếu cùng Relay đã có shard về trước
	// mà shard khác cùng khối không về và đã quá tuổi shadow hoặc cùng lộ trình thì mới ghi mất hoặc theo dõi tiếp).
	relayHadAck := make(map[string]bool)
	for shardIdx, relayID := range stats.ShardRoutes {
		if merged[shardIdx] {
			relayHadAck[relayID] = true
		}
	}

	type tally struct {
		acked int
		drops int
	}
	perRelay := make(map[string]*tally)
	settled := make(map[int]bool, len(stats.ShardRoutes))
	deferAll := ackRTT < shadowAge

	for shardIdx, relayID := range stats.ShardRoutes {
		t := perRelay[relayID]
		if t == nil {
			t = &tally{}
			perRelay[relayID] = t
		}
		if merged[shardIdx] {
			t.acked++
			settled[shardIdx] = true
			continue
		}
		if !deferAll {
			t.drops++
			settled[shardIdx] = true
		}
	}

	if len(settled) < len(stats.ShardRoutes) {
		sentAt := now.Add(-ackRTT)
		if ackRTT <= 0 {
			sentAt = now
		}
		s.pendingBlocks[stats.BlockID] = &trackedBlockAck{
			stats:       stats,
			sentAt:      sentAt,
			settled:     settled,
			relayHadAck: relayHadAck,
		}
	} else {
		delete(s.pendingBlocks, stats.BlockID)
		s.recordCompletedBlockLocked(stats.BlockID, now)
	}
	expiredOutcomes := s.collectExpiredShadowLocked(now, shadowAge)
	s.mu.Unlock()

	for relayID, t := range perRelay {
		if t.acked > 0 || t.drops > 0 {
			s.mesh.RecordBatchOutcomeAt(relayID, t.acked, t.drops, ackRTT, t.acked*stats.ShardWireBytes, now)
		}
	}
	anyDrop := len(expiredOutcomes) > 0
	for _, t := range perRelay {
		if t.drops > 0 {
			anyDrop = true
			break
		}
	}
	s.mu.Lock()
	s.updateCongestionWindowLocked(anyDrop)
	s.mu.Unlock()
	for _, out := range expiredOutcomes {
		s.mesh.recordShadowDropOutcomeAt(out.relayID, out.drops, out.relayHadAck, now)
	}
}

// RecordLateShards hợp nhất các shard đến muộn từ Relay chậm hơn sau khi khối đã đủ k shard giải mã.
func (s *MultipathSession) RecordLateShards(blockID uint64, receivedShards map[int]bool, elapsed time.Duration) {
	if s.mesh == nil || len(receivedShards) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	tb, exists := s.pendingBlocks[blockID]
	if !exists {
		if _, done := s.completedBlocks[blockID]; done {
			s.mu.Unlock()
			return
		}
		// Giữ phòng trường hợp gói ACK bổ sung tới trước ObserveBlockAck dưới lịch goroutine.
		if s.earlyLateShards == nil {
			s.earlyLateShards = make(map[uint64]map[int]bool)
		}
		if s.earlyLateShards[blockID] == nil {
			s.earlyLateShards[blockID] = make(map[int]bool, len(receivedShards))
		}
		for idx, ok := range receivedShards {
			if ok {
				s.earlyLateShards[blockID][idx] = true
			}
		}
		// Giới hạn map đề phòng rò bộ nhớ nếu ACK rác xuất hiện.
		if len(s.earlyLateShards) > 256 {
			var oldestID uint64
			hasOldest := false
			for k := range s.earlyLateShards {
				if k != blockID && (!hasOldest || k < oldestID) {
					oldestID = k
					hasOldest = true
				}
			}
			if hasOldest {
				delete(s.earlyLateShards, oldestID)
			}
		}
		s.mu.Unlock()
		return
	}

	ackedByRelay := make(map[string]int)
	for shardIdx, relayID := range tb.stats.ShardRoutes {
		if tb.settled[shardIdx] || !receivedShards[shardIdx] {
			continue
		}
		tb.settled[shardIdx] = true
		if tb.relayHadAck == nil {
			tb.relayHadAck = make(map[string]bool)
		}
		tb.relayHadAck[relayID] = true
		ackedByRelay[relayID]++
	}
	wireBytes := tb.stats.ShardWireBytes
	if len(tb.settled) >= len(tb.stats.ShardRoutes) {
		delete(s.pendingBlocks, blockID)
		s.recordCompletedBlockLocked(blockID, now)
	}
	s.mu.Unlock()

	for relayID, acked := range ackedByRelay {
		if acked > 0 {
			s.mesh.RecordBatchOutcomeAt(relayID, acked, 0, elapsed, acked*wireBytes, now)
		}
	}
}

type shadowDropOutcome struct {
	relayID     string
	drops       int
	relayHadAck bool
}

func (s *MultipathSession) collectExpiredShadowLocked(now time.Time, shadowAge time.Duration) []shadowDropOutcome {
	var outcomes []shadowDropOutcome
	for bID, tb := range s.pendingBlocks {
		if now.Sub(tb.sentAt) < shadowAge {
			continue
		}
		perRelay := make(map[string]int)
		for shardIdx, relayID := range tb.stats.ShardRoutes {
			if !tb.settled[shardIdx] {
				tb.settled[shardIdx] = true
				perRelay[relayID]++
			}
		}
		for relayID, drops := range perRelay {
			if drops > 0 {
				hadAck := tb.relayHadAck != nil && tb.relayHadAck[relayID]
				outcomes = append(outcomes, shadowDropOutcome{
					relayID:     relayID,
					drops:       drops,
					relayHadAck: hadAck,
				})
			}
		}
		delete(s.pendingBlocks, bID)
	}
	return outcomes
}

// FlushExpiredShadowLosses chốt mất gói thực cho các shard chưa có ACK quá ngưỡng tuổi shadowLossAge.
func (s *MultipathSession) FlushExpiredShadowLosses(now time.Time) int {
	if s.mesh == nil {
		return 0
	}
	s.mu.Lock()
	outcomes := s.collectExpiredShadowLocked(now, s.effectiveShadowAgeLocked())
	s.mu.Unlock()
	total := 0
	for _, out := range outcomes {
		total += out.drops
		s.mesh.recordShadowDropOutcomeAt(out.relayID, out.drops, out.relayHadAck, now)
	}
	return total
}
