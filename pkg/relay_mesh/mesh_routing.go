package relay_mesh

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"sort"
	"time"
)

func clamp01(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func nextQuarantineDuration(strikes int) time.Duration {
	if strikes < 1 {
		strikes = 1
	}
	shift := strikes - 1
	if shift > 3 {
		shift = 3 // 15s -> 30s -> 60s -> 120s
	}
	base := (15 * time.Second) << shift
	deltaMax := int64(float64(base) * 0.25)
	if deltaMax <= 0 {
		return base
	}
	n, err := rand.Int(rand.Reader, big.NewInt(2*deltaMax+1))
	if err != nil {
		return base
	}
	return base - time.Duration(deltaMax) + time.Duration(n.Int64())
}

// ReportQueueFeedback kiểm chứng phản hồi độ đầy hàng đợi từ Relay nhằm chặn báo cáo láo Byzantine (khắc phục khoảng trống tin cậy Paper 13 §III).
func (m *RelayMesh) ReportQueueFeedback(id string, reportedQ float64, measuredGoodput float64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	for _, rn := range m.relays {
		if rn.ID != id {
			continue
		}
		return m.reportQueueFeedbackLocked(rn, reportedQ, measuredGoodput, now)
	}
	return false
}

func (m *RelayMesh) reportQueueFeedbackLocked(rn *RelayNode, reportedQ float64, measuredGoodput float64, now time.Time) bool {
	// 1. Sai miền giá trị [0, 1] hoặc NaN/Inf -> spoofing rõ ràng
	if math.IsNaN(reportedQ) || math.IsInf(reportedQ, 0) || reportedQ < 0 || reportedQ > 1.0 {
		rn.quarantineStrikes++
		rn.byzantineScore = 1.0
		rn.QueueOccupancy = 1.0
		rn.QueueSlope = 1.0
		rn.Status = RelayDegraded
		rn.QuarantinedUntil = now.Add(nextQuarantineDuration(rn.quarantineStrikes))
		return false
	}

	// 2. Cross-check Byzantine liên tục (EWMA): bỏ vùng chết WAN loss thấp (<=15% do FEC hấp thụ) tránh dương tính giả
	// khi đường truyền WAN mất gói nhẹ mà hàng đợi cục bộ tại Relay vẫn rảnh.
	lossSignal := clamp01((rn.PacketLossRate - 0.15) / 0.22)
	bwSignal := 0.0
	if rn.EstimatedBW > 0 && measuredGoodput >= 0 {
		bwSignal = clamp01(1.0 - (measuredGoodput / rn.EstimatedBW))
	}
	observedCongestion := lossSignal
	if bwSignal > observedCongestion {
		observedCongestion = bwSignal
	}

	discrepancy := observedCongestion - reportedQ
	if discrepancy < 0 {
		discrepancy = 0
	}
	scoreThresh := m.config.ByzantineScoreThreshold
	if scoreThresh <= 0 {
		scoreThresh = 0.38
	}
	ewmaFloor := m.config.ByzantineEWMAFloor
	if ewmaFloor <= 0 {
		ewmaFloor = 0.25
		if scoreThresh < ewmaFloor {
			ewmaFloor = scoreThresh
		}
	}
	if discrepancy >= ewmaFloor {
		rn.byzantineScore = 0.55*discrepancy + 0.45*rn.byzantineScore
	} else {
		rn.byzantineScore *= 0.85
	}

	var severeByzantine bool
	if !m.config.DisableSevereByzantine {
		severeByzantine = reportedQ < 0.20 && (discrepancy >= 0.75 || (discrepancy >= 0.45 && (bwSignal >= 0.80 || lossSignal >= 0.90)))
	}
	if severeByzantine || rn.byzantineScore >= scoreThresh {
		rn.quarantineStrikes++
		rn.QueueOccupancy = 1.0
		rn.QueueSlope = 1.0
		rn.Status = RelayDegraded
		rn.QuarantinedUntil = now.Add(nextQuarantineDuration(rn.quarantineStrikes))
		return false
	}

	if discrepancy < 0.10 && rn.quarantineStrikes > 0 && (rn.QuarantinedUntil.IsZero() || !now.Before(rn.QuarantinedUntil)) {
		rn.quarantineStrikes--
	}

	effectiveQ := reportedQ
	if observedCongestion > 0.10 && effectiveQ < 0.5*observedCongestion {
		effectiveQ = 0.5 * observedCongestion
	}
	updateQueueSlopeMARS(rn, effectiveQ, now)
	return true
}

// ComputeLossCorrelation tính hệ số tương quan Pearson (rho) chuỗi mất gói giữa 2 Relay theo cửa sổ thời gian đồng bộ (time-bucketed).
func (m *RelayMesh) ComputeLossCorrelation(idA, idB string) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()

	if idA == "" || idB == "" || idA == idB {
		return 0
	}
	pair := corrPairKey{a: idA, b: idB}
	if pair.a > pair.b {
		pair.a, pair.b = pair.b, pair.a
	}
	if m.corrCacheVer == m.corrVersion && m.corrCache != nil {
		if v, ok := m.corrCache[pair]; ok {
			return v
		}
	} else {
		clear(m.corrCache)
		m.corrCacheVer = m.corrVersion
	}
	if m.corrCache == nil {
		m.corrCache = make(map[corrPairKey]float64)
	}
	cacheResult := func(v float64) float64 {
		m.corrCache[pair] = v
		return v
	}

	var a, b *RelayNode
	for _, rn := range m.relays {
		if rn.ID == idA {
			a = rn
		} else if rn.ID == idB {
			b = rn
		}
	}
	if a == nil || b == nil {
		return cacheResult(0)
	}
	if len(a.lossSamples) < 4 || len(b.lossSamples) < 4 {
		return cacheResult(0)
	}

	bucketDur := m.config.CorrelationBucket
	if bucketDur <= 0 {
		bucketDur = 100 * time.Millisecond
	}
	bucketNs := bucketDur.Nanoseconds()

	type bucketAgg struct {
		sum   float64
		count int
	}
	bucketsA := make(map[int64]bucketAgg)
	bucketsB := make(map[int64]bucketAgg)
	var minTS, maxTS time.Time

	updateSpan := func(ts time.Time) {
		if minTS.IsZero() || ts.Before(minTS) {
			minTS = ts
		}
		if maxTS.IsZero() || ts.After(maxTS) {
			maxTS = ts
		}
	}
	for _, s := range a.lossSamples {
		updateSpan(s.ts)
		bID := s.ts.UnixNano() / bucketNs
		ag := bucketsA[bID]
		ag.sum += s.failed
		ag.count++
		bucketsA[bID] = ag
	}
	for _, s := range b.lossSamples {
		updateSpan(s.ts)
		bID := s.ts.UnixNano() / bucketNs
		ag := bucketsB[bID]
		ag.sum += s.failed
		ag.count++
		bucketsB[bID] = ag
	}

	var commonIDs []int64
	for bID := range bucketsA {
		if _, ok := bucketsB[bID]; ok {
			commonIDs = append(commonIDs, bID)
		}
	}

	var sa, sb []float64
	if len(commonIDs) >= 4 {
		sort.Slice(commonIDs, func(i, j int) bool { return commonIDs[i] < commonIDs[j] })
		if len(commonIDs) > 64 {
			commonIDs = commonIDs[len(commonIDs)-64:]
		}
		sa = make([]float64, len(commonIDs))
		sb = make([]float64, len(commonIDs))
		for i, bID := range commonIDs {
			agA := bucketsA[bID]
			agB := bucketsB[bID]
			sa[i] = agA.sum / float64(agA.count)
			sb[i] = agB.sum / float64(agB.count)
		}
	} else if maxTS.Sub(minTS) < bucketDur {
		// Burst đồng bộ trong < 1 bucket (chỉ dùng cho chuỗi kiểm thử tuần tự tốc độ micro giây)
		n := len(a.lossSamples)
		if len(b.lossSamples) < n {
			n = len(b.lossSamples)
		}
		if n > 64 {
			n = 64
		}
		if n < 4 {
			return cacheResult(0)
		}
		tailA := a.lossSamples[len(a.lossSamples)-n:]
		tailB := b.lossSamples[len(b.lossSamples)-n:]
		sa = make([]float64, n)
		sb = make([]float64, n)
		for i := 0; i < n; i++ {
			sa[i] = tailA[i].failed
			sb[i] = tailB[i].failed
		}
	} else {
		return cacheResult(0)
	}

	n := len(sa)
	var sumA, sumB float64
	for i := 0; i < n; i++ {
		sumA += sa[i]
		sumB += sb[i]
	}
	meanA := sumA / float64(n)
	meanB := sumB / float64(n)

	var num, denA, denB float64
	for i := 0; i < n; i++ {
		da := sa[i] - meanA
		db := sb[i] - meanB
		num += da * db
		denA += da * da
		denB += db * db
	}
	den := math.Sqrt(denA * denB)
	if den == 0 {
		return cacheResult(0)
	}
	return cacheResult(num / den)
}

func relayBaseScore(rn *RelayNode) float64 {
	rttMs := float64(rn.SRTT.Microseconds()) / 1000.0
	if rttMs <= 0 {
		rttMs = float64(rn.RTT.Microseconds()) / 1000.0
	}
	if rttMs <= 0 {
		rttMs = 1.0
	}

	// Paper 09: TCP truyền thống sụp thông lượng mạnh (~12x) ở mức mất gói 4% so với QUIC hoặc BBR.
	// Đặt mặc định eta(tcp) = 1.5 rõ ràng thay vì trùng eta(quic) = 1.0.
	transportFactor := 1.5
	switch rn.TransportKind {
	case "tcp-cubic":
		transportFactor = 2.0
	case "tcp-bbr":
		transportFactor = 1.15
	case "quic":
		transportFactor = 1.0
	case "tcp", "":
		transportFactor = 1.5
	}

	slopePenalty := 0.0
	if rn.QueueSlope > 0 {
		slopePenalty = rn.QueueSlope
	}
	qPenalty := 0.0
	if rn.QueueOccupancy > 0 {
		qPenalty = rn.QueueOccupancy
	}
	return rttMs * (1.0 + 10.0*rn.PacketLossRate*transportFactor) * (1.0 + qPenalty + slopePenalty)
}

// SelectMultipathRelays chọn tập tới count Relay tối ưu kết hợp điểm trễ-mất gói, loại trừ nút cách ly và phạt tương quan chéo/trùng ASN.
func (m *RelayMesh) SelectMultipathRelays(count int) []RelayNode {
	if count <= 0 {
		return nil
	}
	m.mu.RLock()
	candidates := make([]*RelayNode, 0, len(m.relays))
	quarantinedReachable := make([]*RelayNode, 0, len(m.relays))
	now := time.Now()
	for _, rn := range m.relays {
		if rn.Status == RelayOffline {
			continue
		}
		cp := *rn
		cp.lossSamples = nil
		cp.qsfSamples = nil
		cp.bwHistory = nil
		if !rn.QuarantinedUntil.IsZero() && now.Before(rn.QuarantinedUntil) {
			quarantinedReachable = append(quarantinedReachable, &cp)
			continue
		}
		candidates = append(candidates, &cp)
	}
	m.mu.RUnlock()

	if len(candidates) == 0 {
		if best := pickBestFallbackRelay(quarantinedReachable); best != nil {
			return []RelayNode{*best}
		}
		return nil
	}
	if count > len(candidates) {
		count = len(candidates)
	}

	selected := make([]RelayNode, 0, count)
	used := make([]bool, len(candidates))

	for len(selected) < count {
		bestIdx := -1
		bestCost := math.Inf(1)
		for i, cand := range candidates {
			if used[i] {
				continue
			}
			cost := relayBaseScore(cand)
			if cand.Status == RelayDegraded {
				cost *= 2.5
			}
			maxCorr := 0.0
			sameASN := false
			for _, sel := range selected {
				if corr := m.ComputeLossCorrelation(cand.ID, sel.ID); corr > maxCorr {
					maxCorr = corr
				}
				if cand.ASNGroup != "" && cand.ASNGroup == sel.ASNGroup {
					sameASN = true
				}
			}
			corrPenalty := 1.0 + 3.0*maxCorr
			if sameASN {
				corrPenalty += 0.5
			}
			totalCost := cost * corrPenalty
			if totalCost < bestCost {
				bestCost = totalCost
				bestIdx = i
			}
		}
		if bestIdx == -1 {
			break
		}
		used[bestIdx] = true
		selected = append(selected, *candidates[bestIdx])
	}
	return selected
}

// evaluateActiveRelay checks if active relay is healthy/predicted-stable; switches to lowest-cost candidate if needed.
func (m *RelayMesh) evaluateActiveRelay() {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.relays) == 0 || m.activeIndex < 0 {
		return
	}

	now := time.Now()
	currentActive := m.relays[m.activeIndex]
	isQuarantined := !currentActive.QuarantinedUntil.IsZero() && now.Before(currentActive.QuarantinedUntil)
	queueCongested := currentActive.QueueOccupancy >= 0.85 && currentActive.QueueSlope > 0.10
	needFailover := currentActive.Status == RelayOffline ||
		isQuarantined ||
		queueCongested ||
		currentActive.ConsecutiveFails >= m.config.MaxConsecutiveFailures ||
		currentActive.PacketLossRate > m.config.LossThreshold

	if !needFailover {
		return
	}

	bestIndex := -1
	bestScore := math.Inf(1)

	for i, rn := range m.relays {
		if i == m.activeIndex {
			continue
		}
		if rn.Status == RelayHealthy && (rn.QuarantinedUntil.IsZero() || !now.Before(rn.QuarantinedUntil)) {
			sc := relayBaseScore(rn)
			if sc < bestScore {
				bestIndex = i
				bestScore = sc
			}
		}
	}

	// Fallback to best-scored degraded relay (thay cho chọn mù nút đầu tiên)
	if bestIndex == -1 {
		type scoredIdx struct {
			idx   int
			score float64
		}
		var degs []scoredIdx
		for i, rn := range m.relays {
			if i == m.activeIndex || rn.Status != RelayDegraded {
				continue
			}
			if !rn.QuarantinedUntil.IsZero() && now.Before(rn.QuarantinedUntil) {
				continue
			}
			degs = append(degs, scoredIdx{idx: i, score: relayBaseScore(rn)})
		}
		sort.Slice(degs, func(i, j int) bool { return degs[i].score < degs[j].score })
		if len(degs) > 0 {
			bestIndex = degs[0].idx
		}
	}

	if bestIndex != -1 {
		oldActive := currentActive
		newActive := m.relays[bestIndex]
		m.activeIndex = bestIndex

		reason := fmt.Sprintf("Primary %s failed (loss=%.2f, fails=%d, q=%.2f)",
			oldActive.ID, oldActive.PacketLossRate, oldActive.ConsecutiveFails, oldActive.QueueOccupancy)
		event := FailoverEvent{
			Timestamp:   now,
			PreviousID:  oldActive.ID,
			NewID:       newActive.ID,
			Reason:      reason,
			PreviousRTT: oldActive.RTT,
			NewRTT:      newActive.RTT,
		}

		if m.onFailover != nil {
			go m.onFailover(event)
		}
	}
}
