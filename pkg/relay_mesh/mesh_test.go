package relay_mesh

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"
)


func TestRelayMesh_SubSecondFailover(t *testing.T) {
	transport := NewMockTransport()
	transport.SetRelay("relay-1.croc.net:9009", 15*time.Millisecond, false)
	transport.SetRelay("relay-2.croc.net:9009", 25*time.Millisecond, false)

	var failoverFired bool
	var failoverMu sync.Mutex
	var lastEvent FailoverEvent

	cfg := MeshConfig{
		HeartbeatInterval:      50 * time.Millisecond,
		ProbeTimeout:           30 * time.Millisecond,
		MaxConsecutiveFailures: 2,
		LossThreshold:          0.05,
	}

	mesh := NewRelayMesh(cfg, transport, func(ev FailoverEvent) {
		failoverMu.Lock()
		defer failoverMu.Unlock()
		failoverFired = true
		lastEvent = ev
	})

	mesh.AddRelay("primary", "relay-1.croc.net:9009")
	mesh.AddRelay("standby", "relay-2.croc.net:9009")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := mesh.StartHeartbeat(ctx); err != nil {
		t.Fatalf("Failed to start heartbeat: %v", err)
	}
	defer mesh.Close()

	// Initial probe: primary should be active
	time.Sleep(70 * time.Millisecond)
	active, err := mesh.GetActiveRelay()
	if err != nil {
		t.Fatalf("Expected active relay, got error: %v", err)
	}
	if active.ID != "primary" {
		t.Fatalf("Expected primary relay initially, got %s", active.ID)
	}

	// Simulate Primary crash
	transport.SetRelay("relay-1.croc.net:9009", 0, true)

	// Wait for 2 heartbeat cycles to exceed MaxConsecutiveFailures
	time.Sleep(150 * time.Millisecond)

	activeAfter, err := mesh.GetActiveRelay()
	if err != nil {
		t.Fatalf("Expected failover to standby, got error: %v", err)
	}
	if activeAfter.ID != "standby" {
		t.Fatalf("Expected standby relay after failure, got %s", activeAfter.ID)
	}

	failoverMu.Lock()
	fired := failoverFired
	ev := lastEvent
	failoverMu.Unlock()

	if !fired {
		t.Fatalf("Failover notification callback was not triggered")
	}
	if ev.PreviousID != "primary" || ev.NewID != "standby" {
		t.Fatalf("Unexpected failover event: %+v", ev)
	}
}

func TestRelayMesh_SendOverMesh_WithRetry(t *testing.T) {
	transport := NewMockTransport()
	transport.SetRelay("r1:9009", 10*time.Millisecond, false)
	transport.SetRelay("r2:9009", 20*time.Millisecond, false)

	cfg := DefaultMeshConfig()
	cfg.MaxConsecutiveFailures = 1 // Fail fast for unit test

	mesh := NewRelayMesh(cfg, transport, nil)
	mesh.AddRelay("r1", "r1:9009")
	mesh.AddRelay("r2", "r2:9009")

	// Trigger initial probe
	mesh.ProbeAll(context.Background())

	// Break r1 right before sending
	transport.SetRelay("r1:9009", 0, true)

	// Send should fail on r1, trigger probe, failover to r2, and succeed
	payload := []byte("hello-mesh-data")
	err := mesh.SendOverMesh(context.Background(), payload)
	if err != nil {
		t.Fatalf("SendOverMesh failed after failover: %v", err)
	}

	active, err := mesh.GetActiveRelay()
	if err != nil {
		t.Fatalf("GetActiveRelay failed: %v", err)
	}
	if active.ID != "r2" {
		t.Fatalf("Expected active to be r2, got %s", active.ID)
	}
}

func TestRelayMesh_ConcurrentAccessSafety(t *testing.T) {
	transport := NewMockTransport()
	transport.SetRelay("r1", 5*time.Millisecond, false)
	transport.SetRelay("r2", 8*time.Millisecond, false)

	cfg := DefaultMeshConfig()
	mesh := NewRelayMesh(cfg, transport, nil)
	mesh.AddRelay("r1", "r1")
	mesh.AddRelay("r2", "r2")

	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	// Launch multiple concurrent readers and probers
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
					_, _ = mesh.GetActiveRelay()
					_ = mesh.GetAllRelays()
				}
			}
		}()
	}

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
					mesh.ProbeAll(ctx)
					time.Sleep(10 * time.Millisecond)
				}
			}
		}()
	}

	wg.Wait()
}

func TestRelayMesh_AppendLossOutcome_InertiaAndDecay(t *testing.T) {
	m := NewRelayMesh(DefaultMeshConfig(), nil, nil)
	m.AddRelay("r1", "10.0.0.1:443")

	// 10 mẫu thất bại liên tiếp -> PacketLossRate = 1.0, windowPLR = 1.0
	for i := 0; i < 10; i++ {
		m.RecordDataOutcome("r1", false, 20*time.Millisecond, 0)
	}
	r := m.GetAllRelays()[0]
	if math.Abs(r.PacketLossRate-1.0) > 1e-6 {
		t.Fatalf("expected PacketLossRate=1.0 after 10 failures, got %.4f", r.PacketLossRate)
	}

	// 4 mẫu sạch đầu -> quán tính ngắn giữ nguyên PacketLossRate=1.0 chống lật trạng thái trong burst
	for i := 0; i < 4; i++ {
		m.RecordDataOutcome("r1", true, 5*time.Millisecond, 1024)
	}
	r = m.GetAllRelays()[0]
	if math.Abs(r.PacketLossRate-1.0) > 1e-6 {
		t.Fatalf("expected PacketLossRate inertia=1.0 during clean streak 1..4, got %.4f", r.PacketLossRate)
	}

	// Mẫu sạch thứ 5 -> windowPLR=10/15=0.6667, nhánh hồi phục Tsubaki/MARS (0.75*PLR + 0.25*windowPLR = 0.9167) chạy
	m.RecordDataOutcome("r1", true, 5*time.Millisecond, 1024)
	r = m.GetAllRelays()[0]
	want5 := 0.75*1.0 + 0.25*(10.0/15.0)
	if math.Abs(r.PacketLossRate-want5) > 1e-4 {
		t.Fatalf("expected PacketLossRate smooth decay ~%.4f at cleanDeliveryStreak=5, got %.4f", want5, r.PacketLossRate)
	}

	// Tiếp tục thêm 20 mẫu sạch (tổng 25 mẫu sạch) -> giảm hẳn xuống < 0.05 (thay vì cần ~140 mẫu trước đây)
	for i := 0; i < 20; i++ {
		m.RecordDataOutcome("r1", true, 5*time.Millisecond, 1024)
	}
	r = m.GetAllRelays()[0]
	if r.PacketLossRate >= 0.05 {
		t.Fatalf("expected PacketLossRate fast recovery <0.05 within 25 clean samples, got %.4f", r.PacketLossRate)
	}
}

func TestRelayMesh_ByzantineGrayHole_NearThreshold_And_HonestCongestionFPR(t *testing.T) {
	m := NewRelayMesh(DefaultMeshConfig(), nil, nil)
	m.AddRelay("near-thresh", "10.0.1.1:443")
	m.AddRelay("over-thresh", "10.0.1.2:443")

	for i := 0; i < 20; i++ {
		// Giả lập goodput gốc ~100 KB/s (1000 B / 10ms)
		m.RecordDataOutcome("near-thresh", i < 19, 10*time.Millisecond, 1000) // PLR=0.05 (lossSignal=0.167)
		m.RecordDataOutcome("over-thresh", i < 19, 10*time.Millisecond, 1000)
	}

	// 1. Sát ngưỡng: observedCongestion = bwSignal = 0.34, báo láo q = 0.10 => discrepancy = 0.24 (< 0.25)
	// Do discrepancy < 0.25 nên chưa kích hoạt cách ly Byzantine, nhưng effectiveQ vẫn được nâng lên >= 0.5*observedCongestion (0.17)
	for i := 0; i < 5; i++ {
		ok := m.ReportQueueFeedback("near-thresh", 0.10, 66_000)
		if !ok {
			t.Fatalf("unexpected quarantine at discrepancy=0.24 < 0.25 on iter %d", i)
		}
	}
	relays := m.GetAllRelays()
	if relays[0].QueueOccupancy < 0.169 {
		t.Fatalf("expected effectiveQ clamped upward >= 0.17 when underreporting below threshold, got %.4f", relays[0].QueueOccupancy)
	}

	// 2. Ném lén dưới ngưỡng một lần (reportedQ >= 0.20 && discrepancy=0.42 < 0.45) -> vòng 1-2 qua được, vòng 3 EWMA vượt 0.38 và cách ly
	var quarantinedAt int
	for i := 1; i <= 10; i++ {
		if !m.ReportQueueFeedback("over-thresh", 0.20, 38_000) { // bwSignal=0.62, disc=0.42 => score_3 = 0.38175 >= 0.38
			quarantinedAt = i
			break
		}
	}
	if quarantinedAt != 3 {
		t.Fatalf("expected EWMA quarantine precisely at step 3 for discrepancy=0.42, got quarantinedAt=%d", quarantinedAt)
	}

	// 3. Nhóm relay trung thực gặp nghẽn tạm thời / mất gói nhẹ (3-6% PLR, báo cáo q trung thực +-0.08 nhiễu) -> FPR phải < 5%
	const honestCount = 100
	falsePositives := 0
	for i := 0; i < honestCount; i++ {
		hm := NewRelayMesh(DefaultMeshConfig(), nil, nil)
		hm.AddRelay("hon", "10.0.2.1:443")
		dropMod := 20 // 5% loss nhẹ
		if i%2 == 0 {
			dropMod = 33 // ~3% loss nhẹ
		}
		for s := 0; s < 30; s++ {
			hm.RecordDataOutcome("hon", s%dropMod != dropMod-1, 12*time.Millisecond, 10_000)
		}
		// Nghẽn tạm thời (goodput giảm còn 55%..75%, relay báo q phản ánh đúng ~0.25..0.45)
		ratio := 0.55 + float64(i%5)*0.05 // 0.55..0.75 => bwSignal = 0.25..0.45
		trueCong := 1.0 - ratio
		// Nhiễu đo đạc +-0.08
		noise := float64((i%3)-1) * 0.08
		reportedQ := trueCong - noise
		if reportedQ < 0 {
			reportedQ = 0
		}
		trueBW := 10_000.0 / 0.012
		if !hm.ReportQueueFeedback("hon", reportedQ, trueBW*ratio) {
			falsePositives++
		}
	}
	fpr := float64(falsePositives) / float64(honestCount)
	if fpr > 0.05 {
		t.Fatalf("honest congested relay FPR too high: %.2f%% (%d/%d)", fpr*100, falsePositives, honestCount)
	}
}

func TestRelayMesh_P3_EtaTransportFactors_And_ForwarderDecoupling(t *testing.T) {
	if got := relayBaseScore(&RelayNode{SRTT: 10 * time.Millisecond, PacketLossRate: 0.10, TransportKind: "quic"}); math.Abs(got-20.0) > 1e-6 {
		t.Fatalf("expected eta(quic)=1.0 => score=20.0, got %.4f", got)
	}
	if got := relayBaseScore(&RelayNode{SRTT: 10 * time.Millisecond, PacketLossRate: 0.10, TransportKind: "tcp-bbr"}); math.Abs(got-21.5) > 1e-6 {
		t.Fatalf("expected eta(tcp-bbr)=1.15 => score=21.5, got %.4f", got)
	}
	if got := relayBaseScore(&RelayNode{SRTT: 10 * time.Millisecond, PacketLossRate: 0.10, TransportKind: "tcp"}); math.Abs(got-25.0) > 1e-6 {
		t.Fatalf("expected eta(tcp)=1.5 => score=25.0, got %.4f", got)
	}
	if got := relayBaseScore(&RelayNode{SRTT: 10 * time.Millisecond, PacketLossRate: 0.10, TransportKind: "tcp-cubic"}); math.Abs(got-30.0) > 1e-6 {
		t.Fatalf("expected eta(tcp-cubic)=2.0 => score=30.0, got %.4f", got)
	}

	m := NewRelayMesh(DefaultMeshConfig(), nil, nil)
	m.AddRelayWithMeta("tcp-fwd", "10.0.0.1:443", "tcp-bbr", "AS1")
	m.SetRelayForwarder("tcp-fwd", true)
	rel := m.GetAllRelays()[0]
	if !rel.IsForwarder || rel.TransportKind != "tcp-bbr" {
		t.Fatalf("expected SetRelayForwarder decoupled from TransportKind, got %+v", rel)
	}
}

func TestRelayMesh_LOW_MildCongestionLiftsEffectiveQ(t *testing.T) {
	m := NewRelayMesh(DefaultMeshConfig(), nil, nil)
	m.AddRelay("mild", "10.0.5.1:443")
	for i := 0; i < 10; i++ {
		m.RecordDataOutcome("mild", true, 10*time.Millisecond, 10_000) // ~1 MB/s
	}
	// Nghẽn nhẹ 20% (observedCongestion = 0.20 trong vùng (0.10, 0.25]) nhưng relay báo q = 0.0
	if ok := m.ReportQueueFeedback("mild", 0.0, 800_000); !ok {
		t.Fatal("mild congestion must not trigger quarantine")
	}
	gotQ := m.GetAllRelays()[0].QueueOccupancy
	if gotQ < 0.095 {
		t.Fatalf("expected mild observedCongestion=0.20 to lift effectiveQ >= 0.10 instead of dead-zone 0.0, got %.4f", gotQ)
	}
}
