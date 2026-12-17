package relay_mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/rendezvous"
)

func TestGF256_CauchyRS_AllErasurePatternsAndTampering(t *testing.T) {
	payload := make([]byte, 32*1024+137) // Kích thước lẻ không chia hết cho k
	rand.Read(payload)
	sessionKey := []byte("test-fec-session-hmac-key-32byte")

	k, r := 6, 3
	shards, err := EncodeBlock(42, payload, k, r, sessionKey)
	if err != nil {
		t.Fatalf("EncodeBlock failed: %v", err)
	}
	if len(shards) != k+r {
		t.Fatalf("expected %d shards, got %d", k+r, len(shards))
	}

	// 1. Thử mọi tập con 6 trong 9 mảnh (C(9,6) = 84 tổ hợp mất tới r=3 mảnh bất kỳ)
	for dropA := 0; dropA < len(shards); dropA++ {
		for dropB := dropA + 1; dropB < len(shards); dropB++ {
			for dropC := dropB + 1; dropC < len(shards); dropC++ {
				var subset []FECShard
				for idx, sh := range shards {
					if idx == dropA || idx == dropB || idx == dropC {
						continue
					}
					wire := sh.MarshalBinary()
					dec, uerr := UnmarshalFECShard(wire)
					if uerr != nil {
						t.Fatalf("UnmarshalFECShard failed: %v", uerr)
					}
					subset = append(subset, dec)
				}
				res, derr := DecodeBlock(subset, sessionKey)
				if derr != nil || !res.Recovered || !bytes.Equal(res.Data, payload) {
					t.Fatalf("failed recovering drops (%d,%d,%d): err=%v recovered=%v len=%d",
						dropA, dropB, dropC, derr, res.Recovered, len(res.Data))
				}
			}
		}
	}

	// 2. Giả mạo 2 mảnh dữ liệu (bị sửa byte) -> DecodeBlock phải coi là erasure, dùng parity khôi phục sạch
	tamperedSet := make([]FECShard, len(shards))
	for i, sh := range shards {
		cp := sh
		cp.Payload = append([]byte(nil), sh.Payload...)
		tamperedSet[i] = cp
	}
	tamperedSet[0].Payload[5] ^= 0xFF
	tamperedSet[2].Payload[10] ^= 0xAA
	// Thêm 1 mảnh đúng chỉ số nhưng sai nội dung đặt trước shard thật để kiểm tra không mất dữ liệu bởi bản ghi đầu hỏng
	res, err := DecodeBlock(tamperedSet[:len(tamperedSet)-1], sessionKey)
	if err != nil || !res.Recovered || !bytes.Equal(res.Data, payload) {
		t.Fatalf("expected full recovery when 2 shards corrupted: err=%v rec=%v", err, res.Recovered)
	}
	if res.CorruptedCount != 2 {
		t.Fatalf("expected CorruptedCount=2, got %d", res.CorruptedCount)
	}

	// 3. Partial-block delivery khi chỉ nhận 4 < k=6 mảnh (Paper 01 §IV.E)
	partialSet := []FECShard{shards[0], shards[2], shards[4], shards[k]}
	pres, err := DecodeBlock(partialSet, sessionKey)
	if err != nil {
		t.Fatalf("DecodeBlock partial unexpected err: %v", err)
	}
	if pres.Recovered {
		t.Fatal("partial delivery with < k shards must not claim Recovered=true")
	}
	if len(pres.PartialShards) != 3 || !bytes.Equal(pres.PartialShards[0], shards[0].Payload) {
		t.Fatalf("expected 3 clean systematic data shards preserved, got %d", len(pres.PartialShards))
	}
}

func TestAdaptiveFECController_Paper01Formulas(t *testing.T) {
	ctl := NewAdaptiveFECController(2.0)
	alloc := map[string]int{"r1": 10, "r2": 10}
	loss := map[string]float64{"r1": 0.02, "r2": 0.08}
	// L_hat = 10*0.02 + 10*0.08 = 1.0 -> r = min(20, ceil(2.0 * 1.0)) = 2
	lHat := ctl.ExpectedLoss(alloc, loss)
	if lHat < 0.999 || lHat > 1.001 {
		t.Fatalf("expected L_hat=1.0, got %.4f", lHat)
	}
	r := ctl.ComputeParityCount(20, alloc, loss)
	if r != 2 {
		t.Fatalf("expected r=2, got %d", r)
	}
	cr := CodingRate(20, r)
	if cr < 0.90 || cr > 0.92 {
		t.Fatalf("unexpected coding rate: %.4f", cr)
	}

	// Kiểm tra cơ chế suy giảm quán tính PLR sau chuỗi truyền sạch (Paper 01 §IV.C)
	mesh := NewRelayMesh(DefaultMeshConfig(), NewMockTransport(), nil)
	mesh.AddRelay("r1", "r1:443")
	for i := 0; i < 4; i++ {
		mesh.RecordDataOutcome("r1", false, 50*time.Millisecond, 1024)
	}
	initialLoss := mesh.GetAllRelays()[0].PacketLossRate
	for i := 0; i < 15; i++ {
		mesh.RecordDataOutcome("r1", true, 15*time.Millisecond, 1024)
	}
	decayedLoss := mesh.GetAllRelays()[0].PacketLossRate
	if decayedLoss >= initialLoss {
		t.Fatalf("expected PLR decay after clean delivery streak: before=%.3f after=%.3f", initialLoss, decayedLoss)
	}
}

func TestWaterFillMaxMin_And_MARSController(t *testing.T) {
	// Paper 14 Theorem 1: tổng yêu cầu = 100+200+500 = 800, capacity = 450 -> [100, 175, 175]
	alloc := WaterFillMaxMin([]float64{100, 200, 500}, 450)
	if alloc[0] != 100 || alloc[1] != 175 || alloc[2] != 175 {
		t.Fatalf("unexpected water-fill allocation: %v", alloc)
	}

	// Paper 13 Algorithm 1 transitions
	rEmerg := UpdateMARSRate(100000, 120000, 0.85, 0.20, false)
	if rEmerg != 90000 {
		t.Fatalf("expected 0.9x emergency decrease=90000, got %.1f", rEmerg)
	}
	rProbe := UpdateMARSRate(100000, 120000, 0.20, 0.02, false)
	if rProbe != 105000 {
		t.Fatalf("expected 1.05x probe increase=105000, got %.1f", rProbe)
	}
}

func TestRelayMesh_LossCorrelation_And_ByzantineQueueDefense(t *testing.T) {
	tr := NewMockTransport()
	cfg := DefaultMeshConfig()
	cfg.LossThreshold = 0.25
	mesh := NewRelayMesh(cfg, tr, nil)
	mesh.AddRelayWithMeta("r1", "10.0.0.1:443", "quic", "AS-A")
	mesh.AddRelayWithMeta("r2", "10.0.0.2:443", "quic", "AS-A")
	mesh.AddRelayWithMeta("r3", "10.0.0.3:443", "quic", "AS-B")

	// r1 và r2 cùng rớt/thành công giống hệt nhau (rho = 1.0), r3 độc lập (rho = 0)
	pattern12 := []bool{false, true, true, false, true, false, false, true}
	pattern3 := []bool{true, true, false, false, true, true, false, false}
	for i := 0; i < len(pattern12); i++ {
		mesh.RecordDataOutcome("r1", pattern12[i], 10*time.Millisecond, 1024)
		mesh.RecordDataOutcome("r2", pattern12[i], 12*time.Millisecond, 1024)
		mesh.RecordDataOutcome("r3", pattern3[i], 15*time.Millisecond, 1024)
	}
	rho12 := mesh.ComputeLossCorrelation("r1", "r2")
	if rho12 < 0.99 {
		t.Fatalf("expected high correlation rho(r1,r2)~=1.0, got %.4f", rho12)
	}
	sel := mesh.SelectMultipathRelays(2)
	if len(sel) != 2 || sel[0].ID != "r1" || sel[1].ID != "r3" {
		t.Fatalf("expected correlation-resilient selection [r1, r3], got %+v", []string{sel[0].ID, sel[1].ID})
	}

	// Byzantine queue spoofing: r2 báo rảnh giả q=0.02 trong khi PLR cao -> cách ly ngay
	for i := 0; i < 6; i++ {
		mesh.RecordDataOutcome("r2", false, 200*time.Millisecond, 0)
	}
	if ok := mesh.ReportQueueFeedback("r2", 0.02, 100); ok {
		t.Fatal("expected Byzantine spoofed low queue feedback to be rejected and quarantined")
	}
	selAfter := mesh.SelectMultipathRelays(3)
	for _, rn := range selAfter {
		if rn.ID == "r2" {
			t.Fatal("quarantined Byzantine relay r2 must be excluded from selection")
		}
	}
}

func startMeshWebTunnelRelay(t *testing.T, wtKey [32]byte, onShard func(FECShard)) (string, [32]byte, func()) {
	t.Helper()
	var connsMu sync.Mutex
	var hijackedConns []net.Conn
	inner := NewRelayMeshServerHandler(func() float64 { return 0.12 }, func(_ string, payload []byte) {
		if sh, err := UnmarshalFECShard(payload); err == nil {
			onShard(sh)
		}
	})
	handler := func(conn net.Conn, sessionID string) {
		connsMu.Lock()
		hijackedConns = append(hijackedConns, conn)
		connsMu.Unlock()
		inner(conn, sessionID)
	}
	wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), handler)
	wtSrv.EnableDynamicPath(true)
	ts := httptest.NewTLSServer(wtSrv)
	killFn := func() {
		wtSrv.Close()
		connsMu.Lock()
		for _, c := range hijackedConns {
			_ = c.Close()
		}
		connsMu.Unlock()
		ts.CloseClientConnections()
		ts.Close()
	}
	t.Cleanup(killFn)

	addr := strings.TrimPrefix(ts.URL, "https://")
	spki, _ := x509MarshalSPKI(ts)
	return addr, spki, killFn
}

func x509MarshalSPKI(ts *httptest.Server) ([32]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(ts.Certificate().PublicKey)
	if err == nil {
		return sha256.Sum256(spki), nil
	}
	return [32]byte{}, err
}

func TestEndToEnd_3Relay_WebTunnel_Multipath_FailoverRecovery(t *testing.T) {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	var rxMu sync.Mutex
	var received []FECShard
	collect := func(sh FECShard) {
		rxMu.Lock()
		received = append(received, sh)
		rxMu.Unlock()
	}

	addr1, pin1, _ := startMeshWebTunnelRelay(t, wtKey, collect)
	addr2, pin2, killRelay2 := startMeshWebTunnelRelay(t, wtKey, collect)
	addr3, pin3, _ := startMeshWebTunnelRelay(t, wtKey, collect)

	client := rendezvous.NewClient(nil, []string{addr1, addr2, addr3})
	defer client.Close()
	client.SetAllowPrivateAddrs(true)
	client.SetWebTunnelKey(wtKey)
	client.SetUseDynamicPath(true)
	client.SetRelayPins(map[string][32]byte{
		addr1: pin1,
		addr2: pin2,
		addr3: pin3,
	})

	var sess [16]byte
	rand.Read(sess[:])
	tk := ddr.Ticket{
		SessionID:   sess,
		RelayAddrs:  []string{addr1, addr2, addr3},
		RelayPubKey: pin1,
		PeerPubKey:  pin1,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
		FileHash:    fHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tunnels, err := client.DialMesh(ctx, tk, 3)
	if err != nil {
		t.Fatalf("DialMesh(3) failed: %v", err)
	}

	wtTransport := NewWebTunnelMeshTransport(tunnels)
	defer wtTransport.Close()

	cfg := DefaultMeshConfig()
	cfg.HeartbeatInterval = 150 * time.Millisecond
	cfg.MaxConsecutiveFailures = 2
	cfg.LossThreshold = 0.15
	mesh := NewRelayMesh(cfg, wtTransport, nil)
	mesh.AddRelayWithMeta("relay-1", addr1, "tcp-bbr", "AS-1")
	mesh.AddRelayWithMeta("relay-2", addr2, "tcp-bbr", "AS-2")
	mesh.AddRelayWithMeta("relay-3", addr3, "tcp-bbr", "AS-3")

	mesh.ProbeAll(ctx)
	if q, ok := wtTransport.LastQueueOccupancy(addr1); !ok || q < 0.10 || q > 0.14 {
		t.Fatalf("expected piggybacked queueOccupancy ~0.12 from PONG, got q=%.4f ok=%v", q, ok)
	}

	// Gắn nhẹ 1 mất gói trên 10 mẫu (PLR=0.10 <= LossThreshold 0.15 -> cả 3 Relay đều Healthy)
	// để kiểm chứng Adaptive-FEC tạo r >= 2 parity shards và phân bổ lên cả 3 Relay.
	for _, rid := range []string{"relay-1", "relay-2", "relay-3"} {
		for j := 0; j < 9; j++ {
			mesh.RecordDataOutcome(rid, true, 12*time.Millisecond, 2048)
		}
		mesh.RecordDataOutcome(rid, false, 40*time.Millisecond, 0)
	}

	// Đánh sập relay-2 (bao gồm cả socket đã Hijack) ngay trước khi gửi khối dữ liệu đa đường!
	killRelay2()
	time.Sleep(15 * time.Millisecond)

	session := NewMultipathSession(mesh, NewAdaptiveFECController(2.0), 3)
	defer session.Close()
	secretData := make([]byte, 24*1024+77)
	rand.Read(secretData)

	// Kịch bản A: Đánh sập relay-2 thật trên WebTunnel TLS -> RS Adaptive-FEC &/hoặc Fast Retransmit vẫn phục hồi 100% khối
	stats, err := session.SendBlock(ctx, 777, secretData, 6)
	if err != nil {
		t.Fatalf("Multipath SendBlock #777 failed during relay-2 outage: %v", err)
	}
	if stats.ParityShards < 2 || stats.DeliveredShards < 6 {
		t.Fatalf("unexpected block #777 stats: %+v", stats)
	}

	deadline := time.Now().Add(2 * time.Second)
	var decRes DecodeResult
	fecKey := session.SessionKey()
	for time.Now().Before(deadline) {
		rxMu.Lock()
		snap := append([]FECShard(nil), received...)
		rxMu.Unlock()
		if len(snap) >= 6 {
			res, derr := DecodeBlock(snap, fecKey)
			if derr == nil && res.Recovered {
				decRes = res
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !decRes.Recovered || !bytes.Equal(decRes.Data, secretData) {
		t.Fatalf("end-to-end 3-relay WebTunnel recovery failed: recovered=%v len=%d", decRes.Recovered, len(decRes.Data))
	}

	// Kịch bản B: Gọi ProbeAll -> relay-2 bị đánh dấu RelayOffline và tự động bị loại khỏi bể SelectMultipathRelays
	mesh.ProbeAll(ctx)
	rxMu.Lock()
	received = nil
	rxMu.Unlock()
	statsB, err := session.SendBlock(ctx, 778, secretData, 6)
	if err != nil {
		t.Fatalf("Multipath SendBlock #778 across surviving relays failed: %v", err)
	}
	for _, rid := range statsB.RelaysUsed {
		if rid == "relay-2" {
			t.Fatalf("expected dead relay-2 to be excluded after ProbeAll, got RelaysUsed=%v", statsB.RelaysUsed)
		}
	}

	// Kịch bản C: Kiểm chứng tất định FastRetransmits >= 1 khi transport báo lỗi tức thì
	mockTr := NewMockTransport()
	mockTr.SetRelay("m1", 5*time.Millisecond, true)
	mockTr.SetRelay("m2", 10*time.Millisecond, false)
	mcfg := DefaultMeshConfig()
	mcfg.MaxConsecutiveFailures = 10
	mcfg.LossThreshold = 0.90
	mMesh := NewRelayMesh(mcfg, mockTr, nil)
	mMesh.AddRelayWithMeta("m1", "m1", "quic", "AS-M1")
	mMesh.AddRelayWithMeta("m2", "m2", "quic", "AS-M2")
	mSess := NewMultipathSession(mMesh, NewAdaptiveFECController(2.0), 2)
	mStats, err := mSess.SendBlock(context.Background(), 779, secretData, 6)
	if err != nil || mStats.FastRetransmits < 1 {
		t.Fatalf("expected deterministic FastRetransmits >= 1 when m1 errors: stats=%+v err=%v", mStats, err)
	}
	_ = fmt.Sprintf
}

func BenchmarkGF256_EncodeDecode_8_4(b *testing.B) {
	data := make([]byte, 64*1024)
	rand.Read(data)
	benchKey := []byte("bench-fec-session-hmac-key-32byt")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		shards, err := EncodeBlock(uint64(i), data, 8, 4, benchKey)
		if err != nil {
			b.Fatal(err)
		}
		// Giả lập mất 4 mảnh ngẫu nhiên (kết hợp cả data lẫn parity)
		res, err := DecodeBlock([]FECShard{
			shards[1], shards[3], shards[4], shards[6],
			shards[8], shards[9], shards[10], shards[11],
		}, benchKey)
		if err != nil || !res.Recovered {
			b.Fatalf("decode failed: %v", err)
		}
	}
}

func BenchmarkWaterFillMaxMin(b *testing.B) {
	demands := []float64{120000, 340000, 90000, 510000, 260000, 410000, 180000, 295000}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = WaterFillMaxMin(demands, 1250000)
	}
}

func BenchmarkAdaptiveFEC_SendBlock(b *testing.B) {
	tr := NewMockTransport()
	tr.SetRelay("r1", 50*time.Microsecond, false)
	tr.SetRelay("r2", 80*time.Microsecond, false)
	tr.SetRelay("r3", 100*time.Microsecond, false)
	mesh := NewRelayMesh(DefaultMeshConfig(), tr, nil)
	mesh.AddRelayWithMeta("r1", "r1", "quic", "AS1")
	mesh.AddRelayWithMeta("r2", "r2", "tcp-bbr", "AS2")
	mesh.AddRelayWithMeta("r3", "r3", "quic", "AS3")
	mesh.ProbeAll(context.Background())

	sess := NewMultipathSession(mesh, NewAdaptiveFECController(2.0), 3)
	payload := make([]byte, 16*1024)
	rand.Read(payload)
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sess.SendBlock(ctx, uint64(i), payload, 8); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRelayMesh_PredictiveQueueFailover_JitterHeartbeat_And_CoverageEdges(t *testing.T) {
	// 1. Kiểm tra RelayStatus.String & nextHeartbeatDelay bounds
	if RelayHealthy.String() != "HEALTHY" || RelayDegraded.String() != "DEGRADED" || RelayOffline.String() != "OFFLINE" || RelayStatus(99).String() != "UNKNOWN" {
		t.Fatal("unexpected RelayStatus.String output")
	}
	for i := 0; i < 10; i++ {
		d := nextHeartbeatDelay(100*time.Millisecond, 0.25)
		if d < 75*time.Millisecond || d > 125*time.Millisecond {
			t.Fatalf("jittered heartbeat delay out of [75ms,125ms]: %v", d)
		}
	}

	// 2. Predictive queue failover (q >= 0.85 && slope > 0.10) + xếp hạng degraded relay tốt nhất
	tr := NewMockTransport()
	tr.SetRelay("r1", 10*time.Millisecond, false)
	tr.SetRelay("r2", 8*time.Millisecond, false)
	tr.SetRelay("r3", 20*time.Millisecond, false)

	cfg := DefaultMeshConfig()
	cfg.HeartbeatInterval = 35 * time.Millisecond
	mesh := NewRelayMesh(cfg, tr, nil)
	mesh.AddRelayWithMeta("r1", "r1", "tcp-cubic", "AS1")
	mesh.AddRelayWithMeta("r2", "r2", "quic", "AS2")
	mesh.AddRelayWithMeta("r3", "r3", "tcp-bbr", "AS3")

	ctx, cancel := context.WithCancel(context.Background())
	if err := mesh.StartHeartbeat(ctx); err != nil {
		t.Fatalf("StartHeartbeat failed: %v", err)
	}
	time.Sleep(85 * time.Millisecond)
	cancel()
	mesh.Close()

	// Đẩy r1 vào trạng thái dốc hàng đợi tăng cao -> ReportQueueFeedback chấp nhận q=0.50 rồi q=0.90 (slope=0.40)
	if !mesh.ReportQueueFeedback("r1", 0.50, 100000) || !mesh.ReportQueueFeedback("r1", 0.90, 90000) {
		t.Fatal("expected valid queue feedback accepted")
	}
	// Từ chối giá trị ngoài miền [0,1]
	if mesh.ReportQueueFeedback("r3", 1.5, 100) {
		t.Fatal("out-of-range queue feedback > 1 must fail")
	}
	mesh.evaluateActiveRelay()
	active, err := mesh.GetActiveRelay()
	if err != nil || active.ID != "r2" {
		t.Fatalf("expected predictive queue failover from r1 to r2, got id=%v err=%v", active, err)
	}

	// 3. WaterFillMaxMin & UpdateMARSRate branches (tránh chia 0, thừa capacity, forwarder cap)
	zeroCap := WaterFillMaxMin([]float64{10, 20}, 0)
	if zeroCap[0] != 0 || zeroCap[1] != 0 {
		t.Fatalf("expected zero allocation for zero capacity: %v", zeroCap)
	}
	excessCap := WaterFillMaxMin([]float64{10, -5}, 100)
	if excessCap[0] != 10 || excessCap[1] != 0 {
		t.Fatalf("expected clamped excess allocation [10,0], got %v", excessCap)
	}
	if r := UpdateMARSRate(100000, 100000, 0.90, -0.20, true); r != 100000 {
		t.Fatalf("expected drain-hold rate 100000 when slope < -0.1, got %.1f", r)
	}
	if r := UpdateMARSRate(100000, 100000, 0.90, 0.0, false); r != 95000 {
		t.Fatalf("expected gentle decrease 95000, got %.1f", r)
	}
	if r := UpdateMARSRate(100000, 100000, 0.60, 0.0, false); r != 100000 {
		t.Fatalf("expected steady hold 100000 in [0.5,0.8), got %.1f", r)
	}
	if r := UpdateMARSRate(100000, 200000, 0.20, 0.20, false); r != 102000 {
		t.Fatalf("expected cautious increase 102000, got %.1f", r)
	}

	// 4. WebTunnelMeshTransport SetDialFunc & Frame validation edge cases
	var wtKey [32]byte
	rand.Read(wtKey[:])
	var rxCount int
	var rxMu sync.Mutex
	addr, pin, _ := startMeshWebTunnelRelay(t, wtKey, func(sh FECShard) {
		rxMu.Lock()
		rxCount++
		rxMu.Unlock()
	})
	cli := rendezvous.NewClient(nil, []string{addr})
	defer cli.Close()
	cli.SetAllowPrivateAddrs(true)
	cli.SetWebTunnelKey(wtKey)
	cli.SetUseDynamicPath(true)
	cli.SetRelayPins(map[string][32]byte{addr: pin})
	var sess [16]byte
	rand.Read(sess[:])
	tk := ddr.Ticket{SessionID: sess, RelayAddrs: []string{addr}, RelayPubKey: pin, PeerPubKey: pin, ExpiresAt: time.Now().Add(time.Minute).Unix()}

	wtTr := NewWebTunnelMeshTransport(nil)
	defer wtTr.Close()
	wtTr.SetDialFunc(func(dctx context.Context, target string) (net.Conn, error) {
		return cli.Dial(dctx, tk)
	})
	rtt, err := wtTr.Ping(context.Background(), addr)
	if err != nil || rtt <= 0 {
		t.Fatalf("lazy DialFunc Ping failed: rtt=%v err=%v", rtt, err)
	}
	sh, _ := EncodeBlock(99, []byte("edge-payload-123"), 2, 1, []byte("edge-fec-session-key-32bytes-123"))
	if err := wtTr.SendMessage(context.Background(), addr, sh[0].MarshalBinary()); err != nil {
		t.Fatalf("lazy SendMessage failed: %v", err)
	}

	// 5. FEC validation edge cases (invalid k/r, corrupted header/bad length)
	if _, err := EncodeBlock(1, []byte("x"), 0, 1, []byte("edge-fec-session-key-32bytes-123")); err == nil {
		t.Fatal("EncodeBlock k=0 must fail")
	}
	if _, err := UnmarshalFECShard([]byte("short")); err == nil {
		t.Fatal("UnmarshalFECShard short slice must fail")
	}
	if _, err := DecodeBlock(nil, []byte("edge-fec-session-key-32bytes-123")); err == nil {
		t.Fatal("DecodeBlock empty slice must fail")
	}

	// Chờ sạch goroutine handler nhận dữ liệu dưới mutex
	waitDeadline := time.Now().Add(time.Second)
	for time.Now().Before(waitDeadline) {
		rxMu.Lock()
		c := rxCount
		rxMu.Unlock()
		if c >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	rxMu.Lock()
	if rxCount < 1 {
		rxMu.Unlock()
		t.Fatal("expected lazy SendMessage to deliver 1 shard over WebTunnel")
	}
	rxMu.Unlock()
}

func TestFEC_KeyedMAC_RejectsByzantineForgery_And_PoisonedShards0Metadata(t *testing.T) {
	sessionKey := []byte("fec-master-session-key-32bytes!!")
	wrongKey := []byte("attacker-guessed-or-wrong-key!!!")
	payload := []byte("critical-payload-protected-by-keyed-mac-and-metadata-checks-2026")
	k, r := 4, 2

	shards, err := EncodeBlock(101, payload, k, r, sessionKey)
	if err != nil {
		t.Fatalf("EncodeBlock failed: %v", err)
	}

	// 1. Byzantine Relay sửa payload rồi tự tính lại MAC với khóa sai hoặc SHA-256 giả -> phải bị từ chối
	forged := shards[0]
	forged.Payload = append([]byte(nil), shards[0].Payload...)
	forged.Payload[0] ^= 0xFF
	badMAC, err := forged.ComputeShardMAC(wrongKey)
	if err != nil {
		t.Fatalf("ComputeShardMAC failed: %v", err)
	}
	forged.MAC = badMAC
	if forged.VerifyMAC(sessionKey) {
		t.Fatal("Byzantine shard forged with wrong key must fail VerifyMAC")
	}

	// 2. Poison shards[0] bằng metadata độc hại (DataShards=0, OrigLen=-1, BlockID=999999) + MAC giả
	// DecodeBlock KHÔNG được tin mù quáng shards[0] mà phải loại bỏ mảnh lỗi và khôi phục từ parity.
	poisonZeroBadBounds := FECShard{
		BlockID:      999999,
		ShardIndex:   0,
		DataShards:   0, // Invalid!
		ParityShards: 0,
		OrigLen:      -1, // Invalid!
		Payload:      []byte("junk"),
	}
	poisonZeroWrongBlock := shards[1]
	poisonZeroWrongBlock.BlockID = 888888
	poisonZeroWrongBlock.DataShards = 1
	poisonZeroWrongBlock.MAC = [32]byte{1, 2, 3}

	mixed := []FECShard{poisonZeroBadBounds, poisonZeroWrongBlock, forged, shards[1], shards[2], shards[3], shards[4], shards[5]}
	res, err := DecodeBlock(mixed, sessionKey)
	if err != nil || !res.Recovered || !bytes.Equal(res.Data, payload) {
		t.Fatalf("expected recovery despite poisoned shards[0] metadata: err=%v rec=%v", err, res.Recovered)
	}
	if res.CorruptedCount != 3 {
		t.Fatalf("expected 3 corrupted/poisoned shards discarded, got %d", res.CorruptedCount)
	}

	// 3. Toàn bộ mảnh sai khóa -> phải trả lỗi rõ ràng
	if _, err := DecodeBlock(shards, wrongKey); err == nil {
		t.Fatal("DecodeBlock with wrong sessionKey must fail")
	}
	if _, err := EncodeBlock(1, payload, k, r, nil); err == nil {
		t.Fatal("EncodeBlock with empty sessionKey must fail")
	}
}

func TestMultipath_WaterFillMARS_TelemetryAndHeartbeatQueueWiring(t *testing.T) {
	var wtKey [32]byte
	rand.Read(wtKey[:])

	var rxMu sync.Mutex
	var received []FECShard
	addr1, pin1, _ := startMeshWebTunnelRelay(t, wtKey, func(sh FECShard) {
		rxMu.Lock()
		received = append(received, sh)
		rxMu.Unlock()
	})
	addr2, pin2, _ := startMeshWebTunnelRelay(t, wtKey, func(sh FECShard) {
		rxMu.Lock()
		received = append(received, sh)
		rxMu.Unlock()
	})

	cli := rendezvous.NewClient(nil, []string{addr1, addr2})
	defer cli.Close()
	cli.SetAllowPrivateAddrs(true)
	cli.SetWebTunnelKey(wtKey)
	cli.SetUseDynamicPath(true)
	cli.SetRelayPins(map[string][32]byte{addr1: pin1, addr2: pin2})

	var sessID, fHash [32]byte
	rand.Read(sessID[:])
	rand.Read(fHash[:])
	var s16 [16]byte
	copy(s16[:], sessID[:16])

	tk := ddr.Ticket{
		SessionID:   s16,
		RelayAddrs:  []string{addr1, addr2},
		RelayPubKey: pin1,
		PeerPubKey:  pin1,
		ExpiresAt:   time.Now().Add(2 * time.Minute).Unix(),
		FileHash:    fHash,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tunnels, err := cli.DialMesh(ctx, tk, 2)
	if err != nil {
		t.Fatalf("DialMesh failed: %v", err)
	}
	wtTr := NewWebTunnelMeshTransport(tunnels)
	defer wtTr.Close()

	cfg := DefaultMeshConfig()
	cfg.HeartbeatInterval = 50 * time.Millisecond
	cfg.SuppressHeartbeatWhenActive = false
	mesh := NewRelayMesh(cfg, wtTr, nil)
	mesh.AddRelayWithMeta("r1", addr1, "quic", "AS1")
	mesh.AddRelayWithMeta("r2", addr2, "tcp-bbr", "AS2")

	// BindMesh tự động chạy StartHeartbeat và đẩy qVal từ PONG -> ReportQueueFeedback
	if err := wtTr.BindMesh(ctx, mesh); err != nil {
		t.Fatalf("BindMesh failed: %v", err)
	}

	time.Sleep(80 * time.Millisecond)
	relays := mesh.GetAllRelays()
	for _, rn := range relays {
		if rn.QueueOccupancy < 0.10 || rn.QueueOccupancy > 0.14 {
			t.Fatalf("expected ProbeAll PONG to populate QueueOccupancy ~0.12 for %s, got %.4f", rn.ID, rn.QueueOccupancy)
		}
	}

	// SendBlock tích hợp WaterFillMaxMin + UpdateMARSRate và KHÔNG tự bịa EstimatedBW/SRTT từ write cục bộ
	sess := NewMultipathSession(mesh, NewAdaptiveFECController(2.0), 2)
	defer sess.Close()
	sess.SetSenderCapacityBps(200000)

	payload := make([]byte, 8*1024)
	rand.Read(payload)
	stats, err := sess.SendBlock(ctx, 501, payload, 4)
	if err != nil {
		t.Fatalf("SendBlock failed: %v", err)
	}
	if len(stats.RateAllocation) != 2 || stats.RateAllocation["r1"] <= 0 || stats.RateAllocation["r2"] <= 0 {
		t.Fatalf("expected WaterFillMaxMin + MARS RateAllocation populated, got %+v", stats.RateAllocation)
	}
	// Trước khi có RecordBlockAck từ đầu nhận, EstimatedBW phải vẫn bằng 0 (không tự bịa từ local TCP write)
	for _, rn := range mesh.GetAllRelays() {
		if rn.EstimatedBW != 0 {
			t.Fatalf("EstimatedBW must not be populated by fire-and-forget TCP write before ACK: %s bw=%.1f", rn.ID, rn.EstimatedBW)
		}
	}

	// Chỉ sau RecordBlockAck thật từ đầu nhận mới cập nhật EstimatedBW
	ackMap := map[int]bool{0: true, 1: true, 2: true, 3: true}
	sess.RecordBlockAck(stats, ackMap, 12*time.Millisecond)
	anyBW := false
	for _, rn := range mesh.GetAllRelays() {
		if rn.EstimatedBW > 0 {
			anyBW = true
		}
	}
	if !anyBW {
		t.Fatal("expected EstimatedBW populated after RecordBlockAck")
	}
}

func TestMesh_TimeBucketedCorrelation_SkewedRates_And_DisjointWindows(t *testing.T) {
	cfg := DefaultMeshConfig()
	cfg.CorrelationBucket = 100 * time.Millisecond
	m := NewRelayMesh(cfg, nil, nil)
	m.AddRelayWithMeta("r1", "a1", "bbr", "AS1")
	m.AddRelayWithMeta("r2", "a2", "bbr", "AS1")
	m.AddRelayWithMeta("r3", "a3", "bbr", "AS2")

	base := time.Unix(1700000000, 0)
	// r1 gửi 10 gói/bucket (200 sự kiện), r2 chỉ gửi 1 gói/bucket (20 sự kiện), cùng mất gói ở bucket 4, 5, 12, 13
	// r3 mất gói hoàn toàn lệch pha ở bucket 7, 17
	for b := 0; b < 20; b++ {
		bt := base.Add(time.Duration(b) * 100 * time.Millisecond)
		fail12 := (b == 4 || b == 5 || b == 12 || b == 13)
		for k := 0; k < 10; k++ {
			m.RecordDataOutcomeAt("r1", !fail12, 10*time.Millisecond, 1024, bt.Add(time.Duration(k)*5*time.Millisecond))
		}
		m.RecordDataOutcomeAt("r2", !fail12, 10*time.Millisecond, 1024, bt.Add(25*time.Millisecond))
		fail3 := (b == 7 || b == 17)
		m.RecordDataOutcomeAt("r3", !fail3, 10*time.Millisecond, 1024, bt.Add(50*time.Millisecond))
	}

	rho12 := m.ComputeLossCorrelation("r1", "r2")
	if rho12 < 0.90 {
		t.Fatalf("expected strong positive time-bucketed correlation (~1.0) under 10:1 rate skew, got %.3f", rho12)
	}
	rho13 := m.ComputeLossCorrelation("r1", "r3")
	if rho13 > 0.05 {
		t.Fatalf("expected near-zero/negative correlation for disjoint failure buckets, got %.3f", rho13)
	}

	// Hai cửa sổ thời gian tách rời hoàn toàn (> 10s sau) không được bị ghép nhầm
	m.AddRelayWithMeta("r4", "a4", "bbr", "AS3")
	later := base.Add(30 * time.Second)
	for b := 0; b < 10; b++ {
		bt := later.Add(time.Duration(b) * 100 * time.Millisecond)
		m.RecordDataOutcomeAt("r4", b%2 == 0, 10*time.Millisecond, 1024, bt)
	}
	if rho14 := m.ComputeLossCorrelation("r1", "r4"); rho14 != 0 {
		t.Fatalf("expected 0 correlation for completely disjoint time windows, got %.3f", rho14)
	}
}

func TestMesh_ByzantineQueueFeedback_ContinuousEWMA_ZeroGoodput_And_Backoff(t *testing.T) {
	m := NewRelayMesh(DefaultMeshConfig(), nil, nil)
	m.AddRelay("stealth", "127.0.0.1:9101")
	m.AddRelay("ewma-probe", "127.0.0.1:9102")
	m.AddRelay("honest", "127.0.0.1:9103")

	// 1. Stealth Byzantine: PLR = 8/58 ≈ 0.138 (<= 0.15) và reportedQ = 0.10, measuredGoodput = 0
	for i := 0; i < 58; i++ {
		delivered := !(i%7 == 0 && i > 0) // 8 drops rải đều -> không dính ConsecutiveFails >= 3
		m.RecordDataOutcome("stealth", delivered, 10*time.Millisecond, 10_000)
		m.RecordDataOutcome("ewma-probe", i%10 != 9, 10*time.Millisecond, 10_000) // PLR ≈ 0.10
		m.RecordDataOutcome("honest", i%50 != 49, 10*time.Millisecond, 10_000)    // PLR ≈ 0.02
	}

	if ok := m.ReportQueueFeedback("stealth", 0.10, 0); ok {
		t.Fatal("expected Byzantine detection for q=0.10 & measuredGoodput=0 (even when PLR < 0.15)")
	}

	// Kiểm tra Strike 1 backoff (~15s ±25% => [11s, 19s]) rồi đánh thêm 2 lần trên ewma-probe để kiểm tra leo thang backoff
	m.mu.RLock()
	stQ1 := time.Until(m.relays[0].QuarantinedUntil)
	m.mu.RUnlock()
	if stQ1 < 10*time.Second || stQ1 > 20*time.Second {
		t.Fatalf("expected strike-1 quarantine ~15s ±25%%, got %v", stQ1)
	}

	// 2. EWMA slow-poison: q = 0.22 (>= 0.20), goodput sụt 80% -> bwSignal = 0.80, discrepancy = 0.58
	_ = m.ReportQueueFeedback("ewma-probe", 0.22, 200_000)
	if ok := m.ReportQueueFeedback("ewma-probe", 0.22, 200_000); ok {
		t.Fatal("expected continuous EWMA detector to quarantine repeated q=0.22 lie")
	}
	m.mu.RLock()
	ewmaQ1 := time.Until(m.relays[1].QuarantinedUntil)
	m.mu.RUnlock()
	if ok := m.ReportQueueFeedback("ewma-probe", 0.22, 200_000); ok {
		t.Fatal("expected second EWMA strike to also reject")
	}
	m.mu.RLock()
	ewmaQ2 := time.Until(m.relays[1].QuarantinedUntil)
	m.mu.RUnlock()
	if ewmaQ2 <= ewmaQ1 {
		t.Fatalf("expected exponential backoff escalation on repeated Byzantine strike: strike1=%v strike2=%v", ewmaQ1, ewmaQ2)
	}

	// 3. Relay trung thực báo q=0.25 khớp băng thông thực tế 1_000_000 B/s
	if ok := m.ReportQueueFeedback("honest", 0.25, 1_000_000); !ok {
		t.Fatal("expected honest relay feedback to be accepted without false positive")
	}
}

func TestWebTunnelMeshTransport_PingDoesNotBlockSendMessage(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	relayAddr := "127.0.0.1:29999"
	wtTr := NewWebTunnelMeshTransportWithHandler([]rendezvous.RelayTunnel{
		{RelayAddr: relayAddr, Conn: c1},
	}, func(string, []byte) {})
	defer wtTr.Close()

	gotDataCh := make(chan string, 1)
	var srvWriteMu sync.Mutex
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		for {
			fType, _, payload, err := ReadMeshFrame(c2)
			if err != nil {
				return
			}
			switch fType {
			case meshFramePing:
				go func() {
					time.Sleep(250 * time.Millisecond)
					srvWriteMu.Lock()
					_ = WriteMeshFrame(c2, meshFramePong, 0.05, nil)
					srvWriteMu.Unlock()
				}()
			case meshFrameData:
				select {
				case gotDataCh <- string(payload):
				default:
				}
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	pingDone := make(chan error, 1)
	go func() {
		_, perr := wtTr.Ping(ctx, relayAddr)
		pingDone <- perr
	}()

	time.Sleep(25 * time.Millisecond) // Đảm bảo Ping đang kẹt chờ PONG từ server

	t0 := time.Now()
	if err := wtTr.SendMessage(ctx, relayAddr, []byte("non-blocked-data")); err != nil {
		t.Fatalf("SendMessage while Ping blocked failed: %v", err)
	}
	sendElapsed := time.Since(t0)
	if sendElapsed >= 100*time.Millisecond {
		t.Fatalf("SendMessage suffered HoL blocking behind slow Ping: took %v", sendElapsed)
	}

	select {
	case msg := <-gotDataCh:
		if msg != "non-blocked-data" {
			t.Fatalf("unexpected data payload: %q", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("server never received non-blocked DATA while Ping stalled")
	}

	if err := <-pingDone; err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
}

func TestRelayMesh_BatchOutcome_And_LossWindowFloor(t *testing.T) {
	m := NewRelayMesh(DefaultMeshConfig(), nil, nil)
	m.AddRelay("r1", "a1")

	// Giả lập 10 khối liên tiếp mỗi khối giao 9/10 shard (PLR 10%) -> r1 PHẢI giữ trạng thái hoạt động (không bị Offline giả)
	for b := 0; b < 10; b++ {
		m.RecordBatchOutcome("r1", 9, 1, 5*time.Millisecond, 9000)
	}
	relays := m.GetAllRelays()
	if relays[0].Status == RelayOffline {
		t.Fatalf("relay with 90%% shard delivery must not be marked Offline")
	}
	if relays[0].PacketLossRate < 0.09 {
		t.Fatalf("expected PacketLossRate floor >= 0.09, got %.4f", relays[0].PacketLossRate)
	}

	// Nhưng 3 lần mất sạch hoàn toàn liên tiếp (0 acked) vẫn chuyển sang RelayOffline chuẩn xác
	for i := 0; i < 3; i++ {
		m.RecordBatchOutcome("r1", 0, 4, 20*time.Millisecond, 0)
	}
	if m.GetAllRelays()[0].Status != RelayOffline {
		t.Fatalf("expected relay with 3 consecutive total batch blackouts to transition to RelayOffline")
	}
}

func TestRelayRoomHub_Bounds_TTLEviction_And_PeerTimeout(t *testing.T) {
	hub := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:                2,
		MaxPendingFramesPerRoom: 8,
		MaxPendingBytesPerRoom:  1024,
		MaxPeersPerRoom:         4,
		RoomIdleTTL:             2 * time.Second,
		EmptyRoomTTL:            70 * time.Millisecond,
		ReadTimeout:             350 * time.Millisecond,
		WriteTimeout:            60 * time.Millisecond,
		PeerSendQueueLen:        2,
	})
	handler := hub.Handler()

	// 1. MaxRooms & MaxPendingBytesPerRoom (chống OOM DoS)
	c1Client, c1Srv := net.Pipe()
	c1Done := make(chan struct{})
	go func() {
		defer close(c1Done)
		handler(c1Srv, "room-1")
	}()
	payload400 := bytes.Repeat([]byte("A"), 400)
	for i := 0; i < 3; i++ {
		if err := WriteMeshFrame(c1Client, meshFrameData, 0, payload400); err != nil {
			t.Fatalf("write room-1 frame %d failed: %v", i, err)
		}
	}
	time.Sleep(25 * time.Millisecond)
	if pb := hub.RoomPendingBytes("room-1"); pb != 800 {
		t.Fatalf("expected room-1 pending bytes capped at 800 (3rd 400B frame exceeds 1024B limit), got %d", pb)
	}

	c2Client, c2Srv := net.Pipe()
	c2Done := make(chan struct{})
	go func() {
		defer close(c2Done)
		handler(c2Srv, "room-2")
	}()
	defer func() {
		_ = c2Client.Close()
		<-c2Done
	}()
	if err := WriteMeshFrame(c2Client, meshFramePing, 0, nil); err != nil {
		t.Fatalf("write ping room-2 failed: %v", err)
	}
	_, _, _, err := ReadMeshFrame(c2Client)
	if err != nil {
		t.Fatalf("read pong room-2 failed: %v", err)
	}

	// Phòng thứ 3 vượt MaxRooms=2 -> bị đóng kết nối ngay lập tức
	c3Client, c3Srv := net.Pipe()
	c3Done := make(chan struct{})
	go func() {
		defer close(c3Done)
		handler(c3Srv, "room-3")
	}()
	<-c3Done
	_ = c3Client.Close()
	if cnt := hub.RoomCount(); cnt != 2 {
		t.Fatalf("expected RoomCount capped at 2, got %d", cnt)
	}

	// 2. Đóng peer cuối cùng của room-1 khi vẫn còn len(pending) > 0 -> EmptyRoomTTL dọn sạch phòng
	_ = c1Client.Close()
	<-c1Done
	time.Sleep(110 * time.Millisecond)
	if pb := hub.RoomPendingBytes("room-1"); pb != 0 {
		t.Fatalf("expected room-1 evicted after EmptyRoomTTL even with pending data, remaining pendingBytes=%d", pb)
	}
	if cnt := hub.RoomCount(); cnt != 1 {
		t.Fatalf("expected RoomCount == 1 after room-1 TTL eviction, got %d", cnt)
	}

	// 3. Stalled peer không gây HoL blocking cho peer khỏe mạnh & ReadTimeout thu hồi kết nối treo
	_ = c2Client.Close()
	<-c2Done

	sendC, sendS := net.Pipe()
	healthyC, healthyS := net.Pipe()
	stalledC, stalledS := net.Pipe()
	defer sendC.Close()
	defer healthyC.Close()
	defer stalledC.Close()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); handler(sendS, "room-hl") }()
	go func() { defer wg.Done(); handler(healthyS, "room-hl") }()
	go func() { defer wg.Done(); handler(stalledS, "room-hl") }()

	// Đợi cả 3 peer đăng ký vào phòng
	time.Sleep(25 * time.Millisecond)

	// stalledC KHÔNG bao giờ đọc; healthyC đọc liên tục 6 khung -> không bị HoL block
	healthyRecvCh := make(chan error, 1)
	go func() {
		_ = healthyC.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		for i := 0; i < 6; i++ {
			ft, _, _, rerr := ReadMeshFrame(healthyC)
			if rerr != nil || ft != meshFrameData {
				healthyRecvCh <- fmt.Errorf("frame %d err=%v ft=%d", i, rerr, ft)
				return
			}
		}
		healthyRecvCh <- nil
	}()

	for i := 0; i < 6; i++ {
		if werr := WriteMeshFrame(sendC, meshFrameData, 0, []byte(fmt.Sprintf("msg-%d", i))); werr != nil {
			t.Fatalf("sender write %d failed: %v", i, werr)
		}
	}
	if herr := <-healthyRecvCh; herr != nil {
		t.Fatalf("healthy peer suffered HoL blocking due to stalled peer: %v", herr)
	}

	// stalledC phải bị ReadTimeout/WriteTimeout đóng, sendC/healthyC im lặng -> ReadTimeout (150ms) đóng sạch toàn bộ
	doneWait := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneWait)
	}()
	select {
	case <-doneWait:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("hub peer handlers did not terminate on ReadTimeout / stalled peer eviction")
	}
}

func TestBlockCipher_And_SealOpenPayload_Security(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	var tid [16]byte
	rand.Read(tid[:])
	pt := []byte("secret-payload-for-block-cipher-coverage-2026")

	// Stateless SealBlockPayload / OpenBlockPayload
	if _, err := SealBlockPayload(key[:16], tid, 1, 0, pt); err == nil {
		t.Fatal("expected invalid key length error")
	}
	sealed, err := SealBlockPayload(key, tid, 2, 99, pt)
	if err != nil {
		t.Fatalf("SealBlockPayload: %v", err)
	}
	got, err := OpenBlockPayload(key, tid, 99, sealed)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("OpenBlockPayload failed: err=%v", err)
	}
	if _, err := OpenBlockPayload(key[:16], tid, 99, sealed); err == nil {
		t.Fatal("expected short key failure")
	}
	if _, err := OpenBlockPayload(key, tid, 99, []byte("short")); err != ErrBlockAEADFailed {
		t.Fatalf("expected ErrBlockAEADFailed for short sealed buffer, got %v", err)
	}
	if _, err := OpenBlockPayload(key, tid, 100, sealed); err != ErrBlockAEADFailed {
		t.Fatalf("expected ErrBlockAEADFailed on blockID mismatch, got %v", err)
	}

	// Stateful BlockCipher
	if _, err := NewBlockCipher(key[:8], tid, 1); err == nil {
		t.Fatal("expected NewBlockCipher invalid key error")
	}
	tx, err := NewBlockCipher(key, tid, 5)
	if err != nil {
		t.Fatalf("NewBlockCipher tx: %v", err)
	}
	rx, err := NewBlockCipher(key, tid, 5)
	if err != nil {
		t.Fatalf("NewBlockCipher rx: %v", err)
	}
	rxWrongStream, err := NewBlockCipher(key, tid, 6)
	if err != nil {
		t.Fatalf("NewBlockCipher rxWrongStream: %v", err)
	}
	defer rxWrongStream.Close()

	ct, err := tx.SealBlock(12, pt)
	if err != nil {
		t.Fatalf("SealBlock: %v", err)
	}
	if _, err := tx.SealBlock(12, pt); err == nil {
		t.Fatal("must reject duplicate blockID nonce reuse")
	}
	if _, err := rxWrongStream.OpenBlock(12, ct); err != ErrBlockAEADFailed {
		t.Fatalf("expected ErrBlockAEADFailed for streamID mismatch, got %v", err)
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0x80
	if _, err := rx.OpenBlock(12, tampered); err != ErrBlockAEADFailed {
		t.Fatalf("expected ErrBlockAEADFailed on 1-byte tamper, got %v", err)
	}
	if _, err := rx.OpenBlock(12, []byte("tiny")); err != ErrBlockAEADFailed {
		t.Fatalf("expected ErrBlockAEADFailed on short sealed input, got %v", err)
	}
	dec, err := rx.OpenBlock(12, ct)
	if err != nil || !bytes.Equal(dec, pt) {
		t.Fatalf("OpenBlock valid failed: err=%v", err)
	}

	_ = tx.Close()
	_ = rx.Close()
	if _, err := tx.SealBlock(13, pt); err == nil {
		t.Fatal("expected error calling SealBlock after Close")
	}
	if _, err := rx.OpenBlock(12, ct); err == nil {
		t.Fatal("expected error calling OpenBlock after Close")
	}
}

func TestMultipath_P0_ShadowLoss_ObserveAndLateShards_ZeroPhantomLoss(t *testing.T) {
	tr := NewMockTransport()
	tr.SetRelay("fast:443", 5*time.Millisecond, false)
	tr.SetRelay("slow:443", 50*time.Millisecond, false)
	mesh := NewRelayMesh(DefaultMeshConfig(), tr, nil)
	mesh.AddRelayWithMeta("fast", "fast:443", "quic", "AS1")
	mesh.AddRelayWithMeta("slow", "slow:443", "tcp-bbr", "AS2")
	mesh.ProbeAll(context.Background())

	sess, err := NewMultipathSessionWithKey(mesh, NewAdaptiveFECController(2.0), 2, bytes.Repeat([]byte("K"), 32))
	if err != nil {
		t.Fatalf("NewMultipathSessionWithKey: %v", err)
	}
	defer sess.Close()
	if err := sess.SetSessionKey(bytes.Repeat([]byte("M"), 32)); err != nil {
		t.Fatalf("SetSessionKey: %v", err)
	}
	sess.SetShadowLossAge(100 * time.Millisecond)

	// Block 1: Relay "fast" về trước 2 shard đủ k=2, Relay "slow" chậm hơn chưa về lúc ObserveBlockAck
	st1 := BlockStats{
		BlockID:        1,
		DataShards:     2,
		ParityShards:   2,
		ShardWireBytes: 2048,
		ShardRoutes: map[int]string{
			0: "fast", 1: "fast",
			2: "slow", 3: "slow",
		},
	}
	sess.ObserveBlockAck(st1, map[int]bool{0: true, 1: true}, 10*time.Millisecond)
	for _, rn := range mesh.GetAllRelays() {
		if rn.ID == "slow" && rn.PacketLossRate != 0 {
			t.Fatalf("PHANTOM LOSS BUG: slower healthy relay penalized immediately (PLR=%.4f)", rn.PacketLossRate)
		}
	}

	// Shard trễ từ "slow" tới qua RecordLateShards -> cập nhật EstimatedBW, PLR vẫn 0
	sess.RecordLateShards(1, map[int]bool{0: true, 1: true, 2: true, 3: true}, 55*time.Millisecond)
	var slowFound bool
	for _, rn := range mesh.GetAllRelays() {
		if rn.ID == "slow" {
			slowFound = true
			if rn.PacketLossRate != 0 || rn.EstimatedBW <= 0 {
				t.Fatalf("expected slow relay clean recovery via RecordLateShards: PLR=%.4f BW=%.1f", rn.PacketLossRate, rn.EstimatedBW)
			}
		}
	}
	if !slowFound {
		t.Fatal("slow relay missing")
	}

	// Block 2: Shard #3 trên "slow" mất thật và quá ShadowLossAge=100ms -> FlushExpiredShadowLosses chốt drop
	st2 := BlockStats{
		BlockID:        2,
		DataShards:     2,
		ParityShards:   2,
		ShardWireBytes: 2048,
		ShardRoutes: map[int]string{
			0: "fast", 1: "fast",
			2: "slow", 3: "slow",
		},
	}
	sess.ObserveBlockAck(st2, map[int]bool{0: true, 1: true, 2: true}, 10*time.Millisecond)
	time.Sleep(115 * time.Millisecond)
	if flushed := sess.FlushExpiredShadowLosses(time.Now()); flushed != 1 {
		t.Fatalf("expected 1 expired shadow loss flushed for genuinely missing shard #3, got %d", flushed)
	}
	for _, rn := range mesh.GetAllRelays() {
		if rn.ID == "slow" && rn.PacketLossRate <= 0 {
			t.Fatal("expected slow relay PacketLossRate > 0 after genuine shadow expiration")
		}
	}
}

func TestMesh_P1_MARS_QueueSlopeRegression_BWTrend_And_CWND(t *testing.T) {
	tr := NewMockTransport()
	tr.SetRelay("r1", 8*time.Millisecond, false)
	tr.SetRelay("r2", 12*time.Millisecond, false)
	m := NewRelayMesh(DefaultMeshConfig(), tr, nil)
	m.AddRelay("r1", "r1")
	m.AddRelay("r2", "r2")

	// 1. Nhiễu dao động nhỏ quanh 0.52 -> hồi quy MARS phải kẹp slope nhỏ (< 0.10)
	base := time.Unix(1700000100, 0)
	m.mu.Lock()
	r1 := m.relays[0]
	for i, q := range []float64{0.50, 0.56, 0.49, 0.53} {
		updateQueueSlopeMARS(r1, q, base.Add(time.Duration(i)*20*time.Millisecond))
	}
	noisySlope := r1.QueueSlope
	if math.Abs(noisySlope) >= 0.10 {
		m.mu.Unlock()
		t.Fatalf("expected MARS regression to dampen oscillatory queue noise (<0.10), got %.4f", noisySlope)
	}
	// Xu hướng tăng thực [0.50, 0.65, 0.80, 0.92] -> slope > 0.10
	r1.qsfSamples = nil
	for i, q := range []float64{0.50, 0.65, 0.80, 0.92} {
		updateQueueSlopeMARS(r1, q, base.Add(time.Duration(i)*20*time.Millisecond))
	}
	risingSlope := r1.QueueSlope
	m.mu.Unlock()
	if risingSlope <= 0.10 {
		t.Fatalf("expected strong positive MARS QueueSlope > 0.10 on monotonic rise, got %.4f", risingSlope)
	}

	// 2. MARS MaxBWSafetyRatio 1.30 kẹp spike đột biến không đơn điệu
	m.RecordBatchOutcome("r1", 1, 0, 10*time.Millisecond, 10000) // ~1 MB/s
	m.RecordBatchOutcome("r1", 1, 0, 12*time.Millisecond, 10000) // ~0.83 MB/s (giảm nhẹ -> trend != Increasing)
	m.RecordBatchOutcome("r1", 1, 0, 1*time.Millisecond, 10000)  // spike 10 MB/s giả!
	bw := m.GetAllRelays()[0].EstimatedBW
	if bw > 2_000_000 {
		t.Fatalf("expected MaxBWSafetyRatio trend gating to clamp 10x spike, got EstimatedBW=%.1f", bw)
	}

	// 3. ACK-clocked CWND AIMD trên MultipathSession (dùng mesh sạch trước, sau đó kiểm tra giảm cwnd khi nghẽn/mất)
	cleanTr := NewMockTransport()
	cleanTr.SetRelay("c1", 8*time.Millisecond, false)
	cleanTr.SetRelay("c2", 12*time.Millisecond, false)
	mClean := NewRelayMesh(DefaultMeshConfig(), cleanTr, nil)
	mClean.AddRelay("c1", "c1")
	mClean.AddRelay("c2", "c2")

	sess := NewMultipathSession(mClean, NewAdaptiveFECController(2.0), 2)
	defer sess.Close()
	sess.SetWindowBounds(4, 2, 16)
	if w := sess.RecommendedWindow(); w != 4 {
		t.Fatalf("expected initial window 4, got %d", w)
	}
	dummyStats := BlockStats{BlockID: 9, DataShards: 2, ShardWireBytes: 1024, ShardRoutes: map[int]string{0: "c1", 1: "c2"}}
	for i := 0; i < 20; i++ {
		sess.RecordBlockAck(dummyStats, map[int]bool{0: true, 1: true}, 10*time.Millisecond)
	}
	if w := sess.RecommendedWindow(); w <= 4 {
		t.Fatalf("expected ACK-clocked window growth above 4, got %d", w)
	}
	beforeDrop := sess.RecommendedWindow()
	sess.RecordBlockAck(dummyStats, map[int]bool{0: true}, 10*time.Millisecond) // drop shard 1
	if w := sess.RecommendedWindow(); w >= beforeDrop {
		t.Fatalf("expected multiplicative decrease on shard drop: before=%d after=%d", beforeDrop, w)
	}
}

func TestWebTunnelTransport_P0_P1_TurboTunnelRedial_PriorityPing_And_RoomHubDoS(t *testing.T) {
	// 1. TurboTunnel transparent redial + Priority Ping + ShapedConn
	var wtKey [32]byte
	rand.Read(wtKey[:])

	var rxMu sync.Mutex
	var rxCount int
	var connsMu sync.Mutex
	var srvConns []net.Conn
	inner := NewRelayMeshServerHandler(func() float64 { return 0.15 }, func(_ string, _ []byte) {
		rxMu.Lock()
		rxCount++
		rxMu.Unlock()
	})
	wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), func(c net.Conn, sid string) {
		connsMu.Lock()
		srvConns = append(srvConns, c)
		connsMu.Unlock()
		inner(c, sid)
	})
	wtSrv.EnableDynamicPath(true)
	wtSrv.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 2 * 1024 * 1024})
	ts := httptest.NewTLSServer(wtSrv)
	defer func() {
		wtSrv.Close()
		ts.Close()
	}()

	addr := strings.TrimPrefix(ts.URL, "https://")
	pin, _ := x509MarshalSPKI(ts)
	cli := rendezvous.NewClient(nil, []string{addr})
	defer cli.Close()
	cli.SetAllowPrivateAddrs(true)
	cli.SetWebTunnelKey(wtKey)
	cli.SetUseDynamicPath(true)
	cli.SetTrafficShaping(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 2 * 1024 * 1024})
	cli.SetRelayPins(map[string][32]byte{addr: pin})

	var sid [16]byte
	rand.Read(sid[:])
	tk := ddr.Ticket{SessionID: sid, RelayAddrs: []string{addr}, RelayPubKey: pin, PeerPubKey: pin, ExpiresAt: time.Now().Add(time.Minute).Unix()}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	wtTr := NewWebTunnelMeshTransportWithHandler(nil, func(string, []byte) {})
	wtTr.SetShaperConfig(false, rendezvous.DefaultShaperConfig())
	wtTr.SetDialFunc(func(dCtx context.Context, target string) (net.Conn, error) {
		return cli.DialRelay(dCtx, tk, target)
	})
	defer wtTr.Close()

	if rtt, err := wtTr.Ping(ctx, addr); err != nil || rtt <= 0 {
		t.Fatalf("Priority Ping over ShapedConn failed: rtt=%v err=%v", rtt, err)
	}
	if err := wtTr.SendMessage(ctx, addr, []byte("first-frame")); err != nil {
		t.Fatalf("first SendMessage failed: %v", err)
	}

	// Đột ngột đóng kết nối WebTunnel phía server -> TurboTunnel phải tự gỡ entry chết và redial lại thành công!
	connsMu.Lock()
	for _, c := range srvConns {
		_ = c.Close()
	}
	connsMu.Unlock()
	time.Sleep(35 * time.Millisecond)

	if err := wtTr.SendMessage(ctx, addr, []byte("redialed-frame")); err != nil {
		t.Fatalf("TurboTunnel SendMessage transparent redial failed: %v", err)
	}

	// 2. RelayRoomHub Per-IP Cap & Stale Waiting Room Eviction + PurgeExpired
	hub := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:                2,
		MaxRoomsPerIP:           1,
		WaitingRoomTTL:          30 * time.Millisecond,
		EmptyRoomTTL:            30 * time.Millisecond,
		RoomIdleTTL:             time.Second,
		ReadTimeout:             time.Second,
		WriteTimeout:            100 * time.Millisecond,
		MaxPendingFramesPerRoom: 8,
		MaxPendingBytesPerRoom:  4096,
		MaxPeersPerRoom:         4,
		PeerSendQueueLen:        4,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	var acceptWG sync.WaitGroup
	acceptLoopDone := make(chan struct{})
	handler := hub.Handler()
	go func() {
		defer close(acceptLoopDone)
		roomSeq := 0
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			roomSeq++
			rName := fmt.Sprintf("tcp-room-%d", roomSeq)
			acceptWG.Add(1)
			go func(conn net.Conn, id string) {
				defer acceptWG.Done()
				handler(conn, id)
			}(c, rName)
		}
	}()

	tc1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tc1: %v", err)
	}
	time.Sleep(25 * time.Millisecond)

	// Kết nối thứ 2 cùng IP 127.0.0.1 vượt MaxRoomsPerIP=1 -> bị đóng
	tc2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tc2: %v", err)
	}
	_ = tc2.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var tmp [8]byte
	if _, rerr := tc2.Read(tmp[:]); rerr == nil {
		t.Fatal("expected MaxRoomsPerIP=1 to reject second room from same IP")
	}
	_ = tc2.Close()
	_ = tc1.Close()
	_ = ln.Close()
	<-acceptLoopDone
	acceptWG.Wait()

	// Tạo hub thứ 2 qua net.Pipe kiểm chứng WaitingRoomTTL eviction khi MaxRooms=1
	hubWait := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:       1,
		WaitingRoomTTL: 30 * time.Millisecond,
		ReadTimeout:    500 * time.Millisecond,
	})
	hWait := hubWait.Handler()
	w1C, w1S := net.Pipe()
	w1Done := make(chan struct{})
	go func() { defer close(w1Done); hWait(w1S, "stale-waiting") }()
	defer w1C.Close()
	time.Sleep(45 * time.Millisecond) // Đợi quá WaitingRoomTTL=30ms

	w2C, w2S := net.Pipe()
	w2Done := make(chan struct{})
	go func() { defer close(w2Done); hWait(w2S, "new-room") }()
	defer w2C.Close()
	<-w1Done // stale-waiting phải bị thu hồi nhường chỗ cho new-room
	if err := WriteMeshFrame(w2C, meshFramePing, 0, nil); err != nil {
		t.Fatalf("expected new-room admitted after evicting stale waiting room: %v", err)
	}
	if _, _, _, err := ReadMeshFrame(w2C); err != nil {
		t.Fatalf("expected PONG on admitted new-room: %v", err)
	}
	_ = hubWait.PurgeExpired()
	_ = NewRelayRoomHub()
}

type runtimeMockQTransport struct {
	*MockTransport
	queues map[string]float64
}

func (r *runtimeMockQTransport) LastQueueOccupancy(addr string) (float64, bool) {
	q, ok := r.queues[addr]
	return q, ok
}

func TestRelayRoomHub_P0_PairedPeerBackpressure_QueueQ_And_MARS(t *testing.T) {
	hub := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:                16,
		MaxRoomsPerIP:           16,
		MaxPendingFramesPerRoom: 16,
		MaxPendingBytesPerRoom:  1024 * 1024,
		MaxPeersPerRoom:         4,
		PeerSendQueueLen:        8,
		ReadTimeout:             2 * time.Second,
		WriteTimeout:            2 * time.Second,
	})
	h := hub.Handler()

	txClient, txSrv := net.Pipe()
	rxClient, rxSrv := net.Pipe()
	defer txClient.Close()
	defer rxClient.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); h(txSrv, "paired-backpressure-room") }()
	go func() { defer wg.Done(); h(rxSrv, "paired-backpressure-room") }()

	// Đợi cả 2 peer đăng ký vào phòng (loại bỏ cur.pending)
	time.Sleep(25 * time.Millisecond)

	wtTr := NewWebTunnelMeshTransportWithHandler([]rendezvous.RelayTunnel{
		{RelayAddr: "hub-r1", Conn: txClient, RTT: 5 * time.Millisecond},
	}, nil)
	wtTr.SetShaperConfig(false, rendezvous.DefaultShaperConfig())
	defer wtTr.Close()

	mesh := NewRelayMesh(DefaultMeshConfig(), wtTr, nil)
	mesh.AddRelay("r1", "hub-r1")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Lần Ping đầu tiên khi hàng đợi trống: q == 0.0
	mesh.ProbeAll(ctx)
	if q0 := mesh.GetAllRelays()[0].QueueOccupancy; q0 != 0.0 {
		t.Fatalf("expected initial paired idle queue q=0.0, got %.4f", q0)
	}

	// Đầu nhận rxClient cố tình không đọc (slow/stalled receiver) trong khi Sender bơm 8 khung dữ liệu -> sendCh đạt >= 7/8 = 0.875 >= qHigh (0.8)
	payload := bytes.Repeat([]byte("D"), 64)
	for i := 0; i < 8; i++ {
		if err := wtTr.SendMessage(ctx, "hub-r1", payload); err != nil {
			t.Fatalf("SendMessage %d failed: %v", i, err)
		}
	}
	time.Sleep(25 * time.Millisecond)

	mesh.ProbeAll(ctx)
	rel := mesh.GetAllRelays()[0]
	if rel.QueueOccupancy <= 0.5 {
		t.Fatalf("expected paired RelayRoomHub Ping to report q > 0.5 under slow receiver backpressure, got q=%.4f", rel.QueueOccupancy)
	}
	if rel.QueueSlope <= 0 {
		t.Fatalf("expected positive QueueSlope after paired queue buildup, got slope=%.4f", rel.QueueSlope)
	}

	// Kiểm chứng UpdateMARSRate tự động giảm tốc độ gửi khi q > 0.5 và QueueSlope > 0
	const baseRate = 1_000_000.0
	reducedRate := UpdateMARSRate(baseRate, baseRate, rel.QueueOccupancy, rel.QueueSlope, false)
	if reducedRate >= baseRate {
		t.Fatalf("expected UpdateMARSRate to throttle send rate below %.0f under q=%.3f slope=%.3f, got %.0f",
			baseRate, rel.QueueOccupancy, rel.QueueSlope, reducedRate)
	}

	// Giải phóng rxClient để goroutine RelayRoomHub kết thúc sạch dưới -race
	_ = rxClient.Close()
	_ = txClient.Close()
	_ = wtTr.Close()
	wg.Wait()
}

func TestMesh_P0_RuntimeProbeAll_And_ObserveBlockAck_AutoQuarantinesByzantine(t *testing.T) {
	tr := &runtimeMockQTransport{
		MockTransport: NewMockTransport(),
		queues: map[string]float64{
			"good-addr": 0.0,
			"bad-addr":  0.0, // Kẻ tấn công Byzantine luôn khai q=0.0
		},
	}
	tr.SetRelay("good-addr", 8*time.Millisecond, false)
	tr.SetRelay("bad-addr", 6*time.Millisecond, false)

	cfg := DefaultMeshConfig()
	cfg.HeartbeatInterval = 10 * time.Second // Chỉ chạy ProbeAll chủ động trong test
	mesh := NewRelayMesh(cfg, tr, nil)
	mesh.AddRelay("good", "good-addr")
	mesh.AddRelay("bad", "bad-addr")

	sess := NewMultipathSession(mesh, NewAdaptiveFECController(2.0), 2)
	defer sess.Close()
	sess.SetShadowLossAge(20 * time.Millisecond)

	// Ghi nhận dữ liệu thực qua ObserveBlockAck: "good" giao 10/10 sạch, "bad" vứt 40% (nhận 6/10, mất 4/10)
	routes := make(map[int]string, 20)
	recv := make(map[int]bool, 16)
	for i := 0; i < 10; i++ {
		routes[i] = "good"
		recv[i] = true
	}
	for i := 10; i < 20; i++ {
		routes[i] = "bad"
		if i < 16 {
			recv[i] = true
		}
	}
	sess.ObserveBlockAck(BlockStats{
		BlockID:        1,
		DataShards:     12,
		ParityShards:   8,
		ShardWireBytes: 2048,
		ShardRoutes:    routes,
	}, recv, 30*time.Millisecond) // ackRTT >= shadowLossAge(20ms) -> chốt drop trực tiếp qua vòng đời thực tế

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Gọi ProbeAll() runtime — KHÔNG gọi tay ReportQueueFeedback()
	mesh.ProbeAll(ctx)

	now := time.Now()
	relays := mesh.GetAllRelays()
	var goodRel, badRel *RelayNode
	for i := range relays {
		if relays[i].ID == "good" {
			goodRel = &relays[i]
		} else if relays[i].ID == "bad" {
			badRel = &relays[i]
		}
	}
	if goodRel == nil || badRel == nil {
		t.Fatal("missing relays")
	}
	if goodRel.Status != RelayHealthy || !goodRel.QuarantinedUntil.IsZero() {
		t.Fatalf("expected honest 'good' relay healthy and unquarantined, got status=%v qUntil=%v PLR=%.2f",
			goodRel.Status, goodRel.QuarantinedUntil, goodRel.PacketLossRate)
	}
	if badRel.Status != RelayDegraded || !badRel.QuarantinedUntil.After(now) {
		t.Fatalf("expected Byzantine 'bad' relay (PONG q=0, 40%% drops) auto-quarantined by ProbeAll, got status=%v qUntil=%v PLR=%.2f",
			badRel.Status, badRel.QuarantinedUntil, badRel.PacketLossRate)
	}
}

func TestBlockCipher_P2_SlidingBitsetO1_3000Blocks(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	var tid [16]byte
	rand.Read(tid[:])

	tx, err := NewBlockCipher(key, tid, 7)
	if err != nil {
		t.Fatalf("NewBlockCipher tx: %v", err)
	}
	defer tx.Close()
	rx, err := NewBlockCipher(key, tid, 7)
	if err != nil {
		t.Fatalf("NewBlockCipher rx: %v", err)
	}
	defer rx.Close()

	// Tuần tự + lệch thứ tự nhẹ (chẵn trước lẻ sau trong cửa sổ 1024) cho 3.000 khối -> O(1) bộ nhớ 128B
	order := make([]uint64, 0, 3000)
	for i := uint64(0); i < 3000; i += 2 {
		order = append(order, i+1, i)
	}
	for _, id := range order {
		pt := []byte(fmt.Sprintf("block-%d", id))
		ct, serr := tx.SealBlock(id, pt)
		if serr != nil {
			t.Fatalf("SealBlock(%d) failed: %v", id, serr)
		}
		got, oerr := rx.OpenBlock(id, ct)
		if oerr != nil || !bytes.Equal(got, pt) {
			t.Fatalf("OpenBlock(%d) mismatch: err=%v", id, oerr)
		}
	}

	// Trùng lặp trong cửa sổ [max-1023, max] bị từ chối
	if _, err := tx.SealBlock(2500, []byte("dup")); err == nil {
		t.Fatal("expected duplicate blockID 2500 within sliding window to be rejected")
	}
	// Block quá cũ ngoài cửa sổ (< max-1023 = 1976) bị từ chối
	if _, err := tx.SealBlock(100, []byte("too-old")); err == nil {
		t.Fatal("expected stale blockID 100 outside sliding window to be rejected")
	}
	// Sau Close phải từ chối mọi thao tác
	_ = tx.Close()
	if _, err := tx.SealBlock(3001, []byte("closed")); err == nil {
		t.Fatal("expected SealBlock after Close to fail")
	}

	// Kiểm tra MED-05: OpenBlock từ chối phát lại (replay) trong cửa sổ [max-1023, max], từ chối khối quá cũ ngoài cửa sổ,
	// và gói giả mạo KHÔNG làm ô nhiễm cửa sổ khóa mất gói thật tiếp theo.
	rxReplay, err := NewBlockCipher(key, tid, 9)
	if err != nil {
		t.Fatalf("NewBlockCipher rxReplay: %v", err)
	}
	defer rxReplay.Close()
	txReplay, err := NewBlockCipher(key, tid, 9)
	if err != nil {
		t.Fatalf("NewBlockCipher txReplay: %v", err)
	}
	defer txReplay.Close()

	ctFirst, _ := txReplay.SealBlock(1500, []byte("first-msg"))
	forged := append([]byte(nil), ctFirst...)
	forged[len(forged)-1] ^= 0x3C
	if _, rerr := rxReplay.OpenBlock(1500, forged); rerr != ErrBlockAEADFailed {
		t.Fatalf("expected ErrBlockAEADFailed for forged ct, got %v", rerr)
	}
	// Bản mã thật vẫn giải mã thành công sau khi gói giả thất bại
	if got, oerr := rxReplay.OpenBlock(1500, ctFirst); oerr != nil || string(got) != "first-msg" {
		t.Fatalf("forged packet poisoned OpenBlock replay window: err=%v", oerr)
	}
	// Phát lại cùng bản mã thật phải bị từ chối bằng ErrBlockReplay
	if _, rerr := rxReplay.OpenBlock(1500, ctFirst); rerr != ErrBlockReplay {
		t.Fatalf("expected ErrBlockReplay on duplicate OpenBlock, got %v", rerr)
	}
	// Trượt cửa sổ tới 3000 -> khối cũ 1500 bị từ chối trước cả GCM
	ctFar, _ := txReplay.SealBlock(3000, []byte("far-msg"))
	if got, oerr := rxReplay.OpenBlock(3000, ctFar); oerr != nil || string(got) != "far-msg" {
		t.Fatalf("OpenBlock far failed: err=%v", oerr)
	}
	if _, rerr := rxReplay.OpenBlock(1500, ctFirst); rerr != ErrBlockReplay {
		t.Fatalf("expected ErrBlockReplay on out-of-window blockID 1500, got %v", rerr)
	}
}

func TestWebTunnelMeshTransport_Ping_RedialOnSilentBlackhole(t *testing.T) {
	var attempts atomic.Int32
	wtTr := NewWebTunnelMeshTransportWithHandler(nil, func(_ string, _ []byte) {})
	defer wtTr.Close()

	var connsMu sync.Mutex
	var toClose []net.Conn
	defer func() {
		connsMu.Lock()
		for _, c := range toClose {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()

	wtTr.SetDialFunc(func(_ context.Context, addr string) (net.Conn, error) {
		n := attempts.Add(1)
		c1, c2 := net.Pipe()
		connsMu.Lock()
		toClose = append(toClose, c1, c2)
		connsMu.Unlock()
		if n == 1 {
			// Lần quay số đầu tiên: hố đen TCP im lặng (đọc bỏ mọi byte, không bao giờ gửi PONG)
			go func() {
				buf := make([]byte, 512)
				for {
					if _, err := c2.Read(buf); err != nil {
						return
					}
				}
			}()
			return c1, nil
		}
		// Lần quay số thứ 2 (redial sau timeout): máy chủ phản hồi PONG bình thường với q = 0.25
		go NewRelayMeshServerHandler(func() float64 { return 0.25 }, nil)(c2, "room")
		return c1, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	rtt, err := wtTr.Ping(ctx, "relay-blackhole:443")
	if err != nil {
		t.Fatalf("expected Ping to detect silent TCP blackhole and redial cleanly, got: %v (attempts=%d)", err, attempts.Load())
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected >= 2 dial attempts (blackhole + redial), got %d", attempts.Load())
	}
	if rtt <= 0 {
		t.Fatalf("expected positive RTT on recovered redial ping, got %v", rtt)
	}
	if q, ok := wtTr.LastQueueOccupancy("relay-blackhole:443"); !ok || math.Abs(q-0.25) > 0.01 {
		t.Fatalf("expected recovered PONG q=0.25, got q=%.4f ok=%v", q, ok)
	}
}

func TestRelayRoomHub_P2_GracefulSheddingWhenPeerQueueFull_PreservesSessionAndReportsQ1(t *testing.T) {
	hub := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:                8,
		MaxPendingFramesPerRoom: 8,
		MaxPendingBytesPerRoom:  64 * 1024,
		MaxPeersPerRoom:         4,
		RoomIdleTTL:             2 * time.Second,
		EmptyRoomTTL:            100 * time.Millisecond,
		ReadTimeout:             800 * time.Millisecond,
		WriteTimeout:            300 * time.Millisecond,
		PeerSendQueueLen:        4,
	})
	handler := hub.Handler()

	txC, txS := net.Pipe()
	rxC, rxS := net.Pipe()
	defer txC.Close()
	defer rxC.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); handler(txS, "shed-room") }()
	go func() { defer wg.Done(); handler(rxS, "shed-room") }()

	time.Sleep(20 * time.Millisecond)

	// Bơm 10 khung DATA khi rxC chưa đọc để tràn PeerSendQueueLen=4 -> graceful drop thay vì cắt socket ngay
	for i := 0; i < 10; i++ {
		if err := WriteMeshFrame(txC, meshFrameData, 0, []byte(fmt.Sprintf("frame-%02d", i))); err != nil {
			t.Fatalf("sender WriteMeshFrame %d failed (room should stay alive during graceful shed): %v", i, err)
		}
	}
	time.Sleep(25 * time.Millisecond)

	// Sender vẫn PING/PONG sống bình thường và nhận q == 1.0 cảnh báo tràn tải MARS!
	if err := WriteMeshFrame(txC, meshFramePing, 0, nil); err != nil {
		t.Fatalf("PING failed on room with shed data queue: %v", err)
	}
	fType, qVal, _, err := ReadMeshFrame(txC)
	if err != nil || fType != meshFramePong {
		t.Fatalf("expected PONG after graceful queue shed, got fType=%d err=%v", fType, err)
	}
	if qVal < 0.99 {
		t.Fatalf("expected PONG q=1.0 under saturated sendCh before shedding closes socket, got %.4f", qVal)
	}

	// Giải phóng rxC đọc các khung đã giữ để ReadTimeout/Close dọn sạch goroutine
	_ = rxC.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 512)
	for i := 0; i < 5; i++ {
		if _, _, _, rerr := ReadMeshFrame(rxC); rerr != nil {
			break
		}
	}
	_ = buf
	_ = txC.Close()
	_ = rxC.Close()
	wg.Wait()
}

func TestWebTunnelMeshTransport_HIGH01_PingAndPriorityThroughShapedRelayRoomHub(t *testing.T) {
	hub := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:                8,
		MaxPendingFramesPerRoom: 32,
		MaxPendingBytesPerRoom:  4 * 1024 * 1024,
		MaxPeersPerRoom:         4,
		RoomIdleTTL:             10 * time.Second,
		EmptyRoomTTL:            time.Second,
		ReadTimeout:             10 * time.Second,
		WriteTimeout:            5 * time.Second,
		PeerSendQueueLen:        16,
	})
	handler := hub.Handler()

	dialTCPPair := func() (net.Conn, net.Conn) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()
		srvCh := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			srvCh <- c
		}()
		cliConn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("net.Dial: %v", err)
		}
		srvConn := <-srvCh
		return cliConn, srvConn
	}

	txRawCli, txRawSrv := dialTCPPair()
	rxRawCli, rxRawSrv := dialTCPPair()

	shapeCfg := rendezvous.ShaperConfig{
		CellSize:    512,
		BytesPerSec: 128 * 1024, // 128 KiB/s -> 48 KiB mất ~375ms trên ShapedConn nếu không có priority lane
		JitterMax:   0,
		BurstCells:  1,
	}
	txSrvShaped := rendezvous.NewShapedConn(txRawSrv, shapeCfg)
	rxSrvShaped := rendezvous.NewShapedConn(rxRawSrv, shapeCfg)
	rxCliShaped := rendezvous.NewShapedConn(rxRawCli, shapeCfg)
	defer rxCliShaped.Close()

	var hubWg sync.WaitGroup
	hubWg.Add(2)
	go func() { defer hubWg.Done(); handler(txSrvShaped, "high01-shaped-room") }()
	go func() { defer hubWg.Done(); handler(rxSrvShaped, "high01-shaped-room") }()

	// Kênh đọc liên tục ở Receiver + kênh bắt gói priority ACK
	rxDataCount := 0
	var rxMu sync.Mutex
	gotPrioCh := make(chan string, 4)
	rxCliShaped.SetPriorityHandler(func(raw []byte) {
		if _, _, p, ok := parsePriorityMeshFrame(raw); ok {
			gotPrioCh <- string(p)
		}
	})
	rxDone := make(chan struct{})
	go func() {
		defer close(rxDone)
		for {
			_, _, _, rerr := ReadMeshFrame(rxCliShaped)
			if rerr != nil {
				return
			}
			rxMu.Lock()
			rxDataCount++
			rxMu.Unlock()
		}
	}()

	wtTr := NewWebTunnelMeshTransportWithHandler([]rendezvous.RelayTunnel{
		{RelayAddr: "hub-shaped:443", Conn: txRawCli, RTT: 2 * time.Millisecond},
	}, func(string, []byte) {})
	wtTr.SetShaperConfig(true, shapeCfg)
	// Wrap lại kết nối txRawCli thông qua Remove/Dial hoặc tạo wtTr sau khi bật SetShaperConfig:
	_ = wtTr.Close()
	txRawCli, txRawSrv = dialTCPPair()
	rxRawCli2, rxRawSrv2 := dialTCPPair()
	txSrv2 := rendezvous.NewShapedConn(txRawSrv, shapeCfg)
	rxSrv2 := rendezvous.NewShapedConn(rxRawSrv2, shapeCfg)
	rxCli2 := rendezvous.NewShapedConn(rxRawCli2, shapeCfg)
	defer rxCli2.Close()

	_ = rxCliShaped.Close()
	_ = txSrvShaped.Close()
	_ = rxSrvShaped.Close()
	hubWg.Wait()
	<-rxDone

	var hubWg2 sync.WaitGroup
	hubWg2.Add(2)
	go func() { defer hubWg2.Done(); handler(txSrv2, "high01-shaped-room-2") }()
	go func() { defer hubWg2.Done(); handler(rxSrv2, "high01-shaped-room-2") }()

	gotPrioCh2 := make(chan string, 4)
	rxCli2.SetPriorityHandler(func(raw []byte) {
		if _, _, p, ok := parsePriorityMeshFrame(raw); ok {
			gotPrioCh2 <- string(p)
		}
	})
	rxDone2 := make(chan struct{})
	go func() {
		defer close(rxDone2)
		for {
			fType, _, _, rerr := ReadMeshFrame(rxCli2)
			if rerr != nil {
				return
			}
			if fType == meshFrameData {
				rxMu.Lock()
				rxDataCount++
				rxMu.Unlock()
			}
		}
	}()

	txCliShaped := rendezvous.NewShapedConn(txRawCli, shapeCfg)
	wtTr2 := NewWebTunnelMeshTransportWithHandler([]rendezvous.RelayTunnel{
		{RelayAddr: "hub-shaped:443", Conn: txCliShaped, RTT: 2 * time.Millisecond},
	}, func(string, []byte) {})
	defer wtTr2.Close()

	time.Sleep(20 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Bão hòa kênh bằng 2 khối 32 KiB (>500 ms tổng thời gian pace)
	bulkErr := make(chan error, 1)
	go func() {
		bulk := bytes.Repeat([]byte("B"), 32*1024)
		if err := wtTr2.SendMessage(ctx, "hub-shaped:443", bulk); err != nil {
			bulkErr <- err
			return
		}
		bulkErr <- wtTr2.SendMessage(ctx, "hub-shaped:443", bulk)
	}()

	time.Sleep(40 * time.Millisecond)

	// Đo Ping qua toàn bộ WebTunnelMeshTransport + ShapedConn + RelayRoomHub giữa cơn bão dữ liệu
	t0 := time.Now()
	rtt, err := wtTr2.Ping(ctx, "hub-shaped:443")
	pingElapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("Ping under saturated ShapedConn + RelayRoomHub failed: %v", err)
	}
	if pingElapsed > 80*time.Millisecond {
		t.Fatalf("Ping suffered HoL blocking across WebTunnelMeshTransport+RelayRoomHub: elapsed=%v (rtt=%v)", pingElapsed, rtt)
	}

	if err := wtTr2.SendPriorityMessage(ctx, "hub-shaped:443", []byte("PRIO-ACK-OK")); err != nil {
		t.Fatalf("SendPriorityMessage under saturation failed: %v", err)
	}
	select {
	case pMsg := <-gotPrioCh2:
		if pMsg != "PRIO-ACK-OK" {
			t.Fatalf("unexpected priority payload: %q", pMsg)
		}
	case <-time.After(120 * time.Millisecond):
		t.Fatal("priority message did not preempt bulk pacing inside RelayRoomHub")
	}

	if err := <-bulkErr; err != nil {
		t.Fatalf("bulk SendMessage failed: %v", err)
	}
	_ = wtTr2.Close()
	_ = rxCli2.Close()
	_ = txCliShaped.Close()
	_ = txSrv2.Close()
	_ = rxSrv2.Close()
	hubWg2.Wait()
	<-rxDone2
}

func TestRelayMesh_HIGH02_SuppressHeartbeatWhenActiveStillDetectsStealthByzantine(t *testing.T) {
	tr := &runtimeMockQTransport{
		MockTransport: NewMockTransport(),
		queues: map[string]float64{
			"good-addr":    0.0,
			"stealth-addr": 0.0, // Kẻ thù báo cáo q=0.0 giả, 0% packet loss, chỉ bóp băng thông còn ~10%
		},
	}
	tr.SetRelay("good-addr", 5*time.Millisecond, false)
	tr.SetRelay("stealth-addr", 5*time.Millisecond, false)

	cfg := DefaultMeshConfig()
	// GIỮ NGUYÊN SuppressHeartbeatWhenActive = true (mặc định production)
	cfg.SuppressHeartbeatWhenActive = true
	cfg.HeartbeatInterval = 30 * time.Millisecond
	mesh := NewRelayMesh(cfg, tr, nil)
	mesh.AddRelay("good", "good-addr")
	mesh.AddRelay("stealth", "stealth-addr")

	// Thiết lập baseline EstimatedBW ~ 100 KB/s trên cả 2 relay qua hoạt động dữ liệu sạch
	for i := 0; i < 6; i++ {
		mesh.RecordBatchOutcome("good", 4, 0, 40*time.Millisecond, 4096)
		mesh.RecordBatchOutcome("stealth", 4, 0, 40*time.Millisecond, 4096)
	}
	// Kích hoạt probe lần đầu
	ctx := context.Background()
	mesh.ProbeAll(ctx)

	// Stealth relay giữ Status=RelayHealthy (drop=0), nhưng bóp goodput còn ~8% (800 B / 100ms) và liên tục giữ LastDataActivity mới!
	// Với lỗi HIGH-02 trước đây, SuppressHeartbeatWhenActive=true khiến ProbeAll bỏ qua mãi mãi.
	for round := 0; round < 5; round++ {
		mesh.RecordBatchOutcome("good", 4, 0, 40*time.Millisecond, 4096)
		mesh.RecordBatchOutcome("stealth", 4, 0, 500*time.Millisecond, 2000)
		mesh.ProbeAll(ctx)
		time.Sleep(15 * time.Millisecond)
	}

	now := time.Now()
	var stealthNode *RelayNode
	for _, rn := range mesh.GetAllRelays() {
		if rn.ID == "stealth" {
			c := rn
			stealthNode = &c
		}
	}
	if stealthNode == nil {
		t.Fatal("missing stealth relay")
	}
	if stealthNode.QuarantinedUntil.IsZero() || !stealthNode.QuarantinedUntil.After(now) {
		t.Fatalf("expected stealth throttling Byzantine relay quarantined even with SuppressHeartbeatWhenActive=true; status=%v qUntil=%v probes=%d",
			stealthNode.Status, stealthNode.QuarantinedUntil, stealthNode.TotalProbes)
	}
}

func TestMultipath_MDTP_DRex_FLUID_StragglerMaskingAndEarlyLateShards(t *testing.T) {
	tr := NewMockTransport()
	tr.SetRelay("fast-1:443", 8*time.Millisecond, false)
	tr.SetRelay("slow-2:443", 70*time.Millisecond, false)
	tr.SetRelay("fast-3:443", 12*time.Millisecond, false)

	mcfg := DefaultMeshConfig()
	mesh := NewRelayMesh(mcfg, tr, nil)
	mesh.AddRelayWithMeta("r1", "fast-1:443", "tcp", "AS-1")
	mesh.AddRelayWithMeta("r2", "slow-2:443", "tcp", "AS-2")
	mesh.AddRelayWithMeta("r3", "fast-3:443", "quic", "AS-3")

	ctx := context.Background()
	mesh.ProbeAll(ctx)

	relays := mesh.GetAllRelays()
	fastIdx, slowIdx := partitionFastAndSlowRelays(relays)
	if len(fastIdx) < 2 || len(slowIdx) != 1 || relays[slowIdx[0]].ID != "r2" {
		t.Fatalf("expected r2 isolated as MDTP/D-Rex slow straggler, got fast=%v slow=%v", fastIdx, slowIdx)
	}
	// Đường hầm < 2ms (loopback) không được phân loại sai là straggler
	symFast, symSlow := partitionFastAndSlowRelays([]RelayNode{
		{ID: "a", ProbeRTT: 300 * time.Microsecond},
		{ID: "b", ProbeRTT: 900 * time.Microsecond},
	})
	if len(symFast) != 2 || len(symSlow) != 0 {
		t.Fatalf("expected sub-millisecond paths kept symmetric, got fast=%v slow=%v", symFast, symSlow)
	}

	sess := NewMultipathSession(mesh, NewAdaptiveFECController(2.0), 3)
	defer sess.Close()
	sess.SetWindowBounds(2, 1, 16)
	if sess.RecommendedWindow() != 2 {
		t.Fatalf("expected clamped window 2, got %d", sess.RecommendedWindow())
	}
	if err := sess.SetSessionKey(nil); err == nil {
		t.Fatal("expected error for empty session key")
	}

	// Kiểm tra effectiveShadowAgeLocked tính động theo SRTT của RelayMesh trong biên [45ms, 350ms]
	sess.mu.Lock()
	autoAge := sess.effectiveShadowAgeLocked()
	sess.mu.Unlock()
	if autoAge < 45*time.Millisecond || autoAge > 350*time.Millisecond {
		t.Fatalf("unexpected auto effectiveShadowAgeLocked: %v", autoAge)
	}

	data := make([]byte, 8192)
	_, _ = rand.Read(data)
	st, err := sess.SendBlock(ctx, 1, data, 12)
	if err != nil {
		t.Fatalf("SendBlock asymmetric straggler masking failed: %v", err)
	}
	if st.ParityShards < 1 {
		t.Fatalf("expected FLUID proactive backup parity > 0 on slow straggler topology, got %+v", st)
	}
	for sIdx := 0; sIdx < 12; sIdx++ {
		if st.ShardRoutes[sIdx] == "r2" {
			t.Fatalf("expected primary data shard %d routed only on fast relays, got slow straggler r2", sIdx)
		}
	}

	// Kiểm chứng earlyLateShards trước ObserveBlockAck + cắt ngưỡng > 256 mục
	for pre := uint64(500); pre < 765; pre++ {
		sess.RecordLateShards(pre, map[int]bool{0: true}, 5*time.Millisecond)
	}
	sess.RecordLateShards(1, map[int]bool{st.DataShards: true}, 30*time.Millisecond)
	sess.ObserveBlockAck(st, map[int]bool{0: true, 1: true, 2: true}, 10*time.Millisecond)
	sess.FlushExpiredShadowLosses(time.Now().Add(2 * time.Second))
}

func TestRelayMesh_WebTunnelBind_HubEvict_And_EdgeCoverage(t *testing.T) {
	if _, err := gfInv(0); err == nil {
		t.Fatal("expected gfInv(0) error")
	}
	if _, err := NewBlockCipher([]byte("short"), [16]byte{}, 1); err == nil {
		t.Fatal("expected NewBlockCipher error for <32B key")
	}
	badShard := FECShard{BlockID: 1, DataShards: 1, Payload: []byte("abc")}
	if badShard.VerifyMAC(nil) {
		t.Fatal("expected VerifyMAC false with nil key")
	}

	// Kiểm tra Wrap non-shaped PreWarmTunnels + BindMesh replacement + SendPriorityMessage error edges
	tr := NewWebTunnelMeshTransport(nil)
	tr.SetShaperConfig(true, rendezvous.ShaperConfig{CellSize: 512, BytesPerSec: 1024 * 1024})
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	tr.PreWarmTunnels([]rendezvous.RelayTunnel{
		{RelayAddr: "127.0.0.1:44301", Conn: nil},
		{RelayAddr: "127.0.0.1:44301", Conn: p1},
	})
	// Re-warm cùng địa chỉ để kiểm chứng nhánh đóng tunnel cũ
	p3, p4 := net.Pipe()
	defer p3.Close()
	defer p4.Close()
	tr.PreWarmTunnels([]rendezvous.RelayTunnel{{RelayAddr: "127.0.0.1:44301", Conn: p3}})

	if err := tr.BindMesh(context.Background(), nil); err == nil {
		t.Fatal("expected BindMesh error for nil mesh")
	}
	mcfg := DefaultMeshConfig()
	mcfg.HeartbeatInterval = 30 * time.Millisecond
	mcfg.MaxConsecutiveFailures = 1
	mockTr := NewMockTransport()
	mockTr.SetRelay("a1", time.Millisecond, false)
	mockTr.SetRelay("a2", time.Millisecond, false)
	mesh := NewRelayMesh(mcfg, mockTr, nil)
	mesh.AddRelay("r1", "a1")
	mesh.AddRelay("r2", "a2")
	if err := tr.BindMesh(context.Background(), mesh); err != nil {
		t.Fatalf("BindMesh #1 failed: %v", err)
	}
	if err := tr.BindMesh(context.Background(), mesh); err != nil {
		t.Fatalf("BindMesh #2 replacement failed: %v", err)
	}

	// SendPriorityMessage lỗi khi không dial được peer
	if err := tr.SendPriorityMessage(context.Background(), "127.0.0.1:44399", []byte("hi")); err == nil {
		t.Fatal("expected SendPriorityMessage error when no tunnel/dialFunc")
	}
	_ = tr.Close()

	// Kiểm chứng RelayRoomHub purgeExpiredLocked thu hồi phòng quá hạn EmptyRoomTTL
	hub := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:       4,
		WaitingRoomTTL: 20 * time.Millisecond,
		EmptyRoomTTL:   20 * time.Millisecond,
		RoomIdleTTL:    20 * time.Millisecond,
	})
	past := time.Now().Add(-time.Second)
	pA, pB := net.Pipe()
	defer pA.Close()
	defer pB.Close()
	peerA := &roomPeer{
		conn:   pA,
		prioCh: make(chan outMeshFrame, 1),
		sendCh: make(chan outMeshFrame, 1),
		doneCh: make(chan struct{}),
	}
	peerA.enqueuePriority(outMeshFrame{frameType: meshFramePing, payload: []byte("p1")})
	peerA.enqueuePriority(outMeshFrame{frameType: meshFramePing, payload: []byte("p2")})
	hub.mu.Lock()
	hub.rooms["stale-empty"] = &relayRoom{lastActive: past, emptySince: past}
	hub.rooms["stale-wait"] = &relayRoom{
		lastActive:   past,
		peers:        map[net.Conn]*roomPeer{pA: peerA},
		pending:      [][]byte{[]byte("x")},
		pendingBytes: 1,
		creatorIP:    "127.0.0.1",
	}
	hub.roomsByIP["127.0.0.1"] = 1
	hub.purgeExpiredLocked(time.Now())
	remRooms := len(hub.rooms)
	hub.mu.Unlock()
	if remRooms != 0 {
		t.Fatalf("expected all stale rooms purged cleanly, remaining=%d", remRooms)
	}
}

func TestAudit_AUD_H04_H05_CloseDialRace_EnqueuePriorityData_And_SoleSurvivor(t *testing.T) {
	// 1. AUD-H05: Sole-survivor guard un-quarantines surviving relay when peer dies leaving otherUsable == 0
	mcfg := DefaultMeshConfig()
	mcfg.HeartbeatInterval = 20 * time.Millisecond
	mcfg.LossThreshold = 0.05
	mcfg.MaxConsecutiveFailures = 1
	mockTr := NewMockTransport()
	mockTr.SetRelay("a1:443", 5*time.Millisecond, false)
	mockTr.SetRelay("a2:443", 5*time.Millisecond, false)
	mesh := NewRelayMesh(mcfg, mockTr, nil)
	mesh.AddRelay("r1", "a1:443")
	mesh.AddRelay("r2", "a2:443")

	mesh.mu.Lock()
	mesh.relays[0].QuarantinedUntil = time.Now().Add(30 * time.Second)
	mesh.relays[0].Status = RelayDegraded
	mesh.relays[1].Status = RelayOffline
	mesh.mu.Unlock()
	mockTr.SetRelay("a2:443", 5*time.Millisecond, true) // r2 offline
	mesh.ProbeAll(context.Background())

	sel := mesh.SelectMultipathRelays(2)
	if len(sel) != 1 || sel[0].ID != "r1" {
		t.Fatalf("expected sole surviving r1 un-quarantined instead of ErrNoRelayAvailable lockout (AUD-H05), got %v", sel)
	}

	// 2. AUD-H04d: enqueuePriority never discards meshFrameData when prioCh is saturated
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	pr := &roomPeer{
		conn:   p1,
		prioCh: make(chan outMeshFrame, 2),
		sendCh: make(chan outMeshFrame, 4),
		doneCh: make(chan struct{}),
	}
	pr.enqueuePriority(outMeshFrame{frameType: meshFramePong, payload: []byte("p1")})
	pr.enqueuePriority(outMeshFrame{frameType: meshFramePong, payload: []byte("p2")})
	if !pr.enqueuePriority(outMeshFrame{frameType: meshFrameData, payload: []byte("ack-data")}) {
		t.Fatal("expected meshFrameData fallback into sendCh instead of silent drop (AUD-H04d)")
	}
	if len(pr.sendCh) != 1 {
		t.Fatalf("expected overflow meshFrameData routed to sendCh, got len=%d", len(pr.sendCh))
	}

	// 3. AUD-H04a: WebTunnelMeshTransport.Close() racing with concurrent getOrDialEntry does not panic WaitGroup
	tr := NewWebTunnelMeshTransportWithHandler(nil, func(_ string, _ []byte) {})
	tr.SetDialFunc(func(_ context.Context, _ string) (net.Conn, error) {
		c1, _ := net.Pipe()
		return c1, nil
	})
	var dialWg sync.WaitGroup
	for i := 0; i < 8; i++ {
		dialWg.Add(1)
		go func(id int) {
			defer dialWg.Done()
			_, _ = tr.getOrDialEntry(context.Background(), fmt.Sprintf("127.0.0.1:%d", 31000+id))
		}(i)
	}
	time.Sleep(time.Millisecond)
	_ = tr.Close()
	dialWg.Wait()
}

func TestRelayMesh_AuditFixes_PeerByteCap_WaitingRoomNoRefresh_PingID_HeartbeatCloseRace_MaxShards_DecodeVerified(t *testing.T) {
	// 1. roomPeer.enqueue tuân thủ MaxPeerSendBytes và thu hồi queuedBytes khi gửi xong
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	pr := &roomPeer{
		conn:           p1,
		prioCh:         make(chan outMeshFrame, 4),
		sendCh:         make(chan outMeshFrame, 16),
		doneCh:         make(chan struct{}),
		maxQueuedBytes: 1024,
	}
	if !pr.enqueue(outMeshFrame{frameType: meshFrameData, payload: make([]byte, 600)}) {
		t.Fatal("first 600B frame should fit under 1024B cap")
	}
	if pr.enqueue(outMeshFrame{frameType: meshFrameData, payload: make([]byte, 600)}) {
		t.Fatal("second 600B frame must be rejected when exceeding 1024B MaxPeerSendBytes")
	}
	if pr.queuedBytes.Load() != 600 {
		t.Fatalf("expected queuedBytes=600, got %d", pr.queuedBytes.Load())
	}

	// 2. Phòng đơn gửi meshFrameData liên tục không gia hạn lastActive -> vẫn bị WaitingRoomTTL thu hồi
	hub := NewRelayRoomHubWithConfig(RelayRoomHubConfig{
		MaxRooms:       4,
		WaitingRoomTTL: 40 * time.Millisecond,
		RoomIdleTTL:    5 * time.Minute,
	})
	past := time.Now().Add(-50 * time.Millisecond)
	hub.mu.Lock()
	hub.rooms["solo"] = &relayRoom{
		peers:      map[net.Conn]*roomPeer{p1: pr},
		lastActive: past,
		matched:    false,
	}
	hub.mu.Unlock()
	hub.forwardDataFrame("solo", p1, []byte("keepalive-spam"), false)
	hub.mu.Lock()
	stillOld := hub.rooms["solo"].lastActive.Equal(past)
	if !hub.evictOldestStaleWaitingRoomLocked(time.Now()) {
		t.Fatal("solo waiting room spamming meshFrameData should be evictable by WaitingRoomTTL")
	}
	hub.mu.Unlock()
	if !stillOld {
		t.Fatal("solo unmatched room lastActive must not be refreshed by meshFrameData")
	}

	// 3. pingOnce bỏ qua PONG giả sai pingID hoặc timestamp cũ, chỉ nhận PONG đúng pingID
	cCli, cSrv := net.Pipe()
	defer cCli.Close()
	defer cSrv.Close()
	wtTr := NewWebTunnelMeshTransportWithHandler(nil, func(_ string, _ []byte) {})
	wtTr.SetShaperConfig(false, rendezvous.DefaultShaperConfig())
	wtTr.PreWarmTunnels([]rendezvous.RelayTunnel{{RelayAddr: "r-ping:443", Conn: cCli}})
	defer wtTr.Close()

	go func() {
		fType, _, payload, rerr := ReadMeshFrame(cSrv)
		if rerr != nil || fType != meshFramePing {
			return
		}
		// Bơm PONG giả sai pingID trước
		_ = WriteMeshFrame(cSrv, meshFramePong, 0.0, []byte("BADPING!"))
		// Sau đó mới trả PONG thật echo đúng pingID
		time.Sleep(15 * time.Millisecond)
		_ = WriteMeshFrame(cSrv, meshFramePong, 0.25, payload)
	}()
	rtt, err := wtTr.Ping(context.Background(), "r-ping:443")
	if err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if rtt < 10*time.Millisecond {
		t.Fatalf("Ping accepted spoofed wrong-pingID PONG (rtt=%v < 10ms)", rtt)
	}

	// 4. StartHeartbeat + Close() đồng thời dưới -race không panic WaitGroup
	for iter := 0; iter < 15; iter++ {
		mtr := NewMockTransport()
		mtr.SetRelay("a1", 5*time.Millisecond, false)
		mtr.SetRelay("a2", 5*time.Millisecond, false)
		mcfg := DefaultMeshConfig()
		mcfg.HeartbeatInterval = 15 * time.Millisecond
		m := NewRelayMesh(mcfg, mtr, nil)
		m.AddRelay("r1", "a1")
		m.AddRelay("r2", "a2")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = m.StartHeartbeat(context.Background())
		}()
		go func() {
			defer wg.Done()
			m.Close()
		}()
		wg.Wait()
	}

	// 5. SendBlock với k=160 dưới mất gói cao kẹp đúng k+r <= 255 (không trả lỗi EncodeBlock)
	mtr2 := NewMockTransport()
	mtr2.SetRelay("a1", 5*time.Millisecond, false)
	mtr2.SetRelay("a2", 5*time.Millisecond, false)
	m2 := NewRelayMesh(DefaultMeshConfig(), mtr2, nil)
	m2.AddRelay("r1", "a1")
	m2.AddRelay("r2", "a2")
	for i := 0; i < 15; i++ {
		m2.RecordBatchOutcome("r1", 5, 10, 5*time.Millisecond, 1024)
		m2.RecordBatchOutcome("r2", 5, 10, 5*time.Millisecond, 1024)
	}
	sessKey := bytes.Repeat([]byte("K"), 32)
	sess2, err := NewMultipathSessionWithKey(m2, NewAdaptiveFECController(2.0), 2, sessKey)
	if err != nil {
		t.Fatalf("NewMultipathSessionWithKey: %v", err)
	}
	defer sess2.Close()
	bigBlock := bytes.Repeat([]byte{0xAB}, 160*64)
	stBig, err := sess2.SendBlock(context.Background(), 1, bigBlock, 160)
	if err != nil {
		t.Fatalf("SendBlock k=160 under high loss failed: %v", err)
	}
	if stBig.DataShards+stBig.ParityShards > 255 {
		t.Fatalf("expected k+r <= 255, got %d+%d", stBig.DataShards, stBig.ParityShards)
	}

	// 6. DecodeVerifiedBlock khôi phục khớp với DecodeBlock sau khi đã xác thực từng mảnh
	shards, err := EncodeBlock(77, bigBlock, 8, 2, sessKey)
	if err != nil {
		t.Fatalf("EncodeBlock: %v", err)
	}
	for _, sh := range shards {
		if !sh.VerifyMAC(sessKey) {
			t.Fatal("expected valid shard MAC")
		}
	}
	decV, err := DecodeVerifiedBlock(shards[2:]) // mất 2 mảnh đầu vẫn khôi phục đủ
	if err != nil || !decV.Recovered || !bytes.Equal(decV.Data, bigBlock) {
		t.Fatalf("DecodeVerifiedBlock mismatch: err=%v recovered=%v len=%d", err, decV.Recovered, len(decV.Data))
	}
}

func TestFEC_MixedParityRetriesCombine(t *testing.T) {
	t.Parallel()
	fecKey := bytes.Repeat([]byte{0x42}, 32)
	data := bytes.Repeat([]byte{0x5A, 0xA5, 0x3C, 0xC3}, 512)

	shardsR0, err := EncodeBlock(99, data, 4, 0, fecKey)
	if err != nil || len(shardsR0) != 4 {
		t.Fatalf("EncodeBlock r=0 failed: err=%v len=%d", err, len(shardsR0))
	}
	shardsR4, err := EncodeBlock(99, data, 4, 4, fecKey)
	if err != nil || len(shardsR4) != 8 {
		t.Fatalf("EncodeBlock r=4 failed: err=%v len=%d", err, len(shardsR4))
	}

	// Kết hợp 2 mảnh dữ liệu từ lần thử đầu (r=0) với 2 mảnh parity từ lần thử lại (r=4).
	mixed := []FECShard{shardsR0[0], shardsR0[2], shardsR4[4], shardsR4[6]}

	dec1, err := DecodeBlock(mixed, fecKey)
	if err != nil || !dec1.Recovered || !bytes.Equal(dec1.Data, data) {
		t.Fatalf("DecodeBlock mixed parity failed: err=%v recovered=%v len=%d", err, dec1.Recovered, len(dec1.Data))
	}
	dec2, err := DecodeVerifiedBlock(mixed)
	if err != nil || !dec2.Recovered || !bytes.Equal(dec2.Data, data) {
		t.Fatalf("DecodeVerifiedBlock mixed parity failed: err=%v recovered=%v len=%d", err, dec2.Recovered, len(dec2.Data))
	}
}

func TestRelayMesh_InteractionFixes_ByteOccupancy_PrioLane_HubClose_Wake_LateAck(t *testing.T) {
	// 1. computeRoomQueueOccupancy phản ánh tỷ lệ byte (queuedBytes/maxQueuedBytes) ngay cả khi số khung sendCh ít.
	hubCfg := DefaultRelayRoomHubConfig()
	hubCfg.MaxPeerSendBytes = 100 * 1024
	hubCfg.PeerSendQueueLen = 128
	hubCfg.ReadTimeout = 2 * time.Second
	hubCfg.WriteTimeout = 2 * time.Second
	hubCfg.EmptyRoomTTL = 40 * time.Millisecond
	hub := NewRelayRoomHubWithConfig(hubCfg)

	sA, cA := net.Pipe()
	sB, cB := net.Pipe()
	handler := hub.Handler()
	var hwg sync.WaitGroup
	hwg.Add(2)
	go func() {
		defer hwg.Done()
		handler(sA, "room-byte-q")
	}()
	go func() {
		defer hwg.Done()
		handler(sB, "room-byte-q")
	}()

	// Khung đầu bị chặn trong WriteMeshFrame(sB) vì cB chưa đọc; 3 khung kế tiếp x 32KiB = 96KiB (~0.96 trần 100KiB, chỉ 3/128 khung).
	bigFrame := bytes.Repeat([]byte{0xAB}, 32*1024)
	for i := 0; i < 4; i++ {
		if err := WriteMeshFrame(cA, meshFrameData, 0, bigFrame); err != nil {
			t.Fatalf("WriteMeshFrame bigFrame #%d: %v", i, err)
		}
	}
	time.Sleep(30 * time.Millisecond)
	_ = cA.SetDeadline(time.Now().Add(2 * time.Second))
	if err := WriteMeshFrame(cA, meshFramePing, 0, []byte("ping1234")); err != nil {
		t.Fatalf("WriteMeshFrame ping: %v", err)
	}
	ft, qBytes, _, err := ReadMeshFrame(cA)
	if err != nil || ft != meshFramePong {
		t.Fatalf("ReadMeshFrame pong: ft=%d err=%v", ft, err)
	}
	if qBytes < 0.90 {
		t.Fatalf("expected byte-weighted queue occupancy >= 0.90 when queuedBytes approaches 100KiB, got %.3f", qBytes)
	}

	// Xả hết cB trong nền và test StartJanitor + Close().
	go func() {
		buf := make([]byte, 64*1024)
		for {
			if _, rerr := cB.Read(buf); rerr != nil {
				return
			}
		}
	}()
	_ = cA.Close()
	_ = cB.Close()
	hwg.Wait()

	// 2. enqueuePong bão hòa không làm rơi ACK/Done trong prioCh riêng biệt.
	rp := &roomPeer{
		pongCh:         make(chan outMeshFrame, 1),
		prioCh:         make(chan outMeshFrame, 2),
		sendCh:         make(chan outMeshFrame, 2),
		doneCh:         make(chan struct{}),
		maxQueuedBytes: 1024,
	}
	if !rp.enqueuePriority(outMeshFrame{frameType: meshFrameData, payload: []byte("ack-1")}) ||
		!rp.enqueuePriority(outMeshFrame{frameType: meshFrameData, payload: []byte("done-2")}) {
		t.Fatal("enqueuePriority DATA failed")
	}
	for i := 0; i < 5; i++ {
		if !rp.enqueuePong(outMeshFrame{frameType: meshFramePong, queueQ: float64(i) * 0.1, payload: []byte{byte(i)}}) {
			t.Fatal("enqueuePong failed")
		}
	}
	if len(rp.prioCh) != 2 || len(rp.pongCh) != 1 {
		t.Fatalf("expected prioCh=2 pongCh=1 after PONG burst, got prio=%d pong=%d", len(rp.prioCh), len(rp.pongCh))
	}
	p1, p2 := <-rp.prioCh, <-rp.prioCh
	if string(p1.payload) != "ack-1" || string(p2.payload) != "done-2" {
		t.Fatalf("priority DATA mutated by PONG saturation: %q, %q", string(p1.payload), string(p2.payload))
	}
	latestPong := <-rp.pongCh
	if latestPong.payload[0] != 4 {
		t.Fatalf("expected latest PONG payload[0]=4, got %d", latestPong.payload[0])
	}

	// 3. StartJanitor tự dọn phòng pending hết hạn và Hub.Close() ngắt kết nối active + từ chối kết nối mới.
	jCtx, jCancel := context.WithCancel(context.Background())
	defer jCancel()
	hub.StartJanitor(jCtx, 15*time.Millisecond)

	sC, cC := net.Pipe()
	var cwg sync.WaitGroup
	cwg.Add(1)
	go func() {
		defer cwg.Done()
		handler(sC, "room-pending-evict")
	}()
	_ = cC.SetDeadline(time.Now().Add(time.Second))
	_ = WriteMeshFrame(cC, meshFrameData, 0, []byte("orphaned"))
	_ = cC.Close()
	cwg.Wait()

	deadline := time.Now().Add(time.Second)
	for hub.RoomCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if hub.RoomCount() != 0 {
		t.Fatalf("expected janitor to purge expired pending room, remaining=%d", hub.RoomCount())
	}

	sAct, cAct := net.Pipe()
	var actWg sync.WaitGroup
	actWg.Add(1)
	go func() {
		defer actWg.Done()
		handler(sAct, "room-close-active")
	}()
	deadline = time.Now().Add(time.Second)
	for hub.RoomCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	_ = hub.Close()
	_ = cAct.SetReadDeadline(time.Now().Add(time.Second))
	var tmp [16]byte
	if _, rerr := cAct.Read(tmp[:]); rerr == nil {
		t.Fatal("expected Hub.Close to close active hijacked conn")
	}
	_ = cAct.Close()
	actWg.Wait()

	sNew, cNew := net.Pipe()
	go handler(sNew, "room-after-close")
	_ = cNew.SetReadDeadline(time.Now().Add(time.Second))
	if _, rerr := cNew.Read(tmp[:]); rerr == nil {
		t.Fatal("expected closed Hub to reject new connections")
	}
	_ = cNew.Close()

	// 4. ProbeAll tiêu thụ LastQueueOccupancy khi skipProbe=true và probeWakeCh đánh thức StartHeartbeat ngay lập tức.
	qTr := &runtimeMockQTransport{
		MockTransport: NewMockTransport(),
		queues: map[string]float64{
			"addr-1": 0.0,
			"addr-2": 0.72,
		},
	}
	qTr.SetRelay("addr-1", 5*time.Millisecond, false)
	qTr.SetRelay("addr-2", 5*time.Millisecond, false)

	mCfg := DefaultMeshConfig()
	mCfg.SuppressHeartbeatWhenActive = true
	mCfg.HeartbeatInterval = 4 * time.Second
	mCfg.ActiveTelemetryInterval = 4 * time.Second
	m := NewRelayMesh(mCfg, qTr, nil)
	m.AddRelay("r1", "addr-1")
	m.AddRelay("r2", "addr-2")

	hbCtx, hbCancel := context.WithCancel(context.Background())
	defer hbCancel()
	if err := m.StartHeartbeat(hbCtx); err != nil {
		t.Fatalf("StartHeartbeat: %v", err)
	}
	defer m.Close()

	// Thiết lập baseline bandwidth trên r1 và cập nhật LastQueueOccupancy giả lập piggyback trên skipProbe.
	for i := 0; i < 4; i++ {
		m.RecordBatchOutcome("r1", 4, 0, 10*time.Millisecond, 4096)
	}
	qTr.mu.Lock()
	qTr.queues["addr-2"] = 0.72
	qTr.mu.Unlock()
	m.RecordDataOutcome("r2", true, 5*time.Millisecond, 1024)
	m.ProbeAll(context.Background()) // r2 đang skipProbe=true nhưng vẫn phải cập nhật QueueOccupancy=0.72 từ piggyback

	var r1ProbesBefore int
	var r2QAfter float64
	for _, rn := range m.GetAllRelays() {
		if rn.ID == "r1" {
			r1ProbesBefore = rn.TotalProbes
		}
		if rn.ID == "r2" {
			r2QAfter = rn.QueueOccupancy
		}
	}
	if math.Abs(r2QAfter-0.72) > 0.01 {
		t.Fatalf("expected skipProbe to consume piggybacked q=0.72, got %.3f", r2QAfter)
	}

	// Phát rớt gói trên r1 -> đặt forceTelemetryProbe và đánh thức probeWakeCh sớm hơn hẳn HeartbeatInterval=4s.
	m.RecordBatchOutcome("r1", 1, 3, 20*time.Millisecond, 512)
	wakeDeadline := time.Now().Add(600 * time.Millisecond)
	woke := false
	for time.Now().Before(wakeDeadline) {
		for _, rn := range m.GetAllRelays() {
			if rn.ID == "r1" && rn.TotalProbes > r1ProbesBefore {
				woke = true
				break
			}
		}
		if woke {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !woke {
		t.Fatalf("expected forceTelemetryProbe to wake StartHeartbeat promptly (<600ms, interval=4s)")
	}

	// 5. MultipathSession bỏ qua late ACK trùng cho khối đã hoàn tất và dọn earlyLateShards khi SendBlock retry.
	trSess := NewMockTransport()
	trSess.SetRelay("s1", 2*time.Millisecond, false)
	trSess.SetRelay("s2", 2*time.Millisecond, false)
	mSess := NewRelayMesh(DefaultMeshConfig(), trSess, nil)
	mSess.AddRelay("s1", "s1")
	mSess.AddRelay("s2", "s2")
	sess, err := NewMultipathSessionWithKey(mSess, NewAdaptiveFECController(2.0), 2, bytes.Repeat([]byte{0x7F}, 32))
	if err != nil {
		t.Fatalf("NewMultipathSessionWithKey: %v", err)
	}
	defer sess.Close()

	st10, err := sess.SendBlock(context.Background(), 10, bytes.Repeat([]byte("A"), 1024), 4)
	if err != nil {
		t.Fatalf("SendBlock 10: %v", err)
	}
	allAck := make(map[int]bool)
	for shIdx := range st10.ShardRoutes {
		allAck[shIdx] = true
	}
	sess.ObserveBlockAck(st10, allAck, 5*time.Millisecond)
	sess.RecordLateShards(10, map[int]bool{0: true}, 2*time.Millisecond)

	sess.mu.Lock()
	_, poisonedEarly := sess.earlyLateShards[10]
	_, markedDone := sess.completedBlocks[10]
	sess.mu.Unlock()
	if poisonedEarly || !markedDone {
		t.Fatalf("expected block 10 completed without populating earlyLateShards (poisoned=%v done=%v)", poisonedEarly, markedDone)
	}

	// Đầu độc earlyLateShards[11] trước khi SendBlock retry -> phải tự dọn sạch.
	sess.RecordLateShards(11, map[int]bool{99: true}, 2*time.Millisecond)
	if _, err := sess.SendBlock(context.Background(), 11, bytes.Repeat([]byte("B"), 1024), 4); err != nil {
		t.Fatalf("SendBlock 11 retry: %v", err)
	}
	sess.mu.Lock()
	_, leftover := sess.earlyLateShards[11]
	sess.mu.Unlock()
	if leftover {
		t.Fatal("expected retry SendBlock to clear stale earlyLateShards[11]")
	}
}

func TestRelayMesh_DeterministicProbeAllRescue_And_SelectFallback(t *testing.T) {
	// 1. Khi cả 2 relay đều vượt ngưỡng severeByzantine trong cùng ProbeAll, phải giải cứu tất định nút khỏe hơn (PLR thấp / goodput cao hơn).
	for iter := 0; iter < 10; iter++ {
		tr := &runtimeMockQTransport{
			MockTransport: NewMockTransport(),
			queues: map[string]float64{
				"gray-addr":    0.0,
				"healthy-addr": 0.0,
			},
		}
		tr.SetRelay("gray-addr", 2*time.Millisecond, false)
		tr.SetRelay("healthy-addr", 2*time.Millisecond, false)

		cfg := DefaultMeshConfig()
		cfg.SuppressHeartbeatWhenActive = false
		mesh := NewRelayMesh(cfg, tr, nil)
		// Đặt healthy đứng thứ 2 để lộ bất kỳ race lịch trình goroutine nào
		mesh.AddRelay("r-gray", "gray-addr")
		mesh.AddRelay("r-healthy", "healthy-addr")

		// r-gray: mất 100% (PLR=1.0, goodput=0)
		mesh.RecordBatchOutcome("r-gray", 0, 4, 20*time.Millisecond, 0)
		// r-healthy: có 2 drop cũ rồi 4 ack sạch (PLR=2/6=0.333 -> lossSignal ~0.833 >= 0.75, nhưng goodput > 0)
		mesh.RecordBatchOutcome("r-healthy", 0, 2, 20*time.Millisecond, 0)
		mesh.RecordBatchOutcome("r-healthy", 4, 0, 10*time.Millisecond, 16384)

		mesh.ProbeAll(context.Background())

		var grayQuarantined, healthyQuarantined bool
		for _, rn := range mesh.GetAllRelays() {
			qActive := !rn.QuarantinedUntil.IsZero() && time.Now().Before(rn.QuarantinedUntil)
			if rn.ID == "r-gray" {
				grayQuarantined = qActive
			}
			if rn.ID == "r-healthy" {
				healthyQuarantined = qActive
			}
		}
		if !grayQuarantined || healthyQuarantined {
			t.Fatalf("iter %d: expected deterministic rescue of r-healthy and quarantine of r-gray, got grayQ=%v healthyQ=%v",
				iter, grayQuarantined, healthyQuarantined)
		}
	}

	// 2. SelectMultipathRelays rơi về nút còn liên lạc được đang bị cách ly thay vì trả ErrNoRelayAvailable khi nút kia Offline.
	tr2 := NewMockTransport()
	m2 := NewRelayMesh(DefaultMeshConfig(), tr2, nil)
	m2.AddRelay("r-off", "off:443")
	m2.AddRelay("r-quar", "quar:443")
	m2.mu.Lock()
	m2.relays[0].Status = RelayOffline
	m2.relays[1].Status = RelayDegraded
	m2.relays[1].QuarantinedUntil = time.Now().Add(15 * time.Second)
	m2.mu.Unlock()

	sel := m2.SelectMultipathRelays(2)
	if len(sel) != 1 || sel[0].ID != "r-quar" {
		t.Fatalf("expected SelectMultipathRelays fallback to reachable quarantined relay r-quar, got %v", sel)
	}
}

func TestMultipath_AmbiguousBlockTimeout_DoesNotKillHealthyRelays(t *testing.T) {
	tr := NewMockTransport()
	tr.SetRelay("10.0.0.1:8443", 5*time.Millisecond, false)
	tr.SetRelay("10.0.0.2:8443", 5*time.Millisecond, false)
	tr.SetRelay("10.0.0.3:8443", 5*time.Millisecond, false)

	cfg := DefaultMeshConfig()
	cfg.ProbeTimeout = 80 * time.Millisecond
	cfg.HeartbeatInterval = 100 * time.Millisecond
	mesh := NewRelayMesh(cfg, tr, nil)
	mesh.AddRelay("r1", "10.0.0.1:8443")
	mesh.AddRelay("r2", "10.0.0.2:8443")
	mesh.AddRelay("r3", "10.0.0.3:8443")
	mesh.ProbeAll(context.Background())

	sess, err := NewMultipathSessionWithKey(mesh, NewAdaptiveFECController(2.0), 3, bytes.Repeat([]byte{0x3C}, 32))
	if err != nil {
		t.Fatalf("NewMultipathSessionWithKey: %v", err)
	}
	defer sess.Close()
	sess.SetWindowBounds(8, 2, 32)

	// r1 rớt kết nối thật (Probe Ping failed), nhưng Sender chưa kịp probe mà 8 block in-flight hết ackRTO đồng loạt.
	tr.SetRelay("10.0.0.1:8443", 5*time.Millisecond, true)
	for b := uint64(1); b <= 8; b++ {
		st := BlockStats{
			BlockID:        b,
			DataShards:     4,
			ParityShards:   2,
			ShardWireBytes: 4096,
			ShardRoutes: map[int]string{
				0: "r1",
				1: "r2",
				2: "r3",
				3: "r1",
				4: "r2",
				5: "r3",
			},
		}
		if b%2 == 0 {
			sess.ObserveBlockTimeout(st, 1500*time.Millisecond)
		} else {
			// Gọi ObserveBlockAck với nil/map rỗng cũng phải ủy quyền sang ObserveBlockTimeout, không tự đánh RelayOffline.
			sess.ObserveBlockAck(st, nil, 1500*time.Millisecond)
		}
	}

	relays := mesh.GetAllRelays()
	offlineCnt := 0
	for _, rn := range relays {
		if rn.Status == RelayOffline {
			offlineCnt++
		}
		if rn.ConsecutiveFails != 0 {
			t.Fatalf("expected ConsecutiveFails == 0 after ambiguous timeout for %s, got %d", rn.ID, rn.ConsecutiveFails)
		}
	}
	if offlineCnt != 0 {
		t.Fatalf("expected 0 offline relays after ambiguous timeout, got %d", offlineCnt)
	}
	if sel := mesh.SelectMultipathRelays(3); len(sel) < 2 {
		t.Fatalf("expected multipath relays still selectable after ambiguous timeouts, got %v", sel)
	}

	// Khi ProbeAll chạy 3 lượt, chỉ r1 thực sự chết bị cô lập Offline còn r2 & r3 vẫn sống khỏe.
	for i := 0; i < 3; i++ {
		mesh.ProbeAll(context.Background())
	}
	selAfter := mesh.SelectMultipathRelays(3)
	if len(selAfter) != 2 {
		t.Fatalf("expected 2 surviving relays [r2, r3] after ProbeAll isolates dead r1, got %v", selAfter)
	}
	for _, rn := range selAfter {
		if rn.ID == "r1" {
			t.Fatalf("expected dead r1 isolated from SelectMultipathRelays, got %v", selAfter)
		}
	}
}

func TestWebTunnelTransport_BlackholeRedialBounded(t *testing.T) {
	tr := NewWebTunnelMeshTransport(nil)
	defer tr.Close()

	// Mô phỏng hố đen TCP DROP: DialFunc treo cho tới khi ctx hết hạn.
	tr.SetDialFunc(func(ctx context.Context, addr string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})

	startPrio := time.Now()
	errPrio := tr.SendPriorityMessage(context.Background(), "192.0.2.10:8443", []byte("PRIO"))
	elapsedPrio := time.Since(startPrio)
	if errPrio == nil {
		t.Fatal("expected SendPriorityMessage error on blackhole dial")
	}
	if elapsedPrio > 1500*time.Millisecond {
		t.Fatalf("SendPriorityMessage blackhole dial took too long (%v > 1.5s)", elapsedPrio)
	}

	startData := time.Now()
	errData := tr.SendMessage(context.Background(), "192.0.2.10:8443", []byte("DATA"))
	elapsedData := time.Since(startData)
	if errData == nil {
		t.Fatal("expected SendMessage error on blackhole dial")
	}
	if elapsedData > 2500*time.Millisecond {
		t.Fatalf("SendMessage blackhole dial took too long (%v > 2.5s)", elapsedData)
	}
}



func TestSendPriorityMessage_RespectsCustomSmallCellSize(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	cfg := rendezvous.ShaperConfig{
		CellSize:    256,
		BytesPerSec: 0,
		JitterMax:   0,
		BurstCells:  8,
	}
	clientShaped := rendezvous.NewShapedConn(cRaw, cfg)
	serverShaped := rendezvous.NewShapedConn(sRaw, cfg)
	defer serverShaped.Close()

	prioCh := make(chan []byte, 4)
	streamCh := make(chan []byte, 4)
	serverShaped.SetPriorityHandler(func(raw []byte) {
		_, _, pay, ok := parsePriorityMeshFrame(raw)
		if ok {
			cp := append([]byte(nil), pay...)
			prioCh <- cp
		}
	})

	doneReader := make(chan struct{})
	go func() {
		defer close(doneReader)
		for {
			_, _, pay, err := ReadMeshFrame(serverShaped)
			if err != nil {
				return
			}
			streamCh <- pay
		}
	}()

	tr := NewWebTunnelMeshTransport([]rendezvous.RelayTunnel{
		{RelayAddr: "relay-small-cell:443", Conn: clientShaped},
	})
	tr.SetShaperConfig(true, cfg)
	defer func() {
		_ = tr.Close()
		<-doneReader
	}()

	bigPayload := bytes.Repeat([]byte{0xAB}, 300) // 7+300=307 > 254 (CellSize 256 - 2)
	if err := tr.SendPriorityMessage(context.Background(), "relay-small-cell:443", bigPayload); err != nil {
		t.Fatalf("SendPriorityMessage oversized for 256B cell failed: %v", err)
	}
	select {
	case got := <-streamCh:
		if !bytes.Equal(got, bigPayload) {
			t.Fatalf("stream fallback payload mismatch: len=%d", len(got))
		}
	case got := <-prioCh:
		t.Fatalf("307B frame must not use priority lane on 256B cell (got %dB)", len(got))
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for fallback stream frame")
	}

	smallPayload := bytes.Repeat([]byte{0xCD}, 100) // 7+100=107 <= 254
	if err := tr.SendPriorityMessage(context.Background(), "relay-small-cell:443", smallPayload); err != nil {
		t.Fatalf("SendPriorityMessage fitting 256B cell failed: %v", err)
	}
	select {
	case got := <-prioCh:
		if !bytes.Equal(got, smallPayload) {
			t.Fatalf("priority lane payload mismatch: len=%d", len(got))
		}
	case got := <-streamCh:
		t.Fatalf("107B frame should use priority lane on 256B cell, got stream (%dB)", len(got))
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for priority lane frame")
	}
}
