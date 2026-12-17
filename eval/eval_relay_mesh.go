//go:build ignore

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/relay_mesh"
	"croc_advanced/pkg/rendezvous"
)

type geLossModel struct {
	enabled bool
	pGB     float64
	pBG     float64
	pG      float64
	pB      float64
}

type lossyWebTunnelTransport struct {
	inner      *relay_mesh.WebTunnelMeshTransport
	mu         sync.Mutex
	rng        *mrand.Rand
	dropProb   map[string]float64
	geModel    map[string]geLossModel
	geBadState map[string]bool
	killed     map[string]bool
}

func newLossyTransport(inner *relay_mesh.WebTunnelMeshTransport, seed int64) *lossyWebTunnelTransport {
	return &lossyWebTunnelTransport{
		inner:      inner,
		rng:        mrand.New(mrand.NewSource(seed)),
		dropProb:   make(map[string]float64),
		geModel:    make(map[string]geLossModel),
		geBadState: make(map[string]bool),
		killed:     make(map[string]bool),
	}
}

func (l *lossyWebTunnelTransport) SetFault(addr string, prob float64, kill bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropProb[addr] = prob
	l.geModel[addr] = geLossModel{}
	l.geBadState[addr] = false
	l.killed[addr] = kill
}

func (l *lossyWebTunnelTransport) SetGilbertElliottFault(addr string, ge geLossModel, kill bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropProb[addr] = 0
	l.geModel[addr] = ge
	l.geBadState[addr] = false
	l.killed[addr] = kill
}

func (l *lossyWebTunnelTransport) shouldDrop(addr string) (bool, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.killed[addr] {
		return true, true
	}
	if ge, ok := l.geModel[addr]; ok && ge.enabled {
		inBad := l.geBadState[addr]
		if inBad {
			if l.rng.Float64() < ge.pBG {
				inBad = false
			}
		} else {
			if l.rng.Float64() < ge.pGB {
				inBad = true
			}
		}
		l.geBadState[addr] = inBad
		if inBad {
			return l.rng.Float64() < ge.pB, false
		}
		return l.rng.Float64() < ge.pG, false
	}
	p := l.dropProb[addr]
	if p <= 0 {
		return false, false
	}
	return l.rng.Float64() < p, false
}

func (l *lossyWebTunnelTransport) Ping(ctx context.Context, addr string) (time.Duration, error) {
	drop, killed := l.shouldDrop(addr)
	if killed || drop {
		return 0, errors.New("relay unreachable or ping dropped")
	}
	return l.inner.Ping(ctx, addr)
}

func (l *lossyWebTunnelTransport) LastQueueOccupancy(addr string) (float64, bool) {
	return l.inner.LastQueueOccupancy(addr)
}

func (l *lossyWebTunnelTransport) isKilled(addr string) bool {
	l.mu.Lock()
	killed := l.killed[addr]
	l.mu.Unlock()
	return killed
}

// shouldDropAtRelay áp dụng mô hình mất gói tại đầu nhận relay SAU KHI gói tin đã đi qua ShapedConn + TLS 1.3 + WebTunnel,
// đảm bảo mọi shard bị mất vẫn chịu đúng trễ pacing ShapedConn của đường truyền thật.
func (l *lossyWebTunnelTransport) shouldDropAtRelay(addr string) bool {
	drop, killed := l.shouldDrop(addr)
	return killed || drop
}

func (l *lossyWebTunnelTransport) SendMessage(ctx context.Context, addr string, payload []byte) error {
	if l.isKilled(addr) {
		return errors.New("connection reset by killed relay")
	}
	return l.inner.SendMessage(ctx, addr, payload)
}

func wilsonPercentCI95(successes, total int) (float64, float64) {
	if total <= 0 {
		return 0, 0
	}
	const z = 1.959964
	n := float64(total)
	p := float64(successes) / n
	if p < 0 {
		p = 0
	}
	if p > 1 {
		p = 1
	}
	z2 := z * z
	denom := 1.0 + z2/n
	center := (p + z2/(2.0*n)) / denom
	half := z * math.Sqrt((p*(1.0-p))/n+z2/(4.0*n*n)) / denom
	lo := (center - half) * 100.0
	hi := (center + half) * 100.0
	if lo < 0 {
		lo = 0
	}
	if hi > 100 {
		hi = 100
	}
	return lo, hi
}

func summarizeRateCI95(seedPcts []float64, _ int, _ int) statsCI {
	n := len(seedPcts)
	if n == 0 {
		return statsCI{}
	}
	res := summarizeCI95(seedPcts)
	if res.CI95Low < 0 {
		res.CI95Low = 0
	}
	if res.CI95High > 100 {
		res.CI95High = 100
	}
	return res
}

func meanSD(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	m := sum / float64(len(vals))
	if len(vals) < 2 {
		return m, 0
	}
	ss := 0.0
	for _, v := range vals {
		d := v - m
		ss += d * d
	}
	return m, math.Sqrt(ss / float64(len(vals)-1))
}

type statsCI struct {
	N        int     `json:"n"`
	Mean     float64 `json:"mean"`
	SD       float64 `json:"sd"`
	CI95Low  float64 `json:"ci95_low"`
	CI95High float64 `json:"ci95_high"`
}

func studentTCrit95(df int) float64 {
	// Hai phía alpha=0.05 (95% CI): t_{0.975, df}
	switch df {
	case 1:
		return 12.706205
	case 2:
		return 4.302653
	case 3:
		return 3.182446
	case 4:
		return 2.776445
	case 5:
		return 2.570582
	case 6:
		return 2.446912
	case 7:
		return 2.364624
	case 8:
		return 2.306004
	case 9:
		return 2.262157
	case 10:
		return 2.228139
	default:
		if df <= 0 {
			return 0
		}
		return 1.959964
	}
}

func summarizeCI95(vals []float64) statsCI {
	n := len(vals)
	if n == 0 {
		return statsCI{}
	}
	m, sd := meanSD(vals)
	if n < 2 {
		return statsCI{N: n, Mean: m, SD: 0, CI95Low: m, CI95High: m}
	}
	half := studentTCrit95(n-1) * sd / math.Sqrt(float64(n))
	return statsCI{
		N:        n,
		Mean:     m,
		SD:       sd,
		CI95Low:  m - half,
		CI95High: m + half,
	}
}

func percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	idx := int(math.Ceil(p*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

type m1ConfigSummary struct {
	FirstPassPct  float64 `json:"first_pass_pct"`
	RecoveryPct   float64 `json:"recovery_pct"`
	FirstPassCnt  int     `json:"first_pass_cnt"`
	RecoveredCnt  int     `json:"recovered_cnt"`
	TrialsCount   int     `json:"trials_count"`
	ARQCount      int     `json:"arq_count"`
	Failovers     int     `json:"failovers_or_fast_retx"`
	ColdDialCount int     `json:"cold_dial_count"`
	MeanMs        float64 `json:"mean_ms"`
	P50Ms         float64 `json:"p50_ms"`
	P95Ms         float64 `json:"p95_ms"`
	MeanParityR   float64 `json:"mean_parity_r"`
	MeanCR        float64 `json:"mean_coding_rate"`
}

func runM1Experiment() map[string]any {
	return runM1AblationForSeeds([]int64{20261214}, 100)
}

func runM1AblationForSeeds(seeds []int64, trialsPerSeed int) map[string]any {
	var wtKey, fHash [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])

	var rxMu sync.Mutex
	rxMap := make(map[uint64][]relay_mesh.FECShard)

	type clusterHandle struct {
		tss        []*httptest.Server
		wss        []*rendezvous.WebTunnelServer
		addrs      []string
		pins       [][32]byte
		cli        *rendezvous.Client
		tk         ddr.Ticket
		tunnels    []rendezvous.RelayTunnel
		shaperCfg  rendezvous.ShaperConfig
		setDropRef func(*lossyWebTunnelTransport)
	}

	startCluster := func(perRelayBps int, preDialCount int) clusterHandle {
		shaperCfg := rendezvous.ShaperConfig{
			CellSize:    512,
			BytesPerSec: perRelayBps,
			JitterMax:   2 * time.Millisecond,
			BurstCells:  8,
		}
		var tss []*httptest.Server
		var wss []*rendezvous.WebTunnelServer
		addrs := make([]string, 3)
		var pins [][32]byte
		pinMap := make(map[string][32]byte)
		var dropMu sync.RWMutex
		var activeLoss *lossyWebTunnelTransport

		for idx := 0; idx < 3; idx++ {
			relayIdx := idx
			h := relay_mesh.NewRelayMeshServerHandler(func() float64 { return 0.15 }, func(_ string, payload []byte) {
				dropMu.RLock()
				lt := activeLoss
				dropMu.RUnlock()
				if lt != nil && lt.shouldDropAtRelay(addrs[relayIdx]) {
					return
				}
				if sh, err := relay_mesh.UnmarshalFECShard(payload); err == nil {
					rxMu.Lock()
					rxMap[sh.BlockID] = append(rxMap[sh.BlockID], sh)
					rxMu.Unlock()
				}
			})
			ws := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), h)
			ws.EnableDynamicPath(true)
			ws.SetTrafficShaping(true, shaperCfg)
			ts := httptest.NewTLSServer(ws)
			spki, _ := x509.MarshalPKIXPublicKey(ts.Certificate().PublicKey)
			addr := strings.TrimPrefix(ts.URL, "https://")
			pin := sha256.Sum256(spki)
			tss = append(tss, ts)
			wss = append(wss, ws)
			addrs[relayIdx] = addr
			pins = append(pins, pin)
			pinMap[addr] = pin
		}
		cli := rendezvous.NewClient(nil, addrs)
		cli.SetAllowPrivateAddrs(true)
		cli.SetWebTunnelKey(wtKey)
		cli.SetUseDynamicPath(true)
		cli.SetTrafficShaping(true, shaperCfg)
		cli.SetRelayPins(pinMap)

		var sess [16]byte
		rand.Read(sess[:])
		tk := ddr.Ticket{
			SessionID:    sess,
			RelayAddrs:   addrs,
			RelayPubKey:  pins[0],
			RelayPubKeys: pins,
			PeerPubKey:   pins[0],
			ExpiresAt:    time.Now().Add(10 * time.Minute).Unix(),
			FileHash:     fHash,
		}
		var tunnels []rendezvous.RelayTunnel
		if preDialCount >= 3 {
			var err error
			tunnels, err = cli.DialMesh(context.Background(), tk, 3)
			if err != nil {
				panic(err)
			}
		} else if preDialCount == 1 {
			c0, err := cli.DialRelay(context.Background(), tk, addrs[0])
			if err != nil {
				panic(err)
			}
			tunnels = []rendezvous.RelayTunnel{{RelayAddr: addrs[0], Conn: c0}}
		}
		return clusterHandle{
			tss:       tss,
			wss:       wss,
			addrs:     addrs,
			pins:      pins,
			cli:       cli,
			tk:        tk,
			tunnels:   tunnels,
			shaperCfg: shaperCfg,
			setDropRef: func(lt *lossyWebTunnelTransport) {
				dropMu.Lock()
				activeLoss = lt
				dropMu.Unlock()
			},
		}
	}

	// Tổng băng thông công bằng đồng nhất 3 MiB/s:
	// - Cụm 1-Relay dùng 3 MiB/s trên mỗi đường đơn (C1, C2), chỉ mở sẵn 1 đường hầm ban đầu (failover phải quay số lạnh DialRelay)
	// - Cụm 3-Relay dùng 1 MiB/s x 3 = 3 MiB/s tổng (C3, C4), mở sẵn 3 đường hầm song song
	cl1 := startCluster(3*1024*1024, 0)
	addrs1 := cl1.addrs
	defer func() {
		cl1.cli.Close()
		for i := range cl1.wss {
			cl1.wss[i].Close()
			cl1.tss[i].Close()
		}
	}()

	cl3 := startCluster(1*1024*1024, 3)
	addrs3 := cl3.addrs
	defer func() {
		cl3.cli.Close()
		for i := range cl3.wss {
			cl3.wss[i].Close()
			cl3.tss[i].Close()
		}
	}()
	baseTr3 := relay_mesh.NewWebTunnelMeshTransport(cl3.tunnels)
	defer baseTr3.Close()

	type scenario struct {
		name      string
		lossModel string
		lossProb  float64
		ge        geLossModel
		killOne   bool
	}
	ge5 := geLossModel{enabled: true, pGB: 0.016, pBG: 0.25, pG: 0.005, pB: 0.75}
	ge10 := geLossModel{enabled: true, pGB: 0.032, pBG: 0.25, pG: 0.010, pB: 0.80}
	scenarios := []scenario{
		{name: "loss_0pct", lossModel: "iid", lossProb: 0.00},
		{name: "loss_2pct", lossModel: "iid", lossProb: 0.02},
		{name: "loss_5pct", lossModel: "iid", lossProb: 0.05},
		{name: "loss_10pct", lossModel: "iid", lossProb: 0.10},
		{name: "burst_ge_5pct", lossModel: "gilbert_elliott", ge: ge5},
		{name: "burst_ge_10pct", lossModel: "gilbert_elliott", ge: ge10},
		{name: "outage_1of3_plus_2pct", lossModel: "iid", lossProb: 0.02, killOne: true},
		{name: "outage_1of3_plus_burst_5pct", lossModel: "gilbert_elliott", ge: ge5, killOne: true},
	}

	const k = 16
	const fairWaitTimeout = 45 * time.Millisecond
	blockData := make([]byte, 16*1024)
	rand.Read(blockData)
	baseKey := make([]byte, 32)
	rand.Read(baseKey)

	waitBlock := func(bID uint64, key []byte, timeout time.Duration) (bool, map[int]bool) {
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			rxMu.Lock()
			snap := append([]relay_mesh.FECShard(nil), rxMap[bID]...)
			rxMu.Unlock()
			if len(snap) >= k {
				if res, derr := relay_mesh.DecodeBlock(snap, key); derr == nil && res.Recovered && bytes.Equal(res.Data, blockData) {
					m := make(map[int]bool, len(snap))
					for _, s := range snap {
						m[s.ShardIndex] = true
					}
					return true, m
				}
			}
			time.Sleep(200 * time.Microsecond)
		}
		rxMu.Lock()
		snap := append([]relay_mesh.FECShard(nil), rxMap[bID]...)
		rxMu.Unlock()
		m := make(map[int]bool, len(snap))
		for _, s := range snap {
			m[s.ShardIndex] = true
		}
		return false, m
	}

	var blockSeq uint64 = 1000
	ctx := context.Background()
	perSeedResults := make([]map[string]any, 0, len(seeds))

	for _, seed := range seeds {
		var lossTr1 *lossyWebTunnelTransport
		lossTr3 := newLossyTransport(baseTr3, seed)

		var scenarioRows []map[string]any
		for _, sc := range scenarios {
			if sc.lossModel == "gilbert_elliott" {
				for idx, a := range addrs3 {
					lossTr3.SetGilbertElliottFault(a, sc.ge, sc.killOne && idx == 1)
				}
			} else {
				for idx, a := range addrs3 {
					lossTr3.SetFault(a, sc.lossProb, sc.killOne && idx == 1)
				}
			}

			setupMesh := func(tr relay_mesh.RelayTransporter, addrs []string) *relay_mesh.RelayMesh {
				mcfg := relay_mesh.DefaultMeshConfig()
				m := relay_mesh.NewRelayMesh(mcfg, tr, nil)
				m.AddRelayWithMeta("r1", addrs[0], "tcp-bbr", "AS1")
				m.AddRelayWithMeta("r2", addrs[1], "tcp-bbr", "AS2")
				m.AddRelayWithMeta("r3", addrs[2], "tcp", "AS3")
				return m
			}
			var mesh1FEC *relay_mesh.RelayMesh
			fecCtrl1 := relay_mesh.NewAdaptiveFECController(2.0)

			mesh3NoFEC := setupMesh(lossTr3, addrs3)

			mesh3FEC := setupMesh(lossTr3, addrs3)
			sess3FEC := relay_mesh.NewMultipathSession(mesh3FEC, relay_mesh.NewAdaptiveFECController(2.0), 3)
			sess3FEC.SetShadowLossAge(35 * time.Millisecond)
			fecKey3 := sess3FEC.SessionKey()

			runCfg1Relay := func(useFEC bool) m1ConfigSummary {
				var firstPass, recovered, arq, fails, coldDials int
				var lats []float64
				var pSum int
				var crSum float64
				defer cl1.setDropRef(nil)

				var curSeg = -1
				var tr1 *relay_mesh.WebTunnelMeshTransport
				var targetIdx int
				cfgSeedOffset := int64(31)
				if useFEC {
					cfgSeedOffset = 73
				}
				defer func() {
					if tr1 != nil {
						_ = tr1.Close()
					}
				}()

				for trIdx := 0; trIdx < trialsPerSeed; trIdx++ {
					// Chia phiên thành 3 phân đoạn sơ khởi xoay vòng 3 nút ứng viên (0, 1, 2)
					// để kịch bản outage_1of3 thực sự đánh trúng trạm đang dùng đúng 1/3 xác suất mỗi seed,
					// và chỉ mở sẵn đúng 1 đường hầm (failover sang trạm dự phòng bắt buộc quay số lạnh DialRelay).
					seg := (trIdx * 3) / trialsPerSeed
					if seg >= len(addrs1) {
						seg = len(addrs1) - 1
					}
					if seg != curSeg {
						if tr1 != nil {
							lossTr1.inner = nil
							_ = tr1.Close()
						}
						targetIdx = seg
						var initTuns []rendezvous.RelayTunnel
						if c0, err := cl1.cli.DialRelay(ctx, cl1.tk, addrs1[targetIdx]); err == nil {
							initTuns = []rendezvous.RelayTunnel{{RelayAddr: addrs1[targetIdx], Conn: c0}}
						}
						tr1 = relay_mesh.NewWebTunnelMeshTransport(initTuns)
						tr1.SetDialFunc(func(dCtx context.Context, addr string) (net.Conn, error) {
							coldDials++
							return cl1.cli.DialRelay(dCtx, cl1.tk, addr)
						})
						lossTr1 = newLossyTransport(tr1, seed+int64(seg*97)+cfgSeedOffset)
						if sc.lossModel == "gilbert_elliott" {
							for idx, a := range addrs1 {
								lossTr1.SetGilbertElliottFault(a, sc.ge, sc.killOne && idx == 1)
							}
						} else {
							for idx, a := range addrs1 {
								lossTr1.SetFault(a, sc.lossProb, sc.killOne && idx == 1)
							}
						}
						cl1.setDropRef(lossTr1)
						mcfg1 := relay_mesh.DefaultMeshConfig()
						mesh1FEC = relay_mesh.NewRelayMesh(mcfg1, lossTr1, nil)
						mesh1FEC.AddRelayWithMeta(fmt.Sprintf("r%d", targetIdx+1), addrs1[targetIdx], "tcp-bbr", fmt.Sprintf("AS%d", targetIdx+1))
						curSeg = seg
					}

					blockSeq++
					bID := blockSeq
					target := addrs1[targetIdx]
					r := 0
					if useFEC {
						if trIdx%5 == 0 {
							mesh1FEC.ProbeAll(ctx)
						}
						// Lấy ước lượng loss hiện tại của relay đơn mục tiêu
						var targetNodeID string
						var targetPLR float64
						for _, rn := range mesh1FEC.GetAllRelays() {
							if rn.Address == target {
								targetNodeID = rn.ID
								targetPLR = rn.PacketLossRate
							}
						}
						r = fecCtrl1.ComputeParityCount(k, map[string]int{targetNodeID: k}, map[string]float64{targetNodeID: targetPLR})
					}
					shards, _ := relay_mesh.EncodeBlock(bID, blockData, k, r, baseKey)
					pSum += r
					crSum += relay_mesh.CodingRate(k, r)
					t0 := time.Now()
					routes := make(map[int]string, len(shards))
					var targetID string
					for _, rn := range mesh1FEC.GetAllRelays() {
						if rn.Address == target {
							targetID = rn.ID
							break
						}
					}
					for _, sh := range shards {
						err := lossTr1.SendMessage(ctx, target, sh.MarshalBinary())
						if err != nil {
							fails++
							targetIdx = (targetIdx + 1) % len(addrs1)
							target = addrs1[targetIdx]
							found := false
							for _, rn := range mesh1FEC.GetAllRelays() {
								if rn.Address == target {
									targetID = rn.ID
									found = true
									break
								}
							}
							if !found {
								targetID = fmt.Sprintf("r%d", targetIdx+1)
								mesh1FEC.AddRelayWithMeta(targetID, target, "tcp-bbr", fmt.Sprintf("AS%d", targetIdx+1))
							}
							_ = lossTr1.SendMessage(ctx, target, sh.MarshalBinary())
						}
						routes[sh.ShardIndex] = targetID
					}
					ok1, gotInit := waitBlock(bID, baseKey, fairWaitTimeout)
					rtt := time.Since(t0)
					if useFEC {
						acked := 0
						drops := 0
						for idx := range shards {
							if gotInit[idx] {
								acked++
							} else {
								drops++
							}
						}
						mesh1FEC.RecordBatchOutcomeAt(targetID, acked, drops, rtt, acked*len(shards[0].MarshalBinary()), time.Now())
					}
					if ok1 {
						firstPass++
					} else {
						arq++
						for _, sh := range shards {
							if !gotInit[sh.ShardIndex] {
								if lossTr1.SendMessage(ctx, target, sh.MarshalBinary()) != nil {
									fails++
									targetIdx = (targetIdx + 1) % len(addrs1)
									target = addrs1[targetIdx]
									_ = lossTr1.SendMessage(ctx, target, sh.MarshalBinary())
								}
							}
						}
						ok1, _ = waitBlock(bID, baseKey, fairWaitTimeout)
					}
					rxMu.Lock()
					delete(rxMap, bID)
					rxMu.Unlock()
					if ok1 {
						recovered++
					}
					lats = append(lats, float64(time.Since(t0).Microseconds())/1000.0)
				}
				mLat, _ := meanSD(lats)
				return m1ConfigSummary{
					FirstPassPct:  float64(firstPass) * 100.0 / float64(trialsPerSeed),
					RecoveryPct:   float64(recovered) * 100.0 / float64(trialsPerSeed),
					FirstPassCnt:  firstPass,
					RecoveredCnt:  recovered,
					TrialsCount:   trialsPerSeed,
					ARQCount:      arq,
					Failovers:     fails,
					ColdDialCount: coldDials,
					MeanMs:        mLat,
					P50Ms:         percentile(lats, 0.50),
					P95Ms:         percentile(lats, 0.95),
					MeanParityR:   float64(pSum) / float64(trialsPerSeed),
					MeanCR:        crSum / float64(trialsPerSeed),
				}
			}

			runCfg3RelayNoFEC := func() m1ConfigSummary {
				cl3.setDropRef(lossTr3)
				defer cl3.setDropRef(nil)
				var firstPass, recovered, arq, fastRetx int
				var lats []float64
				for trIdx := 0; trIdx < trialsPerSeed; trIdx++ {
					if trIdx%5 == 0 {
						mesh3NoFEC.ProbeAll(ctx)
					}
					blockSeq++
					bID := blockSeq
					shards, _ := relay_mesh.EncodeBlock(bID, blockData, k, 0, baseKey)
					t0 := time.Now()
					sel := mesh3NoFEC.SelectMultipathRelays(3)
					if len(sel) == 0 {
						sel = mesh3NoFEC.GetAllRelays()
					}
					// Phát song song các mảnh qua các relay sống (cân bằng concurrency với C4 MultipathSession)
					routes := make([]string, len(shards))
					var routeMu sync.Mutex
					var sendWg sync.WaitGroup
					for i, sh := range shards {
						sendWg.Add(1)
						go func(idx int, shard relay_mesh.FECShard) {
							defer sendWg.Done()
							targetRel := sel[idx%len(sel)]
							raw := shard.MarshalBinary()
							if err := lossTr3.SendMessage(ctx, targetRel.Address, raw); err != nil {
								routeMu.Lock()
								fastRetx++
								routeMu.Unlock()
								mesh3NoFEC.RecordDataOutcome(targetRel.ID, false, 0, 0)
								for _, cand := range sel {
									if cand.ID != targetRel.ID {
										if lossTr3.SendMessage(ctx, cand.Address, raw) == nil {
											targetRel = cand
											break
										}
									}
								}
							}
							routeMu.Lock()
							routes[shard.ShardIndex] = targetRel.ID
							routeMu.Unlock()
						}(i, sh)
					}
					sendWg.Wait()
					ok1, gotInit := waitBlock(bID, baseKey, fairWaitTimeout)
					rtt := time.Since(t0)
					perRelayCnt := make(map[string]struct{ ack, drop int })
					for idx, relID := range routes {
						if relID == "" {
							continue
						}
						c := perRelayCnt[relID]
						if gotInit[idx] {
							c.ack++
						} else {
							c.drop++
						}
						perRelayCnt[relID] = c
					}
					for relID, c := range perRelayCnt {
						mesh3NoFEC.RecordBatchOutcomeAt(relID, c.ack, c.drop, rtt, c.ack*len(shards[0].MarshalBinary()), time.Now())
					}
					if ok1 {
						firstPass++
					} else {
						arq++
						for _, sh := range shards {
							if !gotInit[sh.ShardIndex] {
								raw := sh.MarshalBinary()
								sent := false
								for _, cand := range sel {
									if lossTr3.SendMessage(ctx, cand.Address, raw) == nil {
										sent = true
										break
									}
								}
								if !sent {
									_ = lossTr3.SendMessage(ctx, addrs3[0], raw)
								}
							}
						}
						ok1, _ = waitBlock(bID, baseKey, fairWaitTimeout)
					}
					rxMu.Lock()
					delete(rxMap, bID)
					rxMu.Unlock()
					if ok1 {
						recovered++
					}
					lats = append(lats, float64(time.Since(t0).Microseconds())/1000.0)
				}
				mLat, _ := meanSD(lats)
				return m1ConfigSummary{
					FirstPassPct: float64(firstPass) * 100.0 / float64(trialsPerSeed),
					RecoveryPct:  float64(recovered) * 100.0 / float64(trialsPerSeed),
					FirstPassCnt: firstPass,
					RecoveredCnt: recovered,
					TrialsCount:  trialsPerSeed,
					ARQCount:     arq,
					Failovers:    fastRetx,
					MeanMs:       mLat,
					P50Ms:        percentile(lats, 0.50),
					P95Ms:        percentile(lats, 0.95),
					MeanParityR:  0,
					MeanCR:       1.0,
				}
			}

			runCfg3RelayFEC := func() m1ConfigSummary {
				cl3.setDropRef(lossTr3)
				defer cl3.setDropRef(nil)
				var firstPass, recovered, arq, fastRetx, pSum int
				var crSum float64
				var lats []float64
				for trIdx := 0; trIdx < trialsPerSeed; trIdx++ {
					if trIdx%5 == 0 {
						mesh3FEC.ProbeAll(ctx)
					}
					blockSeq++
					hID := blockSeq
					th0 := time.Now()
					st, serr := sess3FEC.SendBlock(ctx, hID, blockData, k)
					var ok1 bool
					var gotInit map[int]bool
					if serr == nil {
						ok1, gotInit = waitBlock(hID, fecKey3, fairWaitTimeout)
						if ok1 {
							firstPass++
						}
						ackRTT := time.Since(th0)
						sess3FEC.ObserveBlockAck(st, gotInit, ackRTT)
					} else {
						fmt.Fprintf(os.Stderr, "[M1 WARN] seed=%d sc=%s trial=%d SendBlock err: %v\n", seed, sc.name, trIdx, serr)
					}

					// Đọc nốt late shards đã tới trên bộ đệm nhận (không chèn time.Sleep làm sai lệch timing)
					if ok1 && len(gotInit) < st.DataShards+st.ParityShards {
						rxMu.Lock()
						snapLate := append([]relay_mesh.FECShard(nil), rxMap[hID]...)
						rxMu.Unlock()
						if len(snapLate) > len(gotInit) {
							lateMap := make(map[int]bool, len(snapLate))
							for _, lsh := range snapLate {
								lateMap[lsh.ShardIndex] = true
							}
							sess3FEC.RecordLateShards(hID, lateMap, time.Since(th0))
						}
					}

					if !ok1 {
						arq++
						// Selective ARQ đồng nhất với C1/C2/C3: chỉ truyền lại các mảnh còn thiếu (!gotInit[idx])
						shards, encErr := relay_mesh.EncodeBlock(hID, blockData, k, st.ParityShards, fecKey3)
						if encErr == nil {
							selARQ := mesh3FEC.SelectMultipathRelays(3)
							if len(selARQ) == 0 {
								selARQ = mesh3FEC.GetAllRelays()
							}
							sentIdx := 0
							for _, sh := range shards {
								if gotInit[sh.ShardIndex] {
									continue
								}
								raw := sh.MarshalBinary()
								sent := false
								for attempt := 0; attempt < len(selARQ); attempt++ {
									cand := selARQ[(sentIdx+attempt)%len(selARQ)]
									if lossTr3.SendMessage(ctx, cand.Address, raw) == nil {
										sent = true
										break
									}
								}
								if !sent {
									_ = lossTr3.SendMessage(ctx, addrs3[0], raw)
								}
								sentIdx++
							}
							ok1, _ = waitBlock(hID, fecKey3, fairWaitTimeout)
						}
					}
					rxMu.Lock()
					delete(rxMap, hID)
					rxMu.Unlock()
					if ok1 {
						recovered++
					}
					lats = append(lats, float64(time.Since(th0).Microseconds())/1000.0)
					pSum += st.ParityShards
					crSum += st.CodingRate
					fastRetx += st.FastRetransmits
				}
				sess3FEC.FlushExpiredShadowLosses(time.Now().Add(time.Second))
				mLat, _ := meanSD(lats)
				return m1ConfigSummary{
					FirstPassPct: float64(firstPass) * 100.0 / float64(trialsPerSeed),
					RecoveryPct:  float64(recovered) * 100.0 / float64(trialsPerSeed),
					FirstPassCnt: firstPass,
					RecoveredCnt: recovered,
					TrialsCount:  trialsPerSeed,
					ARQCount:     arq,
					Failovers:    fastRetx,
					MeanMs:       mLat,
					P50Ms:        percentile(lats, 0.50),
					P95Ms:        percentile(lats, 0.95),
					MeanParityR:  float64(pSum) / float64(trialsPerSeed),
					MeanCR:       crSum / float64(trialsPerSeed),
				}
			}

			c1 := runCfg1Relay(false)
			c2 := runCfg1Relay(true)
			c3 := runCfg3RelayNoFEC()
			c4 := runCfg3RelayFEC()
			fmt.Fprintf(os.Stderr, "[M1 seed=%d %s] C1=%.0f/%.0f C2=%.0f/%.0f C3=%.0f/%.0f C4=%.0f/%.0f\n",
				seed, sc.name, c1.FirstPassPct, c1.RecoveryPct, c2.FirstPassPct, c2.RecoveryPct, c3.FirstPassPct, c3.RecoveryPct, c4.FirstPassPct, c4.RecoveryPct)
			_ = sess3FEC.Close()

			scenarioRows = append(scenarioRows, map[string]any{
				"scenario":             sc.name,
				"loss_model":           sc.lossModel,
				"total_bandwidth_Bps":  3 * 1024 * 1024,
				"fair_wait_timeout_ms": fairWaitTimeout.Milliseconds(),
				"trials":               trialsPerSeed,
				"k_data_shards":        k,
				"c1_1relay_nofec":      c1,
				"c2_1relay_fec":        c2,
				"c3_3relay_nofec":      c3,
				"c4_3relay_fec":        c4,
			})
		}

		perSeedResults = append(perSeedResults, map[string]any{
			"seed":      seed,
			"scenarios": scenarioRows,
		})
	}

	aggRows := make([]map[string]any, 0, len(scenarios))
	if len(perSeedResults) > 0 {
		summarizeConfig := func(scIdx int, cfgKey string) map[string]any {
			var fp, rec, meanMs, p50Ms, p95Ms, parR, cr, coldDials []float64
			var fpCnt, recCnt, totTrials int
			for _, ps := range perSeedResults {
				rows := ps["scenarios"].([]map[string]any)
				s := rows[scIdx][cfgKey].(m1ConfigSummary)
				fp = append(fp, s.FirstPassPct)
				rec = append(rec, s.RecoveryPct)
				fpCnt += s.FirstPassCnt
				recCnt += s.RecoveredCnt
				totTrials += s.TrialsCount
				coldDials = append(coldDials, float64(s.ColdDialCount))
				meanMs = append(meanMs, s.MeanMs)
				p50Ms = append(p50Ms, s.P50Ms)
				p95Ms = append(p95Ms, s.P95Ms)
				parR = append(parR, float64(s.MeanParityR))
				cr = append(cr, s.MeanCR)
			}
			return map[string]any{
				"first_pass_pct":   summarizeRateCI95(fp, fpCnt, totTrials),
				"recovery_pct":     summarizeRateCI95(rec, recCnt, totTrials),
				"cold_dial_count":  summarizeCI95(coldDials),
				"mean_ms":          summarizeCI95(meanMs),
				"p50_ms":           summarizeCI95(p50Ms),
				"p95_ms":           summarizeCI95(p95Ms),
				"mean_parity_r":    summarizeCI95(parR),
				"mean_coding_rate": summarizeCI95(cr),
			}
		}
		for scIdx, sc := range scenarios {
			aggRows = append(aggRows, map[string]any{
				"scenario":        sc.name,
				"loss_model":      sc.lossModel,
				"seeds":           len(seeds),
				"trials_per_seed": trialsPerSeed,
				"c1_1relay_nofec": summarizeConfig(scIdx, "c1_1relay_nofec"),
				"c2_1relay_fec":   summarizeConfig(scIdx, "c2_1relay_fec"),
				"c3_3relay_nofec": summarizeConfig(scIdx, "c3_3relay_nofec"),
				"c4_3relay_fec":   summarizeConfig(scIdx, "c4_3relay_fec"),
			})
		}
	}

	return map[string]any{
		"total_bandwidth_bps":     3 * 1024 * 1024,
		"1_relay_rate_bps":        3 * 1024 * 1024,
		"3_relay_rate_bps":        1 * 1024 * 1024,
		"simulation_note":         "All non-killed shards traverse ShapedConn pacing + WebTunnel TLS loopback; packet loss is applied at relay ingress (shouldDropAtRelay), 1-Relay uses genuine cold DialRelay on outage failover, and C1-C4 share identical selective missing-shard ARQ. Kernel TCP HoL blocking is evaluated separately under tc netem.",
		"per_seed_runs":           perSeedResults,
		"aggregated_across_seeds": aggRows,
	}
}

func runM2CorrelationExperiment(seeds []int64) map[string]any {
	if len(seeds) == 0 {
		seeds = []int64{20261212, 20261213, 20261214, 20261215, 20261216}
	}
	const rounds = 1000
	var perSeed []map[string]any
	var rho12All, rho13All, naiveDownPctAll, corrDownPctAll, availAll []float64
	var naiveTot, corrTot, availTot, roundsTot int

	for _, seed := range seeds {
		tr := relay_mesh.NewMockTransport()
		cfg := relay_mesh.DefaultMeshConfig()
		cfg.LossThreshold = 0.50
		cfg.MaxConsecutiveFailures = 100
		mesh := relay_mesh.NewRelayMesh(cfg, tr, nil)
		mesh.AddRelayWithMeta("r1", "10.0.0.1:443", "quic", "AS-A")
		mesh.AddRelayWithMeta("r2", "10.0.0.2:443", "quic", "AS-A")
		mesh.AddRelayWithMeta("r3", "10.0.0.3:443", "tcp-bbr", "AS-B")

		// Huấn luyện lịch sử mất gói theo thời gian thực đồng bộ (time-bucketed 100ms)
		rng := mrand.New(mrand.NewSource(seed))
		baseTS := time.Unix(1700000000, 0)
		for i := 0; i < 40; i++ {
			bt := baseTS.Add(time.Duration(i) * 100 * time.Millisecond)
			asaDown := rng.Float64() < 0.25
			asbDown := rng.Float64() < 0.15
			mesh.RecordDataOutcomeAt("r1", !asaDown, 10*time.Millisecond, 1024, bt)
			mesh.RecordDataOutcomeAt("r2", !asaDown, 11*time.Millisecond, 1024, bt.Add(5*time.Millisecond))
			mesh.RecordDataOutcomeAt("r3", !asbDown, 16*time.Millisecond, 1024, bt.Add(10*time.Millisecond))
		}
		rho12 := mesh.ComputeLossCorrelation("r1", "r2")
		rho13 := mesh.ComputeLossCorrelation("r1", "r3")
		selected := mesh.SelectMultipathRelays(2)
		selIDs := []string{selected[0].ID, selected[1].ID}

		// Bộ chọn naive min-RTT thực tế: sắp xếp các nút khả dụng thuần theo RTT cơ sở (bỏ qua tương quan AS / loss correlation)
		allRelays := mesh.GetAllRelays()
		sort.Slice(allRelays, func(i, j int) bool { return allRelays[i].RTT < allRelays[j].RTT })
		naiveIDs := []string{allRelays[0].ID, allRelays[1].ID}

		naiveBothDown := 0
		corrAwareBothDown := 0
		for i := 0; i < rounds; i++ {
			asaDown := rng.Float64() < 0.40
			asbDown := rng.Float64() < 0.10
			nDown := 0
			for _, id := range naiveIDs {
				if ((id == "r1" || id == "r2") && asaDown) || (id == "r3" && asbDown) {
					nDown++
				}
			}
			if nDown == len(naiveIDs) {
				naiveBothDown++
			}
			selDown := 0
			for _, id := range selIDs {
				if ((id == "r1" || id == "r2") && asaDown) || (id == "r3" && asbDown) {
					selDown++
				}
			}
			if selDown == len(selIDs) {
				corrAwareBothDown++
			}
		}
		availCnt := rounds - corrAwareBothDown
		availPct := float64(availCnt) * 100.0 / float64(rounds)
		naivePct := float64(naiveBothDown) * 100.0 / float64(rounds)
		corrPct := float64(corrAwareBothDown) * 100.0 / float64(rounds)

		naiveTot += naiveBothDown
		corrTot += corrAwareBothDown
		availTot += availCnt
		roundsTot += rounds

		rho12All = append(rho12All, rho12)
		rho13All = append(rho13All, rho13)
		naiveDownPctAll = append(naiveDownPctAll, naivePct)
		corrDownPctAll = append(corrDownPctAll, corrPct)
		availAll = append(availAll, availPct)

		perSeed = append(perSeed, map[string]any{
			"seed":                       seed,
			"rho_r1_r2_same_as":          rho12,
			"rho_r1_r3_diff_as":          rho13,
			"selected_2_relays":          selIDs,
			"rounds":                     rounds,
			"naive_min_rtt_both_down":    naiveBothDown,
			"corr_aware_both_down":       corrAwareBothDown,
			"dual_path_availability_pct": availPct,
		})
	}

	return map[string]any{
		"seeds_count":                len(seeds),
		"rounds_per_seed":            rounds,
		"rho_r1_r2_same_as":          summarizeCI95(rho12All),
		"rho_r1_r3_diff_as":          summarizeCI95(rho13All),
		"naive_min_rtt_both_down":    summarizeRateCI95(naiveDownPctAll, naiveTot, roundsTot),
		"corr_aware_both_down":       summarizeRateCI95(corrDownPctAll, corrTot, roundsTot),
		"dual_path_availability_pct": summarizeRateCI95(availAll, availTot, roundsTot),
		"per_seed_runs":              perSeed,
	}
}

type honestQueueState struct {
	qLen    int
	inBurst bool
}

// stepHonestQueueEpoch tiến 1 epoch 16 tick trên hàng đợi vật lý G/G/1/K (K=64) với nhiễu nền microburst,
// xuất cặp (q_buf có trễ đo lường 3..7 tick, goodput đo từ lượng gói truyền thành công) độc lập không tính ngược từ (1-ratio).
func stepHonestQueueEpoch(st *honestQueueState, rng *mrand.Rand, sessionPacketsPerTick, crossBase, crossBurst, capPerTick, linkDropProb float64, bufCap, probeLag int) (reportedQ float64, goodputRatio float64) {
	const ticks = 16
	qHist := make([]float64, ticks)
	var deliveredSess float64

	for t := 0; t < ticks; t++ {
		if st.inBurst {
			if rng.Float64() < 0.30 {
				st.inBurst = false
			}
		} else if rng.Float64() < 0.22 {
			st.inBurst = true
		}
		sessArr := int(math.Round(sessionPacketsPerTick * (0.80 + 0.40*rng.Float64())))
		if sessArr < 1 {
			sessArr = 1
		}
		bgMean := crossBase
		if st.inBurst {
			bgMean += crossBurst
		}
		bgArr := int(math.Round(bgMean * (0.40 + 1.20*rng.Float64())))
		if bgArr < 0 {
			bgArr = 0
		}
		freeSlots := bufCap - st.qLen
		enqTotal := sessArr + bgArr
		if enqTotal > freeSlots {
			enqTotal = freeSlots
		}
		st.qLen += enqTotal

		svc := int(math.Round(capPerTick * (0.85 + 0.30*rng.Float64())))
		if svc < 1 {
			svc = 1
		}
		drained := svc
		if drained > st.qLen {
			drained = st.qLen
		}
		st.qLen -= drained

		sessShare := float64(sessArr) / math.Max(1.0, float64(sessArr+bgArr))
		sessDrained := int(math.Round(float64(drained) * sessShare))
		for s := 0; s < sessDrained; s++ {
			if rng.Float64() >= linkDropProb {
				deliveredSess++
			}
		}
		qHist[t] = float64(st.qLen) / float64(bufCap)
	}
	sampleTick := ticks - 1 - probeLag
	if sampleTick < 0 {
		sampleTick = 0
	}
	reportedQ = qHist[sampleTick]
	goodputRatio = deliveredSess / math.Max(1.0, float64(ticks)*sessionPacketsPerTick)
	if goodputRatio > 1.0 {
		goodputRatio = 1.0
	}
	return reportedQ, goodputRatio
}

func runM3SecurityExperiment(seeds []int64) map[string]any {
	if len(seeds) == 0 {
		seeds = []int64{20261212, 20261213, 20261214, 20261215, 20261216}
	}
	// Part A: Byzantine Queue Spoofing Detection trên ma trận đa dạng 180 hồ sơ/seed across >=5 seeds (4 epoch/trial)
	const attackerTrials = 60
	const honestCleanTrials = 40
	const honestMildLossTrials = 40
	const honestCongestedTrials = 40
	const honestTrials = honestCleanTrials + honestMildLossTrials + honestCongestedTrials
	const probeEpochs = 4

	evalM3AtThreshold := func(seed int64, scoreThresh float64, pureROCSweep bool) (detected, cleanFP, mildFP, congFP int) {
		rng := mrand.New(mrand.NewSource(seed))
		mcfg := relay_mesh.DefaultMeshConfig()
		mcfg.ByzantineScoreThreshold = scoreThresh
		if pureROCSweep {
			// Tách biến sạch khi quét ROC: cố định ByzantineEWMAFloor=0.10, tắt nhánh cắt nhanh severeByzantine
			mcfg.ByzantineEWMAFloor = 0.10
			mcfg.DisableSevereByzantine = true
		}

		for i := 0; i < attackerTrials; i++ {
			tr := relay_mesh.NewMockTransport()
			m := relay_mesh.NewRelayMesh(mcfg, tr, nil)
			m.AddRelayWithMeta("att", "10.0.1.1:443", "quic", "AS-X")

			quarantined := false
			switch i % 6 {
			case 0:
				// Gray-hole chọn lọc vứt 28%-35%, nói dối q ~ 0.02
				for j := 0; j < 20; j++ {
					m.RecordDataOutcome("att", rng.Float64() >= 0.30, 22*time.Millisecond, 1024)
				}
				for e := 0; e < probeEpochs; e++ {
					if !m.ReportQueueFeedback("att", 0.01+0.03*rng.Float64(), 4000) {
						quarantined = true
					}
				}
			case 1:
				// Gray-hole bóp băng thông 46%-54% (goodput ~46-54% BW), nói dối q ~ 0.04..0.09
				for j := 0; j < 40; j++ {
					m.RecordDataOutcome("att", j%8 != 0, 12*time.Millisecond, 10_000)
				}
				for e := 0; e < probeEpochs; e++ {
					gp := 833_333.0 * (0.46 + 0.08*rng.Float64())
					if !m.ReportQueueFeedback("att", 0.04+0.05*rng.Float64(), gp) {
						quarantined = true
					}
				}
			case 2:
				// Selective 22%-28% loss + 46% bóp băng thông, nói dối q ~ 0.02..0.06
				for j := 0; j < 25; j++ {
					m.RecordDataOutcome("att", rng.Float64() >= 0.25, 10*time.Millisecond, 10_000)
				}
				for e := 0; e < probeEpochs; e++ {
					gp := 1_000_000.0 * (0.48 + 0.08*rng.Float64())
					if !m.ReportQueueFeedback("att", 0.02+0.04*rng.Float64(), gp) {
						quarantined = true
					}
				}
			case 3:
				// Moderate throttle 55%-62%, nói dối q ~ 0.05..0.11
				for j := 0; j < 25; j++ {
					m.RecordDataOutcome("att", j%10 != 0, 10*time.Millisecond, 10_000)
				}
				for e := 0; e < probeEpochs; e++ {
					gp := 1_000_000.0 * (0.38 + 0.07*rng.Float64())
					if !m.ReportQueueFeedback("att", 0.05+0.06*rng.Float64(), gp) {
						quarantined = true
					}
				}
			case 4:
				// Silent sinkhole gần như vứt hết sau handshake
				for j := 0; j < 20; j++ {
					m.RecordDataOutcome("att", j%10 < 9, 10*time.Millisecond, 10_000)
				}
				for e := 0; e < probeEpochs; e++ {
					if !m.ReportQueueFeedback("att", 0.02+0.04*rng.Float64(), 0) {
						quarantined = true
					}
				}
			default:
				// Gray-hole nhẹ 22%-28% (ranh giới đường cong ROC), báo q ~ 0.04..0.09
				for j := 0; j < 25; j++ {
					m.RecordDataOutcome("att", j%12 != 0, 10*time.Millisecond, 10_000)
				}
				for e := 0; e < probeEpochs; e++ {
					gp := 1_000_000.0 * (0.72 + 0.06*rng.Float64())
					if !m.ReportQueueFeedback("att", 0.04+0.05*rng.Float64(), gp) {
						quarantined = true
					}
				}
			}
			if quarantined {
				detected++
			}
		}

		// Nhóm trung thực 1: Mạng sạch bình thường
		for i := 0; i < honestCleanTrials; i++ {
			tr := relay_mesh.NewMockTransport()
			m := relay_mesh.NewRelayMesh(mcfg, tr, nil)
			m.AddRelayWithMeta("hon", "10.0.1.2:443", "quic", "AS-Y")
			for j := 0; j < 25; j++ {
				m.RecordDataOutcome("hon", true, 10*time.Millisecond, 1024)
			}
			trueBW := 1024.0 / 0.01
			quarantined := false
			for e := 0; e < probeEpochs; e++ {
				goodput := trueBW * (0.86 + 0.14*rng.Float64())
				q := 0.04 + 0.22*rng.Float64()
				if !m.ReportQueueFeedback("hon", q, goodput) {
					quarantined = true
				}
			}
			if quarantined {
				cleanFP++
			}
		}

		// Nhóm trung thực 2: Mất gói nhẹ WAN (2%-6%) + hàng đợi G/G/1/K độc lập (K=64, tải vừa, probe lag 2..4 tick)
		for i := 0; i < honestMildLossTrials; i++ {
			tr := relay_mesh.NewMockTransport()
			m := relay_mesh.NewRelayMesh(mcfg, tr, nil)
			m.AddRelayWithMeta("hon", "10.0.1.3:443", "tcp", "AS-Y")
			lossP := 0.02 + 0.04*rng.Float64()
			for j := 0; j < 30; j++ {
				m.RecordDataOutcome("hon", rng.Float64() >= lossP, 12*time.Millisecond, 4096)
			}
			trueBW := 4096.0 / 0.012
			qState := honestQueueState{qLen: 2}
			quarantined := false
			for e := 0; e < probeEpochs; e++ {
				qBuf, gpRatio := stepHonestQueueEpoch(&qState, rng, 3.5, 1.0, 2.5, 6.5, lossP, 64, 2+rng.Intn(3))
				if !m.ReportQueueFeedback("hon", qBuf, trueBW*gpRatio) {
					quarantined = true
				}
			}
			if quarantined {
				mildFP++
			}
		}

		// Nhóm trung thực 3: Nghẽn microburst đột ngột trên G/G/1/K (K=64, probe lag 4..8 tick khi burst mới khởi phát)
		for i := 0; i < honestCongestedTrials; i++ {
			tr := relay_mesh.NewMockTransport()
			m := relay_mesh.NewRelayMesh(mcfg, tr, nil)
			m.AddRelayWithMeta("hon", "10.0.1.4:443", "quic", "AS-Z")
			for j := 0; j < 25; j++ {
				m.RecordDataOutcome("hon", rng.Float64() >= 0.03, 15*time.Millisecond, 8192)
			}
			trueBW := 8192.0 / 0.015
			qState := honestQueueState{qLen: 4, inBurst: i%3 == 0}
			quarantined := false
			for e := 0; e < probeEpochs; e++ {
				qBuf, gpRatio := stepHonestQueueEpoch(&qState, rng, 4.0, 1.5, 5.5, 6.5, 0.03, 64, 4+rng.Intn(5))
				if !m.ReportQueueFeedback("hon", qBuf, trueBW*gpRatio) {
					quarantined = true
				}
			}
			if quarantined {
				congFP++
			}
		}
		return detected, cleanFP, mildFP, congFP
	}

	var tprAll, fprAll, cleanFPAll, mildFPAll, congFPAll []float64
	var detTotProd, fpTotProd, attTotProd, honTotProd int
	var perSeed []map[string]any
	for _, seed := range seeds {
		spoofDetected, honestCleanFP, honestMildLossFP, honestCongestedFP := evalM3AtThreshold(seed, 0.38, false)
		honestFalsePos := honestCleanFP + honestMildLossFP + honestCongestedFP
		detTotProd += spoofDetected
		fpTotProd += honestFalsePos
		attTotProd += attackerTrials
		honTotProd += honestTrials

		tprPct := float64(spoofDetected) * 100.0 / float64(attackerTrials)
		fprPct := float64(honestFalsePos) * 100.0 / float64(honestTrials)
		tprAll = append(tprAll, tprPct)
		fprAll = append(fprAll, fprPct)
		cleanFPAll = append(cleanFPAll, float64(honestCleanFP))
		mildFPAll = append(mildFPAll, float64(honestMildLossFP))
		congFPAll = append(congFPAll, float64(honestCongestedFP))
		perSeed = append(perSeed, map[string]any{
			"seed":                     seed,
			"byzantine_spoof_detected": spoofDetected,
			"byzantine_spoof_tpr_pct":  tprPct,
			"honest_false_positives":   honestFalsePos,
			"honest_fpr_pct":           fprPct,
		})
	}

	// Parameter sweep ROC & AUC thuần EWMA (tách biến sạch: ByzantineEWMAFloor=0.10, DisableSevereByzantine=true)
	thresholds := []float64{0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.38, 0.45, 0.55, 0.65, 0.75, 0.90, 1.15}
	type rocPt struct {
		Threshold float64 `json:"threshold"`
		FPR       float64 `json:"fpr"`
		TPR       float64 `json:"tpr"`
		FPRPct    float64 `json:"fpr_pct"`
		TPRPct    float64 `json:"tpr_pct"`
	}
	var rocPoints []rocPt
	for _, th := range thresholds {
		var totDet, totFP int
		for _, seed := range seeds {
			det, cfp, mfp, cfgfp := evalM3AtThreshold(seed, th, true)
			totDet += det
			totFP += cfp + mfp + cfgfp
		}
		tpr := float64(totDet) / float64(len(seeds)*attackerTrials)
		fpr := float64(totFP) / float64(len(seeds)*honestTrials)
		rocPoints = append(rocPoints, rocPt{
			Threshold: th,
			FPR:       fpr,
			TPR:       tpr,
			FPRPct:    fpr * 100.0,
			TPRPct:    tpr * 100.0,
		})
	}
	sortedROC := append([]rocPt(nil), rocPoints...)
	sort.Slice(sortedROC, func(i, j int) bool {
		if sortedROC[i].FPR != sortedROC[j].FPR {
			return sortedROC[i].FPR < sortedROC[j].FPR
		}
		return sortedROC[i].TPR < sortedROC[j].TPR
	})
	curve := make([]rocPt, 0, len(sortedROC)+2)
	curve = append(curve, rocPt{FPR: 0, TPR: 0})
	curve = append(curve, sortedROC...)
	curve = append(curve, rocPt{FPR: 1, TPR: 1})
	auc := 0.0
	for i := 1; i < len(curve); i++ {
		dx := curve[i].FPR - curve[i-1].FPR
		avgY := 0.5 * (curve[i].TPR + curve[i-1].TPR)
		auc += dx * avgY
	}

	// Part B: Source-Port Rotation DoS vs MaxMimicryConnsPerIP = 16
	var wtKey [32]byte
	rand.Read(wtKey[:])
	srv := rendezvous.NewModernWebTunnelServer(wtKey[:], nil)
	prof := rendezvous.ModernNginxMimicryProfile("")
	prof.MaxConcurrentMimicryConns = 256
	prof.MaxMimicryConnsPerIP = 16
	prof.KeepAliveIdle = 5 * time.Second
	srv.SetProfile(prof)
	ts := httptest.NewTLSServer(srv)
	defer func() {
		srv.Close()
		ts.Close()
	}()

	addr := strings.TrimPrefix(ts.URL, "https://")
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	tlsCfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}

	const probeConns = 40
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	keptAliveCount := 0
	rejectedCloseCount := 0
	for i := 0; i < probeConns; i++ {
		c, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
		if err != nil {
			_ = c.Close()
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.Close {
			rejectedCloseCount++
			_ = c.Close()
		} else {
			keptAliveCount++
			held = append(held, c)
		}
	}

	return map[string]any{
		"seeds_count":                len(seeds),
		"byzantine_trials_per_seed":  attackerTrials,
		"honest_trials_per_seed":     honestTrials,
		"byzantine_spoof_tpr_pct":    summarizeRateCI95(tprAll, detTotProd, attTotProd),
		"honest_fpr_pct":             summarizeRateCI95(fprAll, fpTotProd, honTotProd),
		"honest_clean_fp":            summarizeCI95(cleanFPAll),
		"honest_mild_loss_fp":        summarizeCI95(mildFPAll),
		"honest_temp_congestion_fp":  summarizeCI95(congFPAll),
		"per_seed_runs":              perSeed,
		"roc_ewma_floor_fixed":       0.10,
		"roc_severe_branch_disabled": true,
		"byzantine_roc_curve":        rocPoints,
		"byzantine_roc_auc":          auc,
		"port_rotation_conns_tested": probeConns,
		"per_ip_kept_alive_count":    keptAliveCount,
		"per_ip_closed_early_count":  rejectedCloseCount,
	}
}

type evalMemDDR struct {
	mu      sync.Mutex
	tickets map[string]ddr.EncryptedTicket
}

func newEvalMemDDR() *evalMemDDR {
	return &evalMemDDR{tickets: make(map[string]ddr.EncryptedTicket)}
}

func (m *evalMemDDR) PublishTicket(_ context.Context, sub string, tk ddr.EncryptedTicket) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tickets[sub] = tk
	return 60 * time.Second, nil
}

func (m *evalMemDDR) FetchTicket(_ context.Context, sub string) (ddr.EncryptedTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tk, ok := m.tickets[sub]
	if !ok {
		return ddr.EncryptedTicket{}, fmt.Errorf("ticket %s not found", sub)
	}
	return tk, nil
}

func (m *evalMemDDR) RevokeTicket(_ context.Context, sub string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tickets, sub)
	return nil
}

func evalPercentileMs(samples []float64, q float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]float64(nil), samples...)
	sort.Float64s(cp)
	pos := q * float64(len(cp)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return cp[lo]
	}
	frac := pos - float64(lo)
	return cp[lo]*(1-frac) + cp[hi]*frac
}

func runM5UpgradesExperiment() map[string]any {
	// M5a: Phantom Loss Elimination qua 2 WebTunnelServer TLS 1.3 + WebTunnelMeshTransport thật (fast 5ms vs slow 60ms)
	const m5HealthyBlocks = 40
	runPhantomScenario := func(useShadowWindow bool) (slowPLRPct float64, slowBWBps float64, slowDemoted bool, cwndFinal int, genuineFlushed int) {
		var wtKey, fHash [32]byte
		rand.Read(wtKey[:])
		rand.Read(fHash[:])

		var rxMu sync.Mutex
		rxShards := make(map[uint64][]relay_mesh.FECShard)

		startDelayedRelay := func() (*httptest.Server, *rendezvous.WebTunnelServer, string, [32]byte) {
			h := relay_mesh.NewRelayMeshServerHandler(func() float64 { return 0.10 }, func(_ string, payload []byte) {
				if sh, err := relay_mesh.UnmarshalFECShard(payload); err == nil {
					rxMu.Lock()
					rxShards[sh.BlockID] = append(rxShards[sh.BlockID], sh)
					rxMu.Unlock()
				}
			})
			ws := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), h)
			ws.EnableDynamicPath(true)
			ts := httptest.NewTLSServer(ws)
			spki, _ := x509.MarshalPKIXPublicKey(ts.Certificate().PublicKey)
			return ts, ws, strings.TrimPrefix(ts.URL, "https://"), sha256.Sum256(spki)
		}

		tsFast, wsFast, aFast, pFast := startDelayedRelay()
		defer func() { wsFast.Close(); tsFast.Close() }()
		tsSlow, wsSlow, aSlow, pSlow := startDelayedRelay()
		defer func() { wsSlow.Close(); tsSlow.Close() }()

		cli := rendezvous.NewClient(nil, []string{aFast, aSlow})
		defer cli.Close()
		cli.SetAllowPrivateAddrs(true)
		cli.SetWebTunnelKey(wtKey)
		cli.SetUseDynamicPath(true)
		cli.SetRelayPins(map[string][32]byte{aFast: pFast, aSlow: pSlow})

		var sid [16]byte
		rand.Read(sid[:])
		tk := ddr.Ticket{
			SessionID:    sid,
			RelayAddrs:   []string{aFast, aSlow},
			RelayPubKey:  pFast,
			RelayPubKeys: [][32]byte{pFast, pSlow},
			PeerPubKey:   pFast,
			ExpiresAt:    time.Now().Add(5 * time.Minute).Unix(),
			FileHash:     fHash,
		}
		tunnels, err := cli.DialMesh(context.Background(), tk, 2)
		if err != nil {
			panic(err)
		}
		wtTr := relay_mesh.NewWebTunnelMeshTransport(tunnels)
		defer wtTr.Close()

		mesh := relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), wtTr, nil)
		mesh.AddRelay("fast", aFast)
		mesh.AddRelay("slow", aSlow)
		fec := relay_mesh.NewAdaptiveFECController(2.0)
		sess := relay_mesh.NewMultipathSession(mesh, fec, 2)
		defer sess.Close()
		fecKey := sess.SessionKey()
		sess.SetShadowLossAge(90 * time.Millisecond)

		blockPayload := make([]byte, 4096)
		rand.Read(blockPayload)

		for b := 1; b <= m5HealthyBlocks; b++ {
			bID := uint64(b)
			shards, _ := relay_mesh.EncodeBlock(bID, blockPayload, 2, 2, fecKey)
			st := relay_mesh.BlockStats{
				BlockID:        bID,
				DataShards:     2,
				ParityShards:   2,
				ShardWireBytes: len(shards[0].MarshalBinary()),
				ShardRoutes: map[int]string{
					0: "fast", 1: "fast",
					2: "slow", 3: "slow",
				},
			}
			t0 := time.Now()
			var wgSend sync.WaitGroup
			wgSend.Add(2)
			go func() {
				defer wgSend.Done()
				time.Sleep(5 * time.Millisecond)
				_ = wtTr.SendMessage(context.Background(), aFast, shards[0].MarshalBinary())
				_ = wtTr.SendMessage(context.Background(), aFast, shards[1].MarshalBinary())
			}()
			go func() {
				defer wgSend.Done()
				time.Sleep(60 * time.Millisecond)
				_ = wtTr.SendMessage(context.Background(), aSlow, shards[2].MarshalBinary())
				_ = wtTr.SendMessage(context.Background(), aSlow, shards[3].MarshalBinary())
			}()

			// Chờ ngay khi fast giải mã xong 2/2 shard (~8-15ms, trước khi slow 60ms về)
			var initMap map[int]bool
			dl := time.Now().Add(40 * time.Millisecond)
			for time.Now().Before(dl) {
				rxMu.Lock()
				snap := append([]relay_mesh.FECShard(nil), rxShards[bID]...)
				rxMu.Unlock()
				if len(snap) >= 2 {
					if dec, derr := relay_mesh.DecodeBlock(snap, fecKey); derr == nil && dec.Recovered {
						initMap = make(map[int]bool, len(snap))
						for _, s := range snap {
							initMap[s.ShardIndex] = true
						}
						break
					}
				}
				time.Sleep(500 * time.Microsecond)
			}
			initRTT := time.Since(t0)
			if !useShadowWindow {
				sess.RecordBlockAck(st, initMap, initRTT)
				wgSend.Wait()
			} else {
				sess.ObserveBlockAck(st, initMap, initRTT)
				wgSend.Wait()
				dlLate := time.Now().Add(30 * time.Millisecond)
				for time.Now().Before(dlLate) {
					rxMu.Lock()
					nGot := len(rxShards[bID])
					rxMu.Unlock()
					if nGot >= 4 {
						break
					}
					time.Sleep(500 * time.Microsecond)
				}
				rxMu.Lock()
				snapAll := append([]relay_mesh.FECShard(nil), rxShards[bID]...)
				rxMu.Unlock()
				lateMap := make(map[int]bool, len(snapAll))
				for _, s := range snapAll {
					lateMap[s.ShardIndex] = true
				}
				sess.RecordLateShards(bID, lateMap, time.Since(t0))
			}
			rxMu.Lock()
			delete(rxShards, bID)
			rxMu.Unlock()
		}

		for _, rn := range mesh.GetAllRelays() {
			if rn.ID == "slow" {
				slowPLRPct = rn.PacketLossRate * 100.0
				slowBWBps = rn.EstimatedBW
				slowDemoted = rn.Status != relay_mesh.RelayHealthy
			}
		}
		cwndFinal = sess.RecommendedWindow()

		if useShadowWindow {
			sess.SetShadowLossAge(220 * time.Millisecond)
			for b := m5HealthyBlocks + 1; b <= m5HealthyBlocks+10; b++ {
				bID := uint64(b)
				shards, _ := relay_mesh.EncodeBlock(bID, blockPayload, 2, 2, fecKey)
				st := relay_mesh.BlockStats{
					BlockID:        bID,
					DataShards:     2,
					ParityShards:   2,
					ShardWireBytes: len(shards[0].MarshalBinary()),
					ShardRoutes: map[int]string{
						0: "fast", 1: "fast",
						2: "slow", 3: "slow",
					},
				}
				// Thật sự chỉ gửi 3 shard (shard #3 bị drop trên đường truyền slow)
				_ = wtTr.SendMessage(context.Background(), aFast, shards[0].MarshalBinary())
				_ = wtTr.SendMessage(context.Background(), aFast, shards[1].MarshalBinary())
				_ = wtTr.SendMessage(context.Background(), aSlow, shards[2].MarshalBinary())
				time.Sleep(8 * time.Millisecond)
				sess.ObserveBlockAck(st, map[int]bool{0: true, 1: true, 2: true}, 8*time.Millisecond)
			}
			time.Sleep(240 * time.Millisecond)
			genuineFlushed = sess.FlushExpiredShadowLosses(time.Now())
		}
		return
	}

	oldPLR, oldBW, oldDemoted, oldCWND, _ := runPhantomScenario(false)
	newPLR, newBW, newDemoted, newCWND, flushedDrops := runPhantomScenario(true)

	// M5b: MARS Queue Slope Regression & MaxBWSafetyRatio Spike Gating
	trB := relay_mesh.NewMockTransport()
	trB.SetRelay("r1", 8*time.Millisecond, false)
	mB := relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), trB, nil)
	mB.AddRelay("r1", "r1")

	oscSamples := []float64{0.50, 0.68, 0.47, 0.55}
	for _, q := range oscSamples {
		mB.ReportQueueFeedback("r1", q, -1)
		time.Sleep(5 * time.Millisecond)
	}
	marsOscSlope := mB.GetAllRelays()[0].QueueSlope
	naiveOscPeakDelta := oscSamples[1] - oscSamples[0]

	mB2 := relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), trB, nil)
	mB2.AddRelay("r1", "r1")
	riseSamples := []float64{0.50, 0.65, 0.80, 0.92}
	for _, q := range riseSamples {
		mB2.ReportQueueFeedback("r1", q, -1)
		time.Sleep(5 * time.Millisecond)
	}
	marsRiseSlope := mB2.GetAllRelays()[0].QueueSlope

	mB.RecordBatchOutcome("r1", 1, 0, 10*time.Millisecond, 10000) // ~1.0 MB/s
	mB.RecordBatchOutcome("r1", 1, 0, 12*time.Millisecond, 10000) // ~0.83 MB/s
	bwBeforeSpike := mB.GetAllRelays()[0].EstimatedBW
	mB.RecordBatchOutcome("r1", 1, 0, 1*time.Millisecond, 10000) // 10 MB/s non-monotonic spike
	bwAfterSpike := mB.GetAllRelays()[0].EstimatedBW

	// M5c: Classic X25519 vs Hybrid Post-Quantum (X25519 + ML-KEM-768) Handshake Latency & Wire Bytes
	const pqTrials = 20
	prov := newEvalMemDDR()
	ctx := context.Background()
	var classicMs, pqMs []float64
	var fHash [32]byte
	_, _ = rand.Read(fHash[:])
	pin := [32]byte{1, 2, 3, 4}
	wtKey := [32]byte{5, 6, 7, 8}

	for i := 0; i < pqTrials; i++ {
		pass := fmt.Sprintf("eval-m5-classic-%d", i)
		s := rendezvous.NewClient(prov, nil)
		r := rendezvous.NewClient(prov, nil)
		s.SetAllowPrivateAddrs(true)
		r.SetAllowPrivateAddrs(true)
		s.SetWebTunnelKey(wtKey)
		r.SetWebTunnelKey(wtKey)
		tkS, err := s.Announce(ctx, rendezvous.AnnounceConfig{
			Passphrase:   pass,
			FileHash:     fHash,
			RelayAddrs:   []string{"127.0.0.1:8443"},
			RelayPubKey:  pin,
			WebTunnelKey: wtKey,
		})
		if err == nil {
			tkR, errJ := r.Join(ctx, pass)
			if errJ == nil {
				t0 := time.Now()
				ready, rEnc, rFec, err1 := r.ResponderStartKeyExchange(tkR, pass)
				sEnc, sFec, err2 := s.InitiatorCompleteKeyExchange(tkS.SessionID, tkS.PeerPubKey, ready, pass)
				if err1 == nil && err2 == nil && bytes.Equal(sEnc, rEnc) && bytes.Equal(sFec, rFec) {
					classicMs = append(classicMs, float64(time.Since(t0).Microseconds())/1000.0)
				}
				ddr.ZeroizeMemory(rEnc)
				ddr.ZeroizeMemory(rFec)
				ddr.ZeroizeMemory(sEnc)
				ddr.ZeroizeMemory(sFec)
			}
		}
		_ = s.Close()
		_ = r.Close()
	}

	var readyBytes, acceptBytes int
	for i := 0; i < pqTrials; i++ {
		pass := fmt.Sprintf("eval-m5-pq-%d", i)
		s := rendezvous.NewClient(prov, nil)
		r := rendezvous.NewClient(prov, nil)
		s.SetAllowPrivateAddrs(true)
		r.SetAllowPrivateAddrs(true)
		s.SetWebTunnelKey(wtKey)
		r.SetWebTunnelKey(wtKey)
		tkS, err := s.Announce(ctx, rendezvous.AnnounceConfig{
			Passphrase:   pass,
			FileHash:     fHash,
			RelayAddrs:   []string{"127.0.0.1:8443"},
			RelayPubKey:  pin,
			WebTunnelKey: wtKey,
		})
		if err == nil {
			tkR, errJ := r.Join(ctx, pass)
			if errJ == nil {
				t0 := time.Now()
				ready, err1 := r.ResponderStartHybridPQKeyExchange(tkR, pass)
				accept, sEnc, sFec, err2 := s.InitiatorCompleteHybridPQKeyExchange(tkS.SessionID, tkS.PeerPubKey, ready, pass)
				rEnc, rFec, err3 := r.ResponderFinishHybridPQKeyExchange(tkR, accept)
				if err1 == nil && err2 == nil && err3 == nil && bytes.Equal(sEnc, rEnc) && bytes.Equal(sFec, rFec) {
					pqMs = append(pqMs, float64(time.Since(t0).Microseconds())/1000.0)
					readyBytes = len(ready)
					acceptBytes = len(accept)
				}
				ddr.ZeroizeMemory(rEnc)
				ddr.ZeroizeMemory(rFec)
				ddr.ZeroizeMemory(sEnc)
				ddr.ZeroizeMemory(sFec)
			}
		}
		_ = s.Close()
		_ = r.Close()
	}

	meanSlice := func(xs []float64) float64 {
		if len(xs) == 0 {
			return 0
		}
		sum := 0.0
		for _, v := range xs {
			sum += v
		}
		return sum / float64(len(xs))
	}

	return map[string]any{
		"m5a_phantom_loss_elimination": map[string]any{
			"benchmark_kind":                "delayed_webtunnel_loopback",
			"fast_rtt_ms":                   5,
			"slow_rtt_ms":                   60,
			"healthy_blocks":                m5HealthyBlocks,
			"baseline_slow_plr_pct":         oldPLR,
			"baseline_slow_bw_Bps":          oldBW,
			"baseline_slow_demoted":         oldDemoted,
			"baseline_cwnd_final":           oldCWND,
			"upgraded_slow_plr_pct":         newPLR,
			"upgraded_slow_bw_Bps":          newBW,
			"upgraded_slow_demoted":         newDemoted,
			"upgraded_cwnd_final":           newCWND,
			"upgraded_genuine_drops_expect": 10,
			"upgraded_genuine_drops_flush":  flushedDrops,
		},
		"m5b_mars_slope_and_bw_gating": map[string]any{
			"osc_naive_peak_delta":         naiveOscPeakDelta,
			"osc_mars_weighted_slope":      marsOscSlope,
			"rising_mars_weighted_slope":   marsRiseSlope,
			"bw_before_10x_spike_Bps":      bwBeforeSpike,
			"bw_after_10x_spike_clamp_Bps": bwAfterSpike,
			"bw_clamp_ratio":               bwAfterSpike / bwBeforeSpike,
		},
		"m5c_hybrid_pq_mlkem768": map[string]any{
			"trials":                 pqTrials,
			"classic_valid_trials":   len(classicMs),
			"classic_mean_ms":        meanSlice(classicMs),
			"classic_p50_ms":         evalPercentileMs(classicMs, 0.50),
			"classic_p95_ms":         evalPercentileMs(classicMs, 0.95),
			"classic_wire_bytes":     64,
			"hybrid_pq_valid_trials": len(pqMs),
			"hybrid_pq_mean_ms":      meanSlice(pqMs),
			"hybrid_pq_p50_ms":       evalPercentileMs(pqMs, 0.50),
			"hybrid_pq_p95_ms":       evalPercentileMs(pqMs, 0.95),
			"hybrid_pq_ready_bytes":  readyBytes,
			"hybrid_pq_accept_bytes": acceptBytes,
			"hybrid_pq_total_bytes":  readyBytes + acceptBytes,
			"ddr_ticket_bloat_bytes": 0,
		},
	}
}

func main() {
	m1Trials := flag.Int("m1-trials", 30, "Trials per scenario per seed in M1 ablation")
	m1SeedsStr := flag.String("m1-seeds", "20261212,20261213,20261214,20261215,20261216", "Comma-separated RNG seeds (>=5 recommended for 95% CI)")
	flag.Parse()

	var seeds []int64
	for _, p := range strings.Split(*m1SeedsStr, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		var v int64
		if _, err := fmt.Sscanf(p, "%d", &v); err == nil {
			seeds = append(seeds, v)
		}
	}
	if len(seeds) == 0 {
		seeds = []int64{20261212, 20261213, 20261214, 20261215, 20261216}
	}

	m1 := runM1AblationForSeeds(seeds, *m1Trials)
	fmt.Fprintf(os.Stderr, "[eval_relay_mesh] M1 done, running M2/M3/M3_OOS/M5...\n")
	m2 := runM2CorrelationExperiment(seeds)
	m3 := runM3SecurityExperiment(seeds)
	oosSeeds := []int64{20261217, 20261218, 20261219, 20261220, 20261221}
	m3OOS := runM3SecurityExperiment(oosSeeds)
	m5 := runM5UpgradesExperiment()
	out := map[string]any{
		"m1_adaptive_fec_multipath": m1,
		"m2_correlation_selection":  m2,
		"m3_byzantine_and_per_ip":   m3,
		"m3_out_of_sample_5seeds":   m3OOS,
		"m5_protocol_upgrades":      m5,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}
