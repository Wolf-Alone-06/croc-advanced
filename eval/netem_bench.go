//go:build ignore

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net"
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

const pktNetemShard byte = 0x01

func netemPercentile(vals []float64, p float64) float64 {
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

func netemMeanSD(vals []float64) (float64, float64) {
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

type prefixTransport struct {
	inner *relay_mesh.WebTunnelMeshTransport
}

func (p *prefixTransport) Ping(ctx context.Context, addr string) (time.Duration, error) {
	return p.inner.Ping(ctx, addr)
}
func (p *prefixTransport) LastQueueOccupancy(addr string) (float64, bool) {
	return p.inner.LastQueueOccupancy(addr)
}
func (p *prefixTransport) SendMessage(ctx context.Context, addr string, payload []byte) error {
	pkt := make([]byte, 1+len(payload))
	pkt[0] = pktNetemShard
	copy(pkt[1:], payload)
	return p.inner.SendMessage(ctx, addr, pkt)
}

func runSingleMode(addrs []string, blocks int, blockSize int, mode string, deadlineMs int) map[string]any {
	const totalCapBps = 3 * 1024 * 1024
	perRelayBps := totalCapBps
	if mode == "3relay_fec" {
		perRelayBps = totalCapBps / len(addrs)
	}

	var wtKey, fHash, encKey, transferID [32]byte
	rand.Read(wtKey[:])
	rand.Read(fHash[:])
	rand.Read(encKey[:])
	rand.Read(transferID[:])
	var tid16 [16]byte
	copy(tid16[:], transferID[:16])

	var rxMu sync.Mutex
	rxMap := make(map[uint64][]relay_mesh.FECShard)

	activeAddrs := addrs
	if mode == "1relay_nofec_fast" || mode == "1relay_fec_fast" {
		activeAddrs = addrs[:1]
	} else if mode == "1relay_nofec_slow" && len(addrs) > 1 {
		activeAddrs = addrs[1:2]
	} else if mode != "3relay_fec" {
		activeAddrs = addrs[:1]
	}

	var tss []*httptest.Server
	var wss []*rendezvous.WebTunnelServer
	var pins [][32]byte
	pinMap := make(map[string][32]byte)
	for _, a := range activeAddrs {
		h := relay_mesh.NewRelayMeshServerHandler(func() float64 { return 0.05 }, func(_ string, payload []byte) {
			if len(payload) < 2 || payload[0] != pktNetemShard {
				return
			}
			if sh, err := relay_mesh.UnmarshalFECShard(payload[1:]); err == nil {
				rxMu.Lock()
				rxMap[sh.BlockID] = append(rxMap[sh.BlockID], sh)
				rxMu.Unlock()
			}
		})
		s := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), h)
		s.EnableDynamicPath(true)
		s.SetTrafficShaping(true, rendezvous.ShaperConfig{
			CellSize:    512,
			BytesPerSec: perRelayBps,
			JitterMax:   time.Millisecond,
			BurstCells:  8,
		})
		ts := httptest.NewUnstartedServer(s)
		ln, err := net.Listen("tcp4", a)
		if err != nil {
			panic(fmt.Errorf("listen %s failed: %w", a, err))
		}
		ts.Listener = ln
		ts.Config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		s.ConfigureHTTPServer(ts.Config)
		ts.TLS = ts.Config.TLSConfig
		ts.StartTLS()
		spki, _ := x509.MarshalPKIXPublicKey(ts.Certificate().PublicKey)
		pin := sha256.Sum256(spki)
		tss = append(tss, ts)
		wss = append(wss, s)
		pins = append(pins, pin)
		pinMap[a] = pin
	}
	defer func() {
		for i := range wss {
			wss[i].Close()
			tss[i].Close()
		}
	}()

	cli := rendezvous.NewClient(nil, activeAddrs)
	defer cli.Close()
	cli.SetAllowPrivateAddrs(true)
	cli.SetWebTunnelKey(wtKey)
	cli.SetUseDynamicPath(true)
	cli.SetTrafficShaping(true, rendezvous.ShaperConfig{
		CellSize:    512,
		BytesPerSec: perRelayBps,
		JitterMax:   time.Millisecond,
		BurstCells:  8,
	})
	cli.SetRelayPins(pinMap)

	var sessID [16]byte
	rand.Read(sessID[:])
	tk := ddr.Ticket{
		SessionID:    sessID,
		RelayAddrs:   activeAddrs,
		RelayPubKey:  pins[0],
		RelayPubKeys: pins,
		PeerPubKey:   pins[0],
		ExpiresAt:    time.Now().Add(10 * time.Minute).Unix(),
		FileHash:     fHash,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	tunnels, err := cli.DialMesh(ctx, tk, len(activeAddrs))
	if err != nil {
		panic(fmt.Errorf("DialMesh mode=%s failed: %w", mode, err))
	}
	wtTr := relay_mesh.NewWebTunnelMeshTransport(tunnels)
	defer wtTr.Close()

	prefTr := &prefixTransport{inner: wtTr}
	meshCfg := relay_mesh.DefaultMeshConfig()
	mesh := relay_mesh.NewRelayMesh(meshCfg, prefTr, nil)
	for i, a := range activeAddrs {
		mesh.AddRelayWithMeta(fmt.Sprintf("r-%d", i+1), a, "tcp-bbr", fmt.Sprintf("AS-%d", i+1))
	}
	mesh.ProbeAll(ctx)

	fecCtrl := relay_mesh.NewAdaptiveFECController(2.0)
	sess := relay_mesh.NewMultipathSession(mesh, fecCtrl, len(activeAddrs))
	defer sess.Close()
	fecKey := sess.SessionKey()
	sess.SetShadowLossAge(time.Duration(deadlineMs*9/10) * time.Millisecond)

	const k = 16
	blockData := make([]byte, blockSize)
	rand.Read(blockData)

	var blockLats []float64
	withinDeadline := 0
	recoveredAll := 0
	totalParity := 0
	tRun0 := time.Now()
	targetDeadline := time.Duration(deadlineMs) * time.Millisecond
	type pendingLateItem struct {
		bID      uint64
		gotCount int
		started  time.Time
	}
	var pendingLate []pendingLateItem

	flushExpiredLate := func(forceAll bool) {
		kept := pendingLate[:0]
		for _, item := range pendingLate {
			if !forceAll && time.Since(item.started) < 65*time.Millisecond {
				kept = append(kept, item)
				continue
			}
			rxMu.Lock()
			snapLate := append([]relay_mesh.FECShard(nil), rxMap[item.bID]...)
			delete(rxMap, item.bID)
			rxMu.Unlock()
			if len(snapLate) > item.gotCount {
				lm := make(map[int]bool, len(snapLate))
				for _, s := range snapLate {
					lm[s.ShardIndex] = true
				}
				sess.RecordLateShards(item.bID, lm, time.Since(item.started))
			}
		}
		pendingLate = kept
	}

	for b := 1; b <= blocks; b++ {
		flushExpiredLate(false)
		bID := uint64(b)
		sealed, err := relay_mesh.SealBlockPayload(encKey[:], tid16, 1, bID, blockData)
		if err != nil {
			panic(err)
		}
		tb0 := time.Now()

		var st relay_mesh.BlockStats
		if mode == "3relay_fec" || mode == "1relay_fec_fast" {
			var serr error
			st, serr = sess.SendBlock(ctx, bID, sealed, k)
			if serr != nil {
				panic(serr)
			}
		} else {
			shards, _ := relay_mesh.EncodeBlock(bID, sealed, k, 0, fecKey)
			routes := make(map[int]string, len(shards))
			for _, sh := range shards {
				if err := prefTr.SendMessage(ctx, activeAddrs[0], sh.MarshalBinary()); err != nil {
					panic(err)
				}
				routes[sh.ShardIndex] = "r-1"
			}
			st = relay_mesh.BlockStats{
				BlockID:        bID,
				DataShards:     k,
				ParityShards:   0,
				ShardWireBytes: len(shards[0].MarshalBinary()),
				ShardRoutes:    routes,
			}
		}

		dlFirstPass := time.Now().Add(targetDeadline)
		dlMax := time.Now().Add(10 * time.Second)
		var decodedOK, withinDeadlineOK bool
		var gotMap, firstPassMap map[int]bool
		for time.Now().Before(dlFirstPass) {
			rxMu.Lock()
			snap := append([]relay_mesh.FECShard(nil), rxMap[bID]...)
			rxMu.Unlock()
			if len(snap) >= k {
				if dec, derr := relay_mesh.DecodeBlock(snap, fecKey); derr == nil && dec.Recovered {
					if pt, oerr := relay_mesh.OpenBlockPayload(encKey[:], tid16, bID, dec.Data); oerr == nil && bytes.Equal(pt, blockData) {
						decodedOK = true
						withinDeadlineOK = true
						gotMap = make(map[int]bool, len(snap))
						for _, s := range snap {
							gotMap[s.ShardIndex] = true
						}
						break
					}
				}
			}
			time.Sleep(500 * time.Microsecond)
		}
		firstElapsed := time.Since(tb0)
		if !withinDeadlineOK {
			rxMu.Lock()
			snapFP := append([]relay_mesh.FECShard(nil), rxMap[bID]...)
			rxMu.Unlock()
			firstPassMap = make(map[int]bool, len(snapFP))
			for _, s := range snapFP {
				firstPassMap[s.ShardIndex] = true
			}
			// Báo các shard chưa về kịp hạn first-pass (bị kẹt TCP RTO/HoL) để Adaptive-FEC tăng dự phòng r cho khối sau.
			sess.ObserveBlockAck(st, firstPassMap, firstElapsed)
			for time.Now().Before(dlMax) {
				rxMu.Lock()
				snap := append([]relay_mesh.FECShard(nil), rxMap[bID]...)
				rxMu.Unlock()
				if len(snap) >= k {
					if dec, derr := relay_mesh.DecodeBlock(snap, fecKey); derr == nil && dec.Recovered {
						if pt, oerr := relay_mesh.OpenBlockPayload(encKey[:], tid16, bID, dec.Data); oerr == nil && bytes.Equal(pt, blockData) {
							decodedOK = true
							gotMap = make(map[int]bool, len(snap))
							for _, s := range snap {
								gotMap[s.ShardIndex] = true
							}
							break
						}
					}
				}
				time.Sleep(500 * time.Microsecond)
			}
		}
		elapsed := time.Since(tb0)
		if decodedOK {
			recoveredAll++
			if withinDeadlineOK {
				withinDeadline++
				sess.ObserveBlockAck(st, gotMap, elapsed)
			} else if len(gotMap) > len(firstPassMap) {
				sess.RecordLateShards(bID, gotMap, elapsed)
			}
		}
		if decodedOK && withinDeadlineOK && len(gotMap) < st.DataShards+st.ParityShards {
			pendingLate = append(pendingLate, pendingLateItem{
				bID:      bID,
				gotCount: len(gotMap),
				started:  tb0,
			})
		} else {
			rxMu.Lock()
			delete(rxMap, bID)
			rxMu.Unlock()
		}
		blockLats = append(blockLats, float64(elapsed.Microseconds())/1000.0)
		totalParity += st.ParityShards
		if b%4 == 0 {
			mesh.ProbeAll(ctx)
		}
	}
	flushExpiredLate(true)

	totalElapsed := time.Since(tRun0)
	meanMs, sdMs := netemMeanSD(blockLats)
	totalBytes := float64(blocks * blockSize)
	goodputMbps := (totalBytes * 8.0) / totalElapsed.Seconds() / 1e6
	return map[string]any{
		"mode":                mode,
		"relays":              activeAddrs,
		"total_cap_Bps":       totalCapBps,
		"blocks":              blocks,
		"block_bytes":         blockSize,
		"target_deadline_ms":  deadlineMs,
		"recovered_pct":       float64(recoveredAll) * 100.0 / float64(blocks),
		"within_deadline_pct": float64(withinDeadline) * 100.0 / float64(blocks),
		"total_elapsed_ms":    float64(totalElapsed.Microseconds()) / 1000.0,
		"goodput_mbps":        goodputMbps,
		"block_lat_mean_ms":   meanMs,
		"block_lat_sd_ms":     sdMs,
		"block_lat_p50_ms":    netemPercentile(blockLats, 0.50),
		"block_lat_p95_ms":    netemPercentile(blockLats, 0.95),
		"mean_parity_r":       float64(totalParity) / float64(blocks),
	}
}

func main() {
	relaysFlag := flag.String("relays", "127.0.0.1:19001,127.0.0.1:19002,127.0.0.1:19003", "Comma-separated relay endpoints")
	blocksFlag := flag.Int("blocks", 24, "Number of data blocks per mode")
	blockSizeFlag := flag.Int("block-size", 32*1024, "Payload bytes per block")
	deadlineMsFlag := flag.Int("deadline-ms", 120, "Target first-pass delivery deadline (ms) under netem TCP")
	scenarioLabel := flag.String("label", "netem", "Scenario label")
	flag.Parse()

	addrs := strings.Split(*relaysFlag, ",")
	for i := range addrs {
		addrs[i] = strings.TrimSpace(addrs[i])
	}

	r1Fast := runSingleMode(addrs, *blocksFlag, *blockSizeFlag, "1relay_nofec_fast", *deadlineMsFlag)
	r1FecFast := runSingleMode(addrs, *blocksFlag, *blockSizeFlag, "1relay_fec_fast", *deadlineMsFlag)
	r1Slow := runSingleMode(addrs, *blocksFlag, *blockSizeFlag, "1relay_nofec_slow", *deadlineMsFlag)
	r3 := runSingleMode(addrs, *blocksFlag, *blockSizeFlag, "3relay_fec", *deadlineMsFlag)

	out := map[string]any{
		"label":             *scenarioLabel,
		"1relay_nofec_fast": r1Fast,
		"1relay_fec_fast":   r1FecFast,
		"1relay_nofec_slow": r1Slow,
		"3relay_fec":        r3,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}
