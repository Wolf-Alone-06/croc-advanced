package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/relay_mesh"
	"croc_advanced/pkg/rendezvous"
)

const (
	pktTypeFECShard byte = 0x01
	pktTypeReady    byte = 0x02
	pktTypeBlockAck byte = 0x03
	pktTypeDone     byte = 0x04
	pktTypePQAccept byte = 0x05

	controlMACLen = 16
)

type transferMeta struct {
	FileName    string `json:"file_name"`
	FileSize    int64  `json:"file_size"`
	TotalBlocks int    `json:"total_blocks"`
	BlockSize   int    `json:"block_size"`
	DataShards  int    `json:"data_shards"`
	FileHashHex string `json:"file_hash"`
}

type sendOptions struct {
	ddr          ddrCLIConfig
	relays       []string
	passphrase   string
	filePath     string
	blockSize    int
	dataShards   int
	minRelays    int
	windowSize   int
	senderCapBps int64
	idleTimeout  time.Duration
	requirePQ    bool
	onCodeReady  func(passphrase string, ticket ddr.Ticket)
}

type sendResult struct {
	Ticket      ddr.Ticket
	Passphrase  string
	TotalBlocks int
	BytesSent   int64
}

type receiveOptions struct {
	ddr         ddrCLIConfig
	passphrase  string
	outPath     string
	overwrite   bool
	minRelays   int
	idleTimeout time.Duration
	enablePQ    bool
}

type receiveResult struct {
	Ticket     ddr.Ticket
	OutputPath string
	FileSize   int64
	FileHash   [32]byte
}

type prefixedTransport struct {
	inner *relay_mesh.WebTunnelMeshTransport
}

func (p *prefixedTransport) Ping(ctx context.Context, address string) (time.Duration, error) {
	return p.inner.Ping(ctx, address)
}

func (p *prefixedTransport) SendMessage(ctx context.Context, address string, payload []byte) error {
	framed := make([]byte, 1+len(payload))
	framed[0] = pktTypeFECShard
	copy(framed[1:], payload)
	return p.inner.SendMessage(ctx, address, framed)
}

func (p *prefixedTransport) LastQueueOccupancy(address string) (float64, bool) {
	return p.inner.LastQueueOccupancy(address)
}

type prunedAckReq struct {
	blockID  uint64
	shardIdx int
}

func resolveMinRelays(requested, totalRelays int) int {
	if requested > 0 {
		return requested
	}
	if totalRelays > 2 {
		return 2
	}
	return totalRelays
}

func newIdleContext(parent context.Context, idleTimeout time.Duration) (context.Context, context.CancelFunc, func()) {
	if idleTimeout <= 0 {
		ctx, cancel := context.WithCancel(parent)
		return ctx, cancel, func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	pingCh := make(chan struct{}, 1)
	go func() {
		timer := time.NewTimer(idleTimeout)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-pingCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(idleTimeout)
			case <-timer.C:
				cancel()
				return
			}
		}
	}()
	touch := func() {
		select {
		case pingCh <- struct{}{}:
		default:
		}
	}
	return ctx, cancel, touch
}

func computeControlMAC(fecKey []byte, label string, sessionID [16]byte, body []byte) [controlMACLen]byte {
	var out [controlMACLen]byte
	mac := hmac.New(sha256.New, fecKey)
	mac.Write([]byte(label))
	mac.Write(sessionID[:])
	mac.Write(body)
	sum := mac.Sum(nil)
	copy(out[:], sum[:controlMACLen])
	ddr.ZeroizeMemory(sum)
	return out
}

func verifyControlMAC(fecKey []byte, label string, sessionID [16]byte, body []byte, tag []byte) bool {
	if len(fecKey) == 0 || len(tag) != controlMACLen {
		return false
	}
	expected := computeControlMAC(fecKey, label, sessionID, body)
	defer ddr.ZeroizeMemory(expected[:])
	return subtle.ConstantTimeCompare(expected[:], tag) == 1
}

func applyDDRClientConfig(cli *rendezvous.Client, c ddrCLIConfig, rootCAs *x509.CertPool) {
	cli.SetUseDynamicPath(c.dynamicPath)
	cli.SetBlockPrivateRelays(c.blockPrivate)
	cli.SetFaaSHopping(c.faasHop)
	if c.ddrSalt != "" {
		cli.SetDDRSaltContext(c.ddrSalt)
	}
	if c.wtPath != "" {
		cli.SetEndpointPath(c.wtPath)
	}
	if rootCAs != nil {
		cli.SetRootCAs(rootCAs)
	}
	shCfg := rendezvous.DefaultShaperConfig()
	if c.chaffInterval > 0 {
		shCfg.ChaffInterval = c.chaffInterval
	}
	cli.SetTrafficShaping(c.shaping, shCfg)
}

func selectActiveControlTargets(mesh *relay_mesh.RelayMesh, tunnels []rendezvous.RelayTunnel) []string {
	if mesh != nil {
		now := time.Now()
		relays := mesh.GetAllRelays()
		targets := make([]string, 0, len(relays))
		for _, rn := range relays {
			if rn.Status == relay_mesh.RelayOffline {
				continue
			}
			if !rn.QuarantinedUntil.IsZero() && now.Before(rn.QuarantinedUntil) {
				continue
			}
			if rn.Address != "" {
				targets = append(targets, rn.Address)
			}
		}
		if len(targets) > 0 {
			return targets
		}
	}
	fallback := make([]string, 0, len(tunnels))
	for _, t := range tunnels {
		if t.RelayAddr != "" {
			fallback = append(fallback, t.RelayAddr)
		}
	}
	return fallback
}

func sendRelayTargetsConcurrent(ctx context.Context, mesh *relay_mesh.RelayMesh, wtTr *relay_mesh.WebTunnelMeshTransport, tunnels []rendezvous.RelayTunnel, payload []byte, perTargetTimeout time.Duration, priority bool) bool {
	targets := selectActiveControlTargets(mesh, tunnels)
	if len(targets) == 0 {
		return false
	}
	sendOne := func(target string) bool {
		tCtx, cancel := context.WithTimeout(ctx, perTargetTimeout)
		var err error
		if priority {
			err = wtTr.SendPriorityMessage(tCtx, target, payload)
		} else {
			err = wtTr.SendMessage(tCtx, target, payload)
		}
		cancel()
		if err != nil {
			if mesh != nil {
				mesh.RecordDataOutcomeByAddr(target, false, 0, 0)
			}
			return false
		}
		return true
	}
	if len(targets) == 1 {
		ok := sendOne(targets[0])
		if !ok && mesh != nil {
			mesh.TriggerProbe()
		}
		return ok
	}
	var wg sync.WaitGroup
	var anyOK atomic.Bool
	var anyFailed atomic.Bool
	for _, addr := range targets {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			if sendOne(target) {
				anyOK.Store(true)
			} else {
				anyFailed.Store(true)
			}
		}(addr)
	}
	wg.Wait()
	if anyFailed.Load() && mesh != nil {
		mesh.TriggerProbe()
	}
	return anyOK.Load()
}

func sendControlConcurrent(ctx context.Context, mesh *relay_mesh.RelayMesh, wtTr *relay_mesh.WebTunnelMeshTransport, tunnels []rendezvous.RelayTunnel, payload []byte, perTargetTimeout time.Duration) bool {
	return sendRelayTargetsConcurrent(ctx, mesh, wtTr, tunnels, payload, perTargetTimeout, true)
}

func sendHandshakeConcurrent(ctx context.Context, mesh *relay_mesh.RelayMesh, wtTr *relay_mesh.WebTunnelMeshTransport, tunnels []rendezvous.RelayTunnel, payload []byte, perTargetTimeout time.Duration) bool {
	return sendRelayTargetsConcurrent(ctx, mesh, wtTr, tunnels, payload, perTargetTimeout, false)
}

func sanitizeReceivedFileName(raw string) string {
	base := filepath.Base(raw)
	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimLeft(strings.TrimSpace(b.String()), ".")
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "received.bin"
	}
	return cleaned
}

func commitReceivedFile(tmpPath, outTarget string, overwrite bool) error {
	if overwrite {
		return os.Rename(tmpPath, outTarget)
	}
	if err := os.Link(tmpPath, outTarget); err == nil {
		_ = os.Remove(tmpPath)
		return nil
	} else if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("tep dich %s da ton tai (dung --overwrite de ghi de)", outTarget)
	}
	if _, lerr := os.Lstat(outTarget); lerr == nil {
		return fmt.Errorf("tep dich %s da ton tai (dung --overwrite de ghi de)", outTarget)
	}
	src, err := os.Open(tmpPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(outTarget, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("tep dich %s da ton tai (dung --overwrite de ghi de)", outTarget)
		}
		return err
	}
	_, cerr := io.Copy(dst, src)
	serr := dst.Sync()
	clerr := dst.Close()
	if cerr != nil {
		_ = os.Remove(outTarget)
		return cerr
	}
	if serr != nil {
		_ = os.Remove(outTarget)
		return serr
	}
	if clerr != nil {
		_ = os.Remove(outTarget)
		return clerr
	}
	_ = os.Remove(tmpPath)
	return nil
}

func computeAdaptiveAckRTO(mesh *relay_mesh.RelayMesh, sess *relay_mesh.MultipathSession, payloadLen, attempt int) time.Duration {
	var maxRTT time.Duration
	var sumBW float64
	for _, rn := range mesh.GetAllRelays() {
		if rn.Status == relay_mesh.RelayOffline {
			continue
		}
		rtt := rn.ProbeRTT
		if rtt <= 0 {
			rtt = rn.SRTT
		}
		if rtt > maxRTT {
			maxRTT = rtt
		}
		if rn.EstimatedBW > 0 {
			sumBW += rn.EstimatedBW
		}
	}
	cwnd := sess.RecommendedWindow()
	queueDrainMs := 0.0
	if sumBW > 1024 {
		queueDrainMs = (float64(cwnd*payloadLen) / sumBW) * 1000.0
	}
	ackRTO := maxRTT*4 + time.Duration(queueDrainMs*2.5)*time.Millisecond + 450*time.Millisecond
	if ackRTO < 1200*time.Millisecond {
		ackRTO = 1200 * time.Millisecond
	}
	if attempt > 0 {
		ackRTO *= time.Duration(1 + attempt)
	}
	if ackRTO > 4*time.Second {
		ackRTO = 4 * time.Second
	}
	return ackRTO
}

func encodeBlockAckFrame(fecKey []byte, sessionID [16]byte, blockID uint64, indices []int) []byte {
	sort.Ints(indices)
	bodyLen := 13 + len(indices)*4
	ack := make([]byte, bodyLen+controlMACLen)
	ack[0] = pktTypeBlockAck
	binary.BigEndian.PutUint64(ack[1:9], blockID)
	binary.BigEndian.PutUint32(ack[9:13], uint32(len(indices)))
	for i, idx := range indices {
		binary.BigEndian.PutUint32(ack[13+i*4:17+i*4], uint32(idx))
	}
	tag := computeControlMAC(fecKey, "CROC_CTL_ACK_V1:", sessionID, ack[:bodyLen])
	copy(ack[bodyLen:], tag[:])
	return ack
}

func pruneReceiveWindowLocked(newPrune uint64, recoveredDone map[uint64]bool, ackedShardSet map[uint64]map[int]bool, shardBuckets map[uint64][]relay_mesh.FECShard, lastAckResend map[uint64]time.Time) {
	for bID := range recoveredDone {
		if bID > 0 && bID <= newPrune {
			delete(recoveredDone, bID)
		}
	}
	for bID := range ackedShardSet {
		if bID > 0 && bID <= newPrune {
			delete(ackedShardSet, bID)
		}
	}
	for bID := range shardBuckets {
		if bID > 0 && bID <= newPrune {
			delete(shardBuckets, bID)
		}
	}
	for bID := range lastAckResend {
		if bID > 0 && bID <= newPrune {
			delete(lastAckResend, bID)
		}
	}
}

func computeFileSHA256(f *os.File) ([32]byte, int64, error) {
	var sum [32]byte
	st, err := f.Stat()
	if err != nil {
		return sum, 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return sum, 0, err
	}
	h := sha256.New()
	buf := make([]byte, 64*1024)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return sum, 0, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return sum, 0, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, st.Size(), nil
}
