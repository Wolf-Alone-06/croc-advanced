package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/relay_mesh"
	"croc_advanced/pkg/rendezvous"
)

type receiverSessionState struct {
	ctx       context.Context
	opt       receiveOptions
	cli       *rendezvous.Client
	tk        ddr.Ticket
	tunnels   []rendezvous.RelayTunnel
	wtTr      *relay_mesh.WebTunnelMeshTransport
	mesh      *relay_mesh.RelayMesh
	touchIdle func()

	rxCryptoMu       sync.Mutex
	rxCryptoReady    bool
	sessionEncKey    []byte
	fecKey           []byte
	fecKeySnap       [32]byte
	blockCipher      *relay_mesh.BlockCipher
	earlyShards      [][]byte
	earlyShardsBytes int
	pqDoneOnce       sync.Once
	pqDoneCh         chan struct{}
	pqErrCh          chan error

	rxMu          sync.Mutex
	shardBuckets  map[uint64][]relay_mesh.FECShard
	recoveredDone map[uint64]bool
	ackedShardSet map[uint64]map[int]bool
	pendingFlush  map[uint64][]byte
	lastAckResend map[uint64]time.Time
	prunedThrough uint64
	metaBytes     []byte

	ackTriggerCh chan uint64
	prunedAckCh  chan prunedAckReq
	notifyCh     chan uint64
}

func newReceiverSessionState(ctx context.Context, opt receiveOptions, cli *rendezvous.Client, tk ddr.Ticket, tunnels []rendezvous.RelayTunnel, touchIdle func()) *receiverSessionState {
	return &receiverSessionState{
		ctx:           ctx,
		opt:           opt,
		cli:           cli,
		tk:            tk,
		tunnels:       tunnels,
		touchIdle:     touchIdle,
		pqDoneCh:      make(chan struct{}),
		pqErrCh:       make(chan error, 1),
		shardBuckets:  make(map[uint64][]relay_mesh.FECShard),
		recoveredDone: make(map[uint64]bool),
		ackedShardSet: make(map[uint64]map[int]bool),
		pendingFlush:  make(map[uint64][]byte),
		lastAckResend: make(map[uint64]time.Time),
		ackTriggerCh:  make(chan uint64, 256),
		prunedAckCh:   make(chan prunedAckReq, 256),
		notifyCh:      make(chan uint64, 256),
	}
}

func (r *receiverSessionState) closeSecrets() {
	r.rxCryptoMu.Lock()
	bc := r.blockCipher
	se := r.sessionEncKey
	fk := r.fecKey
	early := r.earlyShards
	r.blockCipher = nil
	r.sessionEncKey = nil
	r.fecKey = nil
	r.earlyShards = nil
	r.earlyShardsBytes = 0
	r.rxCryptoMu.Unlock()
	if bc != nil {
		_ = bc.Close()
	}
	for i := range early {
		ddr.ZeroizeMemory(early[i])
	}
	ddr.ZeroizeMemory(se)
	ddr.ZeroizeMemory(fk)
	ddr.ZeroizeMemory(r.fecKeySnap[:])
}

func (r *receiverSessionState) clearPendingBuffers() {
	r.rxMu.Lock()
	for id, buf := range r.pendingFlush {
		ddr.ZeroizeMemory(buf)
		delete(r.pendingFlush, id)
	}
	ddr.ZeroizeMemory(r.metaBytes)
	r.metaBytes = nil
	r.rxMu.Unlock()
}

func (r *receiverSessionState) startKeyExchange() ([]byte, error) {
	if !r.opt.enablePQ {
		readyPayload, sessionEncKey, fecKey, kerr := r.cli.ResponderStartKeyExchange(r.tk, r.opt.passphrase)
		if kerr != nil {
			return nil, fmt.Errorf("thoa thuan khoa X25519 that bai: %w", kerr)
		}
		bc, berr := relay_mesh.NewBlockCipher(sessionEncKey, r.tk.SessionID, 1)
		if berr != nil {
			ddr.ZeroizeMemory(sessionEncKey)
			ddr.ZeroizeMemory(fecKey)
			return nil, fmt.Errorf("khoi tao E2EE BlockCipher receiver that bai: %w", berr)
		}
		r.sessionEncKey = sessionEncKey
		r.fecKey = fecKey
		copy(r.fecKeySnap[:], fecKey)
		r.blockCipher = bc
		r.rxCryptoReady = true
		r.pqDoneOnce.Do(func() { close(r.pqDoneCh) })
		return readyPayload, nil
	}
	readyPayload, kerr := r.cli.ResponderStartHybridPQKeyExchange(r.tk, r.opt.passphrase)
	if kerr != nil {
		return nil, fmt.Errorf("thoa thuan khoa lai PQ (X25519 + ML-KEM-768) that bai: %w", kerr)
	}
	return readyPayload, nil
}

func (r *receiverSessionState) handleDataFrame(_ string, payload []byte) {
	if len(payload) == 0 {
		return
	}
	r.rxCryptoMu.Lock()
	if !r.rxCryptoReady {
		switch payload[0] {
		case pktTypePQAccept:
			encK, fecK, aerr := r.cli.ResponderFinishHybridPQKeyExchange(r.tk, payload[1:])
			if aerr != nil {
				r.rxCryptoMu.Unlock()
				if strings.Contains(aerr.Error(), "vuot qua so lan thu") || strings.Contains(aerr.Error(), "khong tim thay trang thai PQ") {
					select {
					case r.pqErrCh <- aerr:
					default:
					}
				}
				return
			}
			bc, berr := relay_mesh.NewBlockCipher(encK, r.tk.SessionID, 1)
			if berr != nil {
				ddr.ZeroizeMemory(encK)
				ddr.ZeroizeMemory(fecK)
				r.rxCryptoMu.Unlock()
				return
			}
			r.sessionEncKey = encK
			r.fecKey = fecK
			copy(r.fecKeySnap[:], fecK)
			r.blockCipher = bc
			r.rxCryptoReady = true
			early := r.earlyShards
			r.earlyShards = nil
			r.earlyShardsBytes = 0
			r.rxCryptoMu.Unlock()
			r.touchIdle()
			r.pqDoneOnce.Do(func() { close(r.pqDoneCh) })
			for _, raw := range early {
				r.processFECShardPayload(raw, bc, r.fecKeySnap[:])
			}
			return
		case pktTypeFECShard:
			if len(r.earlyShards) < 256 && r.earlyShardsBytes+len(payload) <= 4*1024*1024 {
				cp := append([]byte(nil), payload...)
				r.earlyShards = append(r.earlyShards, cp)
				r.earlyShardsBytes += len(cp)
			}
		}
		r.rxCryptoMu.Unlock()
		return
	}
	bc := r.blockCipher
	fkCopy := r.fecKeySnap
	r.rxCryptoMu.Unlock()
	r.processFECShardPayload(payload, bc, fkCopy[:])
	ddr.ZeroizeMemory(fkCopy[:])
}

func (r *receiverSessionState) processFECShardPayload(payload []byte, bc *relay_mesh.BlockCipher, fKey []byte) {
	if len(payload) < 2 || payload[0] != pktTypeFECShard || bc == nil {
		return
	}
	sh, uerr := relay_mesh.UnmarshalFECShard(payload[1:])
	if uerr != nil || !sh.VerifyMAC(fKey) {
		return
	}
	r.touchIdle()

	r.rxMu.Lock()
	if sh.BlockID > 0 && sh.BlockID <= r.prunedThrough {
		// Khối đã ghi đĩa và cắt khỏi cửa sổ RAM: gửi lại ACK tối thiểu có rate-limit nếu Sender đang retry.
		now := time.Now()
		if last, seen := r.lastAckResend[sh.BlockID]; !seen || now.Sub(last) >= 100*time.Millisecond {
			r.lastAckResend[sh.BlockID] = now
			r.rxMu.Unlock()
			select {
			case r.prunedAckCh <- prunedAckReq{blockID: sh.BlockID, shardIdx: sh.ShardIndex}:
			default:
			}
			return
		}
		r.rxMu.Unlock()
		return
	}

	set := r.ackedShardSet[sh.BlockID]
	if set == nil {
		set = make(map[int]bool)
		r.ackedShardSet[sh.BlockID] = set
	}
	isNewIdx := !set[sh.ShardIndex]
	set[sh.ShardIndex] = true

	if r.recoveredDone[sh.BlockID] {
		shouldTrigger := isNewIdx
		if !shouldTrigger {
			now := time.Now()
			if last, seen := r.lastAckResend[sh.BlockID]; !seen || now.Sub(last) >= 100*time.Millisecond {
				r.lastAckResend[sh.BlockID] = now
				shouldTrigger = true
			}
		}
		r.rxMu.Unlock()
		if shouldTrigger {
			select {
			case r.ackTriggerCh <- sh.BlockID:
			default:
			}
		}
		return
	}

	if !isNewIdx {
		upgraded := false
		bucket := r.shardBuckets[sh.BlockID]
		for idx := range bucket {
			if bucket[idx].ShardIndex == sh.ShardIndex && bucket[idx].ParityShards < sh.ParityShards {
				bucket[idx] = sh
				upgraded = true
				break
			}
		}
		if !upgraded {
			r.rxMu.Unlock()
			return
		}
	} else {
		maxBucketShards := sh.DataShards + sh.ParityShards
		if maxBucketShards <= 0 || maxBucketShards > 255 {
			maxBucketShards = 255
		}
		if len(r.shardBuckets[sh.BlockID]) < maxBucketShards {
			r.shardBuckets[sh.BlockID] = append(r.shardBuckets[sh.BlockID], sh)
		}
	}

	if len(r.shardBuckets[sh.BlockID]) >= sh.DataShards {
		if dec, derr := relay_mesh.DecodeVerifiedBlock(r.shardBuckets[sh.BlockID]); derr == nil && dec.Recovered {
			plainBlock, aerr := bc.OpenBlock(sh.BlockID, dec.Data)
			ddr.ZeroizeMemory(dec.Data)
			if aerr == nil {
				delete(r.shardBuckets, sh.BlockID)
				r.recoveredDone[sh.BlockID] = true
				if sh.BlockID == 0 {
					r.metaBytes = plainBlock
				} else {
					r.pendingFlush[sh.BlockID] = plainBlock
				}
				r.rxMu.Unlock()
				select {
				case r.notifyCh <- sh.BlockID:
				default:
				}
				select {
				case r.ackTriggerCh <- sh.BlockID:
				default:
				}
				return
			}
		}
	}
	r.rxMu.Unlock()
}

func (r *receiverSessionState) sendAckIndices(blockID uint64, indices []int) {
	ack := encodeBlockAckFrame(r.fecKeySnap[:], r.tk.SessionID, blockID, indices)
	_ = sendControlConcurrent(r.ctx, r.mesh, r.wtTr, r.tunnels, ack, 500*time.Millisecond)
}

func (r *receiverSessionState) sendAckForBlock(bID uint64) {
	r.rxMu.Lock()
	set := r.ackedShardSet[bID]
	var indices []int
	if len(set) > 0 {
		indices = make([]int, 0, len(set))
		for idx := range set {
			indices = append(indices, idx)
		}
	}
	r.rxMu.Unlock()
	if len(indices) > 0 {
		r.sendAckIndices(bID, indices)
	}
}

func (r *receiverSessionState) flushPendingAcks() {
	for {
		select {
		case bID := <-r.ackTriggerCh:
			r.sendAckForBlock(bID)
		case pa := <-r.prunedAckCh:
			r.sendAckIndices(pa.blockID, []int{pa.shardIdx})
		default:
			return
		}
	}
}

func (r *receiverSessionState) initTargetFileLocked() (*transferMeta, *os.File, string, string, []bool, error) {
	var m transferMeta
	if jerr := json.Unmarshal(r.metaBytes, &m); jerr != nil {
		return nil, nil, "", "", nil, fmt.Errorf("giai ma metadata tep that bai: %w", jerr)
	}
	ddr.ZeroizeMemory(r.metaBytes)
	r.metaBytes = nil
	if m.FileSize < 0 || m.BlockSize <= 0 || m.TotalBlocks <= 0 || m.DataShards <= 0 ||
		int64(m.TotalBlocks) > (m.FileSize/int64(m.BlockSize))+2 || m.TotalBlocks > (1<<24) {
		return nil, nil, "", "", nil, errors.New("metadata tep khong hop le")
	}
	baseName := sanitizeReceivedFileName(m.FileName)
	outTarget := r.opt.outPath
	if outTarget == "" {
		outTarget = baseName
	} else if st, serr := os.Stat(outTarget); serr == nil && st.IsDir() {
		outTarget = filepath.Join(outTarget, baseName)
	}
	if !r.opt.overwrite {
		if _, lerr := os.Lstat(outTarget); lerr == nil {
			return nil, nil, "", "", nil, fmt.Errorf("tep dich %s da ton tai (dung --overwrite de ghi de)", outTarget)
		}
	}
	if mkErr := os.MkdirAll(filepath.Dir(outTarget), 0755); mkErr != nil {
		return nil, nil, "", "", nil, fmt.Errorf("tao thu muc dich that bai: %w", mkErr)
	}
	tf, terr := os.CreateTemp(filepath.Dir(outTarget), ".croc_recv_*")
	if terr != nil {
		return nil, nil, "", "", nil, fmt.Errorf("tao tep tam streaming that bai: %w", terr)
	}
	return &m, tf, tf.Name(), outTarget, make([]bool, m.TotalBlocks+1), nil
}

func expectedBlockSize(meta *transferMeta, bID uint64) int64 {
	if meta.FileSize == 0 {
		return 0
	}
	off := int64(bID-1) * int64(meta.BlockSize)
	if off >= meta.FileSize {
		return -1
	}
	rem := meta.FileSize - off
	if rem > int64(meta.BlockSize) {
		return int64(meta.BlockSize)
	}
	return rem
}

func (r *receiverSessionState) finalizeReceivedFile(meta *transferMeta, tmpFilePtr **os.File, tmpPath, outTarget string) ([32]byte, error) {
	var zeroHash [32]byte
	tmpFile := *tmpFilePtr
	if meta.FileSize == 0 {
		if err := tmpFile.Truncate(0); err != nil {
			return zeroHash, fmt.Errorf("truncate tep rong that bai: %w", err)
		}
	}
	if err := tmpFile.Sync(); err != nil {
		return zeroHash, fmt.Errorf("dong bo tep tam xuong dia that bai: %w", err)
	}
	actualHash, actualSize, herr := computeFileSHA256(tmpFile)
	if herr != nil {
		return zeroHash, fmt.Errorf("tinh sha256 tep tam that bai: %w", herr)
	}
	if actualSize != meta.FileSize {
		return zeroHash, fmt.Errorf("kich thuoc tep nhan (%d) khong khop metadata (%d)", actualSize, meta.FileSize)
	}
	if !bytes.Equal(actualHash[:], r.tk.FileHash[:]) {
		return zeroHash, fmt.Errorf("sha256 tep nhan (%x) khong khop FileHash trong ve DDR (%x)", actualHash[:8], r.tk.FileHash[:8])
	}
	if err := tmpFile.Close(); err != nil {
		return zeroHash, fmt.Errorf("dong tep tam that bai: %w", err)
	}
	*tmpFilePtr = nil
	_ = os.Chmod(tmpPath, 0600)
	if err := commitReceivedFile(tmpPath, outTarget, r.opt.overwrite); err != nil {
		return zeroHash, fmt.Errorf("luu tep dich %s that bai: %w", outTarget, err)
	}
	r.flushPendingAcks()
	doneMsg := make([]byte, 1+controlMACLen)
	doneMsg[0] = pktTypeDone
	doneTag := computeControlMAC(r.fecKeySnap[:], "CROC_CTL_DONE_V1:", r.tk.SessionID, nil)
	copy(doneMsg[1:], doneTag[:])
	if sendControlConcurrent(r.ctx, r.mesh, r.wtTr, r.tunnels, doneMsg, time.Second) {
		drainTimer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-drainTimer.C:
		case <-r.ctx.Done():
		}
		drainTimer.Stop()
	}
	return actualHash, nil
}

func (r *receiverSessionState) awaitHandshake(readyPayload []byte) error {
	readyMsg := append([]byte{pktTypeReady}, readyPayload...)
	_ = sendHandshakeConcurrent(r.ctx, r.mesh, r.wtTr, r.tunnels, readyMsg, 1500*time.Millisecond)
	readyRetryTicker := time.NewTicker(1500 * time.Millisecond)
	defer readyRetryTicker.Stop()
	for pqDone := false; !pqDone; {
		select {
		case <-r.pqDoneCh:
			pqDone = true
		case pErr := <-r.pqErrCh:
			return fmt.Errorf("xac thuan PQ Accept that bai (chan treo phien): %w", pErr)
		case <-readyRetryTicker.C:
			_ = sendHandshakeConcurrent(r.ctx, r.mesh, r.wtTr, r.tunnels, readyMsg, 1500*time.Millisecond)
		case <-r.ctx.Done():
			return fmt.Errorf("het thoi gian xac nhan khoa PQ voi Sender: %w", r.ctx.Err())
		}
	}
	return nil
}

func (r *receiverSessionState) receiveAndFlushStream() (receiveResult, error) {
	var (
		res               receiveResult
		meta              *transferMeta
		tmpFile           *os.File
		tmpPath           string
		outTarget         string
		writtenBlocks     []bool
		writtenCount      int
		contiguousFlushed uint64
	)
	res.Ticket = r.tk
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	for {
		r.flushPendingAcks()

		r.rxMu.Lock()
		if meta == nil && r.metaBytes != nil {
			m, tf, tp, target, wb, ierr := r.initTargetFileLocked()
			if ierr != nil {
				r.rxMu.Unlock()
				return res, ierr
			}
			meta, tmpFile, tmpPath, outTarget, writtenBlocks = m, tf, tp, target, wb
		}

		type pendingItem struct {
			bID  uint64
			data []byte
		}
		var toFlush []pendingItem
		if meta != nil && len(r.pendingFlush) > 0 {
			for bID, buf := range r.pendingFlush {
				toFlush = append(toFlush, pendingItem{bID: bID, data: buf})
				delete(r.pendingFlush, bID)
			}
		}
		r.rxMu.Unlock()

		for _, item := range toFlush {
			if item.bID == 0 || item.bID > uint64(meta.TotalBlocks) {
				ddr.ZeroizeMemory(item.data)
				return res, fmt.Errorf("blockID ngoai pham vi: %d", item.bID)
			}
			if !writtenBlocks[item.bID] {
				expLen := expectedBlockSize(meta, item.bID)
				if int64(len(item.data)) != expLen {
					ddr.ZeroizeMemory(item.data)
					return res, fmt.Errorf("kich thuoc block %d sai lech (%d != %d)", item.bID, len(item.data), expLen)
				}
				if len(item.data) > 0 {
					off := int64(item.bID-1) * int64(meta.BlockSize)
					if _, werr := tmpFile.WriteAt(item.data, off); werr != nil {
						ddr.ZeroizeMemory(item.data)
						return res, fmt.Errorf("ghi streaming block %d ra dia that bai: %w", item.bID, werr)
					}
				}
				writtenBlocks[item.bID] = true
				writtenCount++
				for contiguousFlushed+1 < uint64(len(writtenBlocks)) && writtenBlocks[contiguousFlushed+1] {
					contiguousFlushed++
				}
			}
			ddr.ZeroizeMemory(item.data)
		}

		// Cắt tỉa sliding window cho recoveredDone & ackedShardSet khi đã ghi đĩa tuần tự vượt +128 block.
		if meta != nil && contiguousFlushed > r.prunedThrough+128 {
			newPrune := contiguousFlushed - 64
			r.flushPendingAcks()
			r.rxMu.Lock()
			pruneReceiveWindowLocked(newPrune, r.recoveredDone, r.ackedShardSet, r.shardBuckets, r.lastAckResend)
			r.prunedThrough = newPrune
			r.rxMu.Unlock()
		}

		if meta != nil && writtenCount == meta.TotalBlocks {
			actualHash, ferr := r.finalizeReceivedFile(meta, &tmpFile, tmpPath, outTarget)
			if ferr != nil {
				return res, ferr
			}
			tmpPath = ""
			res.OutputPath = outTarget
			res.FileSize = meta.FileSize
			res.FileHash = actualHash
			return res, nil
		}

		select {
		case <-r.notifyCh:
		case bID := <-r.ackTriggerCh:
			r.sendAckForBlock(bID)
		case pa := <-r.prunedAckCh:
			r.sendAckIndices(pa.blockID, []int{pa.shardIdx})
		case <-r.ctx.Done():
			return res, fmt.Errorf("het thoi gian nhan du lieu: %w", r.ctx.Err())
		}
	}
}

func executeReceive(parentCtx context.Context, opt receiveOptions) (receiveResult, error) {
	var res receiveResult
	if strings.TrimSpace(opt.passphrase) == "" {
		return res, errors.New("passphrase khong duoc de trong")
	}

	ctx, cancelIdle, touchIdle := newIdleContext(parentCtx, opt.idleTimeout)
	defer cancelIdle()

	wtKey, err := resolveWTSecretKey(opt.ddr.wtSecret)
	if err != nil {
		return res, err
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	rootCAs, err := loadOptionalCertPool(opt.ddr.caCertPath)
	if err != nil {
		return res, err
	}
	resolver, closers, err := buildDDRProvider(opt.ddr, rootCAs)
	if err != nil {
		return res, err
	}
	for _, cl := range closers {
		defer cl.Close()
	}

	cli := rendezvous.NewClient(resolver, nil)
	defer cli.Close()
	cli.SetWebTunnelKey(wtKey)
	cli.SetAutoRevokeOnJoin(opt.ddr.autoRevoke)
	cli.SetReplayCache(ddr.NewSessionReplayCache(ddr.MaxTicketTTL, 1024))
	if opt.ddr.relayPins != "" {
		pinMap, _, perr := parseRelayPins(opt.ddr.relayPins, nil)
		if perr != nil {
			return res, perr
		}
		cli.SetRelayPins(pinMap)
	}
	applyDDRClientConfig(cli, opt.ddr, rootCAs)

	tk, err := cli.Join(ctx, opt.passphrase)
	if err != nil {
		return res, fmt.Errorf("join DDR that bai: %w", err)
	}
	res.Ticket = tk
	touchIdle()

	tunnels, err := cli.DialMesh(ctx, tk, resolveMinRelays(opt.minRelays, len(tk.RelayAddrs)))
	if err != nil {
		return res, fmt.Errorf("dial mesh WebTunnel that bai: %w", err)
	}
	touchIdle()

	r := newReceiverSessionState(ctx, opt, cli, tk, tunnels, touchIdle)
	// Đăng ký đóng blockCipher + zeroize TRƯỚC defer wtTr.Close() để LIFO đóng reader wtTr xong xuôi rồi mới tẩy khóa.
	defer r.closeSecrets()

	readyPayload, err := r.startKeyExchange()
	if err != nil {
		return res, err
	}

	r.wtTr = relay_mesh.NewWebTunnelMeshTransportWithHandler(tunnels, r.handleDataFrame)
	r.wtTr.SetDialFunc(func(dCtx context.Context, addr string) (net.Conn, error) {
		return cli.DialRelay(dCtx, tk, addr)
	})
	defer r.wtTr.Close()
	defer r.clearPendingBuffers()

	r.mesh = relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), r.wtTr, nil)
	metaMap := parseRelayMetadata(opt.ddr.relayMeta)
	for i, t := range tunnels {
		trKind, asnGrp := resolveRelayMeta(t.RelayAddr, metaMap)
		r.mesh.AddRelayWithMeta(fmt.Sprintf("relay-%d", i+1), t.RelayAddr, trKind, asnGrp)
	}
	if len(tunnels) >= 2 {
		if err := r.wtTr.BindMesh(ctx, r.mesh); err != nil {
			return res, fmt.Errorf("khoi dong StartHeartbeat that bai: %w", err)
		}
	} else if len(tunnels) == 1 {
		r.mesh.ProbeAll(ctx)
	}

	if err := r.awaitHandshake(readyPayload); err != nil {
		return res, err
	}
	return r.receiveAndFlushStream()
}
