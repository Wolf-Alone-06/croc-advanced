package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/relay_mesh"
	"croc_advanced/pkg/rendezvous"
)

const (
	maxInvalidReadyAttempts = 16
	maxSendBlockAttempts    = 6
)

type senderSessionState struct {
	ctx       context.Context
	opt       sendOptions
	cli       *rendezvous.Client
	tk        ddr.Ticket
	tunnels   []rendezvous.RelayTunnel
	wtTr      *relay_mesh.WebTunnelMeshTransport
	mesh      *relay_mesh.RelayMesh
	touchIdle func()

	readyCh  chan struct{}
	errCh    chan error
	doneCh   chan struct{}
	doneOnce sync.Once

	ackMu       sync.Mutex
	ackChans    map[uint64]chan map[int]bool
	blockSentMu sync.Mutex
	blockSentAt map[uint64]time.Time

	sessPtrMu  sync.Mutex
	activeSess *relay_mesh.MultipathSession

	keMu              sync.Mutex
	keDone            bool
	invalidReadyCount int
	sessionEncKey     []byte
	fecKey            []byte
	pqAcceptMsg       []byte
	lastPQAcceptSent  time.Time
	acceptedReadyHash [32]byte
	ctlMACKey         [32]byte
}

func newSenderSessionState(ctx context.Context, opt sendOptions, cli *rendezvous.Client, tk ddr.Ticket, tunnels []rendezvous.RelayTunnel, touchIdle func()) *senderSessionState {
	return &senderSessionState{
		ctx:         ctx,
		opt:         opt,
		cli:         cli,
		tk:          tk,
		tunnels:     tunnels,
		touchIdle:   touchIdle,
		readyCh:     make(chan struct{}, 1),
		errCh:       make(chan error, 1),
		doneCh:      make(chan struct{}),
		ackChans:    make(map[uint64]chan map[int]bool),
		blockSentAt: make(map[uint64]time.Time),
	}
}

func (s *senderSessionState) closeSecrets() {
	ddr.ZeroizeMemory(s.ctlMACKey[:])
	s.keMu.Lock()
	ddr.ZeroizeMemory(s.pqAcceptMsg)
	ddr.ZeroizeMemory(s.sessionEncKey)
	ddr.ZeroizeMemory(s.fecKey)
	s.pqAcceptMsg = nil
	s.sessionEncKey = nil
	s.fecKey = nil
	s.keMu.Unlock()
}

func (s *senderSessionState) handleDataFrame(_ string, payload []byte) {
	if len(payload) == 0 {
		return
	}
	switch payload[0] {
	case pktTypeReady:
		s.handleReadyFrame(payload)
	case pktTypeDone:
		s.handleDoneFrame(payload)
	case pktTypeBlockAck:
		s.handleAckFrame(payload)
	}
}

func (s *senderSessionState) handleReadyFrame(payload []byte) {
	s.keMu.Lock()
	if s.keDone {
		if len(s.pqAcceptMsg) > 0 && sha256.Sum256(payload) == s.acceptedReadyHash && time.Since(s.lastPQAcceptSent) >= 250*time.Millisecond {
			s.lastPQAcceptSent = time.Now()
			retryMsg := append([]byte(nil), s.pqAcceptMsg...)
			s.keMu.Unlock()
			go func(msg []byte) {
				defer ddr.ZeroizeMemory(msg)
				_ = sendHandshakeConcurrent(s.ctx, s.mesh, s.wtTr, s.tunnels, msg, 1500*time.Millisecond)
			}(retryMsg)
			return
		}
		s.keMu.Unlock()
		return
	}

	recordInvalidReady := func(msg string) {
		s.invalidReadyCount++
		cnt := s.invalidReadyCount
		if cnt <= 3 || cnt == maxInvalidReadyAttempts {
			fmt.Fprintf(os.Stderr, "[!] Bo qua goi pktTypeReady khong hop le/chua xac thuc (%d/%d): %s\n", cnt, maxInvalidReadyAttempts, msg)
		}
		if cnt >= maxInvalidReadyAttempts {
			s.keDone = true
			s.keMu.Unlock()
			select {
			case s.errCh <- fmt.Errorf("vuot qua gioi han %d goi pktTypeReady gia mao/sai MAC: %s", maxInvalidReadyAttempts, msg):
			default:
			}
			return
		}
		s.keMu.Unlock()
	}

	if len(payload) < 65 {
		recordInvalidReady(fmt.Sprintf("do dai qua ngan (%d < 65)", len(payload)))
		return
	}

	var encK, fecK, acceptPkt []byte
	var kerr error
	if len(payload) == 1+rendezvous.PQReadyPayloadLen && payload[1] == rendezvous.PQHybridVersion {
		acceptPkt, encK, fecK, kerr = s.cli.InitiatorCompleteHybridPQKeyExchange(s.tk.SessionID, s.tk.PeerPubKey, payload[1:], s.opt.passphrase)
	} else if s.opt.requirePQ {
		// CRIT-02: Chỉ từ chối hạ cấp PQ ngay lập tức nếu gói Ready cổ điển 65B thật sự mang KeyConfirmMAC hợp lệ từ peer giữ passphrase;
		// gói rác/giả mạo từ Relay bị bỏ qua có giới hạn thay vì phá hủy phiên truyền.
		if len(payload) == 65 && s.cli.VerifyClassicReadyMAC(s.tk.SessionID, s.tk.PeerPubKey, payload[1:65], s.opt.passphrase) {
			s.keDone = true
			s.keMu.Unlock()
			select {
			case s.errCh <- fmt.Errorf("tu choi ha cap PQ im lang (--pq=true): nhan pktTypeReady co dien da xac thuc (len=%d)", len(payload)):
			default:
			}
			return
		}
		recordInvalidReady(fmt.Sprintf("len=%d khong phai hybrid PQ va khong co MAC xac thuc", len(payload)))
		return
	} else if len(payload) == 65 {
		encK, fecK, kerr = s.cli.InitiatorCompleteKeyExchange(s.tk.SessionID, s.tk.PeerPubKey, payload[1:65], s.opt.passphrase)
	} else {
		recordInvalidReady(fmt.Sprintf("do dai pktTypeReady khong khop che do co dien (%d)", len(payload)))
		return
	}

	if kerr != nil {
		ddr.ZeroizeMemory(encK)
		ddr.ZeroizeMemory(fecK)
		ddr.ZeroizeMemory(acceptPkt)
		if strings.Contains(kerr.Error(), "da huy khoa tam") || strings.Contains(kerr.Error(), "vuot qua so lan thu") {
			s.keDone = true
			s.keMu.Unlock()
			select {
			case s.errCh <- kerr:
			default:
			}
			return
		}
		recordInvalidReady(kerr.Error())
		return
	}

	s.sessionEncKey = encK
	s.fecKey = fecK
	if len(acceptPkt) > 0 {
		s.pqAcceptMsg = append([]byte{pktTypePQAccept}, acceptPkt...)
		ddr.ZeroizeMemory(acceptPkt)
	}
	s.acceptedReadyHash = sha256.Sum256(payload)
	copy(s.ctlMACKey[:], fecK)
	s.keDone = true
	s.keMu.Unlock()
	s.touchIdle()
	select {
	case s.readyCh <- struct{}{}:
	default:
	}
}

func (s *senderSessionState) handleDoneFrame(payload []byte) {
	if len(payload) != 1+controlMACLen {
		return
	}
	s.keMu.Lock()
	ready := s.keDone
	var keySnap [32]byte
	if ready {
		keySnap = s.ctlMACKey
	}
	s.keMu.Unlock()
	if !ready || !verifyControlMAC(keySnap[:], "CROC_CTL_DONE_V1:", s.tk.SessionID, nil, payload[1:1+controlMACLen]) {
		ddr.ZeroizeMemory(keySnap[:])
		return
	}
	ddr.ZeroizeMemory(keySnap[:])
	s.touchIdle()
	s.doneOnce.Do(func() {
		close(s.doneCh)
	})
}

func (s *senderSessionState) handleAckFrame(payload []byte) {
	if len(payload) < 13 {
		return
	}
	bID := binary.BigEndian.Uint64(payload[1:9])
	cnt := int(binary.BigEndian.Uint32(payload[9:13]))
	if cnt < 0 || cnt > 1024 {
		return
	}
	bodyLen := 13 + cnt*4
	if len(payload) != bodyLen+controlMACLen {
		return
	}
	s.keMu.Lock()
	ready := s.keDone
	var keySnap [32]byte
	if ready {
		keySnap = s.ctlMACKey
	}
	s.keMu.Unlock()
	if !ready || !verifyControlMAC(keySnap[:], "CROC_CTL_ACK_V1:", s.tk.SessionID, payload[:bodyLen], payload[bodyLen:bodyLen+controlMACLen]) {
		ddr.ZeroizeMemory(keySnap[:])
		return
	}
	ddr.ZeroizeMemory(keySnap[:])

	m := make(map[int]bool, cnt)
	for i := 0; i < cnt; i++ {
		idx := int(binary.BigEndian.Uint32(payload[13+i*4 : 17+i*4]))
		m[idx] = true
	}
	s.touchIdle()
	s.ackMu.Lock()
	ch := s.ackChans[bID]
	s.ackMu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
	s.sessPtrMu.Lock()
	sRef := s.activeSess
	s.sessPtrMu.Unlock()
	if sRef != nil {
		s.blockSentMu.Lock()
		sentT, hasSentT := s.blockSentAt[bID]
		s.blockSentMu.Unlock()
		if hasSentT {
			sRef.RecordLateShards(bID, m, time.Since(sentT))
		}
	}
}

func (s *senderSessionState) recordBlockSentAt(blockID uint64, tStart time.Time) {
	s.blockSentMu.Lock()
	s.blockSentAt[blockID] = tStart
	if len(s.blockSentAt) > 64 {
		cutoff := uint64(0)
		if blockID > 64 {
			cutoff = blockID - 64
		}
		for oldID, oldTS := range s.blockSentAt {
			if oldID <= cutoff || time.Since(oldTS) > 5*time.Second {
				delete(s.blockSentAt, oldID)
			}
		}
	}
	s.blockSentMu.Unlock()
}

func (s *senderSessionState) clearBlockSentAt(blockID uint64) {
	s.blockSentMu.Lock()
	delete(s.blockSentAt, blockID)
	s.blockSentMu.Unlock()
}

func (s *senderSessionState) retryPQAcceptIfBlockZero(sendCtx context.Context, blockID uint64, attempt int) {
	if blockID != 0 || attempt <= 0 {
		return
	}
	s.keMu.Lock()
	var retryPQ []byte
	if len(s.pqAcceptMsg) > 0 {
		retryPQ = append([]byte(nil), s.pqAcceptMsg...)
		s.lastPQAcceptSent = time.Now()
	}
	s.keMu.Unlock()
	if len(retryPQ) > 0 {
		_ = sendHandshakeConcurrent(sendCtx, s.mesh, s.wtTr, s.tunnels, retryPQ, 1500*time.Millisecond)
		ddr.ZeroizeMemory(retryPQ)
	}
}

func (s *senderSessionState) sendBlockWithRetry(sendCtx context.Context, sess *relay_mesh.MultipathSession, blockID uint64, sealedPayload []byte, k int, totalBytesSent *atomic.Int64) error {
	ackCh := make(chan map[int]bool, 1)
	s.ackMu.Lock()
	s.ackChans[blockID] = ackCh
	s.ackMu.Unlock()
	defer func() {
		s.ackMu.Lock()
		delete(s.ackChans, blockID)
		s.ackMu.Unlock()
	}()

	var lastStats relay_mesh.BlockStats
	var lastStart time.Time
	for attempt := 0; attempt < maxSendBlockAttempts; attempt++ {
		if attempt > 0 {
			// Tránh nhầm thế hệ ACK: xử lý ngay nếu ACK muộn của lần thử trước vừa về trong lúc chuẩn bị retry.
			select {
			case recMap := <-ackCh:
				sess.ObserveBlockAck(lastStats, recMap, time.Since(lastStart))
				s.touchIdle()
				return nil
			default:
			}
		}
		s.retryPQAcceptIfBlockZero(sendCtx, blockID, attempt)

		tStart := time.Now()
		s.recordBlockSentAt(blockID, tStart)
		st, serr := sess.SendBlock(sendCtx, blockID, sealedPayload, k)
		if serr != nil {
			if errors.Is(serr, relay_mesh.ErrNoRelayAvailable) && attempt+1 < maxSendBlockAttempts && sendCtx.Err() == nil {
				pCtx, pCancel := context.WithTimeout(sendCtx, 1500*time.Millisecond)
				s.mesh.ProbeAll(pCtx)
				pCancel()
				if len(s.mesh.SelectMultipathRelays(1)) == 0 {
					backoffTimer := time.NewTimer(150 * time.Millisecond)
					select {
					case <-backoffTimer.C:
					case <-sendCtx.Done():
						backoffTimer.Stop()
						return sendCtx.Err()
					}
				}
				continue
			}
			return serr
		}
		lastStats = st
		lastStart = tStart
		totalBytesSent.Add(int64(st.BytesSent))
		s.touchIdle()

		ackRTO := computeAdaptiveAckRTO(s.mesh, sess, len(sealedPayload), attempt)
		waitTimer := time.NewTimer(ackRTO)
		select {
		case recMap := <-ackCh:
			waitTimer.Stop()
			sess.ObserveBlockAck(st, recMap, time.Since(tStart))
			s.touchIdle()
			return nil
		case <-s.doneCh:
			waitTimer.Stop()
			s.clearBlockSentAt(blockID)
			return nil
		case <-waitTimer.C:
			sess.ObserveBlockTimeout(st, ackRTO)
		case <-sendCtx.Done():
			waitTimer.Stop()
			s.clearBlockSentAt(blockID)
			return sendCtx.Err()
		}
	}
	return fmt.Errorf("khong nhan duoc ACK cho block %d sau %d lan thu", blockID, maxSendBlockAttempts)
}

func (s *senderSessionState) streamFileBlocks(srcFile *os.File, fileSize int64, blockSize, k, totalBlocks int, blockCipher *relay_mesh.BlockCipher, sess *relay_mesh.MultipathSession) (int64, error) {
	var totalBytesSent atomic.Int64
	sendCtx, cancelSend := context.WithCancel(s.ctx)
	defer cancelSend()

	var winMu sync.Mutex
	inFlight := 0
	winWake := make(chan struct{}, 1)
	signalWinWake := func() {
		select {
		case winWake <- struct{}{}:
		default:
		}
	}
	acquireWindowSlot := func() bool {
		for {
			winMu.Lock()
			curMax := sess.RecommendedWindow()
			if inFlight < curMax {
				inFlight++
				winMu.Unlock()
				return true
			}
			winMu.Unlock()
			select {
			case <-winWake:
			case <-sendCtx.Done():
				return false
			}
		}
	}
	releaseWindowSlot := func() {
		winMu.Lock()
		if inFlight > 0 {
			inFlight--
		}
		winMu.Unlock()
		signalWinWake()
	}

	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(e error) {
		if e == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
		cancelSend()
		signalWinWake()
	}

	for b := 0; b < totalBlocks; b++ {
		if !acquireWindowSlot() {
			break
		}
		if sendCtx.Err() != nil {
			releaseWindowSlot()
			break
		}

		blockID := uint64(b + 1)
		offset := int64(b) * int64(blockSize)
		chunkLen := int64(blockSize)
		if offset+chunkLen > fileSize {
			chunkLen = fileSize - offset
		}
		if chunkLen < 0 {
			chunkLen = 0
		}
		plainChunk := make([]byte, chunkLen)
		if chunkLen > 0 {
			if _, rerr := io.ReadFull(io.NewSectionReader(srcFile, offset, chunkLen), plainChunk); rerr != nil {
				ddr.ZeroizeMemory(plainChunk)
				releaseWindowSlot()
				recordErr(fmt.Errorf("doc block %d tu dia that bai: %w", blockID, rerr))
				break
			}
		}
		sealedPayload, serr := blockCipher.SealBlock(blockID, plainChunk)
		ddr.ZeroizeMemory(plainChunk)
		if serr != nil {
			releaseWindowSlot()
			recordErr(fmt.Errorf("ma hoa AEAD block %d that bai: %w", blockID, serr))
			break
		}

		wg.Add(1)
		go func(bID uint64, sealed []byte) {
			defer func() {
				ddr.ZeroizeMemory(sealed)
				releaseWindowSlot()
				wg.Done()
			}()
			if aerr := s.sendBlockWithRetry(sendCtx, sess, bID, sealed, k, &totalBytesSent); aerr != nil {
				recordErr(fmt.Errorf("gui du lieu block %d that bai: %w", bID, aerr))
			}
		}(blockID, sealedPayload)
	}
	wg.Wait()

	errMu.Lock()
	sendErr := firstErr
	errMu.Unlock()
	return totalBytesSent.Load(), sendErr
}

func configureSessionWindow(opt sendOptions, fileSize int64) (blockSize, dataShards, windowSize, maxWindow, totalBlocks int) {
	blockSize = opt.blockSize
	if blockSize <= 0 {
		blockSize = 64 * 1024
	}
	dataShards = opt.dataShards
	if dataShards <= 0 {
		dataShards = 4
	}
	windowSize = opt.windowSize
	if windowSize <= 0 {
		windowSize = 8
	}
	maxWindow = windowSize * 4
	if maxWindow < 32 {
		maxWindow = 32
	}
	if maxWindow > 512 {
		maxWindow = 512
	}
	if windowSize > maxWindow {
		windowSize = maxWindow
	}
	totalBlocks = int((fileSize + int64(blockSize) - 1) / int64(blockSize))
	if totalBlocks == 0 {
		totalBlocks = 1
	}
	return blockSize, dataShards, windowSize, maxWindow, totalBlocks
}

func executeSend(parentCtx context.Context, opt sendOptions) (sendResult, error) {
	var res sendResult
	ctx, cancelIdle, touchIdle := newIdleContext(parentCtx, opt.idleTimeout)
	defer cancelIdle()

	srcFile, err := os.Open(opt.filePath)
	if err != nil {
		return res, fmt.Errorf("mo tep %s that bai: %w", opt.filePath, err)
	}
	defer srcFile.Close()

	fileHash, fileSize, err := computeFileSHA256(srcFile)
	if err != nil {
		return res, fmt.Errorf("tinh sha256 tep %s that bai: %w", opt.filePath, err)
	}

	if opt.passphrase == "" {
		opt.passphrase, err = generateRandomPassphrase()
		if err != nil {
			return res, fmt.Errorf("sinh passphrase ngau nhien that bai: %w", err)
		}
	} else if ent := ddr.MeasurePassphraseEntropyBits(opt.passphrase); ent < 80 {
		fmt.Fprintf(os.Stderr, "[!] Warning: low-entropy custom passphrase (~%.1f bits < 80 bits); offline brute-force against handshake MAC requires >= %d bits (auto-generated code phrase)\n", ent, ddr.MinGeneratedPassphraseEntropyBits)
	}
	res.Passphrase = opt.passphrase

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

	if len(opt.relays) == 0 {
		return res, errors.New("can chi dinh danh sach --relays")
	}
	pinMap, orderedPins, err := parseRelayPins(opt.ddr.relayPins, opt.relays)
	if err != nil {
		return res, err
	}
	if len(orderedPins) == 0 {
		return res, errors.New("can chi dinh --relay-pins (addr=sha256_hex) de ghim SPKI TLS 1.3")
	}

	cli := rendezvous.NewClient(resolver, opt.relays)
	defer cli.Close()
	cli.SetRelayPins(pinMap)
	applyDDRClientConfig(cli, opt.ddr, rootCAs)

	tk, err := cli.Announce(ctx, rendezvous.AnnounceConfig{
		Passphrase:   opt.passphrase,
		FileHash:     fileHash,
		RelayAddrs:   opt.relays,
		RelayPubKeys: orderedPins,
		WebTunnelKey: wtKey,
		TTL:          60 * time.Second,
		FaaSHopping:  opt.ddr.faasHop,
	})
	if err != nil {
		return res, fmt.Errorf("announce DDR that bai: %w", err)
	}
	res.Ticket = tk
	touchIdle()

	tunnels, err := cli.DialMesh(ctx, tk, resolveMinRelays(opt.minRelays, len(opt.relays)))
	if err != nil {
		return res, fmt.Errorf("dial mesh WebTunnel that bai: %w", err)
	}
	touchIdle()

	s := newSenderSessionState(ctx, opt, cli, tk, tunnels, touchIdle)
	// Đăng ký zeroize ctlMACKey & pqAcceptMsg TRƯỚC defer wtTr.Close() để LIFO đóng mọi goroutine đọc của wtTr trước khi tẩy khóa.
	defer s.closeSecrets()

	s.wtTr = relay_mesh.NewWebTunnelMeshTransportWithHandler(tunnels, s.handleDataFrame)
	s.wtTr.SetDialFunc(func(dCtx context.Context, addr string) (net.Conn, error) {
		return cli.DialRelay(dCtx, tk, addr)
	})
	defer s.wtTr.Close()

	prefTr := &prefixedTransport{inner: s.wtTr}
	s.mesh = relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), prefTr, nil)
	metaMap := parseRelayMetadata(opt.ddr.relayMeta)
	for i, t := range tunnels {
		trKind, asnGrp := resolveRelayMeta(t.RelayAddr, metaMap)
		s.mesh.AddRelayWithMeta(fmt.Sprintf("relay-%d", i+1), t.RelayAddr, trKind, asnGrp)
	}
	if len(tunnels) >= 2 {
		if err := s.wtTr.BindMesh(ctx, s.mesh); err != nil {
			return res, fmt.Errorf("khoi dong StartHeartbeat that bai: %w", err)
		}
	} else if len(tunnels) == 1 {
		s.mesh.ProbeAll(ctx)
	}

	// Phát Code Phrase ngay sau khi publish DDR + kết nối Mesh sẵn sàng (trước khi block chờ Receiver -> hết deadlock)
	if opt.onCodeReady != nil {
		opt.onCodeReady(opt.passphrase, tk)
	}

	select {
	case rerr := <-s.errCh:
		return res, rerr
	case <-s.readyCh:
	case <-ctx.Done():
		return res, fmt.Errorf("het thoi gian cho Receiver ket noi: %w", ctx.Err())
	}

	s.keMu.Lock()
	encKeyLocal := s.sessionEncKey
	fecKeyLocal := s.fecKey
	var initialPQMsg []byte
	if len(s.pqAcceptMsg) > 0 {
		initialPQMsg = append([]byte(nil), s.pqAcceptMsg...)
		s.lastPQAcceptSent = time.Now()
	}
	s.keMu.Unlock()

	if len(initialPQMsg) > 0 {
		_ = sendHandshakeConcurrent(ctx, s.mesh, s.wtTr, tunnels, initialPQMsg, 1500*time.Millisecond)
		ddr.ZeroizeMemory(initialPQMsg)
	}

	blockCipher, err := relay_mesh.NewBlockCipher(encKeyLocal, tk.SessionID, 1)
	if err != nil {
		return res, fmt.Errorf("khoi tao E2EE BlockCipher that bai: %w", err)
	}
	defer blockCipher.Close()

	sess, err := relay_mesh.NewMultipathSessionWithKey(s.mesh, relay_mesh.NewAdaptiveFECController(2.0), len(tunnels), fecKeyLocal)
	if err != nil {
		return res, err
	}
	if opt.senderCapBps > 0 {
		sess.SetSenderCapacityBps(float64(opt.senderCapBps))
	}
	s.sessPtrMu.Lock()
	s.activeSess = sess
	s.sessPtrMu.Unlock()
	defer func() {
		s.sessPtrMu.Lock()
		s.activeSess = nil
		s.sessPtrMu.Unlock()
		sess.Close()
	}()

	blockSize, k, windowSize, maxWindow, totalBlocks := configureSessionWindow(opt, fileSize)
	sess.SetWindowBounds(windowSize, 2, maxWindow)
	res.TotalBlocks = totalBlocks

	metaBytes, err := json.Marshal(transferMeta{
		FileName:    filepath.Base(opt.filePath),
		FileSize:    fileSize,
		TotalBlocks: totalBlocks,
		BlockSize:   blockSize,
		DataShards:  k,
		FileHashHex: hex.EncodeToString(fileHash[:]),
	})
	if err != nil {
		return res, fmt.Errorf("marshal metadata that bai: %w", err)
	}

	sealedMeta, err := blockCipher.SealBlock(0, metaBytes)
	ddr.ZeroizeMemory(metaBytes)
	if err != nil {
		return res, fmt.Errorf("ma hoa AEAD metadata block 0 that bai: %w", err)
	}
	var dummySent atomic.Int64
	errMeta := s.sendBlockWithRetry(ctx, sess, 0, sealedMeta, k, &dummySent)
	ddr.ZeroizeMemory(sealedMeta)
	if errMeta != nil {
		return res, fmt.Errorf("gui metadata block 0 that bai: %w", errMeta)
	}
	s.keMu.Lock()
	ddr.ZeroizeMemory(s.pqAcceptMsg)
	s.pqAcceptMsg = nil
	s.keMu.Unlock()

	res.BytesSent, err = s.streamFileBlocks(srcFile, fileSize, blockSize, k, totalBlocks, blockCipher, sess)
	if err != nil {
		return res, err
	}

	select {
	case <-s.doneCh:
	case <-time.After(2 * time.Second):
	case <-ctx.Done():
		return res, ctx.Err()
	}
	sess.FlushExpiredShadowLosses(time.Now())
	return res, nil
}
