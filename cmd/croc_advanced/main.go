package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/relay_mesh"
	"croc_advanced/pkg/rendezvous"
)

const (
	Version   = "2.1.0-h1h2"
	BuildDate = "2026-12-12"
)

func main() {
	if err := dispatchCLI(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func dispatchCLI(args []string) error {
	if len(args) < 1 {
		printUsage()
		return errors.New("thieu lenh con (send, receive, relay, demo, benchmark, version)")
	}

	switch args[0] {
	case "send":
		return runSendErr(args[1:])
	case "recv", "receive":
		return runReceiveErr(args[1:])
	case "relay":
		return runRelayErr(args[1:])
	case "demo":
		return runDemoErr()
	case "benchmark":
		return runBenchmarkErr()
	case "version":
		fmt.Printf("CROC_ADVANCED v%s (Built %s)\n", Version, BuildDate)
		fmt.Println("Track 1 (Rendezvous & Mimicry): Cloud DDR (DNS TXT/DoH + Worker KV) + TLS 1.3 WebTunnel (NGINX 1.30.6)")
		fmt.Println("Track 2 (Relay Mesh & Multipath): Adaptive-FEC GF(256), MARS + WaterFillMaxMin, StartHeartbeat")
		return nil
	default:
		printUsage()
		return fmt.Errorf("lenh khong hop le: %s", args[0])
	}
}

func printUsage() {
	fmt.Println("CROC_ADVANCED: Track 1 (Cloud DDR + WebTunnel) & Track 2 (Multi-Relay Adaptive-FEC Mesh)")
	fmt.Println("\nUsage:")
	fmt.Println("  croc_advanced send [flags] <file_path>     Send file end-to-end via DDR + Multi-Relay WebTunnel")
	fmt.Println("  croc_advanced receive [flags] <phrase>     Join DDR rendezvous and receive file end-to-end")
	fmt.Println("  croc_advanced relay [flags]                Run TLS 1.3 WebTunnel Relay Server (nginx/1.30.6 mimicry)")
	fmt.Println("  croc_advanced demo                         Run self-contained loopback Track 1 + Track 2 integration demo")
	fmt.Println("  croc_advanced benchmark                    Benchmark DDR crypto, RS GF(256) FEC, Water-Fill & Mesh")
	fmt.Println("  croc_advanced version")
}

type ddrCLIConfig struct {
	domain          string
	dnsPrimary      string
	dnsResolver     string
	dohEndpoints    string
	dnsCanary       string
	canaryMarkers   string
	ddrSalt         string
	tsigKey         string
	tsigSecret      string
	workers         string
	workerAuth      string
	workerFetchAuth string
	wtSecret        string
	wtPath          string
	chaffInterval   time.Duration
	relayPins       string
	relayMeta       string
	caCertPath      string
	dynamicPath     bool
	blockPrivate    bool
	shaping         bool
	autoRevoke      bool
	faasHop         bool
}

func registerDDRFlags(fs *flag.FlagSet, c *ddrCLIConfig, defaultBlockPrivate bool) {
	fs.StringVar(&c.domain, "domain", "ddr.croc.network", "DDR DNS base domain")
	fs.StringVar(&c.dnsPrimary, "dns-primary", "", "Primary authoritative DNS server for RFC 2136 (host:port)")
	fs.StringVar(&c.dnsResolver, "dns-resolver", "", "Anycast UDP DNS resolver (host:port)")
	fs.StringVar(&c.dohEndpoints, "doh", "", "Comma-separated DoH RFC 8484 endpoints")
	fs.StringVar(&c.dnsCanary, "dns-canary", "", "Optional canary FQDN to detect DNS hijacking before Join/Fetch")
	fs.StringVar(&c.canaryMarkers, "dns-canary-markers", "blockpage,sinkhole", "Comma-separated forbidden markers in canary TXT response")
	fs.StringVar(&c.ddrSalt, "ddr-salt", "", "Optional DDR deployment/domain context salt for PBKDF2 key isolation")
	fs.StringVar(&c.tsigKey, "tsig-key", "", "RFC 8945 TSIG key name")
	fs.StringVar(&c.tsigSecret, "tsig-secret", "", "RFC 8945 TSIG HMAC-SHA256 secret (or CROC_TSIG_SECRET env)")
	fs.StringVar(&c.workers, "workers", "", "Comma-separated Cloudflare/Lambda Worker DDR URLs")
	fs.StringVar(&c.workerAuth, "worker-auth", "", "Worker write/delete Bearer token (or CROC_WORKER_AUTH env)")
	fs.StringVar(&c.workerFetchAuth, "worker-fetch-auth", "", "Worker GET fetch auth token (or CROC_WORKER_FETCH_AUTH env)")
	fs.StringVar(&c.wtSecret, "wt-secret", "", "Shared WebTunnel secret (or CROC_WT_SECRET env)")
	fs.StringVar(&c.wtPath, "wt-path", "", "Static WebTunnel HTTP path when --dynamic-path=false")
	fs.DurationVar(&c.chaffInterval, "chaff-interval", 0, "Periodic ShapedConn chaff frame interval when idle (0 = disabled)")
	fs.StringVar(&c.relayPins, "relay-pins", "", "Comma-separated addr=sha256_spki_hex pins")
	fs.StringVar(&c.relayMeta, "relay-meta", "", "Optional comma-separated addr=transport[:asn] (e.g. 1.2.3.4:443=tcp-bbr:AS13335)")
	fs.StringVar(&c.caCertPath, "ca-cert", "", "Optional PEM root CA bundle for TLS verification")
	fs.BoolVar(&c.dynamicPath, "dynamic-path", true, "Enable 300s epoch-rotating WebTunnel paths")
	fs.BoolVar(&c.blockPrivate, "block-private", defaultBlockPrivate, "Reject private/loopback relay IPs (SSRF defense)")
	fs.BoolVar(&c.shaping, "shape", true, "Enable 512B ShapedConn traffic shaping")
	fs.BoolVar(&c.autoRevoke, "auto-revoke", true, "Auto-revoke DDR ticket upon successful Join")
	fs.BoolVar(&c.faasHop, "faas-hop", true, "Rotate priority across configured Serverless Worker DDR endpoints")
}

func splitNonEmptyCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func buildDDRProvider(c ddrCLIConfig, rootCAs *x509.CertPool) (*ddr.MultiProviderResolver, []io.Closer, error) {
	var providers []ddr.DDRProvider
	var closers []io.Closer

	dohs := splitNonEmptyCSV(c.dohEndpoints)
	if c.dnsPrimary != "" || c.dnsResolver != "" || len(dohs) > 0 {
		dnsProv := ddr.NewDNSTXTProvider(c.domain, c.dnsPrimary, c.dnsResolver, 5*time.Second)
		dnsProv.BlockPrivateIPs = c.blockPrivate
		dnsProv.RequirePrimaryDNS = true
		dnsProv.DoHEndpoints = dohs
		if strings.TrimSpace(c.dnsCanary) != "" {
			dnsProv.CanaryDomain = strings.TrimSpace(c.dnsCanary)
			dnsProv.CanaryForbidden = splitNonEmptyCSV(c.canaryMarkers)
		}
		if rootCAs != nil {
			dnsProv.HTTPClient = ddr.NewHardenedHTTPClient(5*time.Second, c.blockPrivate, rootCAs)
		}
		tsigSec := c.tsigSecret
		if tsigSec == "" {
			tsigSec = os.Getenv("CROC_TSIG_SECRET")
		}
		if c.tsigKey != "" && tsigSec != "" {
			dnsProv.TSIGKeyName = c.tsigKey
			dnsProv.TSIGSecret = []byte(tsigSec)
		}
		providers = append(providers, dnsProv)
		closers = append(closers, dnsProv)
	}

	workerURLs := splitNonEmptyCSV(c.workers)
	if len(workerURLs) > 0 {
		wAuth := c.workerAuth
		if wAuth == "" {
			wAuth = os.Getenv("CROC_WORKER_AUTH")
		}
		wFetch := c.workerFetchAuth
		if wFetch == "" {
			wFetch = os.Getenv("CROC_WORKER_FETCH_AUTH")
		}
		wAuthBytes := []byte(wAuth)
		defer ddr.ZeroizeMemory(wAuthBytes)
		cfProv := ddr.NewCloudflareWorkerProviderBytes(workerURLs[0], wAuthBytes)
		cfProv.BlockPrivateIPs = c.blockPrivate
		if len(workerURLs) > 1 {
			cfProv.FallbackEndpoints = workerURLs[1:]
		}
		if wFetch != "" {
			fBytes := []byte(wFetch)
			cfProv.SetFetchAuthTokenBytes(fBytes)
			ddr.ZeroizeMemory(fBytes)
		}
		if rootCAs != nil {
			cfProv.HTTPClient = ddr.NewHardenedHTTPClient(8*time.Second, c.blockPrivate, rootCAs)
		}
		providers = append(providers, cfProv)
		closers = append(closers, cfProv)
	}

	if len(providers) == 0 {
		return nil, nil, errors.New("can chi dinh it nhat mot DDR provider (--workers, --doh, --dns-primary hoac --dns-resolver)")
	}
	return ddr.NewMultiProviderResolver(providers...), closers, nil
}

func loadOptionalCertPool(path string) (*x509.CertPool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("doc ca-cert %s that bai: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("khong phan tich duoc chung chi PEM tu %s", path)
	}
	return pool, nil
}

func parseRelayPins(spec string, relays []string) (map[string][32]byte, [][32]byte, error) {
	pinMap := make(map[string][32]byte)
	for _, item := range splitNonEmptyCSV(spec) {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 || eq == len(item)-1 {
			return nil, nil, fmt.Errorf("dinh dang --relay-pins sai (%q), mong doi addr=hex64", item)
		}
		addr := strings.TrimSpace(item[:eq])
		raw, err := hex.DecodeString(strings.TrimSpace(item[eq+1:]))
		if err != nil || len(raw) != 32 {
			return nil, nil, fmt.Errorf("spki pin cua %s phai la 64 ky tu hex SHA-256", addr)
		}
		var pk [32]byte
		copy(pk[:], raw)
		pinMap[addr] = pk
	}
	if len(relays) > 0 && len(pinMap) > 0 {
		ordered := make([][32]byte, len(relays))
		for i, addr := range relays {
			pk, ok := pinMap[addr]
			if !ok {
				return nil, nil, fmt.Errorf("thieu SPKI pin cho relay %s trong --relay-pins", addr)
			}
			ordered[i] = pk
		}
		return pinMap, ordered, nil
	}
	return pinMap, nil, nil
}

func generateRandomPassphrase() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	defer ddr.ZeroizeMemory(raw[:])
	return fmt.Sprintf("%x-%x-%x-%x", raw[0:4], raw[4:8], raw[8:12], raw[12:16]), nil
}

func resolveWTSecretKey(flagVal string) ([32]byte, error) {
	sec := flagVal
	if sec == "" {
		sec = os.Getenv("CROC_WT_SECRET")
	}
	if sec == "" {
		return [32]byte{}, errors.New("thieu --wt-secret (hoac bien moi truong CROC_WT_SECRET)")
	}
	secBytes := []byte(sec)
	defer ddr.ZeroizeMemory(secBytes)
	return ddr.DeriveWebTunnelKeyBytes(secBytes)
}

type relayMetadata struct {
	transport string
	asn       string
}

func parseRelayMetadata(spec string) map[string]relayMetadata {
	out := make(map[string]relayMetadata)
	for _, item := range splitNonEmptyCSV(spec) {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 || eq == len(item)-1 {
			continue
		}
		addr := strings.TrimSpace(item[:eq])
		val := strings.TrimSpace(item[eq+1:])
		parts := strings.SplitN(val, ":", 2)
		tr := strings.TrimSpace(parts[0])
		asn := ""
		if len(parts) == 2 {
			asn = strings.TrimSpace(parts[1])
		}
		out[addr] = relayMetadata{transport: tr, asn: asn}
	}
	return out
}

func resolveRelayMeta(addr string, metaMap map[string]relayMetadata) (transportKind, asnGroup string) {
	if m, ok := metaMap[addr]; ok {
		tr := m.transport
		if tr == "" {
			tr = "tcp"
		}
		return tr, m.asn
	}
	// Không tự bịa "tcp-bbr" hay "AS-%d" khi không có telemetry/cấu hình; suy ra tiền tố IP nếu là IP literal.
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return "tcp", fmt.Sprintf("net-%d.%d.%d.0/24", v4[0], v4[1], v4[2])
		}
		v6 := ip.To16()
		return "tcp", fmt.Sprintf("net-%02x%02x:%02x%02x:%02x%02x::/48", v6[0], v6[1], v6[2], v6[3], v6[4], v6[5])
	}
	return "tcp", ""
}

func runSendErr(args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	var ddrCfg ddrCLIConfig
	registerDDRFlags(fs, &ddrCfg, true)
	passphrase := fs.String("pass", "", "Code phrase (auto-generated via crypto/rand if empty)")
	relays := fs.String("relays", "", "Comma-separated multi-relay addresses (host:port)")
	timeout := fs.Duration("timeout", 90*time.Second, "Idle/progress transfer timeout (resets on block activity)")
	windowSize := fs.Int("window", 8, "Sliding window size (in-flight blocks)")
	senderCap := fs.Int64("sender-cap", 0, "Total sender bandwidth cap in bytes/s for MARS WaterFillMaxMin (0 = unlimited)")
	enablePQ := fs.Bool("pq", true, "Require Hybrid X25519 + ML-KEM-768 post-quantum forward-secure handshake (reject classic downgrade)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return errors.New("thieu duong dan tep tin can gui")
	}

	res, err := executeSend(context.Background(), sendOptions{
		ddr:          ddrCfg,
		relays:       splitNonEmptyCSV(*relays),
		passphrase:   *passphrase,
		filePath:     fs.Arg(0),
		windowSize:   *windowSize,
		senderCapBps: *senderCap,
		idleTimeout:  *timeout,
		requirePQ:    *enablePQ,
		onCodeReady: func(code string, tk ddr.Ticket) {
			fmt.Printf("[+] Code Phrase: %s\n", code)
			fmt.Printf("[+] SessionID=%x Relays=%v\n", tk.SessionID[:6], tk.RelayAddrs)
			if *enablePQ {
				fmt.Println("[*] Waiting for receiver to join DDR & complete Hybrid PQ (X25519+ML-KEM-768) key exchange...")
			} else {
				fmt.Println("[*] Waiting for receiver to join DDR & complete X25519 key exchange (--pq=false)...")
			}
		},
	})
	if err != nil {
		return fmt.Errorf("send that bai: %w", err)
	}
	fmt.Printf("[+] Announced & Sent %s (%d blocks, %d bytes wired)\n", filepath.Base(fs.Arg(0)), res.TotalBlocks, res.BytesSent)
	return nil
}

func runReceiveErr(args []string) error {
	fs := flag.NewFlagSet("receive", flag.ContinueOnError)
	var ddrCfg ddrCLIConfig
	registerDDRFlags(fs, &ddrCfg, true)
	outPath := fs.String("out", ".", "Output file path or directory")
	overwrite := fs.Bool("overwrite", false, "Overwrite existing output file if present")
	timeout := fs.Duration("timeout", 90*time.Second, "Idle/progress receive timeout (resets on shard/block activity)")
	enablePQ := fs.Bool("pq", true, "Use Hybrid X25519 + ML-KEM-768 post-quantum forward-secure handshake")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() < 1 {
		return errors.New("thieu ma Code Phrase de nhan tep")
	}

	res, err := executeReceive(context.Background(), receiveOptions{
		ddr:         ddrCfg,
		passphrase:  fs.Arg(0),
		outPath:     *outPath,
		overwrite:   *overwrite,
		idleTimeout: *timeout,
		enablePQ:    *enablePQ,
	})
	if err != nil {
		return fmt.Errorf("receive that bai: %w", err)
	}
	fmt.Printf("[+] Received %s (%d bytes, SHA-256 verified: %x)\n", res.OutputPath, res.FileSize, res.FileHash[:8])
	return nil
}

func runRelayErr(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	listenAddr := fs.String("listen", ":8443", "TLS listen address")
	wtSecret := fs.String("wt-secret", "", "Shared WebTunnel secret (or CROC_WT_SECRET env)")
	certFile := fs.String("cert", "", "TLS server certificate PEM")
	keyFile := fs.String("key", "", "TLS server private key PEM")
	dynamicPath := fs.Bool("dynamic-path", true, "Enable 300s epoch-rotating WebTunnel paths")
	wtPath := fs.String("wt-path", "", "Static WebTunnel HTTP path when --dynamic-path=false")
	shaping := fs.Bool("shape", true, "Enable 512B ShapedConn traffic shaping")
	chaffInterval := fs.Duration("chaff-interval", 0, "Periodic ShapedConn chaff frame interval when idle (0 = disabled)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	wtKey, err := resolveWTSecretKey(*wtSecret)
	if err != nil {
		return fmt.Errorf("cau hinh relay sai: %w", err)
	}
	defer ddr.ZeroizeMemory(wtKey[:])

	if *certFile == "" || *keyFile == "" {
		return errors.New("bat buoc --cert va --key PEM cho WebTunnel Relay TLS 1.3")
	}

	hub := relay_mesh.NewRelayRoomHub()
	hubCtx, cancelHub := context.WithCancel(context.Background())
	defer cancelHub()
	hub.StartJanitor(hubCtx, 30*time.Second)
	defer hub.Close()

	wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), hub.Handler())
	defer wtSrv.Close()
	wtSrv.EnableDynamicPath(*dynamicPath)
	if *wtPath != "" {
		wtSrv.SetEndpointPath(*wtPath)
	}
	shCfg := rendezvous.DefaultShaperConfig()
	if *chaffInterval > 0 {
		shCfg.ChaffInterval = *chaffInterval
	}
	wtSrv.SetTrafficShaping(*shaping, shCfg)

	httpSrv := &http.Server{
		Addr:      *listenAddr,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	}
	wtSrv.ConfigureHTTPServer(httpSrv)

	sigCh := make(chan os.Signal, 1)
	doneSrv := make(chan struct{})
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	defer close(doneSrv)
	go func() {
		select {
		case <-sigCh:
			sCtx, sCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = httpSrv.Shutdown(sCtx)
			sCancel()
			cancelHub()
			_ = hub.Close()
		case <-doneSrv:
		}
	}()

	fmt.Printf("[+] CROC_ADVANCED WebTunnel Relay listening on %s (nginx/1.30.6, TLS 1.3, shaping=%v)\n", *listenAddr, *shaping)
	if err := httpSrv.ListenAndServeTLS(*certFile, *keyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("may chu relay loi: %w", err)
	}
	return nil
}

func runDemoErr() error {
	fmt.Println("=== CROC_ADVANCED Track 1 + Track 2 Loopback Integration Demo ===")
	var wtKey, fileHash [32]byte
	_, _ = rand.Read(wtKey[:])
	_, _ = rand.Read(fileHash[:])
	defer ddr.ZeroizeMemory(wtKey[:])

	shCfg := rendezvous.DefaultShaperConfig()
	var rxMu sync.Mutex
	var received []relay_mesh.FECShard
	startRelay := func() (*httptest.Server, *rendezvous.WebTunnelServer, string, [32]byte) {
		handler := relay_mesh.NewRelayMeshServerHandler(func() float64 { return 0.15 }, func(_ string, payload []byte) {
			if sh, err := relay_mesh.UnmarshalFECShard(payload); err == nil {
				rxMu.Lock()
				received = append(received, sh)
				rxMu.Unlock()
			}
		})
		wtSrv := rendezvous.NewModernWebTunnelServer(append([]byte(nil), wtKey[:]...), handler)
		wtSrv.EnableDynamicPath(true)
		wtSrv.SetTrafficShaping(true, shCfg)
		ts := httptest.NewTLSServer(wtSrv)
		spki, _ := x509.MarshalPKIXPublicKey(ts.Certificate().PublicKey)
		return ts, wtSrv, strings.TrimPrefix(ts.URL, "https://"), sha256.Sum256(spki)
	}

	ts1, wt1, addr1, pin1 := startRelay()
	defer wt1.Close()
	defer ts1.Close()
	ts2, wt2, addr2, pin2 := startRelay()
	defer wt2.Close()
	defer ts2.Close()
	ts3, wt3, addr3, pin3 := startRelay()
	defer wt3.Close()
	defer ts3.Close()

	dnsProv := ddr.NewDNSTXTProvider("ddr.croc.network", "", "", 2*time.Second)
	defer dnsProv.Close()

	passBytes := []byte("demo-loopback-passphrase-2026")
	senderCli := rendezvous.NewClient(dnsProv, []string{addr1, addr2, addr3})
	defer senderCli.Close()
	senderCli.SetAllowPrivateAddrs(true)
	_, err := senderCli.Announce(context.Background(), rendezvous.AnnounceConfig{
		Passphrase:   string(passBytes),
		FileHash:     fileHash,
		RelayAddrs:   []string{addr1, addr2, addr3},
		RelayPubKeys: [][32]byte{pin1, pin2, pin3},
		WebTunnelKey: wtKey,
	})
	if err != nil {
		return fmt.Errorf("Announce failed: %w", err)
	}

	recvCli := rendezvous.NewClient(dnsProv, nil)
	defer recvCli.Close()
	recvCli.SetAllowPrivateAddrs(true)
	recvCli.SetWebTunnelKey(wtKey)
	recvCli.SetUseDynamicPath(true)
	recvCli.SetTrafficShaping(true, shCfg)

	joinedTk, err := recvCli.Join(context.Background(), string(passBytes))
	if err != nil {
		return fmt.Errorf("Join failed: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tunnels, err := recvCli.DialMesh(ctx, joinedTk, 3)
	if err != nil {
		return fmt.Errorf("DialMesh failed: %w", err)
	}
	wtTr := relay_mesh.NewWebTunnelMeshTransport(tunnels)
	defer wtTr.Close()

	meshCfg := relay_mesh.DefaultMeshConfig()
	meshCfg.HeartbeatInterval = 150 * time.Millisecond
	mesh := relay_mesh.NewRelayMesh(meshCfg, wtTr, nil)
	mesh.AddRelayWithMeta("relay-1", addr1, "tcp-bbr", "AS1")
	mesh.AddRelayWithMeta("relay-2", addr2, "tcp-bbr", "AS2")
	mesh.AddRelayWithMeta("relay-3", addr3, "quic", "AS3")
	if err := wtTr.BindMesh(ctx, mesh); err != nil {
		return fmt.Errorf("BindMesh StartHeartbeat failed: %w", err)
	}

	payload := make([]byte, 32*1024+19)
	_, _ = rand.Read(payload)
	mesh.RecordDataOutcome("relay-2", false, 30*time.Millisecond, 0)
	readyDemo, recvEncKey, recvFECKey, err := recvCli.ResponderStartKeyExchange(joinedTk, string(passBytes))
	if err != nil {
		return fmt.Errorf("ResponderStartKeyExchange failed: %w", err)
	}
	defer ddr.ZeroizeMemory(recvEncKey)
	defer ddr.ZeroizeMemory(recvFECKey)
	sendEncKey, sendFECKey, err := senderCli.InitiatorCompleteKeyExchange(joinedTk.SessionID, joinedTk.PeerPubKey, readyDemo, string(passBytes))
	if err != nil {
		return fmt.Errorf("InitiatorCompleteKeyExchange failed: %w", err)
	}
	defer ddr.ZeroizeMemory(sendEncKey)
	defer ddr.ZeroizeMemory(sendFECKey)
	sealedDemo, err := relay_mesh.SealBlockPayload(sendEncKey, joinedTk.SessionID, 1, 101, payload)
	if err != nil {
		return fmt.Errorf("SealBlockPayload failed: %w", err)
	}
	sess, err := relay_mesh.NewMultipathSessionWithKey(mesh, relay_mesh.NewAdaptiveFECController(2.0), 3, sendFECKey)
	if err != nil {
		return fmt.Errorf("NewMultipathSessionWithKey failed: %w", err)
	}
	defer sess.Close()
	stats, err := sess.SendBlock(ctx, 101, sealedDemo, 6)
	if err != nil {
		return fmt.Errorf("SendBlock failed: %w", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var dec relay_mesh.DecodeResult
	var openedDemo []byte
	for time.Now().Before(deadline) {
		rxMu.Lock()
		snap := append([]relay_mesh.FECShard(nil), received...)
		rxMu.Unlock()
		if len(snap) >= 6 {
			if r, rerr := relay_mesh.DecodeBlock(snap, recvFECKey); rerr == nil && r.Recovered {
				if pt, oerr := relay_mesh.OpenBlockPayload(recvEncKey, joinedTk.SessionID, 101, r.Data); oerr == nil {
					dec = r
					openedDemo = pt
					break
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	fmt.Printf("[1] Track 1 DDR + DialMesh(3 TLS 1.3 WebTunnels + ShapedConn 512B): Session=%x Parity=%d CodingRate=%.2f\n",
		joinedTk.SessionID[:6], stats.ParityShards, stats.CodingRate)
	fmt.Printf("[2] Track 2 E2EE AES-256-GCM + RS GF(256) HMAC Recovery: Recovered=%v ExactMatch=%t Bytes=%d Elapsed=%v\n",
		dec.Recovered, bytes.Equal(openedDemo, payload), len(openedDemo), stats.Elapsed)
	return nil
}

func runBenchmarkErr() error {
	fmt.Println("=== CROC_ADVANCED Track 1 + Track 2 Performance Benchmark ===")
	t0 := time.Now()
	pass := []byte("bench-passphrase-2026")
	encKey, authKey, subKey, subdomain, err := ddr.DeriveDDRKeysBytes(pass, time.Now().Unix()/300)
	if err != nil {
		return fmt.Errorf("DeriveDDRKeysBytes failed: %w", err)
	}
	defer ddr.ZeroizeMemory(encKey)
	defer ddr.ZeroizeMemory(authKey)
	defer ddr.ZeroizeMemory(subKey)
	fmt.Printf("[1] Track 1 DDR Key Derivation (PBKDF2 %dk + HKDF): %v (subdomain=%s)\n", ddr.DefaultPBKDF2Iterations/1000, time.Since(t0), subdomain)

	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	t1 := time.Now()
	var benchKey [32]byte
	_, _ = rand.Read(benchKey[:])
	defer ddr.ZeroizeMemory(benchKey[:])
	shards, _ := relay_mesh.EncodeBlock(1, payload, 8, 4, benchKey[:])
	dec, _ := relay_mesh.DecodeBlock(append(shards[2:8], shards[8:10]...), benchKey[:])
	fmt.Printf("[2] Track 2 RS GF(256) Encode+Decode (64 KB, k=8, r=4, loss=2): %v (Recovered=%t)\n",
		time.Since(t1), dec.Recovered && bytes.Equal(dec.Data, payload))

	wf := relay_mesh.WaterFillMaxMin([]float64{100, 250, 400}, 500)
	fmt.Printf("[3] PredicTor Max-Min Water-Filling Alloc (cap=500): %v\n", wf)

	tr := relay_mesh.NewMockTransport()
	tr.SetRelay("r1", 8*time.Millisecond, false)
	tr.SetRelay("r2", 14*time.Millisecond, false)
	tr.SetRelay("r3", 18*time.Millisecond, false)
	mesh := relay_mesh.NewRelayMesh(relay_mesh.DefaultMeshConfig(), tr, nil)
	mesh.AddRelayWithMeta("r1", "r1", "quic", "AS1")
	mesh.AddRelayWithMeta("r2", "r2", "tcp-bbr", "AS2")
	mesh.AddRelayWithMeta("r3", "r3", "quic", "AS3")
	mesh.ProbeAll(context.Background())
	active, _ := mesh.GetActiveRelay()
	fmt.Printf("[4] Relay Mesh Probing: Active=%s RTT=%v RTO=%v\n", active.ID, active.RTT, active.RTO)
	return nil
}
