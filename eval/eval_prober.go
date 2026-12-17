//go:build ignore

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/rendezvous"
)

func goStdlibHTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "<!DOCTYPE html><html><head><title>Service Portal</title></head><body><h1>OK</h1></body></html>\n")
		}
	})
	return mux
}

func unpatchedP02Handler() http.Handler {
	welcome := `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
    body {
        width: 35em;
        margin: 0 auto;
        font-family: Tahoma, Verdana, Arial, sans-serif;
    }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`
	body404 := `<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.16.1</center></body></html>`
	body405 := `<html><head><title>405 Not Allowed</title></head><body><center><h1>405 Not Allowed</h1></center><hr><center>nginx/1.16.1</center></body></html>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close() // Mô phỏng bug P0-2 cũ: hứa keep-alive nhưng đóng socket ngay
		dateStr := time.Now().UTC().Format(http.TimeFormat)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			resp := fmt.Sprintf("HTTP/1.1 405 Not Allowed\r\nServer: nginx/1.16.1\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
				dateStr, len(body405), body405)
			_, _ = bufrw.WriteString(resp)
			_ = bufrw.Flush()
			return
		}
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			resp := fmt.Sprintf("HTTP/1.1 404 Not Found\r\nServer: nginx/1.16.1\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
				dateStr, len(body404), body404)
			_, _ = bufrw.WriteString(resp)
			_ = bufrw.Flush()
			return
		}
		hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: nginx/1.16.1\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n",
			dateStr, len(welcome))
		_, _ = bufrw.WriteString(hdr)
		if r.Method == http.MethodGet {
			_, _ = bufrw.WriteString(welcome)
		}
		_ = bufrw.Flush()
	})
}

type wireSample struct {
	Case        string   `json:"case"`
	StatusLine  string   `json:"status_line"`
	HeaderOrder []string `json:"header_order"`
	Server      string   `json:"server"`
	ContentType string   `json:"content_type"`
	Connection  string   `json:"connection"`
	BodyBytes   int      `json:"body_bytes"`
}

func captureRawWireSample(addr string, tlsConf *tls.Config, method, path string) (wireSample, error) {
	ws := wireSample{Case: method + " " + path}
	conn, err := tls.Dial("tcp", addr, tlsConf)
	if err != nil {
		return ws, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var req string
	if method == "POST" {
		req = fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", method, path, addr)
	} else {
		req = fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", method, path, addr)
	}
	if _, err := conn.Write([]byte(req)); err != nil {
		return ws, err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return ws, err
	}
	ws.StatusLine = strings.TrimRight(statusLine, "\r\n")

	contentLen := -1
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return ws, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		colon := strings.IndexByte(trimmed, ':')
		if colon > 0 {
			name := trimmed[:colon]
			val := strings.TrimSpace(trimmed[colon+1:])
			ws.HeaderOrder = append(ws.HeaderOrder, name)
			switch strings.ToLower(name) {
			case "server":
				ws.Server = val
			case "content-type":
				ws.ContentType = val
			case "connection":
				ws.Connection = val
			case "content-length":
				if cl, perr := strconv.Atoi(val); perr == nil {
					contentLen = cl
				}
			}
		}
	}

	if contentLen >= 0 {
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(br, body); err != nil {
			return ws, err
		}
		ws.BodyBytes = len(body)
	} else {
		b, _ := io.ReadAll(br)
		ws.BodyBytes = len(b)
	}
	return ws, nil
}

func inspectWireParity(name, addr string, tlsConf *tls.Config) map[string]wireSample {
	cases := [][2]string{
		{"GET", "/"},
		{"GET", "/dns-query"},
		{"POST", "/"},
	}
	out := make(map[string]wireSample, len(cases))
	for _, c := range cases {
		s, err := captureRawWireSample(addr, tlsConf, c[0], c[1])
		if err != nil {
			s.StatusLine = "ERR: " + err.Error()
		}
		out[c[0]+"_"+c[1]] = s
	}
	_ = name
	return out
}

type probeAResult struct {
	Target              string  `json:"target"`
	Sessions            int     `json:"sessions"`
	CompletedAll7       int     `json:"completed_all_7"`
	PrematureEOFCount   int     `json:"premature_eof_count"`
	PrematureEOFRatePct float64 `json:"premature_eof_rate_pct"`
	StatusMatchNginxPct float64 `json:"status_match_nginx_pct"`
	MeanLatencyMs       float64 `json:"mean_latency_ms"`
	SDLatencyMs         float64 `json:"sd_latency_ms"`
}

func runProberASession(addr string, tlsConf *tls.Config) (all7 bool, prematureEOF bool, statuses [7]int, elapsed time.Duration) {
	start := time.Now()
	conn, err := tls.Dial("tcp", addr, tlsConf)
	if err != nil {
		return false, true, statuses, time.Since(start)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)

	type probeStep struct {
		method string
		path   string
		close  bool
	}
	steps := []probeStep{
		{"GET", "/", false},
		{"GET", "/dns-query", false},
		{"GET", "/resolver", false},
		{"GET", "/doh", false},
		{"GET", "/api/v1/telemetry/stream", false},
		{"POST", "/", false},
		{"HEAD", "/", true},
	}

	for i, st := range steps {
		connHdr := "keep-alive"
		if st.close {
			connHdr = "close"
		}
		var reqStr string
		if st.method == "POST" {
			reqStr = fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: %s\r\n\r\n",
				st.method, st.path, addr, connHdr)
		} else {
			reqStr = fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: %s\r\n\r\n",
				st.method, st.path, addr, connHdr)
		}
		if _, err := conn.Write([]byte(reqStr)); err != nil {
			return false, true, statuses, time.Since(start)
		}
		resp, err := http.ReadResponse(reader, &http.Request{Method: st.method})
		if err != nil {
			return false, true, statuses, time.Since(start)
		}
		statuses[i] = resp.StatusCode
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return true, false, statuses, time.Since(start)
}

func evalProberA(name, addr string, tlsConf *tls.Config, sessions int) probeAResult {
	expectedNginx := [7]int{200, 404, 404, 404, 404, 405, 200}
	var latMs []float64
	res := probeAResult{Target: name, Sessions: sessions}
	statusMatches := 0

	for i := 0; i < sessions; i++ {
		all7, eof, sts, el := runProberASession(addr, tlsConf)
		latMs = append(latMs, float64(el.Microseconds())/1000.0)
		if all7 {
			res.CompletedAll7++
		}
		if eof {
			res.PrematureEOFCount++
		}
		if all7 && sts == expectedNginx {
			statusMatches++
		}
	}
	res.PrematureEOFRatePct = float64(res.PrematureEOFCount) * 100.0 / float64(sessions)
	res.StatusMatchNginxPct = float64(statusMatches) * 100.0 / float64(sessions)
	res.MeanLatencyMs, res.SDLatencyMs = meanSD(latMs)
	return res
}

type probeBResult struct {
	Target       string  `json:"target"`
	Threshold105 string  `json:"threshold_105_survival"`
	CutoffTrials int     `json:"cutoff_trials"`
	CutoffMean   float64 `json:"cutoff_mean"`
	CutoffSD     float64 `json:"cutoff_sd"`
	CutoffMin    int     `json:"cutoff_min"`
	CutoffMax    int     `json:"cutoff_max"`
}

func probeCountUntilClose(addr string, tlsConf *tls.Config, maxProbe int) int {
	conn, err := tls.Dial("tcp", addr, tlsConf)
	if err != nil {
		return 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReader(conn)

	count := 0
	for i := 0; i < maxProbe; i++ {
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", addr)
		if _, err := conn.Write([]byte(req)); err != nil {
			break
		}
		resp, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
		if err != nil {
			break
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		count++
		if resp.Close {
			break
		}
	}
	return count
}

func evalProberB(name, addr string, tlsConf *tls.Config, trials int, maxCap int) probeBResult {
	pass105 := 0
	var counts []float64
	minV, maxV := maxCap+1, -1
	for i := 0; i < trials; i++ {
		c := probeCountUntilClose(addr, tlsConf, maxCap)
		if c >= 105 {
			pass105++
		}
		counts = append(counts, float64(c))
		if c < minV {
			minV = c
		}
		if c > maxV {
			maxV = c
		}
	}
	m, sd := meanSD(counts)
	return probeBResult{
		Target:       name,
		Threshold105: fmt.Sprintf("%d/%d (%.1f%%)", pass105, trials, float64(pass105)*100.0/float64(trials)),
		CutoffTrials: trials,
		CutoffMean:   m,
		CutoffSD:     sd,
		CutoffMin:    minV,
		CutoffMax:    maxV,
	}
}

func meanSD(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	if len(vals) < 2 {
		return mean, 0
	}
	varSq := 0.0
	for _, v := range vals {
		d := v - mean
		varSq += d * d
	}
	return mean, math.Sqrt(varSq / float64(len(vals)-1))
}

func computeMutualInformationBits(samples map[int][]int) float64 {
	total := 0
	joint := make(map[[2]int]int)
	xCount := make(map[int]int)
	yCount := make(map[int]int)
	for rc, lens := range samples {
		for _, l := range lens {
			total++
			joint[[2]int{rc, l}]++
			xCount[rc]++
			yCount[l]++
		}
	}
	mi := 0.0
	for pair, jc := range joint {
		pxy := float64(jc) / float64(total)
		px := float64(xCount[pair[0]]) / float64(total)
		py := float64(yCount[pair[1]]) / float64(total)
		mi += pxy * math.Log2(pxy/(px*py))
	}
	return mi
}

func makeSampleTicket(relayCount int, longIPv6 bool, variant int) ddr.Ticket {
	var sess [16]byte
	var rpk, ppk, fh [32]byte
	rand.Read(sess[:])
	rand.Read(rpk[:])
	rand.Read(ppk[:])
	rand.Read(fh[:])
	addrs := make([]string, relayCount)
	shortPools := []string{
		"relay-us1.croc.network:443",
		"edge-eu-west.example.org:443",
		"node03.ap-south.net:8443",
		"cdn-hop-4.fastnode.io:443",
	}
	// Biến thiên độ dài thực tế 55–70 ký tự (hostname dài / IPv6 literals) để khảo sát ngưỡng tràn 256B -> 512B
	longPools := []string{
		fmt.Sprintf("relay-edge-%02d.eu-central-multi-hop-gateway.example.net:443", variant%90),
		fmt.Sprintf("[2001:0db8:85a3:0000:0000:8a2e:0370:%04x]:8443", 0x7330+(variant%50)),
		fmt.Sprintf("ingress-node-%02d.us-west-2.serverless-tunnel.example.org:443", variant%90),
		fmt.Sprintf("[2606:4700:4700:0000:0000:0000:0000:%04x]:443", 0x1111+(variant%50)),
	}
	for i := 0; i < relayCount; i++ {
		if longIPv6 {
			addrs[i] = longPools[i]
		} else {
			addrs[i] = shortPools[i]
		}
	}
	pins := make([][32]byte, relayCount)
	for i := 0; i < relayCount; i++ {
		rand.Read(pins[i][:])
	}
	return ddr.Ticket{
		SessionID:    sess,
		RelayAddrs:   addrs,
		RelayPubKey:  pins[0],
		RelayPubKeys: pins,
		PeerPubKey:   ppk,
		ExpiresAt:    time.Now().Add(2 * time.Minute).Unix(),
		FileHash:     fh,
	}
}

func runMIDataset(encKey, authKey []byte, sub string, longIPv6 bool) map[string]any {
	hardenedSamples := make(map[int][]int)
	legacySamples := make(map[int][]int)
	var allHardLens, allLegLens []float64
	hardBucketDist := make(map[int]int)
	byRelayBucket := make(map[string]map[int]int)
	legUnique := make(map[int]bool)

	for rc := 1; rc <= 4; rc++ {
		rcKey := fmt.Sprintf("rc_%d", rc)
		byRelayBucket[rcKey] = make(map[int]int)
		for trial := 0; trial < 100; trial++ {
			tk := makeSampleTicket(rc, longIPv6, trial)
			et, err := ddr.EncryptTicket(tk, encKey, authKey, sub)
			if err != nil {
				panic(err)
			}
			wire, _ := et.MarshalWire()
			hardenedSamples[rc] = append(hardenedSamples[rc], len(wire))
			hardBucketDist[len(wire)]++
			byRelayBucket[rcKey][len(wire)]++
			allHardLens = append(allHardLens, float64(len(wire)))

			rawBin, _ := tk.MarshalBinary()
			var b [1]byte
			rand.Read(b[:])
			legacyPad := 16 + int(b[0]%17)
			legacyCtLen := len(rawBin) + legacyPad + 16
			jsonObj := map[string]any{
				"v":   1,
				"s":   strings.Repeat("a", 32),
				"n":   strings.Repeat("b", 24),
				"c":   strings.Repeat("c", legacyCtLen*2),
				"h":   strings.Repeat("d", 64),
				"exp": 1796983200,
			}
			jb, _ := json.Marshal(jsonObj)
			legacySamples[rc] = append(legacySamples[rc], len(jb))
			legUnique[len(jb)] = true
			allLegLens = append(allLegLens, float64(len(jb)))
		}
	}

	hMean, hSD := meanSD(allHardLens)
	lMean, lSD := meanSD(allLegLens)
	return map[string]any{
		"tickets_per_relay_count": 100,
		"total_tickets":           400,
		"legacy_json": map[string]any{
			"unique_wire_lengths": len(legUnique),
			"mean_bytes":          lMean,
			"sd_bytes":            lSD,
			"mi_bits":             computeMutualInformationBits(legacySamples),
		},
		"hardened_binary": map[string]any{
			"unique_wire_lengths": len(hardBucketDist),
			"wire_length_hist":    hardBucketDist,
			"by_relay_count_hist": byRelayBucket,
			"mean_bytes":          hMean,
			"sd_bytes":            hSD,
			"mi_bits":             computeMutualInformationBits(hardenedSamples),
		},
	}
}

func splitTot2(et ddr.EncryptedTicket) (string, string) {
	wire, _ := et.MarshalWire()
	mid := len(wire) / 2
	h0 := byte((0 << 4) | 1)
	h1 := byte((1 << 4) | 1)
	c0 := base64Encode(append([]byte{h0}, wire[:mid]...))
	c1 := base64Encode(append([]byte{h1}, wire[mid:]...))
	return c0, c1
}

func runE4DDRExperiments() map[string]any {
	encKey := make([]byte, 32)
	authKey := make([]byte, 32)
	subKey := make([]byte, 32)
	rand.Read(encKey)
	rand.Read(authKey)
	rand.Read(subKey)
	sub := "a1b2c3d4e5f607189900"
	const authEpoch = int64(5700000)

	shortDS := runMIDataset(encKey, authKey, sub, false)
	longIPv6DS := runMIDataset(encKey, authKey, sub, true)

	makeUniformDecoy528 := func() ddr.EncryptedTicket {
		var fSess [16]byte
		var fNonce [12]byte
		var fHMAC [32]byte
		rand.Read(fSess[:])
		rand.Read(fNonce[:])
		rand.Read(fHMAC[:])
		ct := make([]byte, 528) // Chuẩn hóa 528B khớp hệt vé thật 512B plaintext + 16B GCM tag
		rand.Read(ct)
		return ddr.EncryptedTicket{
			Version:    0x01,
			SessionID:  fSess,
			Nonce:      fNonce,
			Ciphertext: ct,
			HMAC:       fHMAC,
		}
	}

	// Kịch bản A (V1 không 0xC2): Multi-tot RRset Shadowing với decoy đồng kích thước 528B (1..15 vé giả tot=1,3..16 ở đầu)
	shadowTrials := 100
	multiTotRecovered := 0
	for t := 0; t < shadowTrials; t++ {
		tk := makeSampleTicket(2, false, t)
		realET, _ := ddr.EncryptTicket(tk, encKey, authKey, sub)
		c0, c1 := splitTot2(realET)

		var records []string
		numForged := (t % 15) + 1
		for f := 0; f < numForged; f++ {
			totFake := (f % 14) + 3
			if f == 0 {
				totFake = 1
			}
			fakeET := makeUniformDecoy528()
			fw, _ := fakeET.MarshalWire()
			if totFake == 1 {
				records = append(records, base64Encode(append([]byte{0x00}, fw...)))
			} else {
				base := len(fw) / totFake
				rem := len(fw) % totFake
				off := 0
				for idx := 0; idx < totFake; idx++ {
					sz := base
					if idx < rem {
						sz++
					}
					hdr := byte(((idx & 0x0f) << 4) | ((totFake - 1) & 0x0f))
					records = append(records, base64Encode(append([]byte{hdr}, fw[off:off+sz]...)))
					off += sz
				}
			}
		}
		records = append(records, c1, c0)
		if verifyViaDoH(records, sub, authKey, nil, 0, realET) {
			multiTotRecovered++
		}
	}

	// Kịch bản B (V1 không 0xC2): Same-tot RRset Poisoning với decoy 528B (1..4 vé giả CÙNG tot=2 chèn trước)
	sameTotRecovered := 0
	for t := 0; t < shadowTrials; t++ {
		tk := makeSampleTicket(2, false, t)
		realET, _ := ddr.EncryptTicket(tk, encKey, authKey, sub)
		c0, c1 := splitTot2(realET)

		var records []string
		numSameTotForged := (t % 4) + 1
		for f := 0; f < numSameTotForged; f++ {
			fc0, fc1 := splitTot2(makeUniformDecoy528())
			records = append(records, fc0, fc1)
		}
		records = append(records, c1, c0)
		if verifyViaDoH(records, sub, authKey, nil, 0, realET) {
			sameTotRecovered++
		}
	}

	// Kịch bản C (Stress V1 không 0xC2): Heavy Same-tot Poisoning (6..20 vé giả 528B CÙNG tot=2 chèn trước vé thật tot=2)
	sameTotHeavyRecovered := 0
	for t := 0; t < shadowTrials; t++ {
		tk := makeSampleTicket(2, false, t)
		realET, _ := ddr.EncryptTicket(tk, encKey, authKey, sub)
		c0, c1 := splitTot2(realET)

		var records []string
		numHeavy := 6 + (t % 15) // 6..20 forged >= maxVariantsPerChunk cũ (=6)
		for f := 0; f < numHeavy; f++ {
			fc0, fc1 := splitTot2(makeUniformDecoy528())
			records = append(records, fc0, fc1)
		}
		records = append(records, c1, c0)
		if verifyViaDoH(records, sub, authKey, nil, 0, realET) {
			sameTotHeavyRecovered++
		}
	}

	// Kịch bản D (Stress V1 vs V2 trên CÙNG tập 84 mảnh DNS < 65535B DoH LimitReader):
	// Gồm 16 vé giả tot=1 (16 mảnh) + 8 vé giả tot=2 (16 mảnh) + 12 vé giả tot=4 (48 mảnh) => 80 mảnh giả (528B) + 4 mảnh thật tot=4.
	// Tổng phản hồi DoH wire (~31 KB) hoàn toàn dưới 65.535B (không bị cắt cụt HTTP), nhưng tot=4 có 13^4 = 28.561 tổ hợp > maxVerifiedChecksPerTot (1.024).
	const overflowTrials = 50
	const overflowForgedTot1 = 16
	const overflowForgedTot2 = 8
	const overflowForgedTot4 = 12
	var wrongSubKey [32]byte
	rand.Read(wrongSubKey[:])
	overflowRecovered := 0
	overflowV2Recovered := 0
	overflowMaxWireBytes := 0
	for t := 0; t < overflowTrials; t++ {
		tk := makeSampleTicket(2, false, t)
		realET, _ := ddr.EncryptTicket(tk, encKey, authKey, sub)
		realWire, _ := realET.MarshalWire()
		realChunksV2, errC := ddr.EncodeTicketChunksWithTotal(realET, sub, subKey, authEpoch, 4)
		if errC != nil {
			continue
		}

		var recordsV1, recordsV2 []string
		for f := 0; f < overflowForgedTot1; f++ {
			fakeET := makeUniformDecoy528()
			fw, _ := fakeET.MarshalWire()
			recordsV1 = append(recordsV1, base64Encode(append([]byte{0x00}, fw...)))
			if cV2, e2 := ddr.EncodeTicketChunksWithTotal(fakeET, sub, wrongSubKey[:], authEpoch, 1); e2 == nil {
				recordsV2 = append(recordsV2, cV2...)
			}
		}
		for f := 0; f < overflowForgedTot2; f++ {
			fakeET := makeUniformDecoy528()
			fc0, fc1 := splitTot2(fakeET)
			recordsV1 = append(recordsV1, fc0, fc1)
			if cV2, e2 := ddr.EncodeTicketChunksWithTotal(fakeET, sub, nil, 0, 2); e2 == nil {
				recordsV2 = append(recordsV2, cV2...)
			}
		}
		for f := 0; f < overflowForgedTot4; f++ {
			fakeET := makeUniformDecoy528()
			fw, _ := fakeET.MarshalWire()
			base := len(fw) / 4
			rem := len(fw) % 4
			off := 0
			for idx := 0; idx < 4; idx++ {
				sz := base
				if idx < rem {
					sz++
				}
				hdr := byte(((idx & 0x0f) << 4) | 3)
				recordsV1 = append(recordsV1, base64Encode(append([]byte{hdr}, fw[off:off+sz]...)))
				off += sz
			}
			if f%2 == 0 {
				if cV2, e2 := ddr.EncodeTicketChunksWithTotal(fakeET, sub, nil, 0, 4); e2 == nil {
					recordsV2 = append(recordsV2, cV2...)
				}
			} else {
				if cV2, e2 := ddr.EncodeTicketChunksWithTotal(fakeET, sub, wrongSubKey[:], authEpoch, 4); e2 == nil {
					recordsV2 = append(recordsV2, cV2...)
				}
			}
		}

		// Chẻ realWire v1 thành 4 mảnh tot=4 ở cuối RRset; V2 chèn 4 mảnh 0xC2 hợp lệ ở cuối RRset
		base := len(realWire) / 4
		rem := len(realWire) % 4
		off := 0
		for idx := 0; idx < 4; idx++ {
			sz := base
			if idx < rem {
				sz++
			}
			hdr := byte(((idx & 0x0f) << 4) | 3)
			recordsV1 = append(recordsV1, base64Encode(append([]byte{hdr}, realWire[off:off+sz]...)))
			off += sz
		}
		recordsV2 = append(recordsV2, realChunksV2[3], realChunksV2[1], realChunksV2[2], realChunksV2[0])

		dummyQ := make([]byte, 29)
		if wLen := len(buildDoHReply(dummyQ, recordsV1)); wLen > overflowMaxWireBytes {
			overflowMaxWireBytes = wLen
		}
		if verifyViaDoH(recordsV1, sub, authKey, nil, 0, realET) {
			overflowRecovered++
		}
		if verifyViaDoH(recordsV2, sub, authKey, subKey, authEpoch, realET) {
			overflowV2Recovered++
		}
	}

	// Kịch bản E (V2 BẬT WithDDRChunkAuth 0xC2): Đối chứng lọc O(N) khi chèn 6..20 vé giả CÙNG tot=4 & CÙNG 528B (gồm cả v1 lẫn 0xC2 giả MAC)
	chunkAuthSameTotRecovered := 0
	for t := 0; t < shadowTrials; t++ {
		tk := makeSampleTicket(2, false, t)
		realET, _ := ddr.EncryptTicket(tk, encKey, authKey, sub)
		realChunks, err := ddr.EncodeTicketChunksWithTotal(realET, sub, subKey, authEpoch, 4)
		if err != nil {
			continue
		}
		var records []string
		numHeavy := 6 + (t % 15)
		for f := 0; f < numHeavy; f++ {
			fakeET := makeUniformDecoy528()
			var fakeChunks []string
			if f%2 == 0 {
				fakeChunks, _ = ddr.EncodeTicketChunksWithTotal(fakeET, sub, nil, 0, 4)
			} else {
				fakeChunks, _ = ddr.EncodeTicketChunksWithTotal(fakeET, sub, wrongSubKey[:], authEpoch, 4)
			}
			records = append(records, fakeChunks...)
		}
		// Đảo thứ tự mảnh thật vào cuối RRset sau 24..80 mảnh giả đồng kích thước 528B
		records = append(records, realChunks[3], realChunks[1], realChunks[2], realChunks[0])
		if verifyViaDoH(records, sub, authKey, subKey, authEpoch, realET) {
			chunkAuthSameTotRecovered++
		}
	}

	// Kịch bản F (V2 BẬT WithDDRChunkAuth 0xC2): Lọc O(N) khi chèn 6..20 vé giả CÙNG tot=2 & CÙNG 528B
	chunkAuthTot2Recovered := 0
	for t := 0; t < shadowTrials; t++ {
		tk := makeSampleTicket(2, false, t)
		realET, _ := ddr.EncryptTicket(tk, encKey, authKey, sub)
		realChunks, err := ddr.EncodeTicketChunksWithTotal(realET, sub, subKey, authEpoch, 2)
		if err != nil {
			continue
		}
		var records []string
		numHeavy := 6 + (t % 15)
		for f := 0; f < numHeavy; f++ {
			fakeET := makeUniformDecoy528()
			var fakeChunks []string
			if f%2 == 0 {
				fakeChunks, _ = ddr.EncodeTicketChunksWithTotal(fakeET, sub, nil, 0, 2)
			} else {
				fakeChunks, _ = ddr.EncodeTicketChunksWithTotal(fakeET, sub, wrongSubKey[:], authEpoch, 2)
			}
			records = append(records, fakeChunks...)
		}
		records = append(records, realChunks[1], realChunks[0])
		if verifyViaDoH(records, sub, authKey, subKey, authEpoch, realET) {
			chunkAuthTot2Recovered++
		}
	}

	return map[string]any{
		"mi_short_20_30c":                      shortDS,
		"mi_variable_long_ipv6_55_70c":         longIPv6DS,
		"decoy_normalized_ciphertext_bytes":    528,
		"shadow_trials":                        shadowTrials,
		"v1_no_chunk_auth_multi_tot_recovered": multiTotRecovered,
		"v1_no_chunk_auth_same_tot_recovered":  sameTotRecovered,
		"v1_no_chunk_auth_heavy_6_to_20_rec":   sameTotHeavyRecovered,
		"overflow_trials":                      overflowTrials,
		"overflow_forged_chunks":               overflowForgedTot1 + 2*overflowForgedTot2 + 4*overflowForgedTot4,
		"overflow_doh_max_wire_bytes":          overflowMaxWireBytes,
		"overflow_within_65535B_limit":         overflowMaxWireBytes < 65535,
		"v1_no_chunk_auth_overflow_rec":        overflowRecovered,
		"v2_chunk_auth_0xc2_overflow_rec":      overflowV2Recovered,
		"v2_chunk_auth_0xc2_heavy_tot4_rec":    chunkAuthSameTotRecovered,
		"v2_chunk_auth_0xc2_heavy_tot2_rec":    chunkAuthTot2Recovered,
	}
}

func base64Encode(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		v := uint32(b[i]) << 16
		rem := len(b) - i
		if rem > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			v |= uint32(b[i+2])
		}
		out.WriteByte(enc[(v>>18)&0x3F])
		out.WriteByte(enc[(v>>12)&0x3F])
		if rem > 1 {
			out.WriteByte(enc[(v>>6)&0x3F])
		}
		if rem > 2 {
			out.WriteByte(enc[v&0x3F])
		}
	}
	return out.String()
}

func buildDoHReply(q []byte, txts []string) []byte {
	var resp []byte
	resp = append(resp, q[0], q[1], 0x81, 0x80, 0x00, 0x01)
	var an [2]byte
	binary.BigEndian.PutUint16(an[:], uint16(len(txts)))
	resp = append(resp, an[:]...)
	resp = append(resp, 0x00, 0x00, 0x00, 0x00)
	off := 12
	for off < len(q) && q[off] != 0 {
		off += 1 + int(q[off])
	}
	off++
	resp = append(resp, q[12:off]...)
	resp = append(resp, 0x00, 0x10, 0x00, 0x01)
	for _, s := range txts {
		// RFC 1035: RDATA TXT gồm các chuỗi con tối đa 255 byte [len<=255][bytes]
		var rdata []byte
		for off := 0; off < len(s); off += 255 {
			end := off + 255
			if end > len(s) {
				end = len(s)
			}
			chunk := s[off:end]
			rdata = append(rdata, byte(len(chunk)))
			rdata = append(rdata, chunk...)
		}
		if len(rdata) == 0 {
			rdata = []byte{0}
		}
		resp = append(resp, 0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C)
		var rd [2]byte
		binary.BigEndian.PutUint16(rd[:], uint16(len(rdata)))
		resp = append(resp, rd[:]...)
		resp = append(resp, rdata...)
	}
	return resp
}

func verifyViaDoH(records []string, sub string, authKey, subKey []byte, epoch int64, want ddr.EncryptedTicket) bool {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildDoHReply(q, records))
	}))
	defer ts.Close()
	p := ddr.NewDNSTXTProvider("ddr.croc.network", "", "", 2*time.Second)
	defer p.Close()
	p.DoHEndpoints = []string{ts.URL}
	p.HTTPClient = ts.Client()
	ctx := context.Background()
	if len(subKey) > 0 {
		var cleanup func()
		ctx, cleanup = ddr.WithDDRChunkAuth(ctx, subKey, epoch)
		defer cleanup()
	}
	got, err := p.FetchVerifiedTicket(ctx, sub, authKey)
	if err != nil {
		return false
	}
	return got.SessionID == want.SessionID && got.HMAC == want.HMAC
}

func compareWireParity(hardened, realNginx map[string]wireSample) map[string]any {
	summary := make(map[string]any)
	for k, h := range hardened {
		r, ok := realNginx[k]
		if !ok {
			continue
		}
		summary[k] = map[string]any{
			"status_equal":       h.StatusLine == r.StatusLine,
			"server_equal":       h.Server == r.Server,
			"content_type_equal": h.ContentType == r.ContentType,
			"connection_equal":   h.Connection == r.Connection,
			"header_order_hard":  strings.Join(h.HeaderOrder, ","),
			"header_order_nginx": strings.Join(r.HeaderOrder, ","),
			"body_bytes_hard":    h.BodyBytes,
			"body_bytes_nginx":   r.BodyBytes,
		}
	}
	return summary
}

func detectRealNginxVersion() string {
	out, err := exec.Command("/usr/sbin/nginx", "-v").CombinedOutput()
	if err != nil {
		out, _ = exec.Command("nginx", "-v").CombinedOutput()
	}
	re := regexp.MustCompile(`nginx/[0-9]+\.[0-9]+(\.[0-9]+)?`)
	if m := re.FindString(string(out)); m != "" {
		return m
	}
	return "nginx/1.30.6"
}

func startRealStaticNginx() (addr string, tlsConf *tls.Config, cleanup func(), err error) {
	nginxBin := "/usr/sbin/nginx"
	if _, serr := os.Stat(nginxBin); serr != nil {
		var lookErr error
		nginxBin, lookErr = exec.LookPath("nginx")
		if lookErr != nil {
			return "", nil, nil, lookErr
		}
	}
	tmpDir, err := os.MkdirTemp("", "croc_real_nginx_*")
	if err != nil {
		return "", nil, nil, err
	}
	cleanFn := func() { _ = os.RemoveAll(tmpDir) }
	for _, sub := range []string{"html", "logs", "client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		_ = os.MkdirAll(filepath.Join(tmpDir, sub), 0o700)
	}

	// Trang index 612B tĩnh chuẩn NGINX
	welcomeHTML := `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`
	_ = os.WriteFile(filepath.Join(tmpDir, "html", "index.html"), []byte(welcomeHTML), 0o644)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		cleanFn()
		return "", nil, nil, err
	}
	ser, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := x509.Certificate{
		SerialNumber: ser,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		cleanFn()
		return "", nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPath := filepath.Join(tmpDir, "cert.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")
	_ = os.WriteFile(certPath, certPEM, 0o600)
	_ = os.WriteFile(keyPath, keyPEM, 0o600)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cleanFn()
		return "", nil, nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	mimeInclude := ""
	if _, merr := os.Stat("/etc/nginx/mime.types"); merr == nil {
		mimeInclude = "include /etc/nginx/mime.types;"
	}
	pidPath := filepath.Join(tmpDir, "logs", "nginx.pid")
	confPath := filepath.Join(tmpDir, "nginx.conf")
	conf := fmt.Sprintf(`worker_processes 1;
pid %s;
error_log %s/logs/error.log warn;
events { worker_connections 256; }
http {
    %s
    default_type application/octet-stream;
    access_log off;
    keepalive_requests 1000;
    keepalive_timeout 65s;
    client_body_temp_path %s/client_body;
    proxy_temp_path %s/proxy;
    fastcgi_temp_path %s/fastcgi;
    uwsgi_temp_path %s/uwsgi;
    scgi_temp_path %s/scgi;
    server {
        listen 127.0.0.1:%d ssl;
        server_name 127.0.0.1;
        server_tokens on;
        ssl_certificate %s;
        ssl_certificate_key %s;
        ssl_protocols TLSv1.3;
        root %s/html;
        index index.html;
        location / {
            try_files $uri $uri/ =404;
        }
    }
}
`, pidPath, tmpDir, mimeInclude, tmpDir, tmpDir, tmpDir, tmpDir, tmpDir, port, certPath, keyPath, tmpDir)
	_ = os.WriteFile(confPath, []byte(conf), 0o600)

	cmd := exec.Command(nginxBin, "-c", confPath, "-p", tmpDir)
	if out, rerr := cmd.CombinedOutput(); rerr != nil {
		cleanFn()
		return "", nil, nil, fmt.Errorf("nginx start: %w (%s)", rerr, strings.TrimSpace(string(out)))
	}

	parsedCert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	if parsedCert != nil {
		pool.AddCert(parsedCert)
	}
	stopFn := func() {
		if pb, rerr := os.ReadFile(pidPath); rerr == nil {
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(pb))); perr == nil && pid > 0 {
				if proc, ferr := os.FindProcess(pid); ferr == nil {
					_ = proc.Signal(os.Interrupt)
					time.Sleep(150 * time.Millisecond)
				}
			}
		}
		cleanFn()
	}

	addr = fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; i < 30; i++ {
		if c, derr := net.DialTimeout("tcp", addr, 100*time.Millisecond); derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return addr, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, stopFn, nil
}

func main() {
	nginxAddr := ""
	if len(os.Args) > 1 {
		nginxAddr = os.Args[1]
	}
	realNginxVer := detectRealNginxVersion()

	var wtKey [32]byte
	rand.Read(wtKey[:])

	tsStdlib := httptest.NewTLSServer(goStdlibHTTPHandler())
	defer tsStdlib.Close()

	tsOld := httptest.NewTLSServer(unpatchedP02Handler())
	defer tsOld.Close()

	startTLSWithConfig := func(srv *rendezvous.WebTunnelServer) *httptest.Server {
		ts := httptest.NewUnstartedServer(srv)
		ts.Config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		srv.ConfigureHTTPServer(ts.Config)
		ts.TLS = ts.Config.TLSConfig
		ts.StartTLS()
		return ts
	}

	srvModDefault := rendezvous.NewModernWebTunnelServer(wtKey[:], nil)
	srvModDefault.EnableDynamicPath(true)
	srvModDefault.SetProfile(rendezvous.ModernNginxMimicryProfile(realNginxVer))
	tsModDefault := startTLSWithConfig(srvModDefault)
	defer func() {
		srvModDefault.Close()
		tsModDefault.Close()
	}()

	srvModJitter := rendezvous.NewModernWebTunnelServer(wtKey[:], nil)
	srvModJitter.EnableDynamicPath(true)
	profJ := rendezvous.ModernNginxMimicryProfile(realNginxVer)
	profJ.KeepAliveJitter = 120
	srvModJitter.SetProfile(profJ)
	tsModJitter := startTLSWithConfig(srvModJitter)
	defer func() {
		srvModJitter.Close()
		tsModJitter.Close()
	}()

	type target struct {
		name string
		addr string
		conf *tls.Config
	}
	poolFor := func(ts *httptest.Server) *tls.Config {
		p := x509.NewCertPool()
		p.AddCert(ts.Certificate())
		return &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS13}
	}

	targets := []target{
		{"0_Go_Stdlib_HTTP_Baseline", strings.TrimPrefix(tsStdlib.URL, "https://"), poolFor(tsStdlib)},
		{"1_Unpatched_P02_Baseline", strings.TrimPrefix(tsOld.URL, "https://"), poolFor(tsOld)},
		{"2_Hardened_Modern_Default_1000_J0", strings.TrimPrefix(tsModDefault.URL, "https://"), poolFor(tsModDefault)},
		{"3_Hardened_Modern_Jitter120", strings.TrimPrefix(tsModJitter.URL, "https://"), poolFor(tsModJitter)},
	}
	if nginxAddr != "" {
		targets = append(targets, target{
			"4_Real_NGINX",
			nginxAddr,
			&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		})
	} else if realAddr, realTLS, stopNginx, nerr := startRealStaticNginx(); nerr == nil {
		defer stopNginx()
		targets = append(targets, target{
			"4_Real_NGINX",
			realAddr,
			realTLS,
		})
	} else {
		fmt.Fprintf(os.Stderr, "[eval_prober WARN] cannot spawn static real nginx: %v\n", nerr)
	}

	var proberAResults []probeAResult
	for _, tg := range targets {
		proberAResults = append(proberAResults, evalProberA(tg.name, tg.addr, tg.conf, 30))
	}

	wireDetails := map[string]any{
		"hardened_modern_1000_j0": inspectWireParity("hardened", targets[2].addr, targets[2].conf),
		"detected_nginx_version":  realNginxVer,
	}
	if len(targets) == 5 {
		realWire := inspectWireParity("nginx", targets[4].addr, targets[4].conf)
		wireDetails["real_nginx"] = realWire
		wireDetails["diff_summary"] = compareWireParity(wireDetails["hardened_modern_1000_j0"].(map[string]wireSample), realWire)
	}

	proberBResults := []probeBResult{
		evalProberB("0_Go_Stdlib_HTTP_Baseline", targets[0].addr, targets[0].conf, 10, 1050),
		evalProberB("1_Unpatched_P02_Baseline", targets[1].addr, targets[1].conf, 10, 105),
		evalProberB("2_Hardened_Modern_Default_1000_J0", targets[2].addr, targets[2].conf, 10, 1200),
		evalProberB("3_Hardened_Modern_Jitter120", targets[3].addr, targets[3].conf, 10, 1200),
	}
	if len(targets) == 5 {
		proberBResults = append(proberBResults, evalProberB("4_Real_NGINX", targets[4].addr, targets[4].conf, 10, 1200))
	}

	out := map[string]any{
		"detected_nginx_version":  realNginxVer,
		"e2_prober_a_edoh":        proberAResults,
		"e2_wire_parity_vs_nginx": wireDetails,
		"e2_prober_b_adapt":       proberBResults,
		"e4_ddr_quantitative":     runE4DDRExperiments(),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}
