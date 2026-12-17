#!/usr/bin/env python3
"""Real packet capture (tshark) and statistical traffic-classifier evaluation:
WebTunnel (ShapedConn 512B) vs WebTunnel (Unshaped) vs Real NGINX TLS 1.3.
"""

import json
import math
import os
import random
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from collections import Counter

import numpy as np
from scipy.stats import ks_2samp

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def shannon_entropy(values: list[int]) -> float:
    if not values:
        return 0.0
    c = Counter(values)
    total = len(values)
    ent = 0.0
    for cnt in c.values():
        p = cnt / total
        ent -= p * math.log2(p)
    return ent


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"port {port} did not open within {timeout}s")


def start_nginx_with_files(tmp_dir: str, cert_pem: str, key_pem: str, payload_sizes: list[int]):
    nginx_bin = "/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else (shutil.which("nginx") or "")
    if not nginx_bin:
        return None, None, None
    port = free_port()
    html_dir = os.path.join(tmp_dir, "nginx_html")
    os.makedirs(os.path.join(tmp_dir, "logs"), exist_ok=True)
    os.makedirs(os.path.join(tmp_dir, "tmp"), exist_ok=True)
    os.makedirs(html_dir, exist_ok=True)

    rng = random.Random(20261214)
    for sz in set(payload_sizes):
        with open(os.path.join(html_dir, f"blob_{sz}.bin"), "wb") as f:
            f.write(rng.randbytes(sz))

    mime_inc = "include /etc/nginx/mime.types;" if os.path.exists("/etc/nginx/mime.types") else ""
    conf_path = os.path.join(tmp_dir, "nginx_tshark.conf")
    pid_path = os.path.join(tmp_dir, "logs", "nginx.pid")
    conf = f"""worker_processes 1;
pid {pid_path};
error_log {tmp_dir}/logs/error.log warn;
events {{ worker_connections 256; }}
http {{
    {mime_inc}
    access_log off;
    client_body_temp_path {tmp_dir}/tmp/body;
    proxy_temp_path {tmp_dir}/tmp/proxy;
    fastcgi_temp_path {tmp_dir}/tmp/fastcgi;
    uwsgi_temp_path {tmp_dir}/tmp/uwsgi;
    scgi_temp_path {tmp_dir}/tmp/scgi;
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name relay.croc.network;
        ssl_certificate {cert_pem};
        ssl_certificate_key {key_pem};
        ssl_protocols TLSv1.3;
        location / {{
            root {html_dir};
        }}
    }}
}}
"""
    with open(conf_path, "w") as f:
        f.write(conf)
    proc = subprocess.run([nginx_bin, "-c", conf_path, "-p", tmp_dir], capture_output=True, text=True, timeout=5)
    if proc.returncode != 0:
        raise RuntimeError(f"nginx start failed: {proc.stderr}")
    wait_port(port)

    def stop():
        if os.path.exists(pid_path):
            try:
                pid = int(open(pid_path).read().strip())
                os.kill(pid, 15)
            except Exception:
                pass
    return port, stop, nginx_bin


def write_go_helper(tmp_dir: str) -> str:
    # Build a small helper inside repo temp so it can import croc_advanced packages, then remove it.
    helper_dir = tempfile.mkdtemp(prefix="croc_tshark_helper_", dir=REPO_ROOT)
    go_code = r"""package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"croc_advanced/pkg/ddr"
	"croc_advanced/pkg/rendezvous"
)

func main() {
	mode := flag.String("mode", "server", "server|client|nginx-client")
	addr := flag.String("addr", "127.0.0.1:0", "listen or target addr")
	cert := flag.String("cert", "", "cert pem")
	key := flag.String("key", "", "key pem")
	shaped := flag.Bool("shaped", true, "enable ShapedConn 512B")
	size := flag.Int("size", 32768, "payload bytes")
	flag.Parse()

	var wtKey [32]byte
	for i := range wtKey {
		wtKey[i] = byte(i + 1)
	}

	if *mode == "server" {
		srv := rendezvous.NewModernWebTunnelServer(wtKey[:], func(conn net.Conn, _ string) {
			defer conn.Close()
			buf := make([]byte, 65536)
			for {
				n, err := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write(buf[:n])
				}
				if err != nil {
					return
				}
			}
		})
		srv.EnableDynamicPath(false)
		cfg := rendezvous.DefaultShaperConfig()
		cfg.CellSize = 512
		cfg.BytesPerSec = 4 * 1024 * 1024
		cfg.ChaffInterval = 0
		srv.SetTrafficShaping(*shaped, cfg)

		httpSrv := &http.Server{
			Addr:      *addr,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		}
		srv.ConfigureHTTPServer(httpSrv)
		fmt.Println("READY")
		_ = httpSrv.ListenAndServeTLS(*cert, *key)
		return
	}

	pemBytes, err := os.ReadFile(*cert)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)

	if *mode == "nginx-client" {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: "relay.croc.network",
				MinVersion: tls.VersionTLS13,
			},
		}
		cli := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		resp, err := cli.Get(fmt.Sprintf("https://%s/blob_%d.bin", *addr, *size))
		if err != nil {
			panic(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return
	}

	c := rendezvous.NewClient(nil, []string{*addr})
	c.SetWebTunnelKey(wtKey)
	c.SetAllowPrivateAddrs(true)
	c.SetBlockPrivateRelays(false)
	c.SetRootCAs(pool)
	c.SetUseDynamicPath(false)
	cfg := rendezvous.DefaultShaperConfig()
	cfg.CellSize = 512
	cfg.BytesPerSec = 4 * 1024 * 1024
	cfg.ChaffInterval = 0
	c.SetTrafficShaping(*shaped, cfg)

	certParsed, _ := tls.LoadX509KeyPair(*cert, *key)
	leaf, _ := x509.ParseCertificate(certParsed.Certificate[0])
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	c.SetRelayPins(map[string][32]byte{*addr: pin})

	tk := ddr.Ticket{
		SessionID:  [16]byte{1, 2, 3, 4},
		RelayAddrs: []string{*addr},
		ExpiresAt:  time.Now().Add(2 * time.Minute).Unix(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := c.DialRelay(ctx, tk, *addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	payload := make([]byte, *size)
	_, _ = rand.Read(payload)
	if _, err := conn.Write(payload); err != nil {
		panic(err)
	}
	echo := make([]byte, *size)
	if _, err := io.ReadFull(conn, echo); err != nil {
		panic(err)
	}
}
"""
    src_path = os.path.join(helper_dir, "main.go")
    with open(src_path, "w") as f:
        f.write(go_code)
    bin_path = os.path.join(helper_dir, "tshark_helper")
    try:
        subprocess.run(["go", "build", "-o", bin_path, src_path], cwd=REPO_ROOT, check=True)
    except Exception:
        shutil.rmtree(helper_dir, ignore_errors=True)
        raise
    return helper_dir


def parse_pcap_flow(pcap_path: str) -> dict:
    cmd = [
        "tshark", "-r", pcap_path,
        "-Y", "tcp.len > 0",
        "-T", "fields",
        "-E", "separator=\t",
        "-e", "frame.time_relative",
        "-e", "tcp.len",
        "-e", "tls.record.length",
    ]
    out = subprocess.check_output(cmd, text=True, timeout=15)
    times = []
    tcp_lens = []
    tls_rec_lens = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or not parts[1]:
            continue
        times.append(float(parts[0]))
        tcp_lens.append(int(parts[1]))
        if len(parts) >= 3 and parts[2]:
            for item in parts[2].split(","):
                item = item.strip()
                if item.isdigit():
                    tls_rec_lens.append(int(item))

    iats_ms = [max(0.0, (times[i] - times[i - 1]) * 1000.0) for i in range(1, len(times))]
    arr_tcp = np.array(tcp_lens, dtype=float) if tcp_lens else np.array([0.0])
    arr_iat = np.array(iats_ms, dtype=float) if iats_ms else np.array([0.0])
    # Fraction of TLS record lengths within typical 512B-cell TLS record envelope (500..560 B)
    arr_rec = np.array(tls_rec_lens, dtype=float) if tls_rec_lens else arr_tcp
    in_cell_band = float(np.mean((arr_rec >= 500) & (arr_rec <= 560)))

    features = [
        float(np.mean(arr_tcp)),
        float(np.std(arr_tcp)),
        in_cell_band,
        float(np.mean(arr_iat)),
        float(np.std(arr_iat)),
        shannon_entropy(tls_rec_lens if tls_rec_lens else tcp_lens),
    ]
    return {
        "tcp_lens": tcp_lens,
        "tls_rec_lens": tls_rec_lens,
        "features": features,
    }


def eval_binary_classifier_cv(pos_feats: np.ndarray, neg_feats: np.ndarray, k_folds: int = 5) -> dict:
    # Standardized L2 Logistic Regression (pure numpy) with 5-fold stratified CV
    X = np.vstack([pos_feats, neg_feats])
    y = np.concatenate([np.ones(len(pos_feats)), np.zeros(len(neg_feats))])
    rng = np.random.default_rng(20261214)
    pos_idx = rng.permutation(len(pos_feats))
    neg_idx = rng.permutation(len(neg_feats)) + len(pos_feats)

    probs = np.zeros(len(y))
    for fold in range(k_folds):
        te_pos = pos_idx[fold::k_folds]
        te_neg = neg_idx[fold::k_folds]
        te_idx = np.concatenate([te_pos, te_neg])
        mask = np.ones(len(y), dtype=bool)
        mask[te_idx] = False
        X_tr, y_tr = X[mask], y[mask]
        X_te = X[te_idx]

        mu = X_tr.mean(axis=0)
        sd = X_tr.std(axis=0)
        sd[sd < 1e-6] = 1.0
        X_trs = (X_tr - mu) / sd
        X_tes = (X_te - mu) / sd

        w = np.zeros(X.shape[1])
        b = 0.0
        lr = 0.1
        reg = 0.05
        for _ in range(300):
            z = np.clip(X_trs @ w + b, -20.0, 20.0)
            p = 1.0 / (1.0 + np.exp(-z))
            err = p - y_tr
            w -= lr * ((X_trs.T @ err) / len(y_tr) + reg * w)
            b -= lr * float(np.mean(err))
        probs[te_idx] = 1.0 / (1.0 + np.exp(-np.clip(X_tes @ w + b, -20.0, 20.0)))

    preds = (probs >= 0.5).astype(int)
    acc = float(np.mean(preds == y))
    tp = int(np.sum((preds == 1) & (y == 1)))
    fp = int(np.sum((preds == 1) & (y == 0)))
    fn = int(np.sum((preds == 0) & (y == 1)))
    tn = int(np.sum((preds == 0) & (y == 0)))
    tpr = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)

    # Exact ROC AUC via rank sum
    order = np.argsort(probs)
    ranks = np.empty_like(order, dtype=float)
    ranks[order] = np.arange(1, len(probs) + 1)
    n1 = float(np.sum(y == 1))
    n0 = float(np.sum(y == 0))
    auc = (float(np.sum(ranks[y == 1])) - n1 * (n1 + 1.0) / 2.0) / max(1.0, n1 * n0)

    return {
        "cv_folds": k_folds,
        "accuracy_pct": round(acc * 100.0, 2),
        "tpr_pct": round(tpr * 100.0, 2),
        "fpr_pct": round(fpr * 100.0, 2),
        "roc_auc": round(float(auc), 4),
    }


def main():
    payload_sizes = [4096, 8192, 16384, 32768, 65536, 131072, 24576, 49152, 98304, 12288, 20480, 40960, 81920, 102400, 114688]
    with tempfile.TemporaryDirectory(prefix="croc_tshark_") as tmp_dir:
        cert_pem = os.path.join(tmp_dir, "cert.pem")
        key_pem = os.path.join(tmp_dir, "key.pem")
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", key_pem, "-out", cert_pem, "-days", "1",
            "-subj", "/CN=relay.croc.network", "-addext", "subjectAltName=DNS:relay.croc.network,IP:127.0.0.1",
        ], capture_output=True, check=True)

        helper_dir = write_go_helper(tmp_dir)
        try:
            bin_path = os.path.join(helper_dir, "tshark_helper")
            classes = {}

            for cls_name, shaped_flag in [("WebTunnel_Shaped_512B", True), ("WebTunnel_Unshaped", False)]:
                port = free_port()
                srv = subprocess.Popen(
                    [bin_path, "-mode", "server", "-addr", f"127.0.0.1:{port}", "-cert", cert_pem, "-key", key_pem, f"-shaped={str(shaped_flag).lower()}"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                try:
                    wait_port(port)
                    flows = []
                    all_tcp = []
                    all_tls = []
                    for idx, sz in enumerate(payload_sizes):
                        pcap = os.path.join(tmp_dir, f"{cls_name}_{idx}.pcap")
                        tcap = subprocess.Popen(
                            ["tshark", "-i", "lo", "-f", f"tcp port {port}", "-q", "-w", pcap],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                        for _ in range(40):
                            if os.path.exists(pcap):
                                break
                            time.sleep(0.05)
                        time.sleep(0.15)
                        subprocess.run(
                            [bin_path, "-mode", "client", "-addr", f"127.0.0.1:{port}", "-cert", cert_pem, "-key", key_pem, f"-shaped={str(shaped_flag).lower()}", "-size", str(sz)],
                            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
                        )
                        time.sleep(0.25)
                        tcap.send_signal(signal.SIGINT)
                        tcap.wait(timeout=5)
                        parsed = parse_pcap_flow(pcap)
                        flows.append(parsed["features"])
                        all_tcp.extend(parsed["tcp_lens"])
                        all_tls.extend(parsed["tls_rec_lens"])
                    classes[cls_name] = {
                        "n_flows": len(flows),
                        "tcp_len_mean": round(float(np.mean(all_tcp)), 2) if all_tcp else 0.0,
                        "tcp_len_sd": round(float(np.std(all_tcp)), 2) if all_tcp else 0.0,
                        "tls_rec_mean": round(float(np.mean(all_tls)), 2) if all_tls else 0.0,
                        "tls_rec_sd": round(float(np.std(all_tls)), 2) if all_tls else 0.0,
                        "tls_rec_entropy_bits": round(shannon_entropy(all_tls), 4),
                        "tls_records_sample": all_tls,
                        "features": flows,
                    }
                finally:
                    srv.terminate()
                    srv.wait(timeout=5)

            nginx_port, stop_nginx, nginx_bin = start_nginx_with_files(tmp_dir, cert_pem, key_pem, payload_sizes)
            if nginx_port is not None:
                try:
                    flows = []
                    all_tcp = []
                    all_tls = []
                    for idx, sz in enumerate(payload_sizes):
                        pcap = os.path.join(tmp_dir, f"nginx_{idx}.pcap")
                        tcap = subprocess.Popen(
                            ["tshark", "-i", "lo", "-f", f"tcp port {nginx_port}", "-q", "-w", pcap],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                        for _ in range(40):
                            if os.path.exists(pcap):
                                break
                            time.sleep(0.05)
                        time.sleep(0.15)
                        subprocess.run(
                            [bin_path, "-mode", "nginx-client", "-addr", f"127.0.0.1:{nginx_port}", "-cert", cert_pem, "-key", key_pem, "-size", str(sz)],
                            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
                        )
                        time.sleep(0.25)
                        tcap.send_signal(signal.SIGINT)
                        tcap.wait(timeout=5)
                        parsed = parse_pcap_flow(pcap)
                        flows.append(parsed["features"])
                        all_tcp.extend(parsed["tcp_lens"])
                        all_tls.extend(parsed["tls_rec_lens"])
                    classes["Real_NGINX_TLS13"] = {
                        "nginx_bin": nginx_bin,
                        "n_flows": len(flows),
                        "tcp_len_mean": round(float(np.mean(all_tcp)), 2) if all_tcp else 0.0,
                        "tcp_len_sd": round(float(np.std(all_tcp)), 2) if all_tcp else 0.0,
                        "tls_rec_mean": round(float(np.mean(all_tls)), 2) if all_tls else 0.0,
                        "tls_rec_sd": round(float(np.std(all_tls)), 2) if all_tls else 0.0,
                        "tls_rec_entropy_bits": round(shannon_entropy(all_tls), 4),
                        "tls_records_sample": all_tls,
                        "features": flows,
                    }
                finally:
                    stop_nginx()

            comparisons = {}
            if "Real_NGINX_TLS13" in classes:
                nginx_f = np.array(classes["Real_NGINX_TLS13"]["features"])
                nginx_rec = classes["Real_NGINX_TLS13"]["tls_records_sample"]
                for key in ["WebTunnel_Shaped_512B", "WebTunnel_Unshaped"]:
                    kf = np.array(classes[key]["features"])
                    krec = classes[key]["tls_records_sample"]
                    ks_stat, ks_p = ks_2samp(krec, nginx_rec) if (krec and nginx_rec) else (0.0, 1.0)
                    comparisons[f"{key}_vs_Real_NGINX"] = {
                        "ks_stat_tls_record": round(float(ks_stat), 4),
                        "ks_p_value": float(ks_p),
                        "logreg_5fold_cv": eval_binary_classifier_cv(kf, nginx_f, k_folds=5),
                    }

            # Strip raw sample arrays before saving compact JSON
            summary_classes = {
                k: {kk: vv for kk, vv in v.items() if kk not in ("tls_records_sample", "features")}
                for k, v in classes.items()
            }
            out = {
                "capture_tool": "tshark",
                "classes": summary_classes,
                "classifier_and_ks_vs_nginx": comparisons,
            }
            os.makedirs(os.path.join(REPO_ROOT, "eval", "results"), exist_ok=True)
            out_path = os.path.join(REPO_ROOT, "eval", "results", "traffic_classifier_tshark.json")
            with open(out_path, "w") as f:
                json.dump(out, f, indent=2)
            print(json.dumps(out, indent=2))
        finally:
            shutil.rmtree(helper_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
