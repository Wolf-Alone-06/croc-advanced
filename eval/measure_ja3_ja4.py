#!/usr/bin/env python3
"""Measure Salesforce JA3/JA3S and FoxIO JA4/JA4S fingerprints plus TLS Alert behavior on loopback."""

import hashlib
import json
import os
import platform
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ALERT_DESCRIPTIONS = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
    120: "no_application_protocol",
}


def is_grease(val: int) -> bool:
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


def detect_runtime_versions() -> dict:
    versions = {
        "python": f"Python {platform.python_version()}",
        "os_arch": f"{platform.system().lower()}/{platform.machine()}",
    }
    try:
        go_out = subprocess.check_output(["go", "version"], text=True, timeout=5).strip()
        versions["go"] = go_out
    except Exception as exc:
        versions["go"] = f"unknown ({exc})"

    nginx_bin = "/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else (shutil.which("nginx") or "")
    if nginx_bin:
        try:
            proc = subprocess.run([nginx_bin, "-v"], capture_output=True, text=True, timeout=5)
            ver_line = (proc.stderr or proc.stdout).strip()
            versions["nginx"] = ver_line.replace("nginx version: ", "").strip()
        except Exception as exc:
            versions["nginx"] = f"unknown ({exc})"
    else:
        versions["nginx"] = "unavailable"

    try:
        curl_line = subprocess.check_output(["curl", "--version"], text=True, timeout=5).splitlines()[0].strip()
        versions["curl"] = curl_line
    except Exception as exc:
        versions["curl"] = f"unknown ({exc})"

    try:
        ossl_line = subprocess.check_output(["openssl", "version"], text=True, timeout=5).strip()
        versions["openssl"] = ossl_line
    except Exception as exc:
        versions["openssl"] = f"unknown ({exc})"
    return versions


def parse_client_hello(record_bytes: bytes) -> dict:
    rec_type, _rec_ver, rec_len = struct.unpack("!BHH", record_bytes[:5])
    if rec_type != 0x16:
        raise ValueError(f"Not TLS handshake record: {rec_type}")
    payload = record_bytes[5 : 5 + rec_len]
    if payload[0] != 0x01:
        raise ValueError(f"Not ClientHello: {payload[0]}")
    hs_len = int.from_bytes(payload[1:4], "big")
    ch = payload[4 : 4 + hs_len]

    off = 0
    legacy_ver = struct.unpack("!H", ch[off : off + 2])[0]
    off += 2
    off += 32  # random
    sid_len = ch[off]
    off += 1 + sid_len
    cs_len = struct.unpack("!H", ch[off : off + 2])[0]
    off += 2
    raw_ciphers = list(struct.unpack(f"!{cs_len // 2}H", ch[off : off + cs_len]))
    off += cs_len
    comp_len = ch[off]
    off += 1 + comp_len

    raw_exts = []
    groups = []
    ec_pts = []
    supp_vers = []
    alpns = []
    sig_algs = []
    has_sni_domain = False

    if off + 2 <= len(ch):
        ext_total = struct.unpack("!H", ch[off : off + 2])[0]
        off += 2
        end_ext = off + ext_total
        while off + 4 <= end_ext:
            etype, elen = struct.unpack("!HH", ch[off : off + 4])
            off += 4
            edata = ch[off : off + elen]
            off += elen
            raw_exts.append(etype)
            if etype == 0x0000 and len(edata) >= 5:
                list_len = struct.unpack("!H", edata[:2])[0]
                p = 2
                while p + 3 <= 2 + list_len:
                    nt = edata[p]
                    nl = struct.unpack("!H", edata[p + 1 : p + 3])[0]
                    name = edata[p + 3 : p + 3 + nl].decode("ascii", errors="ignore")
                    if nt == 0 and name:
                        has_sni_domain = True
                    p += 3 + nl
            elif etype == 0x000A and len(edata) >= 2:
                glen = struct.unpack("!H", edata[:2])[0]
                groups = list(struct.unpack(f"!{glen // 2}H", edata[2 : 2 + glen]))
            elif etype == 0x000B and len(edata) >= 1:
                plen = edata[0]
                ec_pts = list(edata[1 : 1 + plen])
            elif etype == 0x002B and len(edata) >= 1:
                vlen = edata[0]
                supp_vers = list(struct.unpack(f"!{vlen // 2}H", edata[1 : 1 + vlen]))
            elif etype == 0x0010 and len(edata) >= 2:
                alen = struct.unpack("!H", edata[:2])[0]
                p = 2
                while p < 2 + alen:
                    sl = edata[p]
                    p += 1
                    alpns.append(edata[p : p + sl].decode("ascii", errors="ignore"))
                    p += sl
            elif etype == 0x000D and len(edata) >= 2:
                slen = struct.unpack("!H", edata[:2])[0]
                sig_algs = list(struct.unpack(f"!{slen // 2}H", edata[2 : 2 + slen]))

    ciphers = [c for c in raw_ciphers if not is_grease(c)]
    exts = [e for e in raw_exts if not is_grease(e)]
    ng_groups = [g for g in groups if not is_grease(g)]
    ng_sigs = [s for s in sig_algs if not is_grease(s)]

    ja3_str = ",".join([
        str(legacy_ver),
        "-".join(str(c) for c in ciphers),
        "-".join(str(e) for e in exts),
        "-".join(str(g) for g in ng_groups),
        "-".join(str(p) for p in ec_pts),
    ])
    ja3_md5 = hashlib.md5(ja3_str.encode()).hexdigest()

    ng_vers = [v for v in supp_vers if not is_grease(v)]
    max_ver = max(ng_vers) if ng_vers else legacy_ver
    ver_map = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}
    ja4_ver = ver_map.get(max_ver, "00")
    sni_char = "d" if has_sni_domain else "i"
    alpn_code = "00"
    if alpns:
        a0 = alpns[0]
        if a0:
            alpn_code = (a0[0] + a0[-1]) if len(a0) >= 2 else (a0[0] + "0")
    ja4_a = f"t{ja4_ver}{sni_char}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{alpn_code}"

    ja4_b_raw = ",".join(f"{c:04x}" for c in sorted(ciphers))
    ja4_b = hashlib.sha256(ja4_b_raw.encode()).hexdigest()[:12] if ja4_b_raw else "000000000000"

    ja4_exts_filtered = sorted(e for e in exts if e not in (0x0000, 0x0010))
    ja4_c_exts = ",".join(f"{e:04x}" for e in ja4_exts_filtered)
    ja4_c_sigs = ",".join(f"{s:04x}" for s in ng_sigs)
    if ja4_c_exts and ja4_c_sigs:
        ja4_c_raw = f"{ja4_c_exts}_{ja4_c_sigs}"
    elif ja4_c_sigs:
        ja4_c_raw = f"_{ja4_c_sigs}"
    else:
        ja4_c_raw = ja4_c_exts
    ja4_c = hashlib.sha256(ja4_c_raw.encode()).hexdigest()[:12] if ja4_c_raw else "000000000000"
    ja4 = f"{ja4_a}_{ja4_b}_{ja4_c}"

    return {
        "record_len": 5 + rec_len,
        "legacy_ver_hex": f"0x{legacy_ver:04x}",
        "max_tls_ver": ja4_ver,
        "cipher_count": len(ciphers),
        "ext_count": len(exts),
        "has_grease": any(is_grease(x) for x in raw_ciphers + raw_exts + groups + sig_algs),
        "alpns": alpns,
        "ja3_str": ja3_str,
        "ja3_md5": ja3_md5,
        "ja4": ja4,
    }


def parse_server_hello(record_bytes: bytes) -> dict:
    rec_type, _rec_ver, rec_len = struct.unpack("!BHH", record_bytes[:5])
    if rec_type == 0x15:
        lvl, desc = record_bytes[5], record_bytes[6]
        return {"alert": True, "alert_level": lvl, "alert_desc": desc, "alert_name": ALERT_DESCRIPTIONS.get(desc, f"alert_{desc}")}
    if rec_type != 0x16:
        raise ValueError(f"Not TLS handshake record: {rec_type}")
    payload = record_bytes[5 : 5 + rec_len]
    if payload[0] != 0x02:
        raise ValueError(f"Not ServerHello: {payload[0]}")
    hs_len = int.from_bytes(payload[1:4], "big")
    sh = payload[4 : 4 + hs_len]

    off = 0
    legacy_ver = struct.unpack("!H", sh[off : off + 2])[0]
    off += 2
    off += 32  # server_random
    sid_len = sh[off]
    off += 1 + sid_len
    cipher = struct.unpack("!H", sh[off : off + 2])[0]
    off += 2
    off += 1  # compression_method

    raw_exts = []
    neg_ver = legacy_ver
    alpn_code = "00"
    if off + 2 <= len(sh):
        ext_total = struct.unpack("!H", sh[off : off + 2])[0]
        off += 2
        end_ext = off + ext_total
        while off + 4 <= end_ext:
            etype, elen = struct.unpack("!HH", sh[off : off + 4])
            off += 4
            edata = sh[off : off + elen]
            off += elen
            raw_exts.append(etype)
            if etype == 0x002B and len(edata) == 2:
                neg_ver = struct.unpack("!H", edata)[0]
            elif etype == 0x0010 and len(edata) >= 3:
                alen = edata[2]
                proto = edata[3 : 3 + alen].decode("ascii", errors="ignore")
                if proto:
                    alpn_code = (proto[0] + proto[-1]) if len(proto) >= 2 else (proto[0] + "0")

    exts = [e for e in raw_exts if not is_grease(e)]
    ja3s_str = f"{legacy_ver},{cipher},{'-'.join(str(e) for e in exts)}"
    ja3s_md5 = hashlib.md5(ja3s_str.encode()).hexdigest()

    ver_map = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}
    ja4s_ver = ver_map.get(neg_ver, "00")
    ja4s_a = f"t{ja4s_ver}{min(len(exts), 99):02d}{alpn_code}"
    ja4s_b = f"{cipher:04x}"
    ja4s_c_raw = ",".join(f"{e:04x}" for e in exts)
    ja4s_c = hashlib.sha256(ja4s_c_raw.encode()).hexdigest()[:12] if ja4s_c_raw else "000000000000"
    return {
        "record_len": 5 + rec_len,
        "legacy_ver_hex": f"0x{legacy_ver:04x}",
        "negotiated_tls_ver": ja4s_ver,
        "selected_cipher_hex": f"0x{cipher:04x}",
        "ext_ids": [f"0x{e:04x}" for e in exts],
        "ja3s_str": ja3s_str,
        "ja3s_md5": ja3s_md5,
        "ja4s": f"{ja4s_a}_{ja4s_b}_{ja4s_c}",
    }


def _tls_ext(etype: int, data: bytes) -> bytes:
    return struct.pack("!HH", etype, len(data)) + data


def build_raw_client_hello(ciphers: list[int], include_tls13: bool = True, sni: str = "relay.croc.network", alpns: list[str] | None = None) -> bytes:
    body = bytearray()
    body.extend(struct.pack("!H", 0x0303))  # legacy TLS 1.2
    body.extend(os.urandom(32))             # client random
    body.append(32)
    body.extend(os.urandom(32))             # fake session_id
    cs_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    body.extend(struct.pack("!H", len(cs_bytes)))
    body.extend(cs_bytes)
    body.extend(b"\x01\x00")                # compression null

    exts = bytearray()
    if sni:
        sni_b = sni.encode("ascii")
        entry = b"\x00" + struct.pack("!H", len(sni_b)) + sni_b
        exts.extend(_tls_ext(0x0000, struct.pack("!H", len(entry)) + entry))
    if alpns:
        al = b"".join(bytes([len(p)]) + p.encode("ascii") for p in alpns)
        exts.extend(_tls_ext(0x0010, struct.pack("!H", len(al)) + al))
    # supported_groups: X25519(0x001d), P256(0x0017)
    exts.extend(_tls_ext(0x000A, struct.pack("!HHH", 4, 0x001D, 0x0017)))
    # ec_point_formats: uncompressed
    exts.extend(_tls_ext(0x000B, b"\x01\x00"))
    # signature_algorithms: ecdsa_secp256r1_sha256(0x0403), rsa_pss_rsae_sha256(0x0804), rsa_pkcs1_sha256(0x0401)
    exts.extend(_tls_ext(0x000D, struct.pack("!HHHH", 6, 0x0403, 0x0804, 0x0401)))
    if include_tls13:
        # supported_versions: TLS 1.3 (0x0304)
        exts.extend(_tls_ext(0x002B, b"\x02\x03\x04"))
        # key_share: X25519 32B dummy point (enough for ServerHello or Alert in non-selected scenarios, wait: real X25519 from stdlib if available -> os.urandom(32) fails or succeeds; let's use cryptography/real key? Wait: Go & OpenSSL accept random 32B scalar/point or Curve25519 u-coord? Any 32-byte X25519 u-coord is valid in Curve25519 except all-zero!)
        ks = struct.pack("!HH", 0x001D, 32) + b"\x09" + b"\x00" * 31  # standard X25519 basepoint u=9!
        exts.extend(_tls_ext(0x0033, struct.pack("!H", len(ks)) + ks))

    body.extend(struct.pack("!H", len(exts)))
    body.extend(exts)
    hs = bytes([0x01]) + len(body).to_bytes(3, "big") + bytes(body)
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def probe_tls_server_raw(host: str, port: int, client_hello: bytes) -> dict:
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(4)
        sock.sendall(client_hello)
        data = b""
        while len(data) < 5:
            chunk = sock.recv(4096)
            if not chunk:
                return {"eof": True, "bytes_received": len(data)}
            data += chunk
        rec_len = struct.unpack("!H", data[3:5])[0]
        while len(data) < 5 + rec_len:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return parse_server_hello(data[: 5 + rec_len])


def probe_encrypted_alpn(host: str, port: int, offered_alpns: list[str]) -> str | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(offered_alpns)
    try:
        with socket.create_connection((host, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                return tls_sock.selected_alpn_protocol()
    except Exception as exc:
        return f"error:{type(exc).__name__}"


def inspect_server_tls(host: str, port: int) -> dict:
    # Probe 1: TLS 1.3 ClientHello với [0x1301, 0x1302, 0x1303] + ALPN http/1.1
    ch_tls13 = build_raw_client_hello([0x1301, 0x1302, 0x1303], include_tls13=True, alpns=["http/1.1"])
    sh_tls13 = probe_tls_server_raw(host, port, ch_tls13)
    # Probe 1b: TLS 1.3 ClientHello ưu tiên ChaCha20 trước AES [0x1303, 0x1302, 0x1301]
    ch_chacha = build_raw_client_hello([0x1303, 0x1302, 0x1301], include_tls13=True, alpns=["http/1.1"])
    sh_chacha = probe_tls_server_raw(host, port, ch_chacha)
    # Probe 2: TLS 1.3 ClientHello không gửi ALPN (giống Go net/http TLSClientConfig)
    ch_no_alpn = build_raw_client_hello([0x1301, 0x1302, 0x1303], include_tls13=True, alpns=None)
    sh_no_alpn = probe_tls_server_raw(host, port, ch_no_alpn)
    # Probe 3: Hoàn tất bắt tay TLS 1.3 thật để đo ALPN bên trong bản tin EncryptedExtensions (RFC 8446)
    neg_alpn_h2_h1 = probe_encrypted_alpn(host, port, ["h2", "http/1.1"])
    neg_alpn_h1 = probe_encrypted_alpn(host, port, ["http/1.1"])
    # Probe 4: Legacy TLS 1.2 only ClientHello -> kiểm tra TLS Alert từ TLS 1.3-only server
    ch_tls12_only = build_raw_client_hello([0xC02F, 0x002F], include_tls13=False, alpns=None)
    alert_tls12 = probe_tls_server_raw(host, port, ch_tls12_only)
    # Probe 5: Unsupported cipher TLS 1.3 (0x1305 TLS_AES_128_CCM_8_SHA256)
    ch_bad_cipher = build_raw_client_hello([0x1305], include_tls13=True, alpns=None)
    alert_cipher = probe_tls_server_raw(host, port, ch_bad_cipher)
    return {
        "server_hello_with_alpn": sh_tls13,
        "server_hello_chacha_pref": sh_chacha,
        "server_hello_no_alpn": sh_no_alpn,
        "encrypted_extensions_alpn_h2_or_h1": neg_alpn_h2_h1,
        "encrypted_extensions_alpn_h1_only": neg_alpn_h1,
        "alpn_tls13_note": "Under RFC 8446 Sec 4.2/4.3.1, ServerHello carries 0x002b+0x0033 only while ALPN (0x0010) is encrypted inside EncryptedExtensions; passive cleartext JA4S shows 00.",
        "alert_tls12_legacy": alert_tls12,
        "alert_unsupported_cipher": alert_cipher,
    }


def measure_go_webtunnel_server() -> dict:
    go_code = '''package main
import (
    "crypto/rand"
    "crypto/tls"
    "fmt"
    "net/http/httptest"
    "os"
    "os/signal"
    "strings"
    "syscall"
    "croc_advanced/pkg/rendezvous"
)
func main() {
    var wtKey [32]byte
    rand.Read(wtKey[:])
    srv := rendezvous.NewModernWebTunnelServer(wtKey[:], nil)
    ts := httptest.NewUnstartedServer(srv)
    ts.Config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
    srv.ConfigureHTTPServer(ts.Config)
    ts.TLS = ts.Config.TLSConfig
    ts.StartTLS()
    fmt.Println(strings.TrimPrefix(ts.URL, "https://"))
    ch := make(chan os.Signal, 1)
    signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
    <-ch
    srv.Close()
    ts.Close()
}
'''
    with tempfile.NamedTemporaryFile("w", suffix=".go", delete=False) as tf:
        tf.write(go_code)
        path = tf.name
    proc = None
    try:
        proc = subprocess.Popen(["go", "run", path], cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        addr_line = proc.stdout.readline().strip()
        if not addr_line or ":" not in addr_line:
            err_txt = proc.stderr.read()
            raise RuntimeError(f"failed to start Go WebTunnelServer: {addr_line!r} {err_txt}")
        host, port_s = addr_line.rsplit(":", 1)
        return inspect_server_tls(host, int(port_s))
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if os.path.exists(path):
            os.unlink(path)


def measure_real_nginx_server(enable_http2: bool = False) -> dict | None:
    nginx_bin = "/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else shutil.which("nginx")
    if not nginx_bin:
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    with tempfile.TemporaryDirectory() as tmpd:
        for d in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi", "logs"):
            os.makedirs(os.path.join(tmpd, d), exist_ok=True)
        cert_p = os.path.join(tmpd, "cert.pem")
        key_p = os.path.join(tmpd, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-keyout", key_p, "-out", cert_p, "-days", "1", "-subj", "/CN=127.0.0.1"],
            check=True, capture_output=True, timeout=10,
        )
        conf_p = os.path.join(tmpd, "nginx.conf")
        pid_p = os.path.join(tmpd, "nginx.pid")
        http2_line = "http2 on;" if enable_http2 else ""
        with open(conf_p, "w") as f:
            f.write(f"""worker_processes 1;
pid {pid_p};
error_log {tmpd}/logs/error.log warn;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_temp_path {tmpd}/client_body;
    proxy_temp_path {tmpd}/proxy;
    fastcgi_temp_path {tmpd}/fastcgi;
    uwsgi_temp_path {tmpd}/uwsgi;
    scgi_temp_path {tmpd}/scgi;
    server {{
        listen 127.0.0.1:{port} ssl;
        {http2_line}
        server_name 127.0.0.1;
        server_tokens on;
        ssl_certificate {cert_p};
        ssl_certificate_key {key_p};
        ssl_protocols TLSv1.3;
        location / {{ return 200 "ok"; }}
    }}
}}
""")
        subprocess.run([nginx_bin, "-c", conf_p, "-p", tmpd], check=True, capture_output=True, timeout=10)
        try:
            time.sleep(0.25)
            res = inspect_server_tls("127.0.0.1", port)
            res["nginx_http2_enabled"] = enable_http2
            return res
        finally:
            if os.path.exists(pid_p):
                with open(pid_p) as pf:
                    pid_s = pf.read().strip()
                if pid_s.isdigit():
                    try:
                        os.kill(int(pid_s), 15)
                        time.sleep(0.15)
                    except ProcessLookupError:
                        pass


def capture_one(trigger_fn) -> dict:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    captured = {}

    def accept_loop():
        srv.settimeout(5)
        conn, _ = srv.accept()
        conn.settimeout(3)
        data = b""
        while len(data) < 5:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if len(data) >= 5:
            rec_len = struct.unpack("!H", data[3:5])[0]
            while len(data) < 5 + rec_len:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        captured["raw"] = data
        conn.close()
        srv.close()

    th = threading.Thread(target=accept_loop)
    th.start()
    trigger_fn(port)
    th.join(timeout=6)
    return parse_client_hello(captured["raw"])


def trigger_go_croc(port: int) -> None:
    go_code = f'''package main
import (
    "context"
    "crypto/rand"
    "time"
    "croc_advanced/pkg/ddr"
    "croc_advanced/pkg/rendezvous"
)
func main() {{
    var wtKey, rpk, sess, fh [32]byte
    rand.Read(wtKey[:]); rand.Read(rpk[:]); rand.Read(sess[:]); rand.Read(fh[:])
    var s16 [16]byte
    copy(s16[:], sess[:16])
    addr := "127.0.0.1:{port}"
    c := rendezvous.NewClient(nil, []string{{addr}})
    defer c.Close()
    c.SetAllowPrivateAddrs(true)
    c.SetWebTunnelKey(wtKey)
    tk := ddr.Ticket{{
        SessionID: s16, RelayAddrs: []string{{addr}},
        RelayPubKey: rpk, PeerPubKey: rpk,
        ExpiresAt: time.Now().Add(time.Minute).Unix(), FileHash: fh,
    }}
    ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
    defer cancel()
    _, _ = c.Dial(ctx, tk)
}}
'''
    with tempfile.NamedTemporaryFile("w", suffix=".go", delete=False) as tf:
        tf.write(go_code)
        path = tf.name
    try:
        subprocess.run(["go", "run", path], cwd=REPO_ROOT, capture_output=True, timeout=15)
    finally:
        os.unlink(path)


def trigger_go_with_sni(port: int) -> None:
    go_code = f'''package main
import "crypto/tls"
func main() {{
    conf := &tls.Config{{
        MinVersion: tls.VersionTLS13,
        CurvePreferences: []tls.CurveID{{tls.X25519, tls.CurveP256}},
        ServerName: "relay.croc.network",
        InsecureSkipVerify: true,
        SessionTicketsDisabled: true,
    }}
    conn, err := tls.Dial("tcp", "127.0.0.1:{port}", conf)
    if err == nil {{ conn.Close() }}
}}
'''
    with tempfile.NamedTemporaryFile("w", suffix=".go", delete=False) as tf:
        tf.write(go_code)
        path = tf.name
    try:
        subprocess.run(["go", "run", path], cwd=REPO_ROOT, capture_output=True, timeout=15)
    finally:
        os.unlink(path)


def trigger_curl(port: int) -> None:
    subprocess.run(
        [
            "curl", "-s", "-k", "--tlsv1.3", "--resolve", f"relay.croc.network:{port}:127.0.0.1",
            f"https://relay.croc.network:{port}/",
        ],
        capture_output=True,
        timeout=10,
    )


def trigger_openssl(port: int) -> None:
    subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "relay.croc.network", "-tls1_3"],
        input=b"Q\n",
        capture_output=True,
        timeout=10,
    )


def trigger_python_ssl(port: int) -> None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname="relay.croc.network"):
                pass
    except Exception:
        pass


if __name__ == "__main__":
    versions = detect_runtime_versions()
    client_results = {
        "1_CROC_Client_Dial_IP": {**capture_one(trigger_go_croc), "tool_version": versions.get("go")},
        "2_CROC_TLSConfig_SNI": {**capture_one(trigger_go_with_sni), "tool_version": versions.get("go")},
        "3_curl_OpenSSL": {**capture_one(trigger_curl), "tool_version": versions.get("curl")},
        "4_openssl_s_client": {**capture_one(trigger_openssl), "tool_version": versions.get("openssl")},
        "5_python_stdlib_ssl": {**capture_one(trigger_python_ssl), "tool_version": versions.get("python")},
    }
    server_results = {
        "1_CROC_WebTunnelServer_Go_TLS": {**measure_go_webtunnel_server(), "tool_version": versions.get("go")},
    }
    nginx_h1 = measure_real_nginx_server(enable_http2=False)
    if nginx_h1 is not None:
        server_results["2_Real_NGINX_HTTP1"] = {**nginx_h1, "tool_version": versions.get("nginx")}
    nginx_h2 = measure_real_nginx_server(enable_http2=True)
    if nginx_h2 is not None:
        server_results["3_Real_NGINX_HTTP2"] = {**nginx_h2, "tool_version": versions.get("nginx")}

    print(json.dumps({
        "runtime_versions": versions,
        "client_ja3_ja4": client_results,
        "server_ja3s_ja4s": server_results,
    }, indent=2))
