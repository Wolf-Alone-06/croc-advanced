#!/usr/bin/env bash
# Reproducible real Linux kernel tc netem evaluation (no root/sudo needed via unshare -Urn).
# Evaluates CROC_ADVANCED (1-Relay No-FEC, 1-Relay Adaptive-FEC, 3-Relay Adaptive-FEC) under asymmetric RTT (10ms / 60ms / 15ms)
# and compares fair end-to-end CLI transfers (512 KiB & 2 MiB on /dev/shm) against upstream schollz/croc under 0%, 5%, 10% IP packet loss.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_JSON="${1:-$REPO_ROOT/eval/results/netem_results.json}"
mkdir -p "$(dirname "$OUT_JSON")"

BUILD_TMP="$(mktemp -d /tmp/croc_netem_build.XXXXXX)"
BIN_NETEM="$BUILD_TMP/netem_bench"
BIN_CROC_ADV="$BUILD_TMP/croc_advanced"
SHM_TMP="$(mktemp -d /dev/shm/croc_netem_cli.XXXXXX 2>/dev/null || mktemp -d /tmp/croc_netem_cli.XXXXXX)"
trap 'rm -rf "$BUILD_TMP" "$SHM_TMP"' EXIT

cd "$REPO_ROOT"
go build -o "$BIN_NETEM" ./eval/netem_bench.go
go build -o "$BIN_CROC_ADV" ./cmd/croc_advanced

N_TRIALS="${NETEM_TRIALS:-10}"
BW_CAP="${NETEM_RATE:-24mbit}"

echo "{" > "$OUT_JSON"
echo '  "kernel_tc_netem_scenarios": [' >> "$OUT_JSON"

first=1
for loss_pct in 0 2 5 10; do
    # Compute one-way packet drop rate for symmetric total roundtrip loss = loss_pct: p_oneway = 1 - sqrt(1 - L)
    oneway=$(python3 -c "L=${loss_pct}/100.0; print(f'{(1.0-(1.0-L)**0.5)*100.0:.3f}')")
    res=$(unshare -Urn bash -c "
        set -e
        ip link set lo up
        tc qdisc add dev lo root handle 1: prio bands 4
        tc qdisc add dev lo parent 1:1 handle 10: netem delay 5ms loss ${oneway}%
        tc qdisc add dev lo parent 1:2 handle 20: netem delay 30ms loss ${oneway}%
        tc qdisc add dev lo parent 1:3 handle 30: netem delay 7.5ms loss ${oneway}%
        for spec in '19001 1:1' '19002 1:2' '19003 1:3'; do
            set -- \$spec
            tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip dport \$1 0xffff flowid \$2
            tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip sport \$1 0xffff flowid \$2
        done
        '$BIN_NETEM' -relays '127.0.0.1:19001,127.0.0.1:19002,127.0.0.1:19003' -blocks 24 -block-size 32768 -deadline-ms 85 -label 'netem_asym_rtt_loss_${loss_pct}pct'
    ")
    if [ $first -eq 0 ]; then
        echo "," >> "$OUT_JSON"
    fi
    first=0
    echo "$res" >> "$OUT_JSON"
done

echo "" >> "$OUT_JSON"
echo "  ]," >> "$OUT_JSON"

# External baseline: Matched end-to-end CLI transfer comparison (croc_advanced vs schollz/croc)
CROC_BIN="$(command -v croc || true)"
if [ -z "$CROC_BIN" ] && [ -x "$HOME/.local/bin/croc" ]; then
    CROC_BIN="$HOME/.local/bin/croc"
fi

CERT_PEM="$BUILD_TMP/cert.pem"
KEY_PEM="$BUILD_TMP/key.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -keyout "$KEY_PEM" -out "$CERT_PEM" -days 1 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
SPKI_HEX="$(openssl x509 -in "$CERT_PEM" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}')"

cat > "$BUILD_TMP/mock_worker.py" << 'PYEOF'
import http.server, json, ssl, sys
port = int(sys.argv[1])
cert, key = sys.argv[2], sys.argv[3]
store = {}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        sub = self.path.split("/ticket/", 1)[-1]
        store[sub] = body
        self.send_response(201)
        self.end_headers()
    def do_GET(self):
        sub = self.path.split("/ticket/", 1)[-1]
        if sub not in store:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(store[sub])))
        self.end_headers()
        self.wfile.write(store[sub])
    def do_DELETE(self):
        sub = self.path.split("/ticket/", 1)[-1]
        store.pop(sub, None)
        self.send_response(200)
        self.end_headers()
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(cert, key)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PYEOF

cat > "$BUILD_TMP/fmt_e2e.py" << 'PYEOF'
import json, statistics, sys
rows = json.loads(sys.argv[1])
def stat(key):
    vals = [r[key] for r in rows]
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return round(m, 2), round(sd, 2)
sm, ssd = stat("startup_ms")
tm, tsd = stat("transfer_ms")
em, esd = stat("total_e2e_ms")
out = {
    "n_trials": len(rows),
    "pass_count": sum(1 for r in rows if r["sha256_match"]),
    "startup_ms": sm,
    "startup_sd_ms": ssd,
    "transfer_ms": tm,
    "transfer_sd_ms": tsd,
    "total_e2e_ms": em,
    "total_e2e_sd_ms": esd,
    "transfer_trials_ms": [round(r["transfer_ms"], 2) for r in rows],
    "total_trials_ms": [round(r["total_e2e_ms"], 2) for r in rows],
    "sha256_match": all(r["sha256_match"] for r in rows),
}
if len(sys.argv) > 2 and sys.argv[2]:
    out["tool"] = sys.argv[2]
print(json.dumps(out))
PYEOF

dd if=/dev/urandom of="$SHM_TMP/payload_512k.bin" bs=1024 count=512 status=none
dd if=/dev/urandom of="$SHM_TMP/payload_2m.bin" bs=1024 count=2048 status=none
SHA_512K="$(sha256sum "$SHM_TMP/payload_512k.bin" | awk '{print $1}')"
SHA_2M="$(sha256sum "$SHM_TMP/payload_2m.bin" | awk '{print $1}')"

CROC_VER="not_installed"
if [ -n "$CROC_BIN" ]; then
    CROC_VER=$("$CROC_BIN" --version 2>&1 | head -n1 || echo "croc")
fi
CROC_ADV_VER=$("$BIN_CROC_ADV" --help 2>&1 | head -n1 || echo "croc_advanced")

echo '  "end_to_end_cli_comparison": [' >> "$OUT_JSON"
first_e2e=1
for size_tag in ${NETEM_SIZES:-512k 2m}; do
    if [ "$size_tag" = "512k" ]; then
        SRC_FILE="$SHM_TMP/payload_512k.bin"
        SRC_BYTES=524288
        SRC_SHA="$SHA_512K"
        BASE_NAME="payload_512k.bin"
    else
        SRC_FILE="$SHM_TMP/payload_2m.bin"
        SRC_BYTES=2097152
        SRC_SHA="$SHA_2M"
        BASE_NAME="payload_2m.bin"
    fi
    for loss_pct in ${NETEM_LOSSES:-0 5 10}; do
        oneway=$(python3 -c "L=${loss_pct}/100.0; print(f'{(1.0-(1.0-L)**0.5)*100.0:.3f}')")
        row_json=$(unshare -Urn bash -c "
            set -e
            ip link set lo up
            tc qdisc add dev lo root handle 1: prio bands 4
            tc qdisc add dev lo parent 1:1 handle 10: netem delay 5ms loss ${oneway}% rate ${BW_CAP}
            tc qdisc add dev lo parent 1:2 handle 20: netem delay 30ms loss ${oneway}% rate ${BW_CAP}
            tc qdisc add dev lo parent 1:3 handle 30: netem delay 7.5ms loss ${oneway}% rate ${BW_CAP}
            for spec in '19011 1:1' '19012 1:2' '19013 1:3' '19021 1:2' '19022 1:2' '19023 1:2' '19015 1:2' '19009 1:2' '19010 1:2' '19019 1:1' '19020 1:1'; do
                set -- \$spec
                tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip dport \$1 0xffff flowid \$2
                tc filter add dev lo protocol ip parent 1:0 prio 1 u32 match ip sport \$1 0xffff flowid \$2
            done

            export CROC_WT_SECRET='netem_wt_secret_0123456789abcdef'
            export CROC_WORKER_AUTH='netem_worker_write_tok'
            export CROC_WORKER_FETCH_AUTH=''

            python3 '$BUILD_TMP/mock_worker.py' 19015 '$CERT_PEM' '$KEY_PEM' >/dev/null 2>&1 &
            WPID=\$!
            '$BIN_CROC_ADV' relay --listen 127.0.0.1:19011 --cert '$CERT_PEM' --key '$KEY_PEM' >/dev/null 2>&1 &
            R1PID=\$!
            '$BIN_CROC_ADV' relay --listen 127.0.0.1:19012 --cert '$CERT_PEM' --key '$KEY_PEM' >/dev/null 2>&1 &
            R2PID=\$!
            '$BIN_CROC_ADV' relay --listen 127.0.0.1:19013 --cert '$CERT_PEM' --key '$KEY_PEM' >/dev/null 2>&1 &
            R3PID=\$!
            '$BIN_CROC_ADV' relay --listen 127.0.0.1:19021 --cert '$CERT_PEM' --key '$KEY_PEM' >/dev/null 2>&1 &
            S1PID=\$!
            '$BIN_CROC_ADV' relay --listen 127.0.0.1:19022 --cert '$CERT_PEM' --key '$KEY_PEM' >/dev/null 2>&1 &
            S2PID=\$!
            '$BIN_CROC_ADV' relay --listen 127.0.0.1:19023 --cert '$CERT_PEM' --key '$KEY_PEM' >/dev/null 2>&1 &
            S3PID=\$!
            PIDS=\"\$WPID \$R1PID \$R2PID \$R3PID \$S1PID \$S2PID \$S3PID\"
            CPID=\"\"
            if [ -n '$CROC_BIN' ]; then
                '$CROC_BIN' relay --ports 19009,19010 >/dev/null 2>&1 &
                CPID=\$!
                '$CROC_BIN' relay --ports 19019,19020 >/dev/null 2>&1 &
                CPID2=\$!
                PIDS=\"\$PIDS \$CPID \$CPID2\"
            fi
            trap \"kill \$PIDS 2>/dev/null || true\" EXIT
            sleep 0.25

            PINS_3=\"127.0.0.1:19011=${SPKI_HEX},127.0.0.1:19012=${SPKI_HEX},127.0.0.1:19013=${SPKI_HEX}\"
            PINS_SYM3=\"127.0.0.1:19021=${SPKI_HEX},127.0.0.1:19022=${SPKI_HEX},127.0.0.1:19023=${SPKI_HEX}\"
            PINS_1=\"127.0.0.1:19012=${SPKI_HEX}\"
            PINS_1_FAST=\"127.0.0.1:19011=${SPKI_HEX}\"

            run_croc_adv_multi() {
                local mode=\$1
                local relays=\$2
                local pins=\$3
                local arr_json=\"[\"
                for t_idx in \$(seq 1 $N_TRIALS); do
                    local rxdir='$SHM_TMP/rx_adv_'\"${size_tag}_${loss_pct}_\${mode}_t\${t_idx}\"
                    local slog='$SHM_TMP/send_adv_'\"${size_tag}_${loss_pct}_\${mode}_t\${t_idx}.log\"
                    rm -rf \"\$rxdir\"
                    mkdir -p \"\$rxdir\"
                    local pass=\"netem-${size_tag}-${loss_pct}-\${mode}-t\${t_idx}-entropy-2026\"
                    local ts0=\$(date +%s%N)
                    stdbuf -oL '$BIN_CROC_ADV' send \
                        --workers 'https://127.0.0.1:19015' \
                        --ca-cert '$CERT_PEM' \
                        --block-private=false \
                        --relays \"\$relays\" \
                        --relay-pins \"\$pins\" \
                        --pass \"\$pass\" \
                        --timeout 45s \
                        '$SRC_FILE' > \"\$slog\" 2>&1 &
                    local spid=\$!
                    local ready_ok=0
                    for _ in \$(seq 1 600); do
                        if grep -q 'Code Phrase:' \"\$slog\"; then
                            ready_ok=1
                            break
                        fi
                        if ! kill -0 \$spid 2>/dev/null; then
                            grep -q 'Code Phrase:' \"\$slog\" && ready_ok=1 || true
                            break
                        fi
                        sleep 0.01
                    done
                    local trdy=\$(date +%s%N)
                    local ok=0
                    if [ \$ready_ok -eq 1 ]; then
                        if timeout 45s '$BIN_CROC_ADV' receive \
                            --workers 'https://127.0.0.1:19015' \
                            --ca-cert '$CERT_PEM' \
                            --block-private=false \
                            --relay-pins \"\$pins\" \
                            --timeout 45s \
                            --out \"\$rxdir\" \
                            \"\$pass\" >/dev/null 2>&1; then
                            ok=1
                        fi
                    fi
                    wait \$spid 2>/dev/null || ok=0
                    local tdone=\$(date +%s%N)
                    local sha_ok=false
                    if [ \$ok -eq 1 ] && [ -f \"\$rxdir/$BASE_NAME\" ]; then
                        local got=\$(sha256sum \"\$rxdir/$BASE_NAME\" | awk '{print \$1}')
                        if [ \"\$got\" = '$SRC_SHA' ]; then sha_ok=true; fi
                    fi
                    local row=\$(python3 -c \"import json,sys; ts0,trdy,tdone=int(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3]); print(json.dumps({'startup_ms':(trdy-ts0)/1e6,'transfer_ms':(tdone-trdy)/1e6,'total_e2e_ms':(tdone-ts0)/1e6,'sha256_match':sys.argv[4]=='true'}))\" \"\$ts0\" \"\$trdy\" \"\$tdone\" \"\$sha_ok\")
                    if [ \$t_idx -gt 1 ]; then arr_json=\"\${arr_json},\"; fi
                    arr_json=\"\${arr_json}\${row}\"
                done
                arr_json=\"\${arr_json}]\"
                python3 '$BUILD_TMP/fmt_e2e.py' \"\$arr_json\"
            }

            RES_ADV_1_FAST=\$(run_croc_adv_multi '1relay_10ms' '127.0.0.1:19011' \"\$PINS_1_FAST\")
            RES_ADV_1=\$(run_croc_adv_multi '1relay_60ms' '127.0.0.1:19012' \"\$PINS_1\")
            RES_ADV_SYM3=\$(run_croc_adv_multi '3relay_sym60ms' '127.0.0.1:19021,127.0.0.1:19022,127.0.0.1:19023' \"\$PINS_SYM3\")
            RES_ADV_3=\$(run_croc_adv_multi '3relay_asym' '127.0.0.1:19011,127.0.0.1:19012,127.0.0.1:19013' \"\$PINS_3\")

            run_upstream_croc() {
                local port=\$1
                local tag=\$2
                local arr_u=\"[\"
                for t_idx in \$(seq 1 $N_TRIALS); do
                    local RXU='$SHM_TMP/rx_up_'\"${size_tag}_${loss_pct}_\${tag}_t\${t_idx}\"
                    local SLOGU='$SHM_TMP/send_up_'\"${size_tag}_${loss_pct}_\${tag}_t\${t_idx}.log\"
                    rm -rf \"\$RXU\"
                    mkdir -p \"\$RXU\"
                    local TS0=\$(date +%s%N)
                    '$CROC_BIN' --no-update-check --ignore-stdin --no-compress --relay \"127.0.0.1:\${port}\" send --no-local --code \"netem-up-${size_tag}-${loss_pct}-\${tag}-t\${t_idx}-2026\" '$SRC_FILE' > \"\$SLOGU\" 2>&1 &
                    local SPID=\$!
                    local RDY=0
                    for _ in \$(seq 1 600); do
                        if grep -qiE 'On the other computer|Code is:' \"\$SLOGU\"; then
                            RDY=1
                            break
                        fi
                        if ! kill -0 \$SPID 2>/dev/null; then
                            grep -qiE 'On the other computer|Code is:' \"\$SLOGU\" && RDY=1 || true
                            break
                        fi
                        sleep 0.01
                    done
                    local TRDY=\$(date +%s%N)
                    local OK=0
                    if [ \$RDY -eq 1 ]; then
                        if timeout 45s '$CROC_BIN' --no-update-check --ignore-stdin --no-compress --yes --overwrite --relay \"127.0.0.1:\${port}\" --out \"\$RXU\" \"netem-up-${size_tag}-${loss_pct}-\${tag}-t\${t_idx}-2026\" >/dev/null 2>&1; then
                            OK=1
                        fi
                    fi
                    wait \$SPID 2>/dev/null || OK=0
                    local TDONE=\$(date +%s%N)
                    local SHA_OK=false
                    if [ \$OK -eq 1 ] && [ -f \"\$RXU/$BASE_NAME\" ]; then
                        local GOT=\$(sha256sum \"\$RXU/$BASE_NAME\" | awk '{print \$1}')
                        if [ \"\$GOT\" = '$SRC_SHA' ]; then SHA_OK=true; fi
                    fi
                    local row=\$(python3 -c \"import json,sys; ts0,trdy,tdone=int(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3]); print(json.dumps({'startup_ms':(trdy-ts0)/1e6,'transfer_ms':(tdone-trdy)/1e6,'total_e2e_ms':(tdone-ts0)/1e6,'sha256_match':sys.argv[4]=='true'}))\" \"\$TS0\" \"\$TRDY\" \"\$TDONE\" \"\$SHA_OK\")
                    if [ \$t_idx -gt 1 ]; then arr_u=\"\${arr_u},\"; fi
                    arr_u=\"\${arr_u}\${row}\"
                done
                arr_u=\"\${arr_u}]\"
                python3 '$BUILD_TMP/fmt_e2e.py' \"\$arr_u\" '$CROC_VER'
            }

            RES_UPSTREAM='null'
            RES_UPSTREAM_FAST='null'
            if [ -n '$CROC_BIN' ]; then
                RES_UPSTREAM=\$(run_upstream_croc 19009 '60ms')
                RES_UPSTREAM_FAST=\$(run_upstream_croc 19019 '10ms')
            fi

            echo \"{\\\"payload_bytes\\\": ${SRC_BYTES}, \\\"loss_pct\\\": ${loss_pct}, \\\"croc_advanced_1relay_10ms\\\": \${RES_ADV_1_FAST}, \\\"croc_advanced_1relay_60ms\\\": \${RES_ADV_1}, \\\"croc_advanced_3relay_sym60ms\\\": \${RES_ADV_SYM3}, \\\"croc_advanced_3relay_asym\\\": \${RES_ADV_3}, \\\"upstream_croc_10ms\\\": \${RES_UPSTREAM_FAST}, \\\"upstream_croc\\\": \${RES_UPSTREAM}}\"
        ")
        if [ $first_e2e -eq 0 ]; then
            echo "," >> "$OUT_JSON"
        fi
        first_e2e=0
        echo "    $row_json" >> "$OUT_JSON"
    done
done

echo "" >> "$OUT_JSON"
echo "  ]" >> "$OUT_JSON"
echo "}" >> "$OUT_JSON"
cat "$OUT_JSON"
