#!/usr/bin/env bash
set -euo pipefail

LAB_DIR="${LAB_DIR:-/tmp/croc-vmlab}"
SEC_DIR="${SEC_DIR:-$LAB_DIR/secrets}"
SSH_KEY="${SSH_KEY:-$LAB_DIR/vmlab_ssh_key}"
SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

for f in "$LAB_DIR/bin/croc_advanced" "$LAB_DIR/bin/ddr_worker_server" "$LAB_DIR/bin/croc" \
         "$LAB_DIR/pki/ca.crt" "$SEC_DIR/wt_secret" "$SEC_DIR/worker_auth" "$SEC_DIR/worker_fetch_auth"; do
    if [ ! -f "$f" ]; then
        echo "ERROR: missing asset $f" >&2
        exit 1
    fi
done

umask 077
ENV_TMP="$(mktemp "${SEC_DIR}/lab.env.XXXXXX")"
trap 'rm -f "$ENV_TMP"' EXIT
{
    printf "CROC_WT_SECRET=%s\n" "$(tr -d '\r\n' < "$SEC_DIR/wt_secret")"
    printf "CROC_WORKER_AUTH=%s\n" "$(tr -d '\r\n' < "$SEC_DIR/worker_auth")"
    printf "CROC_WORKER_FETCH_AUTH=%s\n" "$(tr -d '\r\n' < "$SEC_DIR/worker_fetch_auth")"
} > "$ENV_TMP"
chmod 600 "$ENV_TMP"

setup_base_node() {
    local ip="$1"
    ssh "${SSH_OPTS[@]}" "lab@${ip}" "sudo mkdir -p /opt/croc-lab/bin && sudo chown -R lab:lab /opt/croc-lab && chmod 700 /opt/croc-lab"
    scp -q "${SSH_OPTS[@]}" "$LAB_DIR/pki/ca.crt" "$ENV_TMP" "lab@${ip}:/opt/croc-lab/"
    mv_cmd="mv /opt/croc-lab/$(basename "$ENV_TMP") /opt/croc-lab/lab.env && chmod 600 /opt/croc-lab/lab.env && chmod 644 /opt/croc-lab/ca.crt"
    ssh "${SSH_OPTS[@]}" "lab@${ip}" "$mv_cmd"
}

# 1. croc-infra (.201)
echo "[*] Deploying croc-infra (192.168.122.201)..."
setup_base_node 192.168.122.201
ssh "${SSH_OPTS[@]}" "lab@192.168.122.201" "sudo systemctl stop ddr-worker.service croc-upstream-relay.service 2>/dev/null || true"
scp -q "${SSH_OPTS[@]}" "$LAB_DIR/bin/ddr_worker_server" "$LAB_DIR/bin/croc" "lab@192.168.122.201:/opt/croc-lab/bin/"
scp -q "${SSH_OPTS[@]}" "$LAB_DIR/pki/infra.crt" "$SEC_DIR/infra.key" "lab@192.168.122.201:/opt/croc-lab/"
ssh "${SSH_OPTS[@]}" "lab@192.168.122.201" '
set -e
chmod +x /opt/croc-lab/bin/ddr_worker_server /opt/croc-lab/bin/croc
chmod 600 /opt/croc-lab/infra.key
chmod 644 /opt/croc-lab/infra.crt

sudo tee /etc/systemd/system/ddr-worker.service >/dev/null <<EOF
[Unit]
Description=CROC_ADVANCED Local DDR Worker KV HTTPS Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lab
Group=lab
EnvironmentFile=/opt/croc-lab/lab.env
ExecStart=/opt/croc-lab/bin/ddr_worker_server --listen :8443 --cert /opt/croc-lab/infra.crt --key /opt/croc-lab/infra.key --ttl 60s
Restart=no
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/croc-upstream-relay.service >/dev/null <<EOF
[Unit]
Description=Upstream schollz/croc v11.6.4 Baseline Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lab
Group=lab
ExecStart=/opt/croc-lab/bin/croc relay --ports 9009,9010,9011,9012,9013
Restart=no
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable ddr-worker.service croc-upstream-relay.service >/dev/null
sudo systemctl restart ddr-worker.service croc-upstream-relay.service
sleep 0.5
systemctl is-active --quiet ddr-worker.service
systemctl is-active --quiet croc-upstream-relay.service
'

# 2. croc-relay1..3 (.202..204)
for idx in 1 2 3; do
    ip="192.168.122.20$((idx + 1))"
    rname="relay${idx}"
    echo "[*] Deploying croc-${rname} (${ip})..."
    setup_base_node "$ip"
    ssh "${SSH_OPTS[@]}" "lab@${ip}" "sudo systemctl stop croc-adv-relay.service 2>/dev/null || true"
    scp -q "${SSH_OPTS[@]}" "$LAB_DIR/bin/croc_advanced" "lab@${ip}:/opt/croc-lab/bin/"
    scp -q "${SSH_OPTS[@]}" "$LAB_DIR/pki/${rname}.crt" "$SEC_DIR/${rname}.key" "lab@${ip}:/opt/croc-lab/"
    ssh "${SSH_OPTS[@]}" "lab@${ip}" "
set -e
chmod +x /opt/croc-lab/bin/croc_advanced
chmod 600 /opt/croc-lab/${rname}.key
chmod 644 /opt/croc-lab/${rname}.crt

if [ ! -f /opt/croc-lab/relay_mode.env ]; then
    printf 'RELAY_SHAPE=true\nRELAY_DYNPATH=true\n' > /opt/croc-lab/relay_mode.env
    chmod 644 /opt/croc-lab/relay_mode.env
fi

sudo tee /etc/systemd/system/croc-adv-relay.service >/dev/null <<EOF
[Unit]
Description=CROC_ADVANCED WebTunnel Relay (${rname})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lab
Group=lab
EnvironmentFile=/opt/croc-lab/lab.env
EnvironmentFile=/opt/croc-lab/relay_mode.env
ExecStart=/opt/croc-lab/bin/croc_advanced relay --listen :8443 --cert /opt/croc-lab/${rname}.crt --key /opt/croc-lab/${rname}.key --dynamic-path=\\\${RELAY_DYNPATH} --shape=\\\${RELAY_SHAPE}
Restart=no
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable croc-adv-relay.service >/dev/null
sudo systemctl restart croc-adv-relay.service
sleep 0.4
systemctl is-active --quiet croc-adv-relay.service
"
done

# 3. croc-sender (.205) & croc-receiver (.206)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
for spec in "croc-sender|192.168.122.205" "croc-receiver|192.168.122.206"; do
    IFS='|' read -r name ip <<< "$spec"
    echo "[*] Deploying ${name} (${ip})..."
    setup_base_node "$ip"
    scp -q "${SSH_OPTS[@]}" "$LAB_DIR/bin/croc_advanced" "$LAB_DIR/bin/croc" "lab@${ip}:/opt/croc-lab/bin/"
    scp -q "${SSH_OPTS[@]}" "$LAB_DIR/pki/relay1.pin" "$LAB_DIR/pki/relay2.pin" "$LAB_DIR/pki/relay3.pin" "lab@${ip}:/opt/croc-lab/"
    if [ -f "$SCRIPT_DIR/run_measured.py" ]; then
        scp -q "${SSH_OPTS[@]}" "$SCRIPT_DIR/run_measured.py" "lab@${ip}:/opt/croc-lab/run_measured.py"
        ssh "${SSH_OPTS[@]}" "lab@${ip}" "chmod +x /opt/croc-lab/run_measured.py"
    fi
    ssh "${SSH_OPTS[@]}" "lab@${ip}" '
set -e
chmod +x /opt/croc-lab/bin/croc_advanced /opt/croc-lab/bin/croc
mkdir -p /opt/croc-lab/data /opt/croc-lab/rx /opt/croc-lab/logs
P1="$(tr -d "\r\n" < /opt/croc-lab/relay1.pin)"
P2="$(tr -d "\r\n" < /opt/croc-lab/relay2.pin)"
P3="$(tr -d "\r\n" < /opt/croc-lab/relay3.pin)"
printf "RELAYS_3=192.168.122.202:8443,192.168.122.203:8443,192.168.122.204:8443\n" > /opt/croc-lab/cluster.env
printf "PINS_3=192.168.122.202:8443=%s,192.168.122.203:8443=%s,192.168.122.204:8443=%s\n" "$P1" "$P2" "$P3" >> /opt/croc-lab/cluster.env
printf "PINS_1=192.168.122.202:8443=%s\n" "$P1" >> /opt/croc-lab/cluster.env
printf "PINS_2SLOW=192.168.122.203:8443=%s\n" "$P2" >> /opt/croc-lab/cluster.env
chmod 644 /opt/croc-lab/cluster.env
'
done

echo "[+] Deployment complete on all 6 VMs."
