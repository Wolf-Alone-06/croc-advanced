#!/usr/bin/env bash
set -euo pipefail

SSH_KEY="${SSH_KEY:-/tmp/croc-vmlab/vmlab_ssh_key}"
SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

ALL_HOSTS=(192.168.122.201 192.168.122.202 192.168.122.203 192.168.122.204 192.168.122.205 192.168.122.206)

clear_all() {
    for ip in "${ALL_HOSTS[@]}"; do
        ssh "${SSH_OPTS[@]}" "lab@${ip}" '
            sudo tc qdisc del dev enp1s0 root 2>/dev/null || true
            sudo iptables -D INPUT -p tcp --dport 8443 -j DROP 2>/dev/null || true
            sudo iptables -D OUTPUT -p tcp --sport 8443 -j DROP 2>/dev/null || true
        ' &
    done
    wait
}

half_ms() {
    python3 -c "print(f'{float(${1})/2.0:.2f}ms')"
}

oneway_loss_pct() {
    python3 -c "L=float(${1})/100.0; print(f'{(1.0-(1.0-L)**0.5)*100.0:.3f}%')"
}

apply_relay_egress() {
    local ip="$1"
    local delay_str="$2"
    local loss_str="$3"
    local rate_str="$4"
    local port="$5"
    ssh "${SSH_OPTS[@]}" "lab@${ip}" "
        set -e
        sudo tc qdisc del dev enp1s0 root 2>/dev/null || true
        sudo tc qdisc replace dev enp1s0 root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        sudo tc qdisc add dev enp1s0 parent 1:2 handle 20: netem delay ${delay_str} loss ${loss_str} rate ${rate_str}
        sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip sport ${port} 0xffff flowid 1:2
    "
}

apply_infra_egress() {
    local croc_delay="$1"
    local croc_loss="$2"
    local rate_str="$3"
    ssh "${SSH_OPTS[@]}" lab@192.168.122.201 "
        set -e
        sudo tc qdisc del dev enp1s0 root 2>/dev/null || true
        sudo tc qdisc replace dev enp1s0 root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        sudo tc qdisc add dev enp1s0 parent 1:2 handle 20: netem delay ${croc_delay} loss ${croc_loss} rate ${rate_str}
        sudo tc qdisc add dev enp1s0 parent 1:3 handle 30: netem delay 5.00ms
        for p in 9009 9010 9011 9012 9013; do
            sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip sport \$p 0xffff flowid 1:2
        done
        sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 2 u32 match ip protocol 6 0xff match ip sport 8443 0xffff flowid 1:3
    "
}

apply_endpoint_htb() {
    local ip="$1"
    local d1="$2"
    local d2="$3"
    local d3="$4"
    local dcroc="$5"
    local loss_str="$6"
    local rate_str="$7"
    ssh "${SSH_OPTS[@]}" "lab@${ip}" "
        set -e
        sudo tc qdisc del dev enp1s0 root 2>/dev/null || true
        sudo tc qdisc replace dev enp1s0 root handle 1: htb default 10 r2q 200
        sudo tc class add dev enp1s0 parent 1: classid 1:10 htb rate 1000mbit ceil 1000mbit
        sudo tc class add dev enp1s0 parent 1: classid 1:20 htb rate ${rate_str} ceil ${rate_str}
        sudo tc class add dev enp1s0 parent 1:20 classid 1:21 htb rate 4mbit ceil ${rate_str}
        sudo tc class add dev enp1s0 parent 1:20 classid 1:22 htb rate 4mbit ceil ${rate_str}
        sudo tc class add dev enp1s0 parent 1:20 classid 1:23 htb rate 4mbit ceil ${rate_str}
        sudo tc class add dev enp1s0 parent 1:20 classid 1:24 htb rate 4mbit ceil ${rate_str}
        sudo tc class add dev enp1s0 parent 1:20 classid 1:25 htb rate 4mbit ceil ${rate_str}

        sudo tc qdisc add dev enp1s0 parent 1:21 handle 210: netem delay ${d1} loss ${loss_str}
        sudo tc qdisc add dev enp1s0 parent 1:22 handle 220: netem delay ${d2} loss ${loss_str}
        sudo tc qdisc add dev enp1s0 parent 1:23 handle 230: netem delay ${d3} loss ${loss_str}
        sudo tc qdisc add dev enp1s0 parent 1:24 handle 240: netem delay ${dcroc} loss ${loss_str}
        sudo tc qdisc add dev enp1s0 parent 1:25 handle 250: netem delay 5.00ms

        sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dst 192.168.122.202/32 match ip dport 8443 0xffff flowid 1:21
        sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dst 192.168.122.203/32 match ip dport 8443 0xffff flowid 1:22
        sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dst 192.168.122.204/32 match ip dport 8443 0xffff flowid 1:23
        for p in 9009 9010 9011 9012 9013; do
            sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 1 u32 match ip protocol 6 0xff match ip dst 192.168.122.201/32 match ip dport \$p 0xffff flowid 1:24
        done
        sudo tc filter add dev enp1s0 protocol ip parent 1:0 prio 2 u32 match ip protocol 6 0xff match ip dst 192.168.122.201/32 match ip dport 8443 0xffff flowid 1:25
    "
}

verify_rtts() {
    ssh "${SSH_OPTS[@]}" lab@192.168.122.205 'python3 -c "
import socket, time
targets = [
    (\"relay1_8443\", \"192.168.122.202\", 8443),
    (\"relay2_8443\", \"192.168.122.203\", 8443),
    (\"relay3_8443\", \"192.168.122.204\", 8443),
    (\"infra_croc_9009\", \"192.168.122.201\", 9009),
    (\"infra_ddr_8443\", \"192.168.122.201\", 8443),
]
for name, host, port in targets:
    vals = []
    for _ in range(5):
        t0 = time.monotonic()
        s = socket.create_connection((host, port), timeout=2.0)
        vals.append((time.monotonic() - t0) * 1000.0)
        s.close()
    print(f\"{name}: tcp_connect_ms={[round(v, 2) for v in vals]} median={sorted(vals)[2]:.2f}\")
"'
}

cmd="${1:-}"
case "$cmd" in
    clear)
        clear_all
        echo "[+] Cleared tc netem and test iptables rules across all 6 VMs."
        ;;
    wan)
        r1_rtt="${2:?r1_rtt_ms}"
        r2_rtt="${3:?r2_rtt_ms}"
        r3_rtt="${4:?r3_rtt_ms}"
        croc_rtt="${5:?croc_rtt_ms}"
        loss_pct="${6:?loss_pct}"
        bw_mbit="${7:-24}"
        rate_str="${bw_mbit}mbit"

        d1="$(half_ms "$r1_rtt")"
        d2="$(half_ms "$r2_rtt")"
        d3="$(half_ms "$r3_rtt")"
        dcroc="$(half_ms "$croc_rtt")"
        loss_str="$(oneway_loss_pct "$loss_pct")"

        apply_infra_egress "$dcroc" "$loss_str" "$rate_str" &
        apply_relay_egress 192.168.122.202 "$d1" "$loss_str" "$rate_str" 8443 &
        apply_relay_egress 192.168.122.203 "$d2" "$loss_str" "$rate_str" 8443 &
        apply_relay_egress 192.168.122.204 "$d3" "$loss_str" "$rate_str" 8443 &
        apply_endpoint_htb 192.168.122.205 "$d1" "$d2" "$d3" "$dcroc" "$loss_str" "$rate_str" &
        apply_endpoint_htb 192.168.122.206 "$d1" "$d2" "$d3" "$dcroc" "$loss_str" "$rate_str" &
        wait
        echo "[+] Applied WAN netem: R1=${r1_rtt}ms R2=${r2_rtt}ms R3=${r3_rtt}ms croc=${croc_rtt}ms bi_loss=${loss_pct}% (1way=${loss_str}) cap=${rate_str}"
        if [ "${8:-}" = "--verify" ]; then
            verify_rtts
        fi
        ;;
    verify)
        verify_rtts
        ;;
    *)
        echo "Usage: $0 {clear|wan <r1_ms> <r2_ms> <r3_ms> <croc_ms> <loss_pct> [bw_mbit] [--verify]|verify}" >&2
        exit 1
        ;;
esac
