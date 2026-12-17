#!/usr/bin/env python3
"""
Orchestrator for the 6-VM KVM/libvirt CROC_ADVANCED distributed testbed (VM-E1..VM-E4).
Runs real multi-VM file transfers with kernel tc netem, live mid-transfer crashes/blackholes,
and host-side tshark PCAP wire auditing. Zero mock simulation, zero hardcoded credentials.
"""
import argparse
import collections
import json
import math
import os
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
APPLY_NETEM = os.path.join(os.path.dirname(__file__), "apply_netem.sh")
SCRATCH_DIR = os.environ.get("VMLAB_SCRATCH_DIR", "/tmp/croc-vmlab")
SSH_KEY = os.environ.get("SSH_KEY", os.path.join(SCRATCH_DIR, "vmlab_ssh_key"))
RESULTS_DIR = os.path.join(REPO_ROOT, "eval", "results")

HOSTS = {
    "infra": "192.168.122.201",
    "relay1": "192.168.122.202",
    "relay2": "192.168.122.203",
    "relay3": "192.168.122.204",
    "sender": "192.168.122.205",
    "receiver": "192.168.122.206",
}

PAYLOAD_SPECS = [
    ("512k", "payload_512k.bin", 512 * 1024),
    ("2m", "payload_2m.bin", 2 * 1024 * 1024),
    ("10m", "payload_10m.bin", 10 * 1024 * 1024),
    ("25m", "payload_25m.bin", 25 * 1024 * 1024),
    ("e4_2m", "canary_top_secret_payload_2m.bin", 2 * 1024 * 1024),
]


class SSHPool:
    def __init__(self, key_path):
        self.key_path = key_path
        self.sock_dir = tempfile.mkdtemp(prefix="croc_vmlab_mux_")
        self.masters = []

    def _base_opts(self, ip):
        sock = os.path.join(self.sock_dir, f"{ip}.sock")
        return [
            "-i", self.key_path,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", f"ControlPath={sock}",
        ]

    def open_all(self):
        for name, ip in HOSTS.items():
            cmd = ["ssh"] + self._base_opts(ip) + [
                "-o", "ControlMaster=yes",
                "-o", "ControlPersist=900",
                "-N", "-f",
                f"lab@{ip}",
            ]
            subprocess.run(cmd, check=True)
            self.masters.append(ip)

    def close_all(self):
        for ip in self.masters:
            cmd = ["ssh"] + self._base_opts(ip) + ["-O", "exit", f"lab@{ip}"]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            os.rmdir(self.sock_dir)
        except OSError:
            import shutil
            shutil.rmtree(self.sock_dir, ignore_errors=True)

    def run(self, host_key, remote_cmd, check=True, timeout=120):
        ip = HOSTS[host_key]
        cmd = ["ssh"] + self._base_opts(ip) + [f"lab@{ip}", remote_cmd]
        return subprocess.run(cmd, text=True, capture_output=True, check=check, timeout=timeout)

    def popen(self, host_key, remote_cmd):
        ip = HOSTS[host_key]
        cmd = ["ssh"] + self._base_opts(ip) + [f"lab@{ip}", remote_cmd]
        return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)


def parse_metrics_from_output(stdout_text):
    ready_line = None
    metrics = None
    for line in stdout_text.splitlines():
        if line.startswith("READY_LINE:") and ready_line is None:
            ready_line = line[len("READY_LINE:"):].strip()
        elif line.startswith("METRICS_JSON:"):
            metrics = json.loads(line[len("METRICS_JSON:"):].strip())
    return ready_line, metrics


def ensure_test_files(ssh_pool):
    shas = {}
    for tag, fname, size_bytes in PAYLOAD_SPECS:
        kb = size_bytes // 1024
        cmd = (
            f"if [ ! -f /opt/croc-lab/data/{fname} ] || [ \"$(stat -c %s /opt/croc-lab/data/{fname})\" -ne {size_bytes} ]; then "
            f"dd if=/dev/urandom of=/opt/croc-lab/data/{fname} bs=1024 count={kb} status=none; "
            f"fi; "
            f"sha256sum /opt/croc-lab/data/{fname} | awk '{{print $1}}'"
        )
        res = ssh_pool.run("sender", cmd)
        shas[fname] = res.stdout.strip().splitlines()[-1]
    return shas


def ensure_services_healthy(ssh_pool, shape=True):
    shape_str = "true" if shape else "false"
    ssh_pool.run("infra", (
        "sudo systemctl start ddr-worker.service; "
        "sudo systemctl start croc-upstream-relay.service; "
        "systemctl is-active --quiet ddr-worker.service; "
        "systemctl is-active --quiet croc-upstream-relay.service"
    ))
    for r in ("relay1", "relay2", "relay3"):
        ssh_pool.run(r, f"""
            set -e
            sudo iptables -D INPUT -p tcp --dport 8443 -j DROP 2>/dev/null || true
            sudo iptables -D OUTPUT -p tcp --sport 8443 -j DROP 2>/dev/null || true
            cur="$(grep -E '^RELAY_SHAPE=' /opt/croc-lab/relay_mode.env 2>/dev/null | cut -d= -f2 || true)"
            if [ "$cur" != "{shape_str}" ] || ! systemctl is-active --quiet croc-adv-relay.service; then
                printf 'RELAY_SHAPE={shape_str}\\nRELAY_DYNPATH=true\\n' > /opt/croc-lab/relay_mode.env
                sudo systemctl restart croc-adv-relay.service
                for _ in $(seq 1 30); do
                    if systemctl is-active --quiet croc-adv-relay.service && ss -tln | grep -q ':8443'; then
                        break
                    fi
                    sleep 0.1
                done
            fi
            systemctl is-active --quiet croc-adv-relay.service
        """)


def clear_netem():
    subprocess.run([APPLY_NETEM, "clear"], check=True, stdout=subprocess.DEVNULL)


def apply_netem(r1_ms, r2_ms, r3_ms, croc_ms, loss_pct, bw_mbit=24):
    subprocess.run(
        [APPLY_NETEM, "wan", str(r1_ms), str(r2_ms), str(r3_ms), str(croc_ms), str(loss_pct), str(bw_mbit)],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def run_croc_advanced_trial(
    ssh_pool,
    experiment,
    scenario,
    trial_idx,
    file_tag,
    file_name,
    file_bytes,
    src_sha,
    relays_mode="3R",
    shape=True,
    timeout_s=60,
    fault_fn=None,
    fault_delay_s=2.0,
    verify_revoke=False,
    extra_meta=None,
):
    shape_str = "true" if shape else "false"
    if relays_mode == "3R":
        relays_var = "$RELAYS_3"
        pins_var = "$PINS_3"
    elif relays_mode == "1R_FAST":
        relays_var = "192.168.122.202:8443"
        pins_var = "$PINS_1"
    elif relays_mode == "1R_SLOW":
        relays_var = "192.168.122.203:8443"
        pins_var = "$PINS_2SLOW"
    else:
        raise ValueError(f"Unknown relays_mode: {relays_mode}")

    rx_subdir = f"{experiment}_{scenario}_{trial_idx}"
    tx_cmd = (
        f"set -a; . /opt/croc-lab/lab.env; . /opt/croc-lab/cluster.env; set +a; "
        f"/opt/croc-lab/run_measured.py 'Code Phrase:' {timeout_s + 15} /opt/croc-lab/logs/tx_last.log -- "
        f"/opt/croc-lab/bin/croc_advanced send "
        f"--workers https://192.168.122.201:8443 "
        f"--ca-cert /opt/croc-lab/ca.crt "
        f"--block-private=false "
        f"--shape={shape_str} "
        f"--relays \"{relays_var}\" "
        f"--relay-pins \"{pins_var}\" "
        f"--timeout {timeout_s}s "
        f"/opt/croc-lab/data/{file_name}"
    )

    t0 = time.monotonic()
    tx_proc = ssh_pool.popen("sender", tx_cmd)

    code_phrase = None
    tx_stdout_lines = []
    ready_deadline = time.monotonic() + 20.0
    while time.monotonic() < ready_deadline:
        line = tx_proc.stdout.readline()
        if not line:
            if tx_proc.poll() is not None:
                break
            time.sleep(0.01)
            continue
        tx_stdout_lines.append(line)
        if line.startswith("READY_LINE:"):
            raw = line[len("READY_LINE:"):].strip()
            if "Code Phrase:" in raw:
                code_phrase = raw.split("Code Phrase:", 1)[1].strip()
            break

    t_ready = time.monotonic()
    rx_metrics = None
    fault_timer = None
    fault_info = {}

    if code_phrase:
        rx_cmd = (
            f"set -a; . /opt/croc-lab/lab.env; . /opt/croc-lab/cluster.env; set +a; "
            f"rm -rf /opt/croc-lab/rx/{rx_subdir} && mkdir -p /opt/croc-lab/rx/{rx_subdir}; "
            f"/opt/croc-lab/run_measured.py '' {timeout_s} /opt/croc-lab/logs/rx_last.log -- "
            f"/opt/croc-lab/bin/croc_advanced receive "
            f"--workers https://192.168.122.201:8443 "
            f"--ca-cert /opt/croc-lab/ca.crt "
            f"--block-private=false "
            f"--shape={shape_str} "
            f"--relay-pins \"{pins_var}\" "
            f"--timeout {timeout_s}s "
            f"--overwrite --out /opt/croc-lab/rx/{rx_subdir} "
            f"'{code_phrase}'"
        )
        rx_proc = ssh_pool.popen("receiver", rx_cmd)
        if fault_fn is not None:
            def _run_fault():
                fault_info["injected_at_rel_s"] = round(time.monotonic() - t_ready, 3)
                res = fault_fn()
                if isinstance(res, dict):
                    fault_info.update(res)
            fault_timer = threading.Timer(fault_delay_s, _run_fault)
            fault_timer.start()

        try:
            rx_out, rx_err = rx_proc.communicate(timeout=timeout_s + 15)
        except subprocess.TimeoutExpired:
            rx_proc.kill()
            rx_out, rx_err = rx_proc.communicate()
        if fault_timer is not None:
            fault_timer.cancel()

        _, rx_metrics = parse_metrics_from_output(rx_out)

    # Ensure sender finishes cleanly or terminates if receiver failed
    try:
        tx_rem_out, tx_err = tx_proc.communicate(timeout=15 if code_phrase else 5)
    except subprocess.TimeoutExpired:
        tx_proc.kill()
        ssh_pool.run("sender", "pkill -x croc_advanced || true", check=False)
        tx_rem_out, tx_err = tx_proc.communicate()

    t_done = time.monotonic()
    tx_full_out = "".join(tx_stdout_lines) + (tx_rem_out or "")
    _, tx_metrics = parse_metrics_from_output(tx_full_out)

    # Verify SHA-256 on receiver
    sha_res = ssh_pool.run(
        "receiver",
        f"if [ -f /opt/croc-lab/rx/{rx_subdir}/{file_name} ]; then sha256sum /opt/croc-lab/rx/{rx_subdir}/{file_name} | awk '{{print $1}}'; fi",
        check=False,
    )
    rx_sha = sha_res.stdout.strip()
    sha_ok = bool(rx_sha) and (rx_sha == src_sha)

    revoke_verified = None
    if verify_revoke and code_phrase and sha_ok:
        rev_chk = ssh_pool.run(
            "receiver",
            f"set -a; . /opt/croc-lab/lab.env; set +a; "
            f"/opt/croc-lab/bin/croc_advanced receive --workers https://192.168.122.201:8443 "
            f"--ca-cert /opt/croc-lab/ca.crt --block-private=false --timeout 3s --out /opt/croc-lab/rx/{rx_subdir} '{code_phrase}' 2>&1 || true",
            check=False,
        )
        revoke_verified = ("404" in rev_chk.stdout or "khong tim thay ve" in rev_chk.stdout)

    # Cleanup received file to keep qcow2 delta small across 200+ trials
    ssh_pool.run("receiver", f"rm -rf /opt/croc-lab/rx/{rx_subdir}", check=False)

    total_e2e_ms = round((t_done - t0) * 1000.0, 2)
    startup_ms = round(tx_metrics["startup_ms"], 2) if (tx_metrics and tx_metrics.get("startup_ms") is not None) else round((t_ready - t0) * 1000.0, 2)
    transfer_ms = round(max(1.0, (t_done - t_ready) * 1000.0), 2)
    recv_wall_ms = round(rx_metrics["total_ms"], 2) if rx_metrics else None
    goodput_mbps = round((file_bytes * 8.0) / (transfer_ms * 1000.0), 3) if sha_ok else 0.0
    e2e_mbps = round((file_bytes * 8.0) / (total_e2e_ms * 1000.0), 3) if sha_ok else 0.0

    rec = {
        "experiment": experiment,
        "scenario": scenario,
        "tool": "CROC_ADVANCED",
        "relays_mode": relays_mode,
        "shape": shape,
        "file_tag": file_tag,
        "file_bytes": file_bytes,
        "trial": trial_idx,
        "sha256_match": sha_ok,
        "startup_ms": startup_ms,
        "transfer_ms": transfer_ms,
        "recv_wall_ms": recv_wall_ms,
        "total_e2e_ms": total_e2e_ms,
        "goodput_mbps": goodput_mbps,
        "e2e_mbps": e2e_mbps,
        "sender_peak_rss_mib": round(tx_metrics["peak_rss_kib"] / 1024.0, 2) if tx_metrics else None,
        "recv_peak_rss_mib": round(rx_metrics["peak_rss_kib"] / 1024.0, 2) if rx_metrics else None,
        "sender_exit": tx_metrics["exit_code"] if tx_metrics else tx_proc.returncode,
        "recv_exit": rx_metrics["exit_code"] if rx_metrics else None,
        "revoke_verified": revoke_verified,
        "fault": fault_info if fault_info else None,
    }
    if extra_meta:
        rec.update(extra_meta)
    return rec


def run_upstream_croc_trial(
    ssh_pool,
    experiment,
    scenario,
    trial_idx,
    file_tag,
    file_name,
    file_bytes,
    src_sha,
    timeout_s=60,
    fault_fn=None,
    fault_delay_s=2.0,
    extra_meta=None,
):
    secret = f"vmlab-{uuid.uuid4().hex[:18]}-2026"
    rx_subdir = f"{experiment}_{scenario}_{trial_idx}"
    tx_cmd = (
        f"CROC_SECRET='{secret}' /opt/croc-lab/run_measured.py 'On the other computer|Code is:' {timeout_s + 15} /opt/croc-lab/logs/croc_tx_last.log -- "
        f"/opt/croc-lab/bin/croc --no-update-check --ignore-stdin --no-compress --relay 192.168.122.201:9009 "
        f"send --no-local --transport relay /opt/croc-lab/data/{file_name}"
    )

    t0 = time.monotonic()
    tx_proc = ssh_pool.popen("sender", tx_cmd)

    ready_seen = False
    tx_stdout_lines = []
    ready_deadline = time.monotonic() + 15.0
    while time.monotonic() < ready_deadline:
        line = tx_proc.stdout.readline()
        if not line:
            if tx_proc.poll() is not None:
                break
            time.sleep(0.01)
            continue
        tx_stdout_lines.append(line)
        if line.startswith("READY_LINE:"):
            ready_seen = True
            break

    t_ready = time.monotonic()
    rx_metrics = None
    fault_timer = None
    fault_info = {}

    if ready_seen:
        rx_cmd = (
            f"rm -rf /opt/croc-lab/rx/{rx_subdir} && mkdir -p /opt/croc-lab/rx/{rx_subdir}; "
            f"CROC_SECRET='{secret}' /opt/croc-lab/run_measured.py '' {timeout_s} /opt/croc-lab/logs/croc_rx_last.log -- "
            f"/opt/croc-lab/bin/croc --no-update-check --ignore-stdin --no-compress --yes --overwrite "
            f"--relay 192.168.122.201:9009 --out /opt/croc-lab/rx/{rx_subdir}"
        )
        rx_proc = ssh_pool.popen("receiver", rx_cmd)
        if fault_fn is not None:
            def _run_fault():
                fault_info["injected_at_rel_s"] = round(time.monotonic() - t_ready, 3)
                res = fault_fn()
                if isinstance(res, dict):
                    fault_info.update(res)
            fault_timer = threading.Timer(fault_delay_s, _run_fault)
            fault_timer.start()

        try:
            rx_out, _ = rx_proc.communicate(timeout=timeout_s + 10)
        except subprocess.TimeoutExpired:
            rx_proc.kill()
            rx_out, _ = rx_proc.communicate()
        if fault_timer is not None:
            fault_timer.cancel()
        _, rx_metrics = parse_metrics_from_output(rx_out)

    try:
        tx_rem_out, _ = tx_proc.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        tx_proc.kill()
        ssh_pool.run("sender", "pkill -x croc || true", check=False)
        tx_rem_out, _ = tx_proc.communicate()

    t_done = time.monotonic()
    tx_full_out = "".join(tx_stdout_lines) + (tx_rem_out or "")
    _, tx_metrics = parse_metrics_from_output(tx_full_out)

    sha_res = ssh_pool.run(
        "receiver",
        f"if [ -f /opt/croc-lab/rx/{rx_subdir}/{file_name} ]; then sha256sum /opt/croc-lab/rx/{rx_subdir}/{file_name} | awk '{{print $1}}'; fi",
        check=False,
    )
    rx_sha = sha_res.stdout.strip()
    sha_ok = bool(rx_sha) and (rx_sha == src_sha)
    ssh_pool.run("receiver", f"rm -rf /opt/croc-lab/rx/{rx_subdir}", check=False)
    ssh_pool.run("sender", "pkill -x croc || true", check=False)
    ssh_pool.run("receiver", "pkill -x croc || true", check=False)

    total_e2e_ms = round((t_done - t0) * 1000.0, 2)
    startup_ms = round(tx_metrics["startup_ms"], 2) if (tx_metrics and tx_metrics.get("startup_ms") is not None) else round((t_ready - t0) * 1000.0, 2)
    transfer_ms = round(max(1.0, (t_done - t_ready) * 1000.0), 2)
    recv_wall_ms = round(rx_metrics["total_ms"], 2) if rx_metrics else None
    goodput_mbps = round((file_bytes * 8.0) / (transfer_ms * 1000.0), 3) if sha_ok else 0.0
    e2e_mbps = round((file_bytes * 8.0) / (total_e2e_ms * 1000.0), 3) if sha_ok else 0.0

    rec = {
        "experiment": experiment,
        "scenario": scenario,
        "tool": "schollz_croc_11.6.4",
        "relays_mode": "1R_UPSTREAM",
        "shape": False,
        "file_tag": file_tag,
        "file_bytes": file_bytes,
        "trial": trial_idx,
        "sha256_match": sha_ok,
        "startup_ms": startup_ms,
        "transfer_ms": transfer_ms,
        "recv_wall_ms": recv_wall_ms,
        "total_e2e_ms": total_e2e_ms,
        "goodput_mbps": goodput_mbps,
        "e2e_mbps": e2e_mbps,
        "sender_peak_rss_mib": round(tx_metrics["peak_rss_kib"] / 1024.0, 2) if tx_metrics else None,
        "recv_peak_rss_mib": round(rx_metrics["peak_rss_kib"] / 1024.0, 2) if rx_metrics else None,
        "sender_exit": tx_metrics["exit_code"] if tx_metrics else tx_proc.returncode,
        "recv_exit": rx_metrics["exit_code"] if rx_metrics else None,
        "fault": fault_info if fault_info else None,
    }
    if extra_meta:
        rec.update(extra_meta)
    return rec


def append_jsonl(path, record):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
        f.flush()


def run_e1(ssh_pool, shas, out_jsonl, trials=3):
    print("\n=== [VM-E1] Scaling & Streaming Peak RSS (512 KiB .. 25 MiB) ===", flush=True)
    clear_netem()
    ensure_services_healthy(ssh_pool, shape=True)
    for tag, fname, fbytes in PAYLOAD_SPECS[:4]:
        for t in range(1, trials + 1):
            rec = run_croc_advanced_trial(
                ssh_pool, "VM-E1", f"scaling_{tag}", t, tag, fname, fbytes, shas[fname],
                relays_mode="3R", shape=True, timeout_s=90, verify_revoke=(t == 1),
                extra_meta={"netem": "unshaped_kvm_bridge"},
            )
            append_jsonl(out_jsonl, rec)
            print(
                f"  [E1] {tag:4s} t={t}: ok={rec['sha256_match']} e2e={rec['total_e2e_ms']}ms "
                f"tx={rec['transfer_ms']}ms ({rec['goodput_mbps']} Mbps) "
                f"RSS(tx/rx)={rec['sender_peak_rss_mib']}/{rec['recv_peak_rss_mib']} MiB "
                f"revoke={rec['revoke_verified']}",
                flush=True,
            )


def run_e2(ssh_pool, shas, out_jsonl, trials=5, sizes=("2m", "10m"), losses=(0, 2, 5, 10)):
    print("\n=== [VM-E2] Real Multi-VM tc netem WAN Comparison (24 Mbps cap) ===", flush=True)
    size_map = {tag: (fname, fbytes) for tag, fname, fbytes in PAYLOAD_SPECS[:4]}
    configs = [
        ("CROC_3R_Asym_ShapeOn", "adv", "3R", True, "asym_10_60_15ms"),
        ("CROC_3R_Asym_ShapeOff", "adv", "3R", False, "asym_10_60_15ms"),
        ("CROC_1R_Fast_ShapeOn", "adv", "1R_FAST", True, "fast_10ms"),
        ("CROC_1R_Fast_ShapeOff", "adv", "1R_FAST", False, "fast_10ms"),
        ("CROC_1R_Slow_ShapeOn", "adv", "1R_SLOW", True, "slow_60ms"),
        ("Upstream_Croc_10ms", "croc", "10ms", False, "fast_10ms"),
        ("Upstream_Croc_60ms", "croc", "60ms", False, "slow_60ms"),
    ]

    for size_tag in sizes:
        fname, fbytes = size_map[size_tag]
        src_sha = shas[fname]
        for loss_pct in losses:
            for sc_name, kind, mode_arg, shape_flag, net_tag in configs:
                croc_rtt = 60 if (kind == "croc" and mode_arg == "60ms") else 10
                apply_netem(10, 60, 15, croc_rtt, loss_pct, 24)
                if kind == "adv":
                    ensure_services_healthy(ssh_pool, shape=shape_flag)
                else:
                    ensure_services_healthy(ssh_pool, shape=True)

                ok_cnt = 0
                tot_vals = []
                row_timeout = 90 if size_tag == "10m" else 60
                for t in range(1, trials + 1):
                    sc = f"{size_tag}_loss{loss_pct}_{sc_name}"
                    meta = {"size_tag": size_tag, "loss_pct": loss_pct, "config_name": sc_name, "rtt_profile": net_tag, "bw_cap_mbps": 24, "deadline_s": row_timeout}
                    if kind == "adv":
                        rec = run_croc_advanced_trial(
                            ssh_pool, "VM-E2", sc, t, size_tag, fname, fbytes, src_sha,
                            relays_mode=mode_arg, shape=shape_flag, timeout_s=row_timeout, extra_meta=meta,
                        )
                    else:
                        rec = run_upstream_croc_trial(
                            ssh_pool, "VM-E2", sc, t, size_tag, fname, fbytes, src_sha,
                            timeout_s=row_timeout, extra_meta=meta,
                        )
                    append_jsonl(out_jsonl, rec)
                    if rec["sha256_match"]:
                        ok_cnt += 1
                    tot_vals.append(rec["total_e2e_ms"])
                mean_tot = round(statistics.mean(tot_vals), 1)
                print(
                    f"  [E2] {size_tag} loss={loss_pct:2d}% {sc_name:23s}: {ok_cnt}/{trials} PASS, "
                    f"mean_e2e={mean_tot:.1f} ms",
                    flush=True,
                )


def run_e3(ssh_pool, shas, out_jsonl, trials=5):
    print("\n=== [VM-E3] Live Mid-Transfer Crash & Silent Blackhole Failover (10 MiB, 10/20/15ms, 2% loss) ===", flush=True)
    fname = "payload_10m.bin"
    fbytes = 10 * 1024 * 1024
    src_sha = shas[fname]
    apply_netem(10, 20, 15, 10, 2, 24)

    # 1. Healthy 3-Relay baseline
    ensure_services_healthy(ssh_pool, shape=True)
    for t in range(1, trials + 1):
        rec = run_croc_advanced_trial(
            ssh_pool, "VM-E3", "healthy_3r_10m", t, "10m", fname, fbytes, src_sha,
            relays_mode="3R", shape=True, timeout_s=45, extra_meta={"fault_type": "none"},
        )
        append_jsonl(out_jsonl, rec)
        print(f"  [E3 Healthy] t={t}: ok={rec['sha256_match']} e2e={rec['total_e2e_ms']}ms tx={rec['transfer_ms']}ms", flush=True)

    # 2. Scenario A: Abrupt SIGKILL on croc-relay1 at t+2.0s
    for t in range(1, trials + 1):
        ensure_services_healthy(ssh_pool, shape=True)
        def kill_relay1():
            ssh_pool.run("relay1", "sudo systemctl kill -s SIGKILL croc-adv-relay.service", check=False)
            return {"type": "sigkill_relay1"}
        rec = run_croc_advanced_trial(
            ssh_pool, "VM-E3", "crash_sigkill_relay1_10m", t, "10m", fname, fbytes, src_sha,
            relays_mode="3R", shape=True, timeout_s=45, fault_fn=kill_relay1, fault_delay_s=2.0,
            extra_meta={"fault_type": "sigkill_relay1"},
        )
        append_jsonl(out_jsonl, rec)
        ensure_services_healthy(ssh_pool, shape=True)
        print(f"  [E3 SIGKILL] t={t}: ok={rec['sha256_match']} e2e={rec['total_e2e_ms']}ms tx={rec['transfer_ms']}ms", flush=True)

    # 3. Scenario B: Silent blackhole iptables DROP on croc-relay1 at t+2.0s
    for t in range(1, trials + 1):
        ensure_services_healthy(ssh_pool, shape=True)
        def blackhole_relay1():
            ssh_pool.run("relay1", "sudo iptables -I INPUT -p tcp --dport 8443 -j DROP && sudo iptables -I OUTPUT -p tcp --sport 8443 -j DROP", check=False)
            return {"type": "iptables_drop_relay1"}
        rec = run_croc_advanced_trial(
            ssh_pool, "VM-E3", "silent_blackhole_relay1_10m", t, "10m", fname, fbytes, src_sha,
            relays_mode="3R", shape=True, timeout_s=45, fault_fn=blackhole_relay1, fault_delay_s=2.0,
            extra_meta={"fault_type": "iptables_drop_relay1"},
        )
        append_jsonl(out_jsonl, rec)
        ssh_pool.run("relay1", "sudo iptables -D INPUT -p tcp --dport 8443 -j DROP 2>/dev/null || true; sudo iptables -D OUTPUT -p tcp --sport 8443 -j DROP 2>/dev/null || true", check=False)
        ensure_services_healthy(ssh_pool, shape=True)
        print(f"  [E3 Blackhole] t={t}: ok={rec['sha256_match']} e2e={rec['total_e2e_ms']}ms tx={rec['transfer_ms']}ms", flush=True)

    # 4. Upstream croc SIGKILL on croc-infra at t+1.2s (before 2M/10M ends so kill definitely happens mid-transfer)
    for t in range(1, trials + 1):
        ensure_services_healthy(ssh_pool, shape=True)
        def kill_upstream():
            ssh_pool.run("infra", "sudo systemctl kill -s SIGKILL croc-upstream-relay.service", check=False)
            return {"type": "sigkill_upstream_relay"}
        rec = run_upstream_croc_trial(
            ssh_pool, "VM-E3", "upstream_croc_crash_10m", t, "10m", fname, fbytes, src_sha,
            timeout_s=20, fault_fn=kill_upstream, fault_delay_s=1.2,
            extra_meta={"fault_type": "sigkill_upstream_relay"},
        )
        append_jsonl(out_jsonl, rec)
        ensure_services_healthy(ssh_pool, shape=True)
        print(f"  [E3 Upstream Crash] t={t}: ok={rec['sha256_match']} e2e={rec['total_e2e_ms']}ms", flush=True)


def run_e4(ssh_pool, shas, out_wire_json):
    print("\n=== [VM-E4] Live Host tshark Wire Audit on virbr0 ===", flush=True)
    fname = "canary_top_secret_payload_2m.bin"
    fbytes = 2 * 1024 * 1024
    src_sha = shas[fname]
    # Get first 32 hex chars of payload on sender to verify zero plaintext leakage
    first16_hex = ssh_pool.run("sender", f"head -c 16 /opt/croc-lab/data/{fname} | xxd -p -c 32").stdout.strip().lower()
    fname_hex = fname.encode("ascii").hex().lower()

    apply_netem(10, 60, 15, 10, 0, 24)
    audit_results = {}

    for shape_flag in (True, False):
        tag = "shape_on" if shape_flag else "shape_off"
        pcap_path = os.path.join(SCRATCH_DIR, f"vmlab_e4_{tag}.pcapng")
        if os.path.exists(pcap_path):
            os.remove(pcap_path)

        ensure_services_healthy(ssh_pool, shape=shape_flag)
        tshark_proc = subprocess.Popen(
            [
                "tshark", "-i", "virbr0",
                "-f", "tcp and (host 192.168.122.201 or host 192.168.122.202 or host 192.168.122.203 or host 192.168.122.204)",
                "-w", pcap_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.8)
        rec = run_croc_advanced_trial(
            ssh_pool, "VM-E4", f"wire_audit_{tag}", 1, "e4_2m", fname, fbytes, src_sha,
            relays_mode="3R", shape=shape_flag, timeout_s=45, extra_meta={"capture": tag},
        )
        time.sleep(0.5)
        tshark_proc.terminate()
        try:
            tshark_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            tshark_proc.kill()
            tshark_proc.wait()

        # Parse PCAP with tshark
        # 1. ServerHello TLS 1.3 supported_version check
        sh_out = subprocess.check_output(
            [
                "tshark", "-r", pcap_path,
                "-Y", "tls.handshake.type == 2",
                "-T", "fields",
                "-e", "ip.src", "-e", "tcp.srcport", "-e", "tls.handshake.extensions.supported_version",
            ],
            text=True, stderr=subprocess.DEVNULL,
        )
        tls13_servers = set()
        for line in sh_out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and "0x0304" in parts[2]:
                tls13_servers.add(f"{parts[0]}:{parts[1]}")

        # 2. Check plaintext filename/canary hex inside TCP payloads (excluding TLS handshake cert CN if any — IP is not canary)
        payload_out = subprocess.check_output(
            ["tshark", "-r", pcap_path, "-Y", "tcp.len > 0", "-T", "fields", "-e", "tcp.payload"],
            text=True, stderr=subprocess.DEVNULL,
        )
        leak_fname = 0
        leak_payload = 0
        for line in payload_out.splitlines():
            h = line.strip().replace(":", "").lower()
            if fname_hex in h:
                leak_fname += 1
            if first16_hex and first16_hex in h:
                leak_payload += 1

        # 3. TLS Application Data record length distribution (to/from Relays .202..204)
        # Note: Wireshark TLS 1.3 marks encrypted app records via tls.app_data rather than content_type==23.
        app_out = subprocess.check_output(
            [
                "tshark", "-r", pcap_path,
                "-Y", "tls.app_data && !tls.handshake && !tls.change_cipher_spec && (ip.src == 192.168.122.202 || ip.src == 192.168.122.203 || ip.src == 192.168.122.204 || ip.dst == 192.168.122.202 || ip.dst == 192.168.122.203 || ip.dst == 192.168.122.204)",
                "-T", "fields",
                "-e", "frame.time_relative", "-e", "ip.src", "-e", "ip.dst", "-e", "tls.record.length",
            ],
            text=True, stderr=subprocess.DEVNULL,
        )
        rec_lengths = []
        relay_windows = {ip: [math.inf, -math.inf, 0] for ip in ("192.168.122.202", "192.168.122.203", "192.168.122.204")}
        for line in app_out.splitlines():
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            try:
                t_rel = float(parts[0])
            except ValueError:
                continue
            src_ip, dst_ip = parts[1].strip(), parts[2].strip()
            for r_ip in relay_windows:
                if src_ip == r_ip or dst_ip == r_ip:
                    relay_windows[r_ip][0] = min(relay_windows[r_ip][0], t_rel)
                    relay_windows[r_ip][1] = max(relay_windows[r_ip][1], t_rel)
                    relay_windows[r_ip][2] += 1
            for tok in parts[3].split(","):
                tok = tok.strip()
                if tok.isdigit():
                    rec_lengths.append(int(tok))

        rec_sorted = sorted(rec_lengths)
        n_rec = len(rec_sorted)
        top_hist = collections.Counter(rec_sorted).most_common(6)
        # Note: ShapedConn plaintext cell (512B + 4B outer WebSocket/framing or exact 512B/514B) + 17B TLS 1.3 record overhead
        # Measure both exact modal record fraction and <=550B fraction honestly.
        modal_len, modal_cnt = top_hist[0] if top_hist else (0, 0)
        le550 = sum(1 for x in rec_sorted if x <= 550)

        # Temporal overlap across all 3 relays
        starts = [w[0] for w in relay_windows.values() if w[2] > 0]
        ends = [w[1] for w in relay_windows.values() if w[2] > 0]
        overlap_ratio = 0.0
        if len(starts) == 3:
            union_span = max(ends) - min(starts)
            inter_span = max(0.0, min(ends) - max(starts))
            overlap_ratio = round(inter_span / union_span, 4) if union_span > 0 else 0.0

        def pct(arr, q):
            if not arr:
                return 0.0
            idx = (len(arr) - 1) * q
            lo = int(math.floor(idx))
            hi = int(math.ceil(idx))
            if lo == hi:
                return float(arr[lo])
            return arr[lo] + (arr[hi] - arr[lo]) * (idx - lo)

        audit_results[tag] = {
            "transfer_trial": rec,
            "tls13_verified_endpoints": sorted(tls13_servers),
            "plaintext_filename_leaks": leak_fname,
            "plaintext_payload16_leaks": leak_payload,
            "tls_app_record_count": n_rec,
            "tls_record_len_mean": round(statistics.mean(rec_sorted), 2) if n_rec else 0.0,
            "tls_record_len_sd": round(statistics.stdev(rec_sorted), 2) if n_rec > 1 else 0.0,
            "tls_record_len_median": round(pct(rec_sorted, 0.50), 2),
            "tls_record_len_p25": round(pct(rec_sorted, 0.25), 2),
            "tls_record_len_p75": round(pct(rec_sorted, 0.75), 2),
            "tls_record_len_min": rec_sorted[0] if n_rec else 0,
            "tls_record_len_max": rec_sorted[-1] if n_rec else 0,
            "modal_record_len": modal_len,
            "modal_record_pct": round(100.0 * modal_cnt / n_rec, 2) if n_rec else 0.0,
            "le_550b_pct": round(100.0 * le550 / n_rec, 2) if n_rec else 0.0,
            "top_record_lengths": top_hist,
            "relay_active_windows_s": {
                k: {"start_s": round(v[0], 3), "end_s": round(v[1], 3), "records": v[2]}
                for k, v in relay_windows.items()
            },
            "three_relay_temporal_overlap_ratio": overlap_ratio,
        }
        print(
            f"  [E4 {tag}] sha_ok={rec['sha256_match']} tls13_eps={len(tls13_servers)} leaks={leak_fname}+{leak_payload} "
            f"records={n_rec} mean={audit_results[tag]['tls_record_len_mean']}B median={audit_results[tag]['tls_record_len_median']}B "
            f"mode={modal_len}B({audit_results[tag]['modal_record_pct']}%) overlap3R={overlap_ratio}",
            flush=True,
        )

    with open(out_wire_json, "w", encoding="utf-8") as f:
        json.dump(audit_results, f, indent=2, ensure_ascii=False)
    return audit_results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tasks", nargs="+", default=["E1", "E2", "E3", "E4"], choices=["E1", "E2", "E3", "E4"])
    parser.add_argument("--e1-trials", type=int, default=3)
    parser.add_argument("--e2-trials", type=int, default=5)
    parser.add_argument("--e3-trials", type=int, default=5)
    parser.add_argument("--e2-sizes", nargs="+", default=["2m", "10m"])
    parser.add_argument("--e2-losses", nargs="+", type=int, default=[0, 2, 5, 10])
    parser.add_argument("--reset-jsonl", action="store_true")
    args = parser.parse_args()

    out_jsonl = os.path.join(RESULTS_DIR, "vmlab_trials.jsonl")
    out_wire_json = os.path.join(RESULTS_DIR, "vmlab_wire_audit.json")
    os.makedirs(RESULTS_DIR, exist_ok=True)
    if args.reset_jsonl and os.path.exists(out_jsonl):
        os.remove(out_jsonl)

    ssh_pool = SSHPool(SSH_KEY)
    ssh_pool.open_all()
    try:
        shas = ensure_test_files(ssh_pool)
        print("[+] Payloads ready on croc-sender:", {k: v[:12] for k, v in shas.items()}, flush=True)
        if "E1" in args.tasks:
            run_e1(ssh_pool, shas, out_jsonl, trials=args.e1_trials)
        if "E2" in args.tasks:
            run_e2(ssh_pool, shas, out_jsonl, trials=args.e2_trials, sizes=args.e2_sizes, losses=args.e2_losses)
        if "E3" in args.tasks:
            run_e3(ssh_pool, shas, out_jsonl, trials=args.e3_trials)
        if "E4" in args.tasks:
            run_e4(ssh_pool, shas, out_wire_json)
    finally:
        try:
            clear_netem()
        except Exception as e:
            print(f"[!] clear_netem warning: {e}", file=sys.stderr)
        ssh_pool.close_all()


if __name__ == "__main__":
    main()
