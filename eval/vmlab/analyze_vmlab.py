#!/usr/bin/env python3
"""Statistical post-processing for the 6-VM KVM CROC_ADVANCED evaluation suite."""
import collections
import json
import math
import os
import statistics
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TRIALS_JSONL = os.path.join(REPO_ROOT, "eval", "results", "vmlab_trials.jsonl")
WIRE_JSON = os.path.join(REPO_ROOT, "eval", "results", "vmlab_wire_audit.json")
OUT_SUMMARY_JSON = os.path.join(REPO_ROOT, "eval", "results", "vmlab_summary.json")
OUT_SUMMARY_MD = os.path.join(REPO_ROOT, "eval", "results", "vmlab_summary.md")

# Exact two-sided 95% Student-t critical values (alpha = 0.05) for df = 1..30
T_CRIT_95 = {
    1: 12.706205, 2: 4.302653, 3: 3.182446, 4: 2.776445, 5: 2.570582,
    6: 2.446912, 7: 2.364624, 8: 2.306004, 9: 2.262157, 10: 2.228139,
    11: 2.200985, 12: 2.178813, 13: 2.160369, 14: 2.144787, 15: 2.131450,
    16: 2.119905, 17: 2.109816, 18: 2.100922, 19: 2.093024, 20: 2.085963,
    21: 2.079614, 22: 2.073873, 23: 2.068658, 24: 2.063899, 25: 2.059539,
    26: 2.055529, 27: 2.051831, 28: 2.048407, 29: 2.045230, 30: 2.042272,
}


def t_crit_95(df):
    if df <= 0:
        return 0.0
    if df in T_CRIT_95:
        return T_CRIT_95[df]
    return 1.959964 + 2.372 / max(df, 1)


def _betacf(a, b, x):
    maxit = 200
    eps = 3.0e-12
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, maxit + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def betainc(a, b, x):
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def welch_ttest_p(xs, ys):
    if len(xs) < 2 or len(ys) < 2:
        return None
    mx = statistics.mean(xs)
    my = statistics.mean(ys)
    vx = statistics.variance(xs)
    vy = statistics.variance(ys)
    nx, ny = len(xs), len(ys)
    se2 = vx / nx + vy / ny
    if se2 <= 0:
        return 1.0 if mx == my else 0.0
    t_stat = (mx - my) / math.sqrt(se2)
    df = (se2 ** 2) / (((vx / nx) ** 2) / (nx - 1) + ((vy / ny) ** 2) / (ny - 1))
    x = df / (df + t_stat * t_stat)
    p = betainc(df / 2.0, 0.5, x)
    return round(min(1.0, max(0.0, p)), 6)


def wilson_ci95(k, n):
    if n == 0:
        return [0.0, 0.0]
    z = 1.959964
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return [round(max(0.0, center - half) * 100.0, 2), round(min(1.0, center + half) * 100.0, 2)]


def summarize_metric(vals):
    if not vals:
        return None
    n = len(vals)
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    med = statistics.median(vals)
    half_ci = t_crit_95(n - 1) * sd / math.sqrt(n) if n > 1 else 0.0
    return {
        "n": n,
        "mean": round(m, 2),
        "sd": round(sd, 2),
        "median": round(med, 2),
        "ci95": [round(m - half_ci, 2), round(m + half_ci, 2)],
        "min": round(min(vals), 2),
        "max": round(max(vals), 2),
    }


def summarize_group(rows):
    n = len(rows)
    ok_rows = [r for r in rows if r.get("sha256_match")]
    k = len(ok_rows)
    rss_tx = [r["sender_peak_rss_mib"] for r in rows if r.get("sender_peak_rss_mib") is not None]
    rss_rx = [r["recv_peak_rss_mib"] for r in rows if r.get("recv_peak_rss_mib") is not None]
    src_for_timing = ok_rows if ok_rows else rows
    return {
        "trials": n,
        "pass_count": k,
        "pass_rate_pct": round(100.0 * k / n, 2) if n else 0.0,
        "pass_wilson_ci95_pct": wilson_ci95(k, n),
        "startup_ms": summarize_metric([r["startup_ms"] for r in src_for_timing if r.get("startup_ms") is not None]),
        "transfer_ms": summarize_metric([r["transfer_ms"] for r in src_for_timing if r.get("transfer_ms") is not None]),
        "total_e2e_ms": summarize_metric([r["total_e2e_ms"] for r in src_for_timing if r.get("total_e2e_ms") is not None]),
        "goodput_mbps": summarize_metric([r["goodput_mbps"] for r in ok_rows]) if ok_rows else None,
        "e2e_mbps": summarize_metric([r["e2e_mbps"] for r in ok_rows]) if ok_rows else None,
        "sender_peak_rss_mib": summarize_metric(rss_tx),
        "recv_peak_rss_mib": summarize_metric(rss_rx),
    }


def main():
    rows = []
    if os.path.exists(TRIALS_JSONL):
        with open(TRIALS_JSONL, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))

    wire = {}
    if os.path.exists(WIRE_JSON):
        with open(WIRE_JSON, "r", encoding="utf-8") as f:
            wire = json.load(f)

    # Deduplicate by keeping all trials or grouping by (experiment, scenario)
    grouped = collections.defaultdict(list)
    for r in rows:
        grouped[(r["experiment"], r["scenario"])].append(r)

    summary = {"E1": {}, "E2": {}, "E2_welch": [], "E3": {}, "E4": wire}
    for (exp, sc), grp in grouped.items():
        if exp == "VM-E1":
            summary["E1"][sc] = summarize_group(grp)
        elif exp == "VM-E2":
            summary["E2"][sc] = summarize_group(grp)
        elif exp == "VM-E3":
            summary["E3"][sc] = summarize_group(grp)

    # Welch comparisons on E2: 3R_Asym_ShapeOn vs Upstream_Croc_10ms and Upstream_Croc_60ms
    for (exp, sc), grp in list(grouped.items()):
        if exp != "VM-E2" or not sc.endswith("_CROC_3R_Asym_ShapeOn"):
            continue
        prefix = sc[:-len("_CROC_3R_Asym_ShapeOn")]
        for base_tag in ("Upstream_Croc_10ms", "Upstream_Croc_60ms", "CROC_1R_Fast_ShapeOn"):
            b_grp = grouped.get(("VM-E2", f"{prefix}_{base_tag}"))
            if not b_grp:
                continue
            a_ok = [r for r in grp if r.get("sha256_match")]
            b_ok = [r for r in b_grp if r.get("sha256_match")]
            summary["E2_welch"].append({
                "cell": prefix,
                "baseline": base_tag,
                "p_total_e2e": welch_ttest_p([r["total_e2e_ms"] for r in a_ok], [r["total_e2e_ms"] for r in b_ok]),
                "p_transfer": welch_ttest_p([r["transfer_ms"] for r in a_ok], [r["transfer_ms"] for r in b_ok]),
            })

    with open(OUT_SUMMARY_JSON, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    lines = ["# 6-VM KVM Distributed Evaluation Summary\n"]
    if summary["E1"]:
        lines.append("## VM-E1: Scaling & Streaming Memory Profile\n")
        lines.append("| Scenario | Pass | E2E Mean±SD (ms) | Tx Mean±SD (ms) | Goodput (Mbps) | Tx/Rx Peak RSS (MiB) |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for sc in sorted(summary["E1"]):
            s = summary["E1"][sc]
            gp = f"{s['goodput_mbps']['mean']}±{s['goodput_mbps']['sd']}" if s["goodput_mbps"] else "-"
            lines.append(
                f"| {sc} | {s['pass_count']}/{s['trials']} | "
                f"{s['total_e2e_ms']['mean']}±{s['total_e2e_ms']['sd']} | "
                f"{s['transfer_ms']['mean']}±{s['transfer_ms']['sd']} | {gp} | "
                f"{s['sender_peak_rss_mib']['mean']} / {s['recv_peak_rss_mib']['mean']} |"
            )
        lines.append("")

    if summary["E2"]:
        lines.append("## VM-E2: Real Multi-VM tc netem WAN Comparison (24 Mbps)\n")
        lines.append("| Scenario | Pass | Startup (ms) | Transfer (ms) | Total E2E (ms) | Goodput (Mbps) |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for sc in sorted(summary["E2"]):
            s = summary["E2"][sc]
            gp = f"{s['goodput_mbps']['mean']}±{s['goodput_mbps']['sd']}" if s["goodput_mbps"] else "0"
            st = f"{s['startup_ms']['mean']}" if s["startup_ms"] else "-"
            lines.append(
                f"| {sc} | {s['pass_count']}/{s['trials']} | {st} | "
                f"{s['transfer_ms']['mean']}±{s['transfer_ms']['sd']} | "
                f"{s['total_e2e_ms']['mean']}±{s['total_e2e_ms']['sd']} | {gp} |"
            )
        lines.append("")

    if summary["E2_welch"]:
        lines.append("### Welch t-test (CROC_3R_Asym_ShapeOn vs Baselines)\n")
        for w in summary["E2_welch"]:
            lines.append(f"- `{w['cell']}` vs `{w['baseline']}`: p_total={w['p_total_e2e']}, p_transfer={w['p_transfer']}")
        lines.append("")

    if summary["E3"]:
        lines.append("## VM-E3: Live Mid-Transfer Crash & Silent Blackhole Failover\n")
        lines.append("| Scenario | Pass (Wilson 95% CI) | E2E Mean±SD (ms) | Tx Mean±SD (ms) |")
        lines.append("| --- | --- | --- | --- |")
        for sc in sorted(summary["E3"]):
            s = summary["E3"][sc]
            e2e = f"{s['total_e2e_ms']['mean']}±{s['total_e2e_ms']['sd']}" if s["total_e2e_ms"] else "-"
            tx = f"{s['transfer_ms']['mean']}±{s['transfer_ms']['sd']}" if s["transfer_ms"] else "-"
            lines.append(f"| {sc} | {s['pass_count']}/{s['trials']} ({s['pass_rate_pct']}%, CI {s['pass_wilson_ci95_pct']}) | {e2e} | {tx} |")
        lines.append("")

    if summary["E4"]:
        lines.append("## VM-E4: Live virbr0 PCAP Wire Audit\n")
        for tag, d in summary["E4"].items():
            lines.append(
                f"- `{tag}`: sha_ok={d['transfer_trial']['sha256_match']}, tls13_eps={len(d['tls13_verified_endpoints'])}, "
                f"leaks={d['plaintext_filename_leaks']}+{d['plaintext_payload16_leaks']}, "
                f"records={d['tls_app_record_count']}, mean={d['tls_record_len_mean']}B, "
                f"median={d['tls_record_len_median']}B, mode={d['modal_record_len']}B ({d['modal_record_pct']}%), "
                f"overlap3R={d['three_relay_temporal_overlap_ratio']}"
            )
        lines.append("")

    md_text = "\n".join(lines)
    with open(OUT_SUMMARY_MD, "w", encoding="utf-8") as f:
        f.write(md_text)
    print(md_text)


if __name__ == "__main__":
    main()
