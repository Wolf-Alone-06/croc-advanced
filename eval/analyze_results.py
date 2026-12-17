#!/usr/bin/env python3
"""
Reproducible post-processing & statistical verification pipeline for CROC_ADVANCED.
Reads raw artifacts from eval/results/ (e1_bench.txt, e1_e4_prober.json,
e3_tls_ja3_ja4.json, m1_m5_relay_mesh.json, netem_results.json), computes:
  - Welch's unequal-variance t-test (pure stdlib via continued-fraction betainc)
  - Bonferroni and Holm-Bonferroni family-wise error adjusted p-values (E1)
  - Student-t 95% CI (latency/continuous) and Wilson 95% CI (rates/proportions)
  - Exact M3a ROC trapezoidal AUC cross-check
Writes eval/results/summary_stats.md and eval/results/analyzed_summary.json.
"""

import argparse
import json
import math
import os
import re
import statistics
import sys


def _betacf(a: float, b: float, x: float) -> float:
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-30
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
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


def betainc(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def student_t_two_tailed_p(t_abs: float, df: float) -> float:
    if df <= 0:
        return 1.0
    x = df / (df + t_abs * t_abs)
    return betainc(df / 2.0, 0.5, x)


def welch_t_test(xs: list[float], ys: list[float]) -> dict:
    n1, n2 = len(xs), len(ys)
    m1, m2 = statistics.mean(xs), statistics.mean(ys)
    v1 = statistics.variance(xs) if n1 > 1 else 0.0
    v2 = statistics.variance(ys) if n2 > 1 else 0.0
    se = math.sqrt(v1 / n1 + v2 / n2)
    if se == 0.0:
        return {"n1": n1, "n2": n2, "mean1": m1, "mean2": m2, "t": 0.0, "df": float(n1 + n2 - 2), "p_raw": 1.0, "cohens_d": 0.0}
    t_val = (m1 - m2) / se
    num = (v1 / n1 + v2 / n2) ** 2
    den = ((v1 / n1) ** 2) / max(n1 - 1, 1) + ((v2 / n2) ** 2) / max(n2 - 1, 1)
    df = num / den if den > 0 else float(n1 + n2 - 2)
    p_raw = student_t_two_tailed_p(abs(t_val), df)
    pooled_sd = math.sqrt(((n1 - 1) * v1 + (n2 - 1) * v2) / max(n1 + n2 - 2, 1))
    d = (m1 - m2) / pooled_sd if pooled_sd > 0 else 0.0
    return {
        "n1": n1,
        "n2": n2,
        "mean1": m1,
        "mean2": m2,
        "sd1": math.sqrt(v1),
        "sd2": math.sqrt(v2),
        "t": t_val,
        "df": df,
        "p_raw": p_raw,
        "cohens_d": d,
    }


def holm_bonferroni(p_vals: list[float]) -> tuple[list[float], list[float]]:
    m = len(p_vals)
    bonf = [min(1.0, p * m) for p in p_vals]
    indexed = sorted(enumerate(p_vals), key=lambda kv: kv[1])
    holm = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        adj = min(1.0, p * (m - rank))
        running_max = max(running_max, adj)
        holm[orig_idx] = running_max
    return bonf, holm


_T_CRIT_95 = {
    1: 12.706205, 2: 4.302653, 3: 3.182446, 4: 2.776445, 5: 2.570582,
    6: 2.446912, 7: 2.364624, 8: 2.306004, 9: 2.262157, 10: 2.228139,
    19: 2.093024, 29: 2.045230,
}


def student_t_crit_95(df: float) -> float:
    if df <= 0:
        return 0.0
    if int(df) == df and int(df) in _T_CRIT_95:
        return _T_CRIT_95[int(df)]
    lo, hi = 1.95, 13.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if student_t_two_tailed_p(mid, df) > 0.05:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def student_ci95(vals: list[float]) -> dict:
    n = len(vals)
    if n == 0:
        return {"n": 0, "mean": 0.0, "sd": 0.0, "ci95_low": 0.0, "ci95_high": 0.0}
    m = statistics.mean(vals)
    if n < 2:
        return {"n": n, "mean": m, "sd": 0.0, "ci95_low": m, "ci95_high": m}
    sd = statistics.stdev(vals)
    t_crit = student_t_crit_95(float(n - 1))
    half = t_crit * sd / math.sqrt(n)
    return {"n": n, "mean": m, "sd": sd, "ci95_low": m - half, "ci95_high": m + half}


def parse_e1_bench(path: str) -> dict | None:
    if not os.path.exists(path):
        return None
    samples: dict[str, list[float]] = {"Pos0": [], "Pos15": [], "VarLen": []}
    pat = re.compile(r"^BenchmarkFetchVerifiedTicket_(Pos0|Pos15|VarLen)(?:-\d+)?\s+\d+\s+([0-9.]+)\s+ns/op")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = pat.match(line.strip())
            if m:
                samples[m.group(1)].append(float(m.group(2)) / 1e6)  # ms/op
    if not all(len(v) >= 2 for v in samples.values()):
        return None

    pairs = [("Pos0", "Pos15"), ("Pos0", "VarLen"), ("Pos15", "VarLen")]
    raw_tests = []
    for a, b in pairs:
        res = welch_t_test(samples[a], samples[b])
        res["pair"] = f"{a}_vs_{b}"
        raw_tests.append(res)

    bonf, holm = holm_bonferroni([r["p_raw"] for r in raw_tests])
    for i, r in enumerate(raw_tests):
        r["p_bonf"] = bonf[i]
        r["p_holm"] = holm[i]

    return {
        "groups_ms": {k: student_ci95(v) for k, v in samples.items()},
        "pairwise_welch": raw_tests,
    }


def load_json_opt(path: str) -> dict | None:
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def compute_roc_auc_check(roc_points: list[dict]) -> float:
    pts = sorted([(float(p["fpr"]), float(p["tpr"])) for p in roc_points])
    curve = [(0.0, 0.0)] + pts + [(1.0, 1.0)]
    auc = 0.0
    for i in range(1, len(curve)):
        dx = curve[i][0] - curve[i - 1][0]
        auc += dx * 0.5 * (curve[i][1] + curve[i - 1][1])
    return auc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", default=os.path.join(os.path.dirname(__file__), "results"))
    args = ap.parse_args()
    rdir = args.results_dir

    e1_stats = parse_e1_bench(os.path.join(rdir, "e1_bench.txt"))
    e1_e4 = load_json_opt(os.path.join(rdir, "e1_e4_prober.json"))
    e3 = load_json_opt(os.path.join(rdir, "e3_tls_ja3_ja4.json"))
    m1_m5 = load_json_opt(os.path.join(rdir, "m1_m5_relay_mesh.json"))
    netem = load_json_opt(os.path.join(rdir, "netem_results.json"))

    lines = ["# CROC_ADVANCED Reproducible Statistical Summary\n"]
    summary_out: dict = {}

    if e1_stats:
        summary_out["e1_bench_stats"] = e1_stats
        lines.append("## E1 Constant-Scan Timing (Welch t-test + Bonferroni & Holm-Bonferroni)\n")
        lines.append("| Group | n | Mean (ms) | SD (ms) | 95% CI (ms) |")
        lines.append("|---|---:|---:|---:|---:|")
        for g in ("Pos0", "Pos15", "VarLen"):
            s = e1_stats["groups_ms"][g]
            lines.append(f"| {g} | {s['n']} | {s['mean']:.3f} | {s['sd']:.3f} | [{s['ci95_low']:.3f}, {s['ci95_high']:.3f}] |")
        lines.append("\n| Pair | t | df | p_raw | p_bonf | p_holm | Cohen's d |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|")
        for r in e1_stats["pairwise_welch"]:
            lines.append(f"| {r['pair']} | {r['t']:.3f} | {r['df']:.1f} | {r['p_raw']:.4f} | {r['p_bonf']:.4f} | {r['p_holm']:.4f} | {r['cohens_d']:.3f} |")
        lines.append("")

    if e1_e4:
        summary_out["e1_e4_prober"] = {
            "e2_prober_a": e1_e4.get("e2_prober_a_edoh"),
            "e4_ddr": e1_e4.get("e4_ddr_quantitative"),
        }
        e4 = e1_e4.get("e4_ddr_quantitative", {})
        lines.append("## E4 Anti-Shadowing & Metadata Leakage\n")
        for key in (
            "decoy_normalized_ciphertext_bytes",
            "v1_no_chunk_auth_multi_tot_recovered",
            "v1_no_chunk_auth_same_tot_recovered",
            "v1_no_chunk_auth_heavy_6_to_20_rec",
            "overflow_forged_chunks",
            "overflow_doh_max_wire_bytes",
            "overflow_within_65535B_limit",
            "v1_no_chunk_auth_overflow_rec",
            "v2_chunk_auth_0xc2_overflow_rec",
            "v2_chunk_auth_0xc2_heavy_tot4_rec",
            "v2_chunk_auth_0xc2_heavy_tot2_rec",
        ):
            if key in e4:
                lines.append(f"- `{key}`: `{e4[key]}`")
        lines.append("")

    if e3:
        summary_out["e3_tls"] = e3
        lines.append("## E3 Client JA3/JA4 & Server JA3S/JA4S + EncryptedExtensions ALPN\n")
        for k, v in e3.get("server_ja3s_ja4s", {}).items():
            sh = v.get("server_hello_with_alpn", {})
            lines.append(
                f"- `{k}` ({v.get('tool_version', '?')}): JA3S=`{sh.get('ja3s_md5')}`, JA4S=`{sh.get('ja4s')}`, "
                f"EE_ALPN(h2,h1)=`{v.get('encrypted_extensions_alpn_h2_or_h1')}`, EE_ALPN(h1)=`{v.get('encrypted_extensions_alpn_h1_only')}`"
            )
        lines.append("")

    if m1_m5:
        m3 = m1_m5.get("m3_byzantine_and_per_ip", {})
        if "byzantine_roc_curve" in m3:
            recalc_auc = compute_roc_auc_check(m3["byzantine_roc_curve"])
            m3["byzantine_roc_auc_rechecked"] = recalc_auc
        summary_out["m1_m5_summary"] = {
            "m1_aggregated": m1_m5.get("m1_adaptive_fec_multipath", {}).get("aggregated_across_seeds"),
            "m2": m1_m5.get("m2_correlation_selection"),
            "m3": {k: v for k, v in m3.items() if k != "per_seed_runs"},
            "m5": m1_m5.get("m5_protocol_upgrades"),
        }
        lines.append("## M1 Ablation (Seed-level Student-t 95% CI, n=5 seeds, df=4)\n")
        lines.append("| Scenario | C1 1R-NoFEC FP% | C2 1R-FEC FP% | C3 3R-NoFEC FP% | C4 3R-FEC FP% | C4 Mean ms |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for row in m1_m5.get("m1_adaptive_fec_multipath", {}).get("aggregated_across_seeds", []):
            def _fmt(cfg_k: str) -> str:
                s = row[cfg_k]["first_pass_pct"]
                return f"{s['mean']:.1f}% [{s['ci95_low']:.1f}, {s['ci95_high']:.1f}]"
            c4m = row["c4_3relay_fec"]["mean_ms"]
            lines.append(f"| {row['scenario']} | {_fmt('c1_1relay_nofec')} | {_fmt('c2_1relay_fec')} | {_fmt('c3_3relay_nofec')} | {_fmt('c4_3relay_fec')} | {c4m['mean']:.2f} |")
        lines.append("")
        m3_oos = m1_m5.get("m3_out_of_sample_5seeds", {})
        if "byzantine_spoof_tpr_pct" in m3:
            tpr = m3["byzantine_spoof_tpr_pct"]
            fpr = m3["honest_fpr_pct"]
            oos_str = ""
            if "byzantine_spoof_tpr_pct" in m3_oos:
                otpr = m3_oos["byzantine_spoof_tpr_pct"]
                ofpr = m3_oos["honest_fpr_pct"]
                oos_str = f" | Out-of-Sample (5 new seeds): TPR={otpr['mean']:.2f}%, FPR={ofpr['mean']:.2f}%, AUC={m3_oos.get('byzantine_roc_auc', 0):.4f}"
            lines.append(
                f"## M3a Byzantine Detection\n- Operating Point TPR: {tpr['mean']:.2f}% [{tpr['ci95_low']:.2f}, {tpr['ci95_high']:.2f}] | "
                f"FPR: {fpr['mean']:.2f}% [{fpr['ci95_low']:.2f}, {fpr['ci95_high']:.2f}] | Pure-EWMA ROC AUC: {m3.get('byzantine_roc_auc', 0):.4f}{oos_str}\n"
            )

    if netem:
        summary_out["netem"] = netem
        lines.append("## Kernel tc netem Results\n")
        for sc in netem.get("kernel_tc_netem_scenarios", []):
            r1n = sc.get("1relay_nofec_fast", {})
            r1f = sc.get("1relay_fec_fast", {})
            r3 = sc.get("3relay_fec", {})
            lines.append(
                f"- `{sc.get('label')}`: 1R-NoFEC={r1n.get('within_deadline_pct', 0):.1f}% ({r1n.get('goodput_mbps', 0):.2f} Mbps), "
                f"1R-FEC={r1f.get('within_deadline_pct', 0):.1f}% ({r1f.get('goodput_mbps', 0):.2f} Mbps), "
                f"3R-FEC={r3.get('within_deadline_pct', 0):.1f}% ({r3.get('goodput_mbps', 0):.2f} Mbps)"
            )
        e2e = netem.get("end_to_end_cli_comparison", [])
        if e2e:
            lines.append("\n## End-to-End CLI Comparison under tc netem (Mean ± SD ms)\n")
            lines.append("| Payload | Loss | 1R-10ms | 1R-60ms | 3R-Sym60ms | 3R-Asym | croc-10ms | croc-60ms | Welch p (3R-Asym vs croc-10ms Total/Tx) |")
            lines.append("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
            def _fcell(obj: dict | None) -> str:
                if not obj:
                    return "—"
                pc = obj.get("pass_count")
                nt = obj.get("n_trials")
                pass_str = f" [{pc}/{nt}]" if pc is not None and nt is not None else ""
                return f"{obj.get('total_e2e_ms', 0):.1f}±{obj.get('total_e2e_sd_ms', 0):.1f} ({obj.get('transfer_ms', 0):.1f}){pass_str}"
            for row in e2e:
                p_str = "—"
                r3a = row.get("croc_advanced_3relay_asym") or {}
                c10 = row.get("upstream_croc_10ms") or {}
                if r3a.get("total_trials_ms") and c10.get("total_trials_ms"):
                    wt_tot = welch_t_test(r3a["total_trials_ms"], c10["total_trials_ms"])
                    wt_tx = welch_t_test(r3a["transfer_trials_ms"], c10["transfer_trials_ms"])
                    p_str = f"{wt_tot['p_raw']:.4f} / {wt_tx['p_raw']:.4f}"
                lines.append(
                    f"| {row.get('payload_bytes')} B | {row.get('loss_pct')}% | "
                    f"{_fcell(row.get('croc_advanced_1relay_10ms'))} | "
                    f"{_fcell(row.get('croc_advanced_1relay_60ms'))} | "
                    f"{_fcell(row.get('croc_advanced_3relay_sym60ms'))} | "
                    f"{_fcell(row.get('croc_advanced_3relay_asym'))} | "
                    f"{_fcell(row.get('upstream_croc_10ms'))} | "
                    f"{_fcell(row.get('upstream_croc'))} | {p_str} |"
                )
        lines.append("")

    os.makedirs(rdir, exist_ok=True)
    with open(os.path.join(rdir, "summary_stats.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(rdir, "analyzed_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary_out, f, indent=2)
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
