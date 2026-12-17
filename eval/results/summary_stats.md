# CROC_ADVANCED Reproducible Statistical Summary

## E1 Constant-Scan Timing (Welch t-test + Bonferroni & Holm-Bonferroni)

| Group | n | Mean (ms) | SD (ms) | 95% CI (ms) |
|---|---:|---:|---:|---:|
| Pos0 | 20 | 0.188 | 0.005 | [0.185, 0.190] |
| Pos15 | 20 | 0.185 | 0.001 | [0.185, 0.186] |
| VarLen | 20 | 0.184 | 0.001 | [0.184, 0.185] |

| Pair | t | df | p_raw | p_bonf | p_holm | Cohen's d |
|---|---:|---:|---:|---:|---:|---:|
| Pos0_vs_Pos15 | 2.121 | 21.8 | 0.0455 | 0.1366 | 0.0911 | 0.671 |
| Pos0_vs_VarLen | 2.847 | 21.3 | 0.0096 | 0.0287 | 0.0287 | 0.900 |
| Pos15_vs_VarLen | 1.982 | 37.6 | 0.0548 | 0.1645 | 0.0911 | 0.627 |

## E4 Anti-Shadowing & Metadata Leakage

- `decoy_normalized_ciphertext_bytes`: `528`
- `v1_no_chunk_auth_multi_tot_recovered`: `100`
- `v1_no_chunk_auth_same_tot_recovered`: `100`
- `v1_no_chunk_auth_heavy_6_to_20_rec`: `100`
- `overflow_forged_chunks`: `80`
- `overflow_doh_max_wire_bytes`: `30476`
- `overflow_within_65535B_limit`: `True`
- `v1_no_chunk_auth_overflow_rec`: `0`
- `v2_chunk_auth_0xc2_overflow_rec`: `50`
- `v2_chunk_auth_0xc2_heavy_tot4_rec`: `100`
- `v2_chunk_auth_0xc2_heavy_tot2_rec`: `100`

## E3 Client JA3/JA4 & Server JA3S/JA4S + EncryptedExtensions ALPN

- `1_CROC_WebTunnelServer_Go_TLS` (go version go1.27.4 linux/amd64): JA3S=`f4febc55ea12b31ae17cfb7e614afda8`, JA4S=`t130200_1301_a56c5b993250`, EE_ALPN(h2,h1)=`http/1.1`, EE_ALPN(h1)=`http/1.1`
- `2_Real_NGINX_HTTP1` (nginx/1.30.6): JA3S=`f4febc55ea12b31ae17cfb7e614afda8`, JA4S=`t130200_1301_a56c5b993250`, EE_ALPN(h2,h1)=`http/1.1`, EE_ALPN(h1)=`http/1.1`
- `3_Real_NGINX_HTTP2` (nginx/1.30.6): JA3S=`f4febc55ea12b31ae17cfb7e614afda8`, JA4S=`t130200_1301_a56c5b993250`, EE_ALPN(h2,h1)=`h2`, EE_ALPN(h1)=`http/1.1`

## M1 Ablation (Seed-level Student-t 95% CI, n=5 seeds, df=4)

| Scenario | C1 1R-NoFEC FP% | C2 1R-FEC FP% | C3 3R-NoFEC FP% | C4 3R-FEC FP% | C4 Mean ms |
|---|---:|---:|---:|---:|---:|
| loss_0pct | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 8.80 |
| loss_2pct | 76.0% [64.9, 87.1] | 88.7% [83.9, 93.4] | 68.7% [55.4, 81.9] | 93.3% [90.4, 96.3] | 15.26 |
| loss_5pct | 46.7% [31.7, 61.6] | 89.3% [87.5, 91.2] | 52.7% [42.4, 63.0] | 92.0% [88.3, 95.7] | 17.68 |
| loss_10pct | 15.3% [4.2, 26.5] | 87.3% [83.9, 90.8] | 18.7% [10.6, 26.7] | 91.3% [86.6, 96.1] | 20.26 |
| burst_ge_5pct | 72.7% [65.9, 79.5] | 86.0% [84.1, 87.9] | 64.7% [53.5, 75.8] | 81.3% [72.8, 89.9] | 25.30 |
| burst_ge_10pct | 57.3% [45.5, 69.2] | 79.3% [73.9, 84.7] | 50.7% [32.1, 69.3] | 75.3% [69.1, 81.6] | 35.80 |
| outage_1of3_plus_2pct | 76.0% [64.9, 87.1] | 94.0% [92.1, 95.9] | 76.7% [70.8, 82.5] | 92.0% [87.3, 96.7] | 19.11 |
| outage_1of3_plus_burst_5pct | 72.7% [65.9, 79.5] | 88.7% [85.0, 92.4] | 66.7% [60.8, 72.5] | 86.0% [82.5, 89.5] | 27.93 |

## M3a Byzantine Detection
- Operating Point TPR: 83.00% [82.07, 83.93] | FPR: 0.00% [0.00, 0.00] | Pure-EWMA ROC AUC: 0.9995 | Out-of-Sample (5 new seeds): TPR=83.33%, FPR=0.00%, AUC=0.9992

## Kernel tc netem Results

- `netem_asym_rtt_loss_0pct`: 1R-NoFEC=100.0% (11.76 Mbps), 1R-FEC=100.0% (11.68 Mbps), 3R-FEC=100.0% (6.41 Mbps)
- `netem_asym_rtt_loss_2pct`: 1R-NoFEC=100.0% (10.15 Mbps), 1R-FEC=100.0% (10.13 Mbps), 3R-FEC=100.0% (5.81 Mbps)
- `netem_asym_rtt_loss_5pct`: 1R-NoFEC=91.7% (5.43 Mbps), 1R-FEC=95.8% (6.56 Mbps), 3R-FEC=95.8% (4.58 Mbps)
- `netem_asym_rtt_loss_10pct`: 1R-NoFEC=95.8% (5.89 Mbps), 1R-FEC=100.0% (7.71 Mbps), 3R-FEC=95.8% (3.02 Mbps)

## End-to-End CLI Comparison under tc netem (Mean ± SD ms)

| Payload | Loss | 1R-10ms | 1R-60ms | 3R-Sym60ms | 3R-Asym | croc-10ms | croc-60ms | Welch p (3R-Asym vs croc-10ms Total/Tx) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 524288 B | 0% | 1882.2±20.9 (1278.5) [10/10] | 2909.0±37.2 (2104.3) [10/10] | 2668.0±34.6 (1872.1) [10/10] | 2084.9±19.2 (1292.8) [10/10] | 776.0±9.7 (755.7) [10/10] | 1943.2±122.7 (1923.9) [10/10] | 0.0000 / 0.0000 |
| 524288 B | 5% | 6700.0±14039.2 (5868.3) [9/10] | 3891.7±1981.3 (2453.0) [10/10] | 3553.3±644.0 (2461.4) [10/10] | 2759.9±464.9 (1782.3) [10/10] | 1206.4±477.0 (1186.3) [10/10] | 2468.0±262.3 (2446.4) [10/10] | 0.0000 / 0.0093 |
| 524288 B | 10% | 11185.0±18263.0 (10531.3) [8/10] | 3863.1±1270.9 (2882.4) [10/10] | 5460.5±1744.3 (3847.9) [10/10] | 3935.4±1186.6 (2643.3) [10/10] | 1861.1±686.2 (1840.3) [10/10] | 3255.9±776.9 (3235.0) [10/10] | 0.0003 / 0.0296 |
| 2097152 B | 0% | 3059.3±19.6 (2463.0) [10/10] | 8618.8±13067.9 (7818.4) [9/10] | 3895.7±53.8 (3103.1) [10/10] | 2864.2±188.0 (2067.5) [10/10] | 1964.6±147.2 (1945.3) [10/10] | 3408.2±491.9 (3387.7) [10/10] | 0.0000 / 0.1237 |
| 2097152 B | 5% | 3504.6±477.7 (2712.0) [10/10] | 4993.6±607.4 (4033.8) [10/10] | 5867.8±2067.5 (4757.4) [10/10] | 4194.2±993.9 (3073.1) [10/10] | 2422.6±617.2 (2403.3) [10/10] | 3992.4±1095.9 (3973.6) [10/10] | 0.0002 / 0.0374 |
| 2097152 B | 10% | 8435.4±13081.2 (7654.0) [9/10] | 6267.6±898.7 (5074.6) [10/10] | 11464.9±12754.1 (9977.7) [9/10] | 6293.6±1672.2 (3957.1) [10/10] | 3071.4±859.6 (3050.2) [10/10] | 4705.3±1545.7 (4685.8) [10/10] | 0.0001 / 0.0605 |

