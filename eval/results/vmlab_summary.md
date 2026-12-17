# 6-VM KVM Distributed Evaluation Summary

## VM-E1: Scaling & Streaming Memory Profile

| Scenario | Pass | E2E Mean±SD (ms) | Tx Mean±SD (ms) | Goodput (Mbps) | Tx/Rx Peak RSS (MiB) |
| --- | --- | --- | --- | --- | --- |
| scaling_10m | 3/3 | 4047.66±42.29 | 3650.43±23.05 | 22.98±0.14 | 17.85 / 14.19 |
| scaling_25m | 3/3 | 8852.16±32.18 | 8434.66±30.65 | 24.86±0.09 | 21.81 / 14.12 |
| scaling_2m | 3/3 | 1452.41±72.38 | 1092.4±64.56 | 15.4±0.94 | 15.08 / 13.75 |
| scaling_512k | 3/3 | 982.65±4.26 | 631.38±3.27 | 6.64±0.03 | 13.54 / 12.79 |

## VM-E2: Real Multi-VM tc netem WAN Comparison (24 Mbps)

| Scenario | Pass | Startup (ms) | Transfer (ms) | Total E2E (ms) | Goodput (Mbps) |
| --- | --- | --- | --- | --- | --- |
| 10m_loss0_CROC_1R_Fast_ShapeOff | 5/5 | 395.06 | 4568.05±48.9 | 5002.29±50.75 | 18.37±0.2 |
| 10m_loss0_CROC_1R_Fast_ShapeOn | 5/5 | 398.29 | 6679.39±107.41 | 7117.08±110.58 | 12.56±0.2 |
| 10m_loss0_CROC_1R_Slow_ShapeOn | 5/5 | 601.2 | 7089.69±69.27 | 7730.67±71.11 | 11.83±0.11 |
| 10m_loss0_CROC_3R_Asym_ShapeOff | 5/5 | 670.8 | 6172.66±923.62 | 6897.65±899.03 | 13.82±1.94 |
| 10m_loss0_CROC_3R_Asym_ShapeOn | 5/5 | 609.53 | 7211.28±978.82 | 7861.08±980.91 | 11.81±1.69 |
| 10m_loss0_Upstream_Croc_10ms | 5/5 | 6.47 | 4237.98±7.21 | 4283.18±8.98 | 19.79±0.03 |
| 10m_loss0_Upstream_Croc_60ms | 5/5 | 6.01 | 5288.49±20.3 | 5333.89±19.23 | 15.86±0.06 |
| 10m_loss2_CROC_1R_Fast_ShapeOff | 5/5 | 439.13 | 7610.43±741.6 | 8089.24±694.32 | 11.11±1.07 |
| 10m_loss2_CROC_1R_Fast_ShapeOn | 5/5 | 393.4 | 7974.19±521.54 | 8406.48±521.74 | 10.55±0.67 |
| 10m_loss2_CROC_1R_Slow_ShapeOn | 5/5 | 803.07 | 46271.41±11414.31 | 47113.63±11502.39 | 1.92±0.56 |
| 10m_loss2_CROC_3R_Asym_ShapeOff | 5/5 | 631.47 | 10447.4±3013.0 | 11118.35±3009.82 | 8.6±2.51 |
| 10m_loss2_CROC_3R_Asym_ShapeOn | 5/5 | 636.94 | 9078.14±2206.59 | 9754.83±2280.27 | 9.61±1.93 |
| 10m_loss2_Upstream_Croc_10ms | 5/5 | 6.02 | 4571.91±579.39 | 4617.01±579.46 | 18.55±2.02 |
| 10m_loss2_Upstream_Croc_60ms | 5/5 | 6.06 | 13801.84±6008.15 | 13846.29±6007.94 | 6.84±2.27 |
| 2m_loss0_CROC_1R_Fast_ShapeOff | 5/5 | 393.29 | 1477.47±45.04 | 1913.72±42.52 | 11.36±0.35 |
| 2m_loss0_CROC_1R_Fast_ShapeOn | 5/5 | 390.0 | 1871.86±15.3 | 2302.1±11.65 | 8.96±0.07 |
| 2m_loss0_CROC_1R_Slow_ShapeOn | 5/5 | 598.59 | 2359.42±28.83 | 2999.67±48.01 | 7.11±0.09 |
| 2m_loss0_CROC_3R_Asym_ShapeOff | 5/5 | 592.64 | 1820.06±9.11 | 2457.4±12.63 | 9.22±0.05 |
| 2m_loss0_CROC_3R_Asym_ShapeOn | 5/5 | 592.08 | 1982.0±119.56 | 2621.64±122.03 | 8.49±0.49 |
| 2m_loss0_Upstream_Croc_10ms | 5/5 | 6.99 | 1225.75±19.66 | 1275.34±16.87 | 13.69±0.22 |
| 2m_loss0_Upstream_Croc_60ms | 5/5 | 6.34 | 2310.18±44.51 | 2355.18±44.29 | 7.26±0.14 |
| 2m_loss10_CROC_1R_Fast_ShapeOff | 4/5 | 442.17 | 5058.26±769.42 | 5550.2±761.43 | 3.37±0.46 |
| 2m_loss10_CROC_1R_Fast_ShapeOn | 5/5 | 420.37 | 5629.54±906.34 | 6089.74±996.65 | 3.04±0.44 |
| 2m_loss10_CROC_1R_Slow_ShapeOn | 5/5 | 786.42 | 37658.04±8933.23 | 38486.0±8981.53 | 0.47±0.15 |
| 2m_loss10_CROC_3R_Asym_ShapeOff | 5/5 | 1526.11 | 6921.11±3919.28 | 8487.31±5149.16 | 2.86±1.0 |
| 2m_loss10_CROC_3R_Asym_ShapeOn | 5/5 | 1049.76 | 9828.45±5870.48 | 10918.36±6024.42 | 2.11±0.93 |
| 2m_loss10_Upstream_Croc_10ms | 5/5 | 6.42 | 3152.24±1336.1 | 3199.58±1334.07 | 5.97±1.99 |
| 2m_loss10_Upstream_Croc_60ms | 5/5 | 6.25 | 8156.74±2273.62 | 8202.53±2273.67 | 2.18±0.57 |
| 2m_loss2_CROC_1R_Fast_ShapeOff | 5/5 | 378.47 | 1810.46±198.78 | 2229.47±197.78 | 9.36±1.11 |
| 2m_loss2_CROC_1R_Fast_ShapeOn | 5/5 | 425.61 | 2200.79±115.29 | 2669.38±126.5 | 7.64±0.38 |
| 2m_loss2_CROC_1R_Slow_ShapeOn | 5/5 | 590.04 | 6499.46±2282.14 | 7135.5±2276.23 | 2.87±1.06 |
| 2m_loss2_CROC_3R_Asym_ShapeOff | 5/5 | 662.27 | 1857.06±75.96 | 2562.7±233.24 | 9.05±0.36 |
| 2m_loss2_CROC_3R_Asym_ShapeOn | 5/5 | 585.51 | 2174.55±150.66 | 2801.17±151.76 | 7.75±0.54 |
| 2m_loss2_Upstream_Croc_10ms | 5/5 | 6.15 | 1560.26±452.31 | 1608.36±451.84 | 11.38±2.75 |
| 2m_loss2_Upstream_Croc_60ms | 5/5 | 6.66 | 3367.35±898.55 | 3413.77±899.14 | 5.25±1.28 |
| 2m_loss5_CROC_1R_Fast_ShapeOff | 5/5 | 429.79 | 3081.47±479.64 | 3550.5±556.57 | 5.55±0.83 |
| 2m_loss5_CROC_1R_Fast_ShapeOn | 5/5 | 474.05 | 3485.32±453.1 | 4000.06±465.7 | 4.87±0.59 |
| 2m_loss5_CROC_1R_Slow_ShapeOn | 5/5 | 842.09 | 17368.5±4379.25 | 18253.22±4072.84 | 1.01±0.24 |
| 2m_loss5_CROC_3R_Asym_ShapeOff | 5/5 | 873.04 | 3887.64±1720.81 | 4802.77±1950.79 | 5.1±2.28 |
| 2m_loss5_CROC_3R_Asym_ShapeOn | 5/5 | 834.78 | 3260.86±415.49 | 4135.22±578.07 | 5.2±0.59 |
| 2m_loss5_Upstream_Croc_10ms | 5/5 | 6.48 | 2301.39±558.36 | 2347.65±559.19 | 7.69±2.08 |
| 2m_loss5_Upstream_Croc_60ms | 5/5 | 6.21 | 4743.76±1181.52 | 4791.47±1180.53 | 3.73±0.98 |

### Welch t-test (CROC_3R_Asym_ShapeOn vs Baselines)

- `2m_loss0` vs `Upstream_Croc_10ms`: p_total=1.2e-05, p_transfer=0.000109
- `2m_loss0` vs `Upstream_Croc_60ms`: p_total=0.005793, p_transfer=0.002103
- `2m_loss0` vs `CROC_1R_Fast_ShapeOn`: p_total=0.004081, p_transfer=0.108334
- `2m_loss2` vs `Upstream_Croc_10ms`: p_total=0.002699, p_transfer=0.035563
- `2m_loss2` vs `Upstream_Croc_60ms`: p_total=0.203689, p_transfer=0.040144
- `2m_loss2` vs `CROC_1R_Fast_ShapeOn`: p_total=0.175369, p_transfer=0.76555
- `2m_loss5` vs `Upstream_Croc_10ms`: p_total=0.001097, p_transfer=0.016593
- `2m_loss5` vs `Upstream_Croc_60ms`: p_total=0.308266, p_transfer=0.045796
- `2m_loss5` vs `CROC_1R_Fast_ShapeOn`: p_total=0.695073, p_transfer=0.43806
- `2m_loss10` vs `Upstream_Croc_10ms`: p_total=0.044052, p_transfer=0.062412
- `2m_loss10` vs `Upstream_Croc_60ms`: p_total=0.387998, p_transfer=0.577672
- `2m_loss10` vs `CROC_1R_Fast_ShapeOn`: p_total=0.148032, p_transfer=0.185894
- `10m_loss0` vs `Upstream_Croc_10ms`: p_total=0.001229, p_transfer=0.002453
- `10m_loss0` vs `Upstream_Croc_60ms`: p_total=0.004497, p_transfer=0.011745
- `10m_loss0` vs `CROC_1R_Fast_ShapeOn`: p_total=0.165434, p_transfer=0.292191
- `10m_loss2` vs `Upstream_Croc_10ms`: p_total=0.005956, p_transfer=0.008612
- `10m_loss2` vs `Upstream_Croc_60ms`: p_total=0.21242, p_transfer=0.159113
- `10m_loss2` vs `CROC_1R_Fast_ShapeOn`: p_total=0.260787, p_transfer=0.331751

## VM-E3: Live Mid-Transfer Crash & Silent Blackhole Failover

| Scenario | Pass (Wilson 95% CI) | E2E Mean±SD (ms) | Tx Mean±SD (ms) |
| --- | --- | --- | --- |
| crash_sigkill_relay1_10m | 5/5 (100.0%, CI [56.55, 100.0]) | 13639.14±1013.42 | 13154.83±1009.43 |
| healthy_3r_10m | 5/5 (100.0%, CI [56.55, 100.0]) | 6880.83±1203.84 | 6357.93±1135.36 |
| silent_blackhole_relay1_10m | 5/5 (100.0%, CI [56.55, 100.0]) | 14895.14±2206.23 | 14159.33±2020.93 |
| upstream_croc_crash_10m | 0/5 (0.0%, CI [0.0, 43.45]) | 1687.69±476.76 | 1639.89±476.96 |

## VM-E4: Live virbr0 PCAP Wire Audit

- `shape_on`: sha_ok=True, tls13_eps=4, leaks=0+0, records=11050, mean=528.19B, median=529.0B, mode=529B (99.78%), overlap3R=0.9168
- `shape_off`: sha_ok=True, tls13_eps=4, leaks=0+0, records=1112, mean=4788.25B, median=86.0B, mode=86B (26.62%), overlap3R=0.9114
