# Đặc tả Kiến trúc, Phân tích Định lượng và Phòng vệ Đa đường — Phân hệ Lưới Đa Relay Chịu lỗi & Truyền Adaptive-FEC (Hướng 2, Dự án CROC_ADVANCED)

> **Tài liệu phục vụ:** Báo cáo Hội đồng Nghiên cứu Khoa học (NCKH) / Đồ án Chuyên đề và tài liệu tiền bản thảo chuẩn bị công bố cho phân hệ **Multi-Relay Adaptive-FEC Mesh (`pkg/relay_mesh`)** tích hợp liên thông với **Cloud DDR & WebTunnel (`pkg/ddr`, `pkg/rendezvous`)** trong `CROC_ADVANCED`.  
> **Cơ sở kiểm chứng:** Phiên bản hoàn thiện nâng cấp từ cấu trúc dự phòng bị động (*Active-Standby*) sang **truyền tải đa đường song song (*Active-Active Multipath*) kết hợp mã xóa Reed-Solomon `GF(256)` thích nghi, chọn đường chống tương quan, kiểm chứng hàng đợi chống Byzantine và định hình cell kích thước cố định**, toàn bộ số liệu M1–M4 đo trên giao diện loopback `127.0.0.1` sau khi chạy `go test -race`.

---

## Chương 1. Mô tả Tính năng, Kiến trúc Pipeline & Luồng Hoạt động

### 1.1. Tổng quan bài toán và phạm vi phân hệ

Trong mô hình `schollz/croc` gốc, toàn bộ dữ liệu đi qua một máy chủ Relay đơn lẻ, tạo ra điểm nghẽn cả về độ sẵn sàng (đứt phiên khi Relay gặp sự cố hoặc bị chặn giữa chừng) lẫn bề mặt phân tích lưu lượng (toàn bộ chuỗi gói tin và mẫu kích thước đổ dồn qua một luồng duy nhất). Phiên bản khung ban đầu của `pkg/relay_mesh/mesh.go` chỉ hỗ trợ chuyển mạch chủ động–bị động (*active-standby*) dựa trên nhịp tim định kỳ `1s` cố định và chọn nút dự phòng theo độ trễ thấp nhất (*min-RTT*).

Phân hệ Hướng 2 sau nâng cấp kết hợp với Hướng 1 vận hành theo 3 nguyên lý phối hợp:

1. **Làm ấm sẵn đa đường hầm WebTunnel không liên kết (`DialMesh` + `WebTunnelMeshTransport`):** Từ vé hẹn DDR chứa `M >= 2` địa chỉ Relay, phía khách quay số song song qua Giao thức Bảo mật Tầng Giao vận phiên bản 1.3 (Transport Layer Security 1.3 – TLS 1.3) kèm `SessionTicketsDisabled: true`, mỗi đường hầm dẫn xuất định danh `X-Croc-Session` tách biệt bằng HMAC-SHA256 và giữ kết nối mở sẵn ở chế độ *Proactive* trên đường hầm WebTunnel (hoặc bọc qua `ShapedConn` cell kích thước cố định `512 B`).
2. **Điều phối đa đường dựa trên Tương quan, Trạng thái Giao vận & Hàng đợi (`RelayMesh`):** Thay nhịp tim chu kỳ cứng bằng bộ lập lịch có nhiễu ngẫu nhiên (`HeartbeatJitter = 0,20`) và tắt ping thừa khi đang có luồng dữ liệu thật (`SuppressHeartbeatWhenActive`); thu thập trực tiếp kết quả giao/mất gói từ luồng dữ liệu (*in-band telemetry*) kết hợp hàm suy giảm quán tính, kiểm chứng chéo độ đầy hàng đợi `q` cõng trên khung `PONG` chống báo cáo láo Byzantine, và chọn tập Relay tối ưu dựa trên `SRTT`, loại giao vận (`quic`, `tcp-bbr`, `tcp-cubic`) cùng mức tương quan mất gói cặp `Pearson rho` và nhóm Hệ thống Tự trị (Autonomous System – AS).
3. **Truyền tải Adaptive-FEC `GF(256)` và Chuyển mạch không gián đoạn (`MultipathSession` + `fec.go`):** Dữ liệu chia thành khối `k` mảnh gốc và tự động bổ sung `r = min(k, ceil(alpha * sum(k_i * p_i)))` mảnh dư thừa (*parity shards*) bằng ma trận Cauchy hệ thống trên trường hữu hạn `GF(256)`, gắn mã băm SHA-256 trên từng mảnh; phát song song qua các Relay đa dạng kèm cơ chế truyền lại nhanh (*Fast Retransmit*) khi socket báo lỗi tức thì.

### 1.2. Đầu vào, Đầu ra và Luồng biến đổi qua các tầng

| Giai đoạn Pipeline | Đầu vào / Tham số | Biến đổi kỹ thuật & Cơ chế kiểm soát | Đầu ra / Trạng thái |
| :--- | :--- | :--- | :--- |
| **1. Thiết lập Đa Đường hầm (Hướng 1 -> Hướng 2)** | Vé DDR (`1..4` Relay), `wtKey`, tập SPKI Pin, `ShaperConfig` | `Client.DialMesh` bắt tay song song TLS 1.3 (`SessionTicketsDisabled: true`, kiểm `NotBefore`/`NotAfter` & SPKI Pin), sinh `DeriveRelaySessionID(wtKey, SessionID, addr, epoch)`, giữ kết nối ấm trong `WebTunnelMeshTransport` (tùy chọn bọc `ShapedConn`) | Tập `M >= 2` đường hầm độc lập sẵn sàng; `Ping/Pong` cõng `2 B` độ đầy `q in [0,1]` |
| **2. Giám sát & Chọn Lọc Chống Tương quan** | Chuỗi kết quả in-band, RTT, `QueueOccupancy`, `TransportKind`, `ASNGroup` | Cập nhật `SRTT`, `RTTVar`, `RTO = SRTT + 4*RTTVar`; làm mượt băng thông `EstimatedBW` (`alpha=0,25` khi tăng / `0,10` khi giảm); suy giảm PLR sạch sau mỗi 10 gói; đối chiếu chéo `ReportQueueFeedback`; loại nút cách ly và tính phạt `Pearson rho` + trùng ASN | Danh sách Relay khỏe được xếp hạng theo điểm tổng hợp `SelectMultipathRelays` |
| **3. Phân bổ Băng thông & Mã hóa Adaptive-FEC** | Khối dữ liệu `data`, số mảnh gốc `k`, hệ số `alpha = 2,0`, năng lực `cap` | Lập lịch phân bổ `k_i` có trọng số đảo điểm số (`buildWeightedSchedule`), tính phân bổ luồng công bằng max-min qua `WaterFillMaxMin` (`O(M log M)`), tính `L_hat = sum(k_i * p_i)` và `r = min(k, ceil(alpha * L_hat))`, mã hóa Cauchy RS `GF(256)` | `(k + r)` khung `FECShard` kèm tiêu đề nhị phân `56 B` và SHA-256 từng shard |
| **4. Truyền Song song, Fast Retransmit & Giải mã** | `(k + r)` `FECShard`, ngữ cảnh `ctx` | Phát đồng thời qua các đường hầm TLS 1.3 (`WriteMeshFrame`: `0x03 DATA`); nếu đường chính trả lỗi gửi, chuyển ngay sang Relay dự phòng (`FastRetransmits`); phía nhận loại mảnh sai SHA-256 như lỗi xóa, giải mã từ bất kỳ `k` mảnh sạch (hoặc giao `PartialShards` nếu `< k`) | Khối dữ liệu nguyên vẹn `100%` và vector `BlockStats` (`CodingRate`, `FastRetransmits`) |

### 1.3. Ánh xạ Cài đặt (*Implementation Traceability*)

| Thành phần kiến trúc | Tệp mã nguồn & Vị trí (`file:line`) | Hàm / Cấu trúc cài đặt chính |
| :--- | :--- | :--- |
| **CLI Tích hợp Hướng 1 + Hướng 2** | `cmd/croc_advanced/main.go:1-288` (`288` dòng) | `runDemo` (DDR + `DialMesh` 3 Relay + `MultipathSession`), `runBenchmark`, `runSend`, `runReceive` |
| **Lõi Mesh, Tương quan & Byzantine** | `pkg/relay_mesh/mesh.go:22-729` (`729` dòng) | `nextHeartbeatDelay` (jitter), `ProbeAll` (tắt ping thừa), `RecordDataOutcome` (in-band + suy giảm PLR), `ReportQueueFeedback`, `ComputeLossCorrelation`, `SelectMultipathRelays`, `evaluateActiveRelay` |
| **Mã xóa Cauchy RS `GF(256)` & Adaptive-FEC** | `pkg/relay_mesh/fec.go:17-417` (`417` dòng) | `cauchyCoeff`, `invertMatrixGF256`, `EncodeBlock`, `DecodeBlock` (chống giả mạo shard + `PartialShards`), `AdaptiveFECController` (Eq. 1–3) |
| **Điều tốc MARS, Water-Fill & SendBlock** | `pkg/relay_mesh/multipath.go:14-309` (`309` dòng) | `WaterFillMaxMin` (`O(M log M)`), `UpdateMARSRate` (MARS Alg. 1), `buildWeightedSchedule`, `MultipathSession.SendBlock` |
| **Giao vận Đa đường trên WebTunnel TLS 1.3** | `pkg/relay_mesh/webtunnel_transport.go:24-272` (`272` dòng) | `WebTunnelMeshTransport`, `WriteMeshFrame`/`ReadMeshFrame` (cõng `2 B` độ đầy `q`), `Ping`, `SendMessage`, `NewRelayMeshServerHandler` |
| **Bắt tay Đa Relay không liên kết (Hướng 1)** | `pkg/rendezvous/client.go:30-698` (`698` dòng) | `SessionTicketsDisabled: true`, `DeriveRelaySessionID`, `dialSingleRelay`, `DialMesh` |
| **Giới hạn Per-IP & Định hình Cell (Hướng 1)** | `pkg/rendezvous/webtunnel.go:26-731` (`731` dòng) & `pkg/rendezvous/shaper.go:15-175` (`175` dòng) | `MaxMimicryConnsPerIP = 16`, `clientRateKey` (IPv4 & `/64`), `acquireMimicrySlot`; `ShapedConn` (`Write`, `Read`, `WriteChaff`, token-bucket + `JitterMax`) |

### 1.4. Sơ đồ luồng tương tác Hướng 1 – Hướng 2

```text
  [Client: DDR + DialMesh]                   [Relay 1..M: WebTunnel TLS 1.3]            [Receiver / Callback]
     |                                         |     |     |                              |
     |-- 1. Join() DDR Epoch ----------------->|     |     | (SessionTicketsDisabled=true)|
     |== 2. DialMesh(): M TLS 1.3 song song ==>|====>|====>| X-Croc-Session_i tach biet   |
     |                                         |     |     |                              |
     |-- 3a. Ping (0x01) --------------------->|     |     | (bo qua neu dang truyen)     |
     |<-- 3b. Pong (0x02) + 2B q_quantized ----|     |     | [Check Byzantine -> Cach ly] |
     |                                         |     |     |                              |
  [MultipathSession.SendBlock(block, k=16)]    |     |     |                              |
     |-- SelectMultipathRelays (SRTT, rho, AS) |     |     |                              |
     |-- AdaptiveFEC: r = min(k, ceil(2*L_hat))|     |     |                              |
     |-- EncodeBlock RS GF(256) + SHA256/shard |     |     |                              |
     |-- 4. Striping DATA (0x03) ------------->|---->|---->|                              |
     |     (Relay_2 mat / sap socket)          |     |  X  |                              |
     |-- 5. Fast Retransmit (khi err!=nil) --->|---->|     |                              |
     |     (Hoac parities bu mat goi UDP/mang) |     |     |----------------------------->|
     |                                         |     |     | DecodeBlock(): loai shard sai|
     |                                         |     |     | SHA256 -> du k sach -> OK!   |
```

---

## Chương 2. Cơ sở Lý thuyết & Khoảng trống Thiết kế Đã Giải quyết

### 2.1. Tổng hợp 8 công trình nền tảng của Hướng 2

Hệ thống Hướng 2 kế thừa kết quả định lượng từ 8 nghiên cứu trong `docs/papers/huong_2_relay_mesh/` (chi tiết từng bài báo được trình bày trong [PHAN_TICH_8_BAI_BAO_VA_CAI_TIEN_HUONG_1_2.md](file:///run/media/wolf/W10/CROC_ADVANCED/docs/reports/huong_2_relay_mesh/PHAN_TICH_8_BAI_BAO_VA_CAI_TIEN_HUONG_1_2.md)):

1. **Adaptive-FEC bất phụ thuộc bộ lập lịch (Tsubaki et al., `arXiv:2607.14482v1`):** Chứng minh mã hóa RS trên lớp Datagram dựa vào phân bổ `k_i` quan sát và `L_hat = sum(k_i * p_i)`, `r = min(k, ceil(alpha * L_hat))` (`alpha = 2,0`) cắt giảm `31,3%` Avg OWD, `49,4%` p95 OWD và `52,9%` mất gói trên mạng 3 nhà mạng di động có tương quan mất gói yếu (`[-0,052..0,113]`).
2. **Kiểm soát luồng qua Middleware / QASM (Selvam & Kulkarni, `arXiv:2602.03354v1`):** Chỉ ra 4 lỗ hổng middlebox (DoS NAT, cân bằng tải 5-tuple, vượt Rate Limiter qua đổi cổng nguồn, tràn `conntrack`) và chứng minh đồng bộ trạng thái chủ động (*Proactive*, `< 1%`) hiệu quả hơn truy vấn bị động (*Reactive*, `~5%`), đồng thời cảnh báo rủi ro mất tính không liên kết `O-DCID`.
3. **Bề mặt lộ diện Time Delta & Chặn QUIC (Grübl et al., ACM ASIA CCS '25; Buchet & Pelsser, `arXiv:2410.06066v1`):** Cho thấy **khoảng thời gian liên gói (*Time Delta*)** chiếm `100%` trọng số phát hiện MLP; `4/5` hãng tường lửa khuyên chặn QUIC UDP/443; `3/5` giải mã MITM; đồng thời SNI hợp lệ là bắt buộc và `quic-go` trước đó thiếu migration ổn định.
4. **Sụp đổ HTTP/2 khi mất gói vs BBR & QUIC Hole Punching (Liu et al., `arXiv:2409.16267v3`; Liang et al., 2024):** Cho thấy HTTP/2 (Cubic/New Reno) chịu chậm gần `12×` ở `4%` loss/`50 ms` (`106 s` vs `15 s` của H3), BBR cải thiện HTTP/2 tới `90%` (`10 s`), và mất 1 gói handshake trên TCP gây RTO `>= 1 s` so với `~200 ms` của QUIC.
5. **Mạng lưới Đa đường MARS & Điều khiển Dự báo PredicTor (Li et al., `arXiv:2608.06101v2`; Döpmann et al., ACM TOIT '22):** MARS đề xuất cõng trạng thái hàng đợi, điều tốc đa trạng thái Algorithm 1 và Fast Retransmit phục hồi trong `~250 ms` nhưng dựa trên giả định forwarder không Byzantine; PredicTor chứng minh Định lý 1 công bằng max-min lồi (`F ~ 0,90`) và chỉ ra bài học: token bucket làm mờ vân tay trang web, nhưng bộ giải MPC nặng dễ bị DoS CPU và độ trễ quá ổn định có thể hỗ trợ tương quan thời gian đầu-cuối.

### 2.2. Các khoảng trống được xử lý từ `mesh.go` cũ

- **Gap M1 (*Active-Standby* lãng phí băng thông & không có FEC):** Phiên bản cũ chỉ gửi qua 1 `activeIndex`, không phục hồi được gói mất tức thời nếu không chờ timeout truyền lại.
- **Gap M2 (Nhịp tim cố định `1s` & Khe mimicry dễ cạn khi xoay cổng nguồn):** `time.NewTicker(1s)` tạo dấu vân tay chu kỳ lộ qua *Time Delta*; phía máy chủ WebTunnel thiếu giới hạn kết nối đồng thời theo IP nguồn nên prober đổi port dễ chiếm hết `256` khe mimicry.
- **Gap M3 (Lỗ hổng Byzantine & Chi phí giải tối ưu MPC):** Áp dụng trực tiếp báo cáo hàng đợi kiểu MARS vào Relay không đáng tin tạo lỗ hổng *blackhole spoofing* (báo `q ~ 0` giả để hút lưu lượng rồi hủy gói); đồng thời giải MPC bằng thư viện nặng tạo rủi ro DoS CPU.
- **Gap M4 (Chọn backup mù tương quan & `O-DCID` tĩnh):** Chọn dự phòng thuần `minRTT` dễ gom 2 Relay chung ISP/ASN cùng rớt đồng thời; dùng chung `X-Croc-Session` hoặc TLS Session Ticket liên Relay giúp đối thủ liên kết danh tính.

---

## Chương 3. Đóng góp Mới (*Contributions*) & So sánh Liên quan

### 3.1. Các đóng góp khoa học – kỹ thuật (3 trụ cột)

1. **Contribution 1 — Kiến trúc Tích hợp Đa Đường hầm Không liên kết & Kháng Chặn Giao thức (Hướng 1 -> Hướng 2):** Chúng tôi kết nối tầng điểm hẹn DDR vào đa đường hầm TLS 1.3 WebTunnel (`DialMesh`, `SessionTicketsDisabled: true`, dẫn xuất `DeriveRelaySessionID` tách biệt theo Relay và chu kỳ `300s`), bổ sung giới hạn per-IP `/64` (`MaxMimicryConnsPerIP`) chống cạn khe mimicry khi đổi cổng nguồn, và đóng khung `ShapedConn` cell cố định kèm điều tốc token-bucket và nhiễu thời gian giới hạn nhằm đối phó với phân loại độ dài, thủy vân và dấu vân tay *Time Delta*.
2. **Contribution 2 — Bộ Điều phối Đa Relay Active-Active Với Adaptive-FEC `GF(256)` & Chống Tương quan:** Chúng tôi hiện thực hóa mã xóa Reed-Solomon hệ thống trên `GF(256)` dùng ma trận Cauchy (bảo đảm khả nghịch mọi tập con `k` mảnh), kết hợp kiểm tra SHA-256 trên từng shard (loại shard giả mạo như mất mảnh), điều khiển dư thừa động theo công thức Bài báo 01 (`alpha = 2,0`) với suy giảm quán tính PLR, phân bổ max-min `WaterFillMaxMin` (`O(M log M)` thay cho MPC nặng của PredicTor), điều tốc MARS Algorithm 1 và thuật toán chọn tập Relay tránh tương quan mất gói (`Pearson rho` + tách ASN).
3. **Contribution 3 — Cơ chế Phòng vệ Hàng đợi Byzantine & Kiểm chứng Định lượng Loopback M1–M4:** Chúng tôi khắc phục giả định tin cậy không Byzantine của MARS bằng đối chiếu chéo `ReportQueueFeedback` tự động cách ly Relay báo láo trong `15s`, đồng thời xây dựng bộ thực nghiệm [eval_relay_mesh.go](file:///run/media/wolf/W10/CROC_ADVANCED/eval/eval_relay_mesh.go) chạy trên 3 máy chủ WebTunnel TLS 1.3 thật tại `127.0.0.1` đánh giá khôi phục vòng kín dưới mất gói `0%–10%` và sập `1/3` Relay, chọn đường chống tương quan, phát hiện Byzantine/port-rotation và benchmark thống kê 10 lần lặp.

### 3.2. Bảng so sánh định tính tính năng thiết kế (*Qualitative Feature Matrix*)

*Lưu ý:* Bảng dưới đây so sánh đặc tả thiết kế ở cấp hệ thống, không phải đánh giá xuyên hạ tầng trên Internet công cộng.

| Tiêu chí thiết kế | **`mesh.go` Baseline cũ** | **Adaptive-FEC MPQUIC (*Bài 01*)** | **MARS (*Bài 13*)** | **PredicTor (*Bài 14*)** | **`CROC_ADVANCED` Hướng 2 Nâng cấp** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Chế độ đa Relay** | *Active-Standby* (`1` nhánh phát) | *Active-Active* `3` đường LTE/5G | *Active-Active* ICN-over-UDP | Đơn đường mạch Tor nhiều chặng | **Active-Active** qua `M >= 2` WebTunnel TLS 1.3 làm ấm sẵn |
| **Chống mất gói & Sập nhánh** | Thăm dò `1s`, đợi `>= 3` lần lỗi mới đổi nhánh | RS SIMD theo khối, `r = min(k, ceil(2*L_hat))`, *Partial deliver* | Fast Retransmit `>= 350ms` & `>= 8` seq; ACK-window | TCP tin cậy từng chặng | **RS Cauchy `GF(256)` + SHA-256 từng shard + Fast Retransmit + suy giảm quán tính PLR** |
| **Kiểm soát nghẽn & Công bằng** | Không có (gửi thẳng) | Độc lập scheduler | Alg. 1 + cõng `q` trên gói Data | Định lý 1 MPC (IPOPT, tốn CPU) | **MARS Alg. 1 + `WaterFillMaxMin` `O(M log M)` (`548 ns/op`) + cõng `2 B q` trên PONG** |
| **Tin cậy Relay & Chống tương quan** | Không có (`minRTT` thuần) | Không có (chỉ quan sát `rho` liên đường) | Giả định forwarder không Byzantine | Tin cậy vòng trong; kẹt tương quan trễ đều | **Cross-check `ReportQueueFeedback` (cách ly `15s`) + `ComputeLossCorrelation` + tách ASN + `DeriveRelaySessionID` + `ShapedConn`** |
| **Khả năng vượt NGFW chặn UDP** | Phụ thuộc transport | Bắt buộc UDP/QUIC (`4/5` NGFW khuyên chặn) | UDP overlay | TCP | **Chạy mượt trên WebTunnel TLS 1.3 TCP (cổng 443), tùy chọn metadata QUIC/BBR** |

---

## Chương 4. Mô hình Đe dọa (*Threat Model*) & Phạm vi Áp dụng

### 4.1. Đối thủ và giả định phạm vi

- **Đối thủ quan sát mạng & tương quan luồng (*On-Path Observer & Flow Correlator*):** Quan sát gói tin trên từng chặng Relay (`1..M`), thu thập phân bố độ dài khung, chu kỳ nhịp tim (*Time Delta*), TLS Session Ticket hoặc `X-Croc-Session` để cố gắng liên kết các phiên của cùng người dùng hoặc đánh sập đồng thời các Relay dùng chung hạ tầng AS/ISP. Hệ thống đáp trả bằng: (i) tắt TLS Session Ticket và tách `DeriveRelaySessionID` theo từng Relay/Epoch; (ii) nhịp tim jitter ngẫu nhiên + tắt ping dư thừa; (iii) bọc `ShapedConn` cell kích thước cố định kèm token bucket; và (iv) phân tán mảnh RS qua các Relay khác ASN có tương quan `rho` thấp.
- **Đối thủ dò quét xoay cổng nguồn (*Port-Rotating Active Prober*):** Mở hàng loạt kết nối từ cùng 1 IP/tiền tố `/64` thay đổi source port để chiếm toàn bộ khe mimicry `MaxConcurrentMimicryConns`. Hệ thống áp giới hạn `MaxMimicryConnsPerIP = 16` ở tầng WebTunnel trả ngay `Connection: close` cho kết nối dư thừa.
- **Relay bán trung thực / Byzantine (*Untrusted or Byzantine Relay*):** Relay trung gian cố tình gửi thông số độ đầy hàng đợi giả (`q < 0,10`) khi đang hủy gói (`PLR > 15%`) hoặc bóp băng thông (`< 20%` ước lượng) nhằm hút mảnh dữ liệu (tấn công lỗ đen), hoặc giả mạo/sửa đổi payload mảnh FEC. Hệ thống phát hiện sai lệch thông qua đối chiếu thông lượng/PLR thực đo để cách ly Relay `15s`, đồng thời loại bỏ shard hỏng bằng SHA-256 từng mảnh và tái giải mã từ parity của các Relay sạch.
- **Giới hạn ngoài phạm vi:** Tương tự Hướng 1, mô hình không bảo vệ nếu máy khách đầu cuối bị kiểm soát hoàn toàn bởi mã độc/EDR hoặc nếu tường lửa doanh nghiệp bắt buộc giải mã MITM TLS bằng CA nội bộ (kết nối sẽ ngắt an toàn do SPKI Pinning).

### 4.2. Điều kiện biên áp dụng

1. Số mảnh trong một khối RS thỏa mãn `k >= 1, r >= 0, k + r <= 255`. Với tỷ lệ mất mảnh thực tế vượt quá tỷ lệ dư thừa `r / (k + r)`, khối chuyển sang chế độ *Partial Delivery* (chỉ thu được các mảnh gốc sạch, cần lớp trên yêu cầu bù lại khối).
2. Tốc độ suy giảm quán tính PLR (`0,80` mỗi `10` gói sạch liên tiếp) có hiệu lực khi đường truyền ổn định trở lại; trong giai đoạn chuyển tiếp mất gói tăng đột ngột, hệ số `alpha = 2,0` bảo vệ khoảng đệm gấp đôi kỳ vọng mất mảnh.

---

## Chương 5. Thực nghiệm Đối kháng Định lượng, Hiệu lực & Đạo đức Nghiên cứu

### 5.1. Thiết lập môi trường & Kiểm chứng phần mềm

Mọi kiểm thử và thực nghiệm chạy cô lập trên loopback `127.0.0.1` tại máy trạm **Linux `amd64` (Intel Core i7-6820HQ @ 2.70GHz, Go `1.27.4`)**. Sau chỉnh sửa cuối cùng, bộ kiểm thử đồng thời không *data race* đạt:
- `pkg/ddr`: **`25/25`** nhóm test PASS (**`86,2%`** coverage)
- `pkg/rendezvous`: **`18/18`** test PASS (**`87,0%`** coverage)
- `pkg/relay_mesh`: **`9/9`** test PASS (**`88,4%`** coverage)
- `go vet` và `go build` trên `./pkg/ddr ./pkg/rendezvous ./pkg/relay_mesh ./cmd/...`: mã thoát `0`, `0` cảnh báo.

### 5.2. Kết quả thực nghiệm M1–M4

#### 1) Thực nghiệm M1 — Phục hồi khối vòng kín trên 3 Relay TLS 1.3 WebTunnel (`k = 16`, `16 KB`/khối, `N = 100` khối/kịch bản)

Đánh giá hoàn toàn theo vòng kín (*closed-loop*): mỗi khối gửi qua `WebTunnelMeshTransport` thật trên `127.0.0.1`, sự kiện mất gói/sập Relay thực tế báo ngược vào `mesh.RecordDataOutcome` để bộ điều khiển Adaptive-FEC (`alpha = 2,0`) tự động cập nhật `r` không gán cứng trước.

| Kịch bản mạng (`N = 100` khối, `k = 16`) | Baseline (`1` Relay, No-FEC): Tỷ lệ khôi phục | Hardened (`3` Relay Adaptive-FEC): Tỷ lệ khôi phục | Parity TB (`r`) / Coding Rate | Baseline Latency (`Mean` / `p50` / `p95` ms) | Hardened Latency (`Mean` / `p50` / `p95` ms) | Fast Retransmits |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`0%` loss (Lý tưởng)** | **`100,0%`** | **`100,0%`** | `0,00` / `1,000` | `2,03` / `2,38` / `3,06` | **`1,88`** / `1,73` / `2,73` | `0` |
| **`2%` loss đều** | `70,0%` | **`90,0%`** (`+20%`) | `0,75` / `0,957` | `8,14` / `2,58` / `22,06` | **`4,35`** / `1,71` / `26,79` | `0` |
| **`5%` loss đều** | `46,0%` | **`93,0%`** (`+47%`) | `1,88` / `0,897` | `12,82` / `21,06` / `22,15` | **`3,81`** / **`1,95`** / `26,30` | `0` |
| **`10%` loss nặng** | `19,0%` | **`90,0%`** (`+71%`) | `3,50` / `0,823` | `18,01` / `21,51` / `22,50` | **`4,72`** / **`2,22`** / `26,82` | `0` |
| **Sập `1/3` Relay + `2%` loss** | `45,0%` | **`90,0%`** (`+45%`) | `0,99` / `0,945` | `12,53` / `20,07` / `22,17` | **`4,75`** / **`2,21`** / `27,29` | **`4`** |

*Finding M1:* Ở điều kiện không mất gói (`0%`), hệ thống tự động hạ `r = 0` (`CodingRate = 1,000`, `0%` dư thừa). Ở `5%–10%` mất gói, chỉ với `10%–18%` băng thông dư thừa (`CodingRate = 0,897` và `0,823`), Adaptive-FEC đa Relay nâng tỷ lệ hoàn chỉnh khối ngay lượt đầu từ `46% -> 93%` và `19% -> 90%`, đồng thời cắt giảm độ trễ trung vị `p50` gần **`10×`** (`21,51 ms -> 2,22 ms`) vì không phải chờ hết timeout khối. Trong kịch bản sập `1/3` Relay kèm `2%` loss, `FastRetransmits = 4` xử lý ngay ở nhịp đầu trước khi `RelayMesh` tự cô lập nhánh chết và giữ nguyên tỷ lệ khôi phục `90%`.

#### 2) Thực nghiệm M2 & M3 — Chọn Relay Chống Tương quan, Phòng vệ Byzantine & Per-IP Cap

| Thử nghiệm M2 & M3 | Thiết lập đo kiểm | Kết quả Baseline / Ngây thơ | Kết quả `CROC_ADVANCED` Nâng cấp |
| :--- | :--- | :--- | :--- |
| **M2 — Chọn 2 Relay khi `r1, r2` chung AS-A (`40%` sập cùng lúc) vs `r3` (AS-B, `10%` độc lập)** | `40` vòng huấn luyện lịch sử + `100` chu kỳ sập sự cố (`r1=10ms, r2=11ms, r3=16ms`) | `min-RTT` chọn `[r1, r2]` (`rho = 1,000`): **`40/100` lần sập kép cả 2 đường** | `SelectMultipathRelays` (`rho(r1,r3) ~ 0,000`) chọn **`[r1, r3]`**: **`0/100` sập kép (`100,0%` khả dụng)** |
| **M3a — Chống Relay Byzantine báo hàng đợi láo** | `100` lần báo `q = 0,02` khi PLR thực `30%` + `100` lần báo trung thực (`q = 0,25`) | Không phát hiện (tin cậy mù như MARS) | Phát hiện & cách ly **`100/100` (`100%`)** spoofing; **`0/100` (`0%`)** cảnh báo nhầm |
| **M3b — Chống xoay cổng nguồn chiếm khe mimicry WebTunnel** | Mở `40` kết nối đồng thời từ `127.0.0.1` vào máy chủ `MaxConcurrentMimicryConns=256, MaxMimicryConnsPerIP=16` | Chiếm toàn bộ `40/40` phiên giữ sống | Cho phép tối đa **`16/40`** kết nối giữ sống/IP; **`24/40`** đóng ngay (`Connection: close`), bảo toàn pool chung |

#### 3) Thực nghiệm M4 — Microbenchmark Thuần Go (`N = 10` lần lặp, `-benchtime=300ms`)

| Benchmark (`pkg/relay_mesh`, `N = 10`) | Mean ± SD | Median | Min .. Max | Bộ nhớ & Cấp phát TB |
| :--- | :---: | :---: | :---: | :---: |
| `BenchmarkGF256_EncodeDecode_8_4-8` (`64 KB`, `k=8, r=4`, mất `4` mảnh) | `1,384 ± 0,031 ms` | `1,378 ms` | `1,357 .. 1,468 ms` | `232.914 B/op`, `74 allocs/op` |
| `BenchmarkWaterFillMaxMin-8` (`8` luồng đồng thời) | `547,8 ± 11,9 ns` | `544,7 ns` | `533,5 .. 570,8 ns` | `280 B/op`, `5 allocs/op` |
| `BenchmarkAdaptiveFEC_SendBlock-8` (`16 KB`, `k=8`, `3` Relay mock) | `76,67 ± 2,68 µs` | `75,78 µs` | `74,98 .. 84,16 µs` | `44.379 B/op`, `67 allocs/op` |

*Finding M4:* Mã hóa kết hợp giải mã Cauchy RS `GF(256)` hoàn toàn bằng thư viện chuẩn Go đạt tốc độ khoảng `46,2 MB/s` cho khối `64 KB` kèm kiểm chứng SHA-256 trên từng mảnh; bộ phân bổ `WaterFillMaxMin` mất `547,8 ns/op` (`< 0,6 µs`), loại bỏ nguy cơ DoS CPU của các bộ giải MPC quy hoạch toàn phương.

### 5.3. Đánh giá Hiệu lực (*Threats to Validity*) & Giới hạn Tồn tại

- **Giá trị Nội tại (*Internal Validity*):** Thực nghiệm M1 sử dụng bộ phát tán có điều khiển `lossyWebTunnelTransport` trên cùng các máy chủ WebTunnel TLS 1.3 thật tại `127.0.0.1` (chủ đích mô phỏng mất gói UDP/datagram không hồi đáp ngay trên socket TCP để cô lập đóng góp khôi phục của RS parity so với truyền lại). Độ trễ vòng chờ giải mã (`deadline = 20–25 ms`) chỉ phản ánh ngưỡng đóng khung cục bộ trên loopback.
- **Giá trị Cấu trúc (*Construct Validity*):** Mô hình M2 giả định biết được nhóm ASN và lịch sử mất gói căn chỉnh (`40` mẫu); bài kiểm thử M3 xác thực đúng đắn logic `ReportQueueFeedback` và `MaxMimicryConnsPerIP` trên mô hình tấn công đã biết, chưa bao gồm đối thủ AI thích nghi tạo mẫu báo cáo `q` sát ranh giới ngưỡng phát hiện.
- **Giá trị Ngoại suy (*External Validity*):** Toàn bộ M1–M4 chưa chạy qua mạng LTE/5G thương mại nhiều nhà mạng hay hệ thống NIDS thương mại/Zeek/Suricata; tốc độ RS `46,2 MB/s` trên 1 nhân `GF(256)` thuần Go chưa tối ưu chỉ lệnh vector AVX2/NEON khi tải nhiều luồng gigabit.
- **Giới hạn & Định hướng tiếp theo:** (1) Bổ sung giao vận MPQUIC/UDP Datagram thực thụ kèm Happy-Eyeballs xuống WebTunnel TCP khi tường lửa chặn UDP; (2) Bổ sung `uTLS` vào `Client.Dial`/`DialMesh` để khép bề mặt JA3/JA4; (3) Triển khai thử nghiệm đối kháng trên mạng lab Docker/Mininet chạy Suricata & Zeek.

### 5.4. Xem xét Đạo đức Nghiên cứu (*Ethical Considerations*)

- **Tuân thủ Khung Menlo Report (*No Human Subjects / No PII*):** Toàn bộ dữ liệu kiểm thử là byte ngẫu nhiên tổng hợp (`crypto/rand`); dự án không thu thập, không phân tích lưu lượng người dùng thật hay thông tin định danh cá nhân (PII).
- **Cô lập Thử nghiệm:** Mọi phép đo M1–M4 và kiểm thử tích hợp 3 Relay chạy khép kín trên `127.0.0.1`, không phát gói thăm dò hoặc thử tải tới hạ tầng mạng công cộng bên ngoài.
- **Quản trị Phát hành (*Dual-Use Release Governance*):** Mã nguồn và bộ đánh giá [eval_relay_mesh.go](file:///run/media/wolf/W10/CROC_ADVANCED/eval/eval_relay_mesh.go) được cung cấp phục vụ kiểm chứng khoa học cơ chế chịu lỗi đa đường và nghiên cứu phòng thủ mạng trong môi trường lab cô lập.
