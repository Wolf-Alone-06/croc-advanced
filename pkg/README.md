# BẢN ĐỒ KIẾN TRÚC MÃ NGUỒN CỐT LÕI (PKG)

Thư mục `pkg/` tuân thủ quy chuẩn đóng gói độc lập của Go Standard Project Layout. Toàn bộ kiến trúc đang hoạt động của `CROC_ADVANCED` tập trung vào **Hướng 1** và **Hướng 2**:

---

## 1. Hướng 1: Kênh Báo Hiệu Đám Mây & Điểm Hẹn Động (Cloud Rendezvous & DDR)
* [`pkg/ddr/`](./ddr/): Triển khai Dead Drop Resolver (DDR) đa kênh (DNS TXT/DoH RFC 8484 + RFC 2136/8945 TSIG, Cloudflare Worker Binary Wire KV), sinh tên miền phụ xoay vòng `300s` qua PBKDF2-HMAC-SHA256 + HKDF, mã hóa AEAD AES-256-GCM với đệm cụm `256B..1384B` và quét ứng viên chống *Same-`tot` RRset Shadowing*.
* [`pkg/rendezvous/`](./rendezvous/): Quản lý bắt tay TLS 1.3 (`SessionTicketsDisabled: true`, SPKI Pinning xoay vòng/thu hồi, kiểm hạn chứng chỉ), nâng cấp WebTunnel RFC 6455, ngụy trang HTTP/1.1 Keep-Alive `nginx/1.30.6` (`MaxKeepAlive = 1000`, `MaxMimicryConnsPerIP = 16`, chống Request Desync & Slowloris), dẫn xuất `X-Croc-Session` không liên kết liên Relay (`DialMesh`), và định hình cell kích thước cố định (`ShapedConn`).

---

## 2. Hướng 2: Lưới Đa Chuyển Tiếp Chịu Lỗi & Truyền Đa Đường (Multi-Relay Adaptive-FEC Mesh)
* [`pkg/relay_mesh/`](./relay_mesh/): Kết nối song song tới $M \ge 2$ Relay trên đường hầm WebTunnel làm ấm sẵn (`WebTunnelMeshTransport`), nhịp tim jitter ngẫu nhiên + in-band telemetry (`SRTT/RTTVar/RTO`, suy giảm quán tính PLR), kiểm chứng phản hồi hàng đợi chống báo cáo láo Byzantine, chọn Relay chống tương quan mất gói (`Pearson ρ` + tách ASN), mã xóa Reed-Solomon `GF(256)` với Adaptive-FEC ($\hat{L} = \sum k_i p_i, r = \lceil \alpha \hat{L} \rceil$), điều tốc MARS (Alg. 1) và phân bổ công bằng max-min kiểu PredicTor (`WaterFillMaxMin`).

---

*(Lưu ý: Các gói của Hướng 3 & Hướng 4 — `pkg/p2p_swarm/`, `pkg/streaming/`, `pkg/crypto_gpake/` — đã được tách khỏi `cmd/croc_advanced` và liệt kê để người dùng xác nhận dọn dẹp theo quy tắc an toàn).*
