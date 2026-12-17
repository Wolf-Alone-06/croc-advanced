# Đặc tả Kiến trúc, Phân tích Đối kháng Định lượng và Giới hạn Hệ thống — Phân hệ Điểm hẹn Phân tán & Đường hầm Ngụy trang (Hướng 1, Dự án CROC_ADVANCED)

> **Tài liệu phục vụ:** Báo cáo Hội đồng Nghiên cứu Khoa học (NCKH) và tài liệu tiền bản thảo chuẩn bị công bố (SCImago Q1 / CORE A) cho phân hệ **Cloud Dead Drop Resolver (`pkg/ddr`)** và **Probe-Resistant WebTunnel (`pkg/rendezvous`)** thuộc dự án `CROC_ADVANCED`.  
> **Cơ sở kiểm chứng (Vòng 2 & Tích hợp Hướng 2):** Bản cập nhật đồng bộ toàn bộ vá bảo mật Vòng 2 (khóa chặt nhánh `InsecureSkipVerify` và kiểm hạn chứng chỉ TLS, chống *Same-`tot` RRset Shadowing*, xả cạn `64 KB` thân HTTP chống *Request Desync*, giới hạn Slowloris `60s / 256` kết nối, xác thực TSIG phản hồi RFC 8945, kiểm tra cờ DNS `QR/TC/RCLASS`, đồng bộ đa mirror Cloudflare Worker và công bố song song), bổ sung các cải tiến liên thông từ nghiên cứu Hướng 2 (`SessionTicketsDisabled: true`, `DeriveRelaySessionID` tách biệt liên Relay, quay số song song `DialMesh`, giới hạn theo IP nguồn `MaxMimicryConnsPerIP = 16` chống xoay cổng và định hình cell `ShapedConn`), đặt cấu hình mặc định **`MaxKeepAlive = 1000, KeepAliveJitter = 0`** khớp `keepalive_requests 1000` của **`nginx/1.30.6` thật**, thống kê **`N = 20` lần lặp** kèm kiểm định Welch's *t* / Mann-Whitney *U*, so sánh wire header/body với `/usr/sbin/nginx`, đo **JA3/JA4**, và đo Lượng thông tin Tương hỗ cả trên địa chỉ ngắn lẫn dài/IPv6.

---

## Chương 1. Mô tả Tính năng, Kiến trúc Pipeline & Luồng Hoạt động

### 1.1. Tổng quan bài toán và phạm vi phân hệ

Trong kiến trúc truyền tệp ngang hàng gốc `schollz/croc`, giai đoạn khám phá đối tác phụ thuộc vào một máy chủ báo hiệu cố định lắng nghe trên cổng `9009`. Cấu trúc tập trung này bộc lộ hai điểm nghẽn trước hệ thống lọc mạng: (i) cổng giao tiếp phi chuẩn và địa chỉ IP tĩnh dễ bị chặn trực tiếp; (ii) thiết bị dò quét chủ động (*Active Prober*) có thể kết nối vào trạm chuyển tiếp (*Relay*) để nhận diện phản hồi phi chuẩn web.

Phân hệ Hướng 1 giải quyết giai đoạn khởi tạo điểm hẹn không phụ thuộc IP báo hiệu tĩnh thông qua hai tầng phối hợp:

1. **Hòm thư chết Phân tán trên Đám mây (Dead Drop Resolver – DDR, gói `pkg/ddr`):** Lưu trữ và luân chuyển các **vé hẹn đã mã hóa xác thực** (*Encrypted Ticket*) với phần đệm cố định theo cụm kích thước lên hạ tầng hợp pháp sẵn có (DNS TXT Anycast / DNS qua HTTPS [DNS over HTTPS – DoH] và Serverless Key-Value Gateway) dưới định danh phụ giả ngẫu nhiên xoay vòng mỗi `300` giây.
2. **Đường hầm Ngụy trang Kháng Dò quét Chủ động (Probe-Resistant WebTunnel, gói `pkg/rendezvous`):** Đóng gói kênh báo hiệu/truyền tải vào kết nối WebSocket (RFC 6455) trên Giao thức Bảo mật Tầng Giao vận phiên bản 1.3 (Transport Layer Security 1.3 – TLS 1.3) cổng `443` kèm xác thực Khóa Công khai Thông tin Chủ thể (Subject Public Key Info – SPKI) SHA-256 Pinning (chỉ bỏ qua xác minh chuỗi CA khi có tập pin tường minh, bắt buộc kiểm tra thời hạn chứng chỉ, hỗ trợ xoay vòng và thu hồi pin), đồng thời giả lập hành vi máy chủ web NGINX có vòng lặp giữ sống HTTP/1.1 Keep-Alive (`1000` truy vấn/kết nối mặc định, chống Request Desync và Slowloris).

### 1.2. Đầu vào, Đầu ra và Đặc trưng Giao vận của Pipeline

Thay vì trích xuất đặc trưng học máy trên tập dữ liệu tĩnh, pipeline Hướng 1 biến đổi **tham số định danh phiên** và **cấu trúc vé hẹn** qua chuỗi biến đổi mật mã, định dạng nhị phân và khung giao vận nhằm kiểm soát các đặc trưng quan sát được trên đường truyền:

| Giai đoạn | Đầu vào / Tham số | Biến đổi mật mã & Đặc trưng giao vận lộ ra ngoài | Đầu ra / Trạng thái kế tiếp |
| :--- | :--- | :--- | :--- |
| **1. Dẫn xuất khóa theo Epoch** | Mật khẩu phiên (`passphrase`), chu kỳ `epoch = unix_now / 300` | Kéo giãn bằng Hàm Dẫn xuất Khóa theo Mật khẩu PBKDF2-HMAC-SHA256 (Password-Based Key Derivation Function 2 – PBKDF2, RFC 2898, `60.000` vòng) với salt cố định gắn ngữ cảnh ứng dụng (`ddr-v1-production-salt-2026` — do hai đầu cuối chưa trao đổi salt ngẫu nhiên trước bước tra cứu DNS), rút trích `MasterPRK` rồi mở rộng qua HKDF-SHA256 (RFC 5869) trên bản sao `prk` độc lập gắn `uint64_be(epoch)` | `encKey` (`32B`), `authKey` (`32B`) cô lập từng Epoch; `subKey` (`32B`); `subdomain` (`20` ký tự hex xoay mỗi `300s`); tẩy sạch toàn bộ backing array trong RAM |
| **2. Đệm cụm cố định & Mã hóa Vé** | Cấu trúc `Ticket` (`SessionID` 16B, `1..4` địa chỉ Relay, `RelayPubKey`, `PeerPubKey`, `ExpiresAt`, `FileHash`) | Đệm ngẫu nhiên lên **cụm cố định bội số `256` byte** (`256 / 512 / 768 / 1024 / 1280 B`, trần `MaxPlaintextSize = 1384 B` → tối đa `1400 B` ciphertext sau AES-GCM tag `16B`), mã hóa AEAD AES-256-GCM với Dữ liệu Xác thực Bổ sung (Additional Authenticated Data – AAD) <code>Version &#124;&#124; SessionID &#124;&#124; Subdomain</code>, bọc ngoài HMAC-SHA256 | Gói nhị phân Wire `63 + len(Ciphertext)` byte (trần `1463 B`); vé `1..4` Relay phổ thông (`20–30c`) đồng nhất ở `335 B` tổng, vé tên miền dài/IPv6 (`55–70c`) dồn thành 2 mức `335 B / 591 B` |
| **3. Phân phối & Lọc Đa kênh DDR** | `subdomain`, gói Wire, tập provider (`DNS TXT / DoH` + `Worker KV`), bí mật thu hồi | - *DNS/DoH:* `1..16` mảnh `1B header + <=180B` Base64URL; bản tin RFC 2136 UPDATE/DELETE + buffer `4096B` + xác thực TSIG hai chiều (RFC 8945); tra cứu DoH `POST application/dns-message` (RFC 8484) kiểm chặt cờ `QR=1, TC=0, RCLASS=1 (IN)`.<br>- *Serverless Worker:* Đẩy đồng thời lên chính + toàn bộ endpoint dự phòng bằng tải trọng nhị phân `application/octet-stream` trên TLS 1.3 (tắt chuyển hướng `3xx`, `X-DDR-Fetch-Auth`, `X-DDR-Revoke-Hash/Token`), kiểm tra byte `status == 0x00` ở phản hồi | Hợp nhất các biến thể mảnh trùng `(tot, idx)` (`<= 6` biến thể/mảnh, `<= 128` tổ hợp), quét `VerifyTicketHMAC` đủ danh sách, kiểm tra `TTL`, lọc SSRF và chống phát lại |
| **4. Bắt tay WebTunnel & Ngụy trang Keep-Alive** | Vé hợp lệ, `webTunnelKey` (`32B`), đường dẫn tĩnh hoặc động `/assets/v2/<16-hex>.js`, tập SPKI Pin & danh sách thu hồi | Yêu cầu `GET <path> HTTP/1.1 Upgrade: websocket` trên TLS 1.3 (`X25519 / CurveP256`, `SessionTicketsDisabled: true`), bọc `Host` IPv6 chuẩn `[addr]`, mang `X-Croc-Nonce` (`16B`), `X-Croc-Token`, `X-Croc-Session` (hoặc `DeriveRelaySessionID` tách biệt từng Relay ở `DialMesh`) | - *Hợp lệ:* `101 Switching Protocols` + `bufferedConn` (tùy chọn bọc `ShapedConn` cell cố định).<br>- *Thăm dò:* Vòng lặp Keep-Alive NGINX (`MaxKeepAlive = 1000, Jitter = 0`), xả cạn `<= 64 KB`, trần `60s / 256` chung & `MaxMimicryConnsPerIP = 16` |

### 1.3. Thứ tự các bước xử lý và Ánh xạ Cài đặt (*Implementation Traceability*)

Pipeline thực thi của Hướng 1 đi qua 6 bước tuần tự trong mã nguồn Go:

1. **Bước 1 — Tiền xử lý khóa & khởi tạo phiên:** Kiểm tra hợp lệ tham số đầu vào và lọc địa chỉ Relay qua bộ kiểm tra SSRF, sinh `SessionID` (`16B`), đặt hạn vé `TTL <= 60s` (`cfg.TTL`), rồi dẫn xuất bộ khóa theo Epoch hiện tại (`unix_now / 300`) thông qua `PBKDF2-HMAC-SHA256` (`60.000` vòng) và `HKDF-SHA256` trên bản sao PRK độc lập.
2. **Bước 2 — Đệm cụm cố định & phát hành song song đa kênh DDR:** Tuần tự hóa vé, chèn đệm bội số `256` byte (tới `1280 B`, trần cứng `MaxPlaintextSize = 1384 B` cho `1400 B` ciphertext tối đa), mã hóa AES-256-GCM kèm HMAC-SHA256 ngoài, rồi đẩy **song song qua goroutines + `sync.WaitGroup`** trong `MultiProviderResolver.PublishTicket` lên DNS TXT (kèm RFC 2136 + xác thực TSIG hai chiều RFC 8945, đệm nhận UDP `4096 B`) và Serverless Worker (**đẩy tới cả endpoint chính lẫn toàn bộ `FallbackEndpoints`** bằng Binary Wire + `X-DDR-Revoke-Hash`). Thành phần `hkdfReader.Zeroize()` tẩy sạch cả `r.prev` và toàn bộ mảng nền `fullBuf` khỏi RAM.
3. **Bước 3 — Tra cứu đối xứng 3 Epoch & ghép mảnh chống *Same-`tot` Shadowing*:** Bên nhận thử tuần tự `[epoch, epoch-1, epoch+1]` quanh ranh giới `300s` (lưu ý dung sai lệch đồng hồ hiệu dụng vẫn bị chặn trên bởi `TTL = 60s` của vé phát hành từ Bước 1). Tại tầng DNS/DoH (ưu tiên DoH RFC 8484 đa endpoint), hàm `parseTXTRecords` bắt buộc kiểm tra cờ phản hồi `QR == 1`, không cắt cụt `TC == 0` và `RCLASS == 1 (IN)`. Tiếp đó, `reassembleCandidates` lưu danh sách các biến thể mảnh phân biệt theo từng cặp `(tot, idx)` (`map[int]map[int][][]byte`, giới hạn `<= 6` biến thể/`idx` và `<= 128` tổ hợp toàn cục) để **không bị ghi đè mất mảnh thật khi kẻ tấn công chèn mảnh giả trùng `tot`**, rồi quét `VerifyTicketHMAC` qua toàn bộ ứng viên thay vì dừng sớm ở vị trí khớp đầu tiên.
4. **Bước 4 — Xác thực nội dung, chống phát lại & thu hồi theo năng lực riêng:** Từ `CloudflareWorkerProvider`, kiểm tra bắt buộc `status == 0x00` từ `UnmarshalFetchResponse` và phân biệt lỗi `403` vs `404`; giải mã AES-256-GCM, kiểm tra chặt kích thước cụm `256B` (hoặc trần `1384B`), kiểm tra `ExpiresAt <= now + 10m`, lọc lại SSRF, kiểm tra `SessionReplayCache`, và phát lệnh thu hồi tức thì nếu bật `AutoRevokeOnJoin` (`X-DDR-Revoke-Token` cho Worker và RFC 2136 Delete RRset `CLASS=ANY` cho DNS).
5. **Bước 5 — Bắt tay TLS 1.3, Khóa chặt Pinning/Hạn Chứng chỉ & nâng cấp WebTunnel:** Phía client khởi tạo TLS 1.3 (`SessionTicketsDisabled: true` ngăn ticket trở thành định danh theo dõi liên IP); `Client.Dial` và `DialMesh` dùng chung lõi `dialSingleRelay`, chỉ bật `InsecureSkipVerify = true` **khi có ít nhất một SPKI pin hợp lệ (`len(allowedPins) > 0 && RootCAs == nil`)**, tuyệt đối không bỏ qua kiểm tra CA hệ thống nếu danh sách pin rỗng ngay cả khi `revokedPins` khác rỗng. Bên trong `VerifyConnection`, ngoài việc từ chối `revokedPins` và đối chiếu `relayPinSets`/`relayPins`/`ticket.RelayPubKey`, client kiểm tra trực tiếp thời hạn hiệu lực chứng chỉ (`now.Before(cert.NotBefore) || now.After(cert.NotAfter)`). Sau đó client bọc IPv6 `Host` chuẩn `[...]` khi gửi WebSocket Upgrade RFC 6455 (với `DialMesh` tự động dẫn xuất `DeriveRelaySessionID` tách biệt cho từng Relay và Epoch `300s`); `WebTunnelServer` quét đủ `3` Epoch động và `5` bước `30s`, kiểm tra `seenNonces` giới hạn `100.000` mục, trả `101 Switching Protocols` và bàn giao `bufferedConn` (có thể bọc qua `ShapedConn` cell cố định và token-bucket pacing).
6. **Bước 6 — Ngụy trang Keep-Alive chuẩn NGINX, Chống Request Desync, Port Rotation & Slowloris:** Trước khi `Hijack()` và ở mỗi vòng lặp Keep-Alive tiếp theo, `drainRequestBody` xả cạn tối đa `64 KB` thân HTTP (`r.Body` / `nextReq.Body`); nếu yêu cầu có thân vượt `64 KB`, máy chủ trả mã `405`/`404` kèm `Connection: close` và **ngắt kết nối ngay để chặn HTTP Request Desync**. Mỗi kết nối mimicry chịu trần `MaxKeepAliveDuration = 60s`, tổng kết nối giữ sống đồng thời chịu giới hạn `MaxConcurrentMimicryConns = 256` kèm hạn mức **`MaxMimicryConnsPerIP = 16` theo địa chỉ IPv4 / tiền tố IPv6 `/64`** (`acquireMimicrySlot`, chống tấn công xoay cổng nguồn chiếm cạn khe mimicry), và ngưỡng truy vấn mặc định là `MaxKeepAlive = 1000, KeepAliveJitter = 0` trong `ModernNginxMimicryProfile`. Mọi đọc/ghi cấu hình (`SetProfile`, `SetEndpointPath`, `EnableDynamicPath`) được bảo vệ qua `sync.RWMutex`. Cuối phiên, hàm `Close()` trên mọi mô-đun xóa sạch bí mật trong RAM an toàn đa luồng.

| Thành phần kiến trúc | Tệp mã nguồn & Vị trí (`file:line`) | Hàm / Cấu trúc cài đặt chính |
| :--- | :--- | :--- |
| Dẫn xuất khóa, Padding & Zeroize | `pkg/ddr/crypto.go:20-446` (`446` dòng) | `pbkdf2SHA256`, `hkdfReader.Read`/`Zeroize` (`fullBuf` + `prev`), `DeriveDDRKeys`, `EncryptTicket`/`DecryptTicket` (`256B`..`1384B`), `VerifyTicketHMAC` |
| Giao thức Wire, Đa kênh & Replay | `pkg/ddr/resolver.go:22-541` (`541` dòng) | `AuthenticatedDDRProvider`, `ValidateRelayAddr`, `SessionReplayCache`, `MultiProviderResolver.PublishTicket` (song song `sync.WaitGroup`) |
| DNS TXT, DoH, TSIG & Lọc ứng viên | `pkg/ddr/dns_provider.go:29-1005` (`1.005` dòng) | `buildTXTQuery`/`parseTXTRecords` (`QR/TC/RCLASS`), `CheckCanary`, `appendTSIG`/`verifyResponseTSIG` (RFC 8945, đệm `4096B`), `reassembleCandidates` (`map[int]map[int][][]byte`), `FetchVerifiedTicket` |
| Serverless Worker Gateway | `pkg/ddr/cf_worker_provider.go:27-473` (`473` dòng) | `DeriveRevokeCapability`, `PublishTicket` đa mirror (`sync.RWMutex` + TLS 1.3), `fetchFromEndpoint` (kiểm tra `status == 0x00`, phân biệt `403/404`), `Close` |
| Máy khách Rendezvous & Đa Relay | `pkg/rendezvous/client.go:30-698` (`698` dòng) | `SessionTicketsDisabled: true`, `DeriveRelaySessionID`, `dialSingleRelay`, `Dial`, `DialMesh`, `negotiateWebTunnel` (IPv6 `[host]`) |
| Máy chủ WebTunnel & Keep-Alive | `pkg/rendezvous/webtunnel.go:26-731` (`731` dòng) | `ComputeWebTunnelToken`, `DeriveDynamicEndpointPath`, `ModernNginxMimicryProfile` (`1000`, `J=0`, `MaxMimicryConnsPerIP=16`), `drainRequestBody` (`64KB`), `acquireMimicrySlot`, `serveLegitimateMimicry` |
| Định hình Lưu lượng Cell Cố định | `pkg/rendezvous/shaper.go:15-175` (`175` dòng) | `ShaperConfig`, `ShapedConn` (`Write`, `Read`, `WriteChaff`, token-bucket pacing, bounded `JitterMax`) |

### 1.4. Sơ đồ luồng hoạt động từng bước

```text
  [Sender]                        [MultiProviderResolver]                    [Relay: WebTunnelServer]
     |                        (DNS TXT/DoH RFC8484 + Worker KV)                 (Port 443, TLS 1.3)
     |                                        |                                         |
     |-- 1. Announce(): TTL<=60s, PBKDF2(60k)>|                                         |
     |      Padding 256B..1384B + AEAD + HMAC |                                         |
     |      Song song WaitGroup: DNS TSIG     |                                         |
     |      + Primary & All Worker Mirrors -->|                                         |
     |                                        |                                         |
  [Receiver]                                  |                                         |
     |-- 2. Join() [epoch, epoch-1, epoch+1]->|  (dung sai bi chan boi TTL <= 60s)      |
     |<-- 3. Ung vien TXT/Wire ---------------|                                         |
     |      QR=1,TC=0,IN + Nhom (tot,idx)[]   |                                         |
     |      Quet du ung vien VerifyTicketHMAC |                                         |
     |      Decrypt + SSRF + ReplayCache      |                                         |
     |-- (AutoRevoke) DELETE + CLASS=ANY ---->|                                         |
     |                                                                                  |
     |== 4. Dial(): TLS 1.3 + No SkipVerify Bypass + Check NotBefore/After + SPKI Pin =>|
     |-- 5. GET <static | /assets/v2/xxx.js> HTTP/1.1 Upgrade: websocket -------------->|
     |      Host: [IPv6]|host, X-Croc-Nonce(16B), X-Croc-Token, X-Croc-Session         |
     |                                                  [probeCheck: quet du 3 Epoch &  |
     |                                                   5 steps +-60s, seenNonces OK]  |
     |<-- 6a. HTTP/1.1 101 Switching Protocols + bufferedConn (Zero-byte loss) ---------|
     |                                                                                  |
  [Bo do quet Don ket noi / Request Desync / Slowloris / Thich nghi]                   |
     |-- Req #1..#k (k <= 1000 J0 mac dinh) + body <= 64KB tren 1 ket noi TLS --------->|
     |<-- 6b. 200 (612B) / 404 (153B) / 405 (157B) thu tu header chuan nginx/1.30.6 --->|
     |-- POST > 64KB hoac vuot 60s / 256 active conn / k == 1000 / Connection: close -->|
     |<-- 6c. Connection: close + dong socket em dep (chong Desync & Slowloris) -------|
```

---

## Chương 2. Cơ sở Lý thuyết & Nền tảng Khoa học

### 2.1. Hệ thống 10 công trình nền tảng (CORE A\*/A & SCImago Q1)

Thiết kế của Hướng 1 được xây dựng dựa trên tổng hợp phân tích trực tiếp 10 công trình nghiên cứu thuộc 4 trục kỹ thuật trong thư mục `docs/papers/huong_1_rendezvous/`:

1. **Trục A — Điểm hẹn mô-đun hóa, Proxy phù du & Tấn công liệt kê (Papers 01, 05):**

    - **Bocovich et al. (USENIX Security '24, CORE A\*, Paper 01):** Giới thiệu kiến trúc *Snowflake* (~`35.000` người dùng đồng thời, `2,7 Gbit/s`) theo nguyên lý *Untrusted Messengers* và kênh điểm hẹn mô-đun hóa ~`1.500` byte. Báo cáo ghi nhận sự cố mất `~30%` người dùng vào ngày `01/03/2024` khi một nhà cung cấp Mạng Phân phối Nội dung (Content Delivery Network – CDN) ngừng hỗ trợ Domain Fronting, cũng như các đợt chặn tại Nga do vân tay `Pion DTLS` và Iran do quên bật `uTLS`, đồng thời áp dụng kiểm tra hai lớp chống SSRF.
    - **Chen et al. (ACM CCS '26, CORE A\*, Paper 05):** Thực nghiệm `48` ngày và mô phỏng `30` ngày chứng minh bộ dò quét chiếm chỉ `0,05%` lưu lượng vẫn có thể liệt kê `94,65%` bể proxy mở của Snowflake và đẩy tỷ lệ lỗi lên `86,16%`, trong khi chặn Top `1%` Hệ thống Tự trị (Autonomous System – AS) ảnh hưởng `< 2,5%` tên miền web Tranco. Kết quả này bác bỏ giả định an toàn của các Broker mở cho phép liệt kê proxy vô danh.

2. **Trục B — Giải mã Điểm hẹn Hòm thư chết & Triệt hạ ngang (Papers 02, 03):**

    - **Fuller et al. (ACM CCS '25, CORE A\*, Paper 02 – VADER):** Dùng thực thi biểu trưng (Concolic Execution trên S2E) phân tích `100.000` mẫu mã độc thu được `8.906` mẫu dùng DDR trên `7` dịch vụ web. Phát hiện then chốt: **0%** mẫu sử dụng AEAD với khóa bí mật ngoài băng; toàn bộ dùng phép biến đổi đơn giản (`XOR`, `Base64`, tách chuỗi) nên VADER triệt hạ được `94,4%` dead drop. VADER nêu rõ giới hạn bất lực khi tải trọng DDR được bảo vệ bằng AEAD có khóa không nhúng trong mã nhị phân.
    - **Yao et al. (USENIX Security '23, CORE A\*, Paper 03 – Marsea):** Phân tích `893` mẫu lạm dụng ứng dụng web, chứng minh kỹ thuật *Lateral Remediation* cho phép truy từ `1` đầu mối xóa dây chuyền `76` tài sản dùng chung danh tính/token, đồng thời tài sản không được thu hồi tồn tại trung bình `253` ngày (lên tới `1.812` ngày).

3. **Trục C — Hành vi Hạ tầng Serverless & Kiểm soát Truy cập (Papers 04, 06):**

    - **Liu et al. (ACM IMC '25, CORE A, Paper 04):** Khảo sát `531.089` hàm Serverless (Function as a Service – FaaS) trên `9` nền tảng trong `2` năm: AWS Lambda phân tán `10.914` IPv4 ingress, trả mã `403 Forbidden` cho hàm đã xóa, chiếm `50,56%` tổng lỗi `502 Bad Gateway`; đáng chú ý chỉ `0,13%` hàm đặt xác thực (`401`) dẫn tới `394` bí mật bị rò rỉ.
    - **Kang et al. (PoPETS '26, CORE A, Paper 06 – CensorLess):** Chứng minh hàm AWS Lambda chạy với ngưỡng `15` giây, cold start `4,56–>6` giây rồi ổn định `< 1` giây, chi phí `$0,27–$3,41/tháng`, áp dụng Private Mode chặn mọi IP nội bộ chống SSRF và cảnh báo rủi ro tấn công đốt tiền (Denial of Wallet – DoW) nếu điểm cuối công khai không có cơ chế xác thực.

4. **Trục D — Suy giảm Vi sai, Quét DoH đơn kết nối & Tương quan Luồng (Papers 07, 08, 09, 10):**

    - **Dong et al. (*Cybersecurity*, SCImago Q1, Paper 09 – E-DoH):** Thiết kế máy quét Internet quét toàn IPv4 cổng `443` chỉ trên **một kết nối TCP/TLS duy nhất** bằng cách thương lượng tuần tự giao thức/ALPN và 4 đường dẫn (`/dns-query` `76,99%`, `/` `20,94%`), đo được `~2%` resolver trả kết quả sai lệch so với canary; đồng thời xác nhận E-DoH bỏ sót các dịch vụ khóa theo `Host` riêng hoặc URI động bí mật (§8.2).
    - **Lee et al. (PoPETS '26, CORE A, Paper 08 – QUICstep):** Vượt bộ lọc SNI ở gói `Initial` và chỉ ra rủi ro tương quan danh tính khi giữ nguyên định danh kết nối (Connection ID – CID) không xoay vòng.
    - **Sun & Shmatikov (ACM IMC, CORE A, Paper 07):** Chứng minh đường hầm bọc giao thức không đồng nhất (như `DTLS application_data` của WebRTC xen với `DTLS-SRTP`) dễ bị đánh sập bằng hủy gói chọn lọc dựa trên tiêu đề rõ mà không cần học máy hay gây hại cho Discord/Google Meet.
    - **Seo et al. (IEEE INFOCOM '25, CORE A\*, Paper 10 – MUFFLER):** Hạ tỷ lệ phát hiện đúng của tấn công tương quan DeepCorr từ `100%` xuống `1%` với phụ phí `< 1%` nhờ xáo trộn đa kết nối, nhưng nhấn mạnh điểm mù khi chỉ có `N = 1` kết nối mà không che giấu độ dài gói tin.

### 2.2. Các khoảng trống (*Literature Gaps*) và Bài toán Kế thừa

- **Gap G1 (Bảo mật tải trọng & Vòng đời tài sản DDR):** Thiếu bảo vệ AEAD khóa ngoài băng (*VADER*), thiếu tách quyền thu hồi theo từng vé (tránh *Lateral Takedown* trong *Marsea*) và thiếu xác thực đầu vào chống DoW (*Liu et al.*, *CensorLess*).
- **Gap G2 (Phụ thuộc đơn kênh, Tiêm bản ghi & Kênh phụ định thời):** Dễ sập đồng loạt như sự cố `30%` của *Snowflake* nếu chỉ bám một hạ tầng; bản tin phân mảnh DNS TXT thiếu kiểm chứng HMAC dễ bị tiêm mảnh giả `tot = 1` (*RRset Shadowing*), và nếu thoát sớm khi kiểm tra nhiều ứng viên sẽ bộc lộ vị trí ứng viên thật qua thời gian phản hồi.
- **Gap G3 (Lỗ hổng Keep-Alive trước prober đơn kết nối & đối thủ thích nghi):** Active prober kiểu *E-DoH* tái sử dụng một socket TLS cho nhiều truy vấn HTTP tuần tự; máy chủ ngụy trang khai báo `Connection: keep-alive` nhưng ngắt kết nối sớm, hoặc cắt tại ngưỡng cố định quá thấp (như `100`), sẽ bị đối thủ thích nghi nhận diện khi gửi vượt ngưỡng so với NGINX hiện đại (`keepalive_requests 1000`).
- **Gap G4 (Rò rỉ độ dài vé, Xoay vòng khóa SPKI & Giả định Bootstrap):** Vé thay đổi độ dài tuyến tính theo số lượng Relay (`1..4`) làm rò rỉ siêu dữ liệu cấu trúc; pin SPKI tĩnh thiếu cơ chế xoay vòng và thu hồi khi khóa bị lộ. Đồng thời, giống hầu hết hệ thống điểm hẹn có xác thực (và kế thừa mô hình kênh kiểm soát bảo mật ban đầu), bài toán **trao đổi bí mật khởi tạo ngoài băng (*Out-of-Band Bootstrap*)** nằm ngoài phạm vi tầng DDR.

---

## Chương 3. Đóng góp Mới (*Contributions*) & So sánh Công trình Liên quan

### 3.1. Các đóng góp khoa học – kỹ thuật (Phạm vi trung thực)

Thay vì gộp chỉ số kiểm thử phần mềm (`coverage %`), chi tiết tên hàm hoặc bản đồ kế hoạch tương lai vào phần tuyên bố đóng góp, các đóng góp của nghiên cứu này chỉ giữ đúng **3 trụ cột** tách bạch rạch ròi giữa **tích hợp giải quyết khoảng trống đã công bố** và **cơ chế/bằng chứng thực nghiệm mới**:

1. **Contribution 1 — Kiến trúc Tích hợp DDR Đa kênh Chịu lỗi, Kháng Truy vết Ngang và Kháng Tiêm Bản ghi Trùng `tot`:** Chúng tôi thiết kế và hoàn thiện hệ thống điểm hẹn hợp nhất DNS TXT/DoH (RFC 8484 + TSIG hai chiều RFC 8945 + kiểm tra cờ `QR/TC/RCLASS`) với Serverless Binary Wire KV (đẩy đồng thời đa mirror, kiểm tra trạng thái Wire), kết hợp dẫn xuất khóa cô lập theo chu kỳ `300s` (kèm bản sao PRK độc lập và tẩy sạch toàn bộ mảng nền trong RAM), đệm cụm cố định bội số `256B` tới trần `1384B` (triệt tiêu hoàn toàn rò rỉ độ dài tên miền ngắn và giảm 50% thông tin rò rỉ trên địa chỉ IPv6/tên miền dài), hợp nhất tổ hợp mảnh trùng `(tot, idx)` chống cả *multi-`tot`* lẫn *same-`tot` RRset Shadowing*, và thu hồi theo năng lực riêng từng vé. Thiết kế này giải quyết trực tiếp hai khoảng trống thực nghiệm từ *VADER* (`8.906` mẫu) và *Marsea* (`76` tài sản dùng chung), không tự nhận phát minh nguyên thủy mật mã mới.
2. **Contribution 2 — Cơ chế Ngụy trang HTTP/1.1 Keep-Alive Chuẩn NGINX Chống Prober Đơn kết nối, Request Desync và Slowloris:** Chúng tôi đề xuất cơ chế bắt tay WebTunnel (`300s` xoay vòng URI động, tập SPKI Pin xoay vòng/thu hồi không bỏ qua xác thực CA khi rỗng pin và có kiểm tra `NotBefore`/`NotAfter`) phối hợp tầng ngụy trang giao thức HTTP/1.1 Keep-Alive đồng bộ với hành vi mặc định `keepalive_requests 1000` (`KeepAliveJitter = 0`) và đúng thứ tự tiêu đề trên đường dây của `nginx/1.30.6`, đồng thời bổ sung xả cạn thân gói `<= 64 KB` chống *HTTP Request Desync* và trần tài nguyên `60s / 256` kết nối đồng thời chống Slowloris nhằm đối phó trực tiếp với kỹ thuật dò quét đơn-kết-nối đa truy vấn (*E-DoH*, Dong et al.) và đối thủ thích nghi.
3. **Contribution 3 — Đánh giá Thực nghiệm Đối kháng Có Đối chứng và Phân tích Bề mặt Lộ diện Thống kê:** Chúng tôi xây dựng gói hiện vật tái lập (`eval/eval_prober.go`, `eval/measure_ja3_ja4.py`) đánh giá trực tiếp trên `127.0.0.1` cùng máy chủ **`nginx/1.30.6` thật**: đối chứng thứ tự tiêu đề wire và kích thước thân gói (`404`/`405` khớp 100%, `200` sai khác đúng `3B` do nội dung tĩnh `index.html`), so sánh độ cắt Keep-Alive `Jitter = 0` vs `Jitter = ±120`, chạy kiểm định Welch's *t* / Mann-Whitney *U* trên `N = 20` mẫu độc lập (chỉ ra trung thực phần phụ thuộc độ dài `VarLen` và nhiễu `224 B/op`), đo Lượng thông tin Tương hỗ trên cả địa chỉ ngắn (`0,0000 bits`) lẫn dài/IPv6 (`1,0000 bit` khi tràn cụm `256B -> 512B`), kiểm chứng `100/100` khôi phục *same-`tot` poisoning*, và định lượng dấu vân tay TLS `ClientHello` (**JA3/JA4**).

### 3.2. Bảng so sánh định tính tính năng thiết kế (*Qualitative Feature Matrix*)

*Lưu ý phương pháp luận:* Bảng dưới đây thực hiện **so sánh định tính theo đặc tả kiến trúc (*qualitative feature comparison*)**, không phải so sánh tỷ lệ phát hiện thực nghiệm trên cùng hạ tầng mạng Internet công cộng.

| Tiêu chí thiết kế | **`schollz/croc` (Baseline)** | **Snowflake (*USENIX '24*)** | **CensorLess (*PoPETS '26*)** | **DDR điển hình (*VADER '25 / Marsea '23*)** | **`CROC_ADVANCED` (Hướng 1 Vòng 2)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cơ chế điểm hẹn** | Relay tĩnh cố định cổng `9009` | Broker HTTPS (Domain Fronting / AMP / SQS) | AWS Lambda URL + Resource Tag migration | Paste / Web text đơn kênh | Đa kênh DDR đẩy song song (DNS TXT/DoH + đa mirror Worker KV Binary Wire), xoay `300s` |
| **Bảo vệ tải trọng & Chống vét cạn** | PAKE trên máy chủ trung gian | Không bí mật chia sẻ (Broker mở, thực nghiệm CCS '26 bị liệt kê `94,65%`) | TLS + Ed25519 ở Private Mode | Khóa nhúng cứng (`0%` AEAD ngoài băng) | PBKDF2 (`60k`) + HKDF Epoch + AES-256-GCM AAD + đệm `256B..1384B` + chống *same-`tot`* (`100/100`) |
| **Thu hồi & Chống truy vết ngang** | Không có | Proxy tự hết phiên | Refresher thu hồi toàn hàm theo chu kỳ | Token đơn tĩnh (1 manh mối gỡ `76` tài sản; tồn dư TB `253` ngày) | Thu hồi tức thì sau Join + Capability từng vé (`SHA-256`) + RFC 2136 Delete `CLASS=ANY` (TSIG hai chiều) |
| **Ngụy trang HTTP Keep-Alive (Port 443)** | Không có (banner rõ) | WebRTC `DTLS` + `Pion` (bị Nga lọc vân tay) | API HTTPS Gateway; chưa ngụy trang Keep-Alive đa truy vấn | Không áp dụng ở tầng truyền tải | NGINX Mimicry (`1000`, `J=0` mặc định khớp `1.30.6`; tùy chọn jitter), chống Desync `64KB` & Slowloris `60s/256` |
| **Xác thực Relay & Pinning** | TLS tùy chọn, không pin khóa | Xác thực dấu vân tay DTLS trong SDP + 2 chốt SSRF | Private Mode chặn IP nội bộ chống SSRF | Không áp dụng | TLS 1.3 bắt buộc + SPKI Pin xoay vòng/thu hồi (không skip CA khi rỗng pin, kiểm hạn cert) + IPv6 `Host` |

---

## Chương 4. Mô hình Đe dọa (*Threat Model*) & Phạm vi Áp dụng

### 4.1. Đối thủ tĩnh, đối thủ thích nghi và giả định ngoài phạm vi

- **Đối thủ trên đường truyền (*On-Path Censor / Network Monitor*):** Quan sát toàn bộ lưu lượng (IP, cổng `443`, SNI, vân tay TLS `ClientHello` JA3/JA4, bản tin DNS UDP:53 rõ, kích thước và thời gian gói tin), tiêm bản ghi DNS giả kể cả bản ghi **trùng tổng mảnh `tot` (*Same-`tot` RRset Shadowing*)**, thay đổi thông số/cố tình gây lỗi giải mã hoặc chặn IP/tên miền công khai trong giới hạn thiệt hại phụ. Đối thủ hiểu biết **white-box về mã nguồn và định dạng giao thức** `CROC_ADVANCED`, nhưng **black-box về các bí mật phiên**.
- **Đối thủ dò quét chủ động & thích nghi (*Active & Adaptive Prober*):** Gửi tuần tự nhiều truy vấn HTTP trên một kết nối TLS (kiểu *E-DoH*), gửi yêu cầu `POST` thân lớn (`> 64 KB`) nhằm kích hoạt **HTTP Request Desync**, giữ kết nối nhàn rỗi/đồng thời để tấn công **Slowloris**, đồng thời **thích nghi bằng cách đo ngưỡng cắt keep-alive qua nhiều kết nối (`>= 2` phiên)** để kiểm tra độ lệch chuẩn so với hành vi chuẩn `keepalive_requests 1000` (`SD = 0`) của NGINX thật, hoặc đo thời gian phản hồi nhằm suy đoán vị trí vé hợp lệ trong RRset. Giao thức đáp trả bằng ngưỡng mặc định `1000` (`Jitter = 0`), xả cạn body `64 KB`, trần `60s / 256` kết nối, và quét đủ toàn bộ danh sách ứng viên/cửa sổ HMAC.
- **Giả định ngoài phạm vi (*Out-of-Scope Bootstrap Assumption*):** Tương tự hầu hết các hệ thống điểm hẹn có xác thực, Hướng 1 **giả định các bí mật khởi tạo (`passphrase`, `webTunnelKey`, khóa công khai Relay ban đầu) đã được trao đổi trước qua một kênh an toàn ngoài băng**. Nếu kênh bootstrap ban đầu bị xâm phạm hoặc thiết bị đầu cuối bị đọc bộ nhớ trước khi xóa RAM, lớp bảo vệ mật mã tầng DDR mất hiệu lực.

### 4.2. Điều kiện biên và Giới hạn Áp dụng (*Boundary Conditions & Applicability Limits*)

| Phân loại | Điều kiện cụ thể | Hệ quả hành vi & Ghi chú kỹ thuật |
| :--- | :--- | :--- |
| **Điều kiện vận hành theo thiết kế** | 1. Có ít nhất một kênh DDR hoạt động tới hạ tầng DNS/DoH/Worker chưa bị chặn hoàn toàn.<br>2. Sai số đồng hồ NTP hiệu dụng giữa Sender và Receiver bị **chặn trên bởi `TTL <= 60s` của vé phát hành** (dù `Client.Join` thử 3 chu kỳ `[epoch, epoch-1, epoch+1]` quanh ranh giới `300s`); cửa sổ WebTunnel chấp nhận `±60s` (`[-2, +2]` bước `30s`).<br>3. Đầu cuối sở hữu bí mật bootstrap hợp lệ, chứng chỉ Relay còn hạn (`NotBefore <= now <= NotAfter`) và SPKI Pin chưa bị thu hồi. | Giao thức vận hành an toàn theo nguyên tắc *fail-closed*, đảm bảo vé ngắn giữ kích thước `335 B` (`0` bit MI), vé tên miền dài/`IPv6` giới hạn trong `2` mức `335 B / 591 B`, loại cả bản ghi tiêm trùng `tot` lẫn khác `tot`, và ngắt sạch kết nối `POST > 64 KB` hoặc Slowloris. |
| **Giới hạn áp dụng & Trường hợp ngoài phạm vi** | 1. **Chặn theo danh sách trắng tuyệt đối (*Strict Allowlist Censorship*):** Khi biên mạng chỉ cho phép lưu lượng ra một tập IP/tên miền nội bộ định trước (tình huống đã ghi nhận trong thực tế ở một số quốc gia), kết nối TLS tới hạ tầng Relay/CDN ngoài sẽ bị ngắt từ tầng định tuyến bất kể ngụy trang ứng dụng.<br>2. **Lọc dấu vân tay TLS `ClientHello` (JA3/JA4):** Phiên bản hiện hành dùng `crypto/tls` chuẩn Go (`231–258 B`), chưa tích hợp `uTLS`; kết nối có thể bị phân loại ở bước `ClientHello` trước khi chạm tới lớp HTTP WebTunnel (định lượng chi tiết ở E3).<br>3. **Đánh đổi KDF (`PBKDF2` vs `Argon2id`) & Salt cố định:** Dùng `PBKDF2-HMAC-SHA256` (`60.000` vòng) với salt cố định gắn miền `ddr-v1-production-salt-2026` (vì không có trường salt ngẫu nhiên gửi trước tra cứu DNS) là **hạn chế đã biết (*known limitation*)**, yếu hơn `Argon2id` trước tấn công GPU/ASIC do ràng buộc môi trường offline không tải `golang.org/x/crypto`.<br>4. **Tương quan luồng dữ liệu dài (`N = 1`) & Kênh phụ theo độ dài ciphertext:** Che giấu lưu lượng truyền tệp lớn sau bắt tay thuộc **Hướng 2 (`pkg/relay_mesh`)**; dù số ứng viên HMAC được quét hằng số (`16`), tổng thời gian vẫn tỷ lệ với tổng kích thước byte ứng viên (`VarLen` ở E1). | Khi đứng độc lập chưa kết hợp `uTLS` và Hướng 2, Hướng 1 chỉ kiểm soát bề mặt lộ diện ở **tầng thông điệp DDR và tầng ứng dụng HTTP của Relay**, không khẳng định chống lại lọc whitelist hay phân loại JA3/JA4/đa luồng. |

---

## Chương 5. Thực nghiệm Đối kháng Định lượng, Hiệu lực & Đạo đức Nghiên cứu

### 5.1. Thiết lập môi trường & Kiểm chứng phần mềm (Thống kê `N = 20` lần lặp)

Mọi thử nghiệm được thực thi cô lập trên giao diện hoàn ngược `127.0.0.1` tại máy trạm **Linux `amd64` (Intel Core i7-6820HQ @ 2.70GHz, Go `1.27.4`, `nginx/1.30.6`, `OpenSSL 3.6.5`, `curl 8.23.0`, `Python 3.14.10`)**. Sau hoàn tất toàn bộ vá bảo mật Vòng 2 cùng các cải tiến tích hợp Hướng 2, lệnh kiểm tra tĩnh và kiểm thử đồng thời (`go vet`, `go build`, `go test -count=1 -race -cover ./pkg/ddr ./pkg/rendezvous ./pkg/relay_mesh ./cmd/...`) đều đạt trạng thái xanh tuyệt đối không có *data race*: `pkg/ddr` đạt **`25/25` nhóm kiểm thử** (`86,2%` statement coverage), `pkg/rendezvous` đạt **`18/18` kiểm thử** (`87,0%` statement coverage), và `pkg/relay_mesh` đạt **`9/9` kiểm thử** (`88,4%` statement coverage). *(Ghi chú: Bộ benchmark vi mô E1 bên dưới được thu thập trên cùng máy trạm ngay trước bước thêm `DialMesh`/`ShapedConn`, các hàm DDR và `probeCheck` đo trong E1 không đổi về thuật toán).*

Bảng dưới đây thống kê **`20` lần lặp độc lập (`-count=20 -benchtime=500ms`)** cho các phép đo vi mô (thực nghiệm E1):

| Benchmark (`N = 20` lần lặp mỗi phép đo) | Mean ± SD | Median | Min .. Max | Bộ nhớ & Cấp phát TB |
| :--- | :---: | :---: | :---: | :---: |
| `BenchmarkDeriveDDRKeys-8` (`PBKDF2 60k + HKDF`) | `29,71 ± 0,30 ms` | `29,73 ms` | `29,29 .. 30,48 ms` | `4.312 B/op`, `65 allocs/op` |
| `BenchmarkEncryptDecryptTicket-8` (`256B` + AES-GCM + HMAC) | `7,99 ± 0,22 µs` | `7,93 µs` | `7,81 .. 8,83 µs` | `5.608 B/op`, `41 allocs/op` |
| `BenchmarkFetchVerifiedTicket_Pos0-8` (`16` nhóm Wire, thật ở #0 `tot=1`) | `87,56 ± 12,63 µs` | `85,86 µs` | `79,44 .. 138,47 µs` | `42.346 B/op`, `562 allocs/op` |
| `BenchmarkFetchVerifiedTicket_Pos15-8` (`16` nhóm Wire, thật ở #15 `tot=16`) | `81,36 ± 2,37 µs` | `80,83 µs` | `79,04 .. 90,44 µs` | `42.570 B/op`, `563 allocs/op` |
| `BenchmarkFetchVerifiedTicket_VarLen-8` (`16` nhóm Wire, decoy độ dài biến thiên) | `107,05 ± 15,18 µs` | `103,77 µs` | `88,11 .. 141,09 µs` | `47.893 B/op`, `567 allocs/op` |
| `BenchmarkWebTunnel_ProbeCheck-8` (`5` cửa sổ bước `30s`) | `17,81 ± 1,68 µs` | `17,29 µs` | `15,91 .. 21,61 µs` | `10.174 B/op`, `94 allocs/op` |

*Nhận xét thống kê chặt chẽ (E1):* So với thuật toán thoát sớm lý thuyết (khi đó `Pos15` sẽ chậm gấp `~16×` so với `Pos0`), việc quét qua cả `16` ứng viên đưa tỷ lệ trung vị `Pos0 / Pos15` về `1,06×` (`85,86 µs` vs `80,83 µs`, và `Pos0` thậm chí không nhanh hơn `Pos15`). Tuy nhiên, kiểm định giả thuyết hai phía trên `N = 20` mẫu vẫn ghi nhận sai khác có ý nghĩa thống kê giữa `Pos0` và `Pos15` (**Welch's *t* = `2,16`, *df* = `20,34`, *p* = `0,0433`; Mann-Whitney *U* = `95,0`, *z* = `2,83`, *p* = `0,0047`**) bắt nguồn từ dao động thu gom rác/lịch biểu CPU ở lô chạy đầu (`max 138,47 µs`, `SD = 12,63 µs`) cùng chênh lệch cấp phát `224 B/op` (`1` alloc) khi hợp nhất `tot=1` vs `tot=16`. Đặc biệt, với ứng viên giả biến thiên kích thước bản mã (`VarLen`: `107,05 ± 15,18 µs`, `47.893 B/op`), thời gian xử lý tăng rõ rệt và có ý nghĩa thống kê so với cả `Pos0` (**Welch *p* = `8,5×10⁻⁵`; MWU *p* = `7,0×10⁻⁶`**) lẫn `Pos15` (***p* < `10⁻⁶`**). Kết quả thực nghiệm chứng minh cơ chế quét đủ danh sách **giảm hiệu ứng lệ thuộc vị trí xuống vùng nhiễu micro-giây nhỏ, nhưng không khẳng định miễn nhiễm tuyệt đối khỏi mọi kênh phụ định thời khi độ dài bản mã giả hoặc tải cấp phát thay đổi**.

### 5.2. Kết quả Thực nghiệm Đối kháng Định lượng (E2, E3, E4)

#### 1) Thực nghiệm E2 — Đối chứng trực tiếp Wire-Level với `nginx/1.30.6` thật

Chạy song song 4 mục tiêu TLS 1.3 trên `127.0.0.1`: **(1) Unpatched P0-2 Baseline** (ghi `Connection: keep-alive` rồi đóng socket ngay), **(2) Hardened `ModernProfile` Mặc định** (`nginx/1.30.6`, `MaxKeepAlive = 1000`, `Jitter = 0`, Dynamic Path), **(3) Hardened `ModernProfile` Tham chiếu Jitter** (`MaxKeepAlive = 1000`, `Jitter = ±120`), và **(4) Máy chủ `/usr/sbin/nginx` thật (`nginx/1.30.6`, `keepalive_requests 1000`)**.

- **Prober A (Mô phỏng E-DoH đơn kết nối `7` truy vấn: `GET /`, `/dns-query`, `/resolver`, `/doh`, `/api/v1/telemetry/stream`, `POST /`, `HEAD /`; `N = 30` phiên) + Kiểm tra Wire-Level thô:**
- **Prober B (Adaptive High-Count Prober thử vượt ngưỡng `105` và tới `1.200` truy vấn trên 1 kết nối; `N = 10` kết nối):**

| Mục tiêu thử nghiệm (`127.0.0.1`) | Prober A: Lộ ngắt sớm (`Premature EOF`) | Prober A: Khớp vector `[200,404×4,405,200]` | Prober A: Độ trễ TB ± SD (`7` req) | Prober B: Vượt mốc `105` req/conn | Prober B: Điểm cắt Keep-Alive (`Mean ± SD`, `Min..Max`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Unpatched P0-2 Baseline** | **`100,0%`** (`30/30`) | `0,0%` (`0/30`) | `2,60 ± 0,38 ms` | `0/10` (`0,0%`) | **`1,0 ± 0,0`** (`1..1`) |
| **2. Hardened `Modern` Mặc định (`1000`, `J=0`)** | **`0,0%`** (`0/30`) | **`100,0%`** (`30/30`) | `2,77 ± 0,18 ms` | **`10/10` (`100,0%`)** | **`1000,0 ± 0,0`** (`1000..1000`) |
| **3. Hardened `Modern` Tham chiếu (`1000±120`)** | **`0,0%`** (`0/30`) | **`100,0%`** (`30/30`) | `2,75 ± 0,16 ms` | **`10/10` (`100,0%`)** | **`1008,2 ± 68,3`** (`881..1095`) *(có `SD > 0`)* |
| **4. Real `/usr/sbin/nginx` (`1.30.6`)** | **`0,0%`** (`0/30`) | **`100,0%`** (`30/30`) | `2,21 ± 0,38 ms` | **`10/10` (`100,0%`)** | **`1000,0 ± 0,0`** (`1000..1000`) |

*Đối chứng tiêu đề & kích thước thân gói Wire (so sánh trực tiếp `Hardened Modern J=0` vs `/usr/sbin/nginx 1.30.6`):*

| Trường kiểm tra trên đường dây (*Raw Wire HTTP/1.1*) | Phản hồi `GET /` (`200 OK`) | Phản hồi `GET /dns-query` (`404`) | Phản hồi `POST /` (`405`) | Trạng thái khớp NGINX |
| :--- | :--- | :--- | :--- | :--- |
| **Thứ tự tên HTTP Header** | `Server, Date, Content-Type, Content-Length, Last-Modified, Connection, ETag, Accept-Ranges` | `Server, Date, Content-Type, Content-Length, Connection` | `Server, Date, Content-Type, Content-Length, Connection` | **Khớp `100%` thứ tự wire** |
| **Giá trị `Server` / `Content-Type` / `Connection`** | `nginx/1.30.6` / `text/html` / `keep-alive` | `nginx/1.30.6` / `text/html` / `keep-alive` | `nginx/1.30.6` / `text/html` / `close` | **Khớp `100%` giá trị** |
| **Kích thước thân gói (`BodyBytes`: Hardened vs NGINX)** | **`612 B`** vs **`615 B`** *(khác `3 B` do đoạn `<style>` mẫu tĩnh)* | **`153 B`** vs **`153 B`** | **`157 B`** vs **`157 B`** | **`404`/`405` khớp tuyệt đối; `200` tùy cấu hình HTML** |

*Finding E2:* Chuyển mặc định sang **`MaxKeepAlive = 1000, KeepAliveJitter = 0`** loại bỏ nghịch lý Vòng 1 khi cấu hình `1000±120` tạo độ lệch `SD = 68,3` cho phép đối thủ thích nghi mở `>= 2` kết nối phân biệt với máy chủ NGINX thật (`1000,0 ± 0,0`). Khả năng `Jitter ±120` được giữ lại dưới dạng tham số cấu hình cho kịch bản CDN/proxy biến thiên. Trên dây wire, thứ tự header và thân lỗi `404`/`405` khớp chính xác byte-tới-byte với `nginx/1.30.6`.

#### 2) Thực nghiệm E3 — Đo thực tế dấu vân tay TLS `ClientHello` JA3 & JA4

Bắt byte thô gói TLS `ClientHello` gửi tới socket `127.0.0.1` thông qua `eval/measure_ja3_ja4.py` từ `Client.Dial` (`Go 1.27.4`) và 3 client chuẩn (`curl`, `openssl`, `python ssl`):

| Client Stack đo thực tế | Độ dài (`B`) | Cipher / Ext | GREASE / ALPN | Mã băm **JA3 (MD5)** | Dấu vân tay **JA4** |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **`CROC_Client_Dial` (IP `127.0.0.1`)** | `231` | `3` / `10` | `false` / `[]` | `65a242179b2ed081551cced0142b94e5` | `t13i031000_55b375c5d22e_b36ed9cfacdc` |
| **`CROC_TLSConfig` (`SNI: domain`)** | `258` | `3` / `11` | `false` / `[]` | `3095a69893b4f2ea6b6caf493ae093f0` | `t13d031100_55b375c5d22e_b36ed9cfacdc` |
| **`curl 8.23.0` (`OpenSSL 3.6.5`)** | `1.503` | `3` / `12` | `false` / `h2, http/1.1` | `d2279c5fb1c230d49ab9ba1c9834374e` | `t13d0312h2_55b375c5d22e_e035b0d0e93b` |
| **`openssl 3.6.5 s_client -tls1_3`** | `1.485` | `3` / `11` | `false` / `[]` | `ef46789b7c57b43474f39ea6c55231f9` | `t13d031100_55b375c5d22e_199193a2bd39` |
| **`Python 3.14.10 ssl` (mặc định)** | `1.685` | `91` / `11` | `false` / `[]` | `8230ec99306445c532ac814af25e4e91` | `t13d911100_0d5420ba6086_ec21bdc2dd35` |

*Finding E3:* Bản tin `ClientHello` của `CROC_ADVANCED` (`231–258 B`, `2` curves `29-23`, không ALPN, không GREASE) tách biệt hoàn toàn với `curl`/`OpenSSL 3.6.5` (`1.485–1.503 B`, có group hậu lượng tử `4588`), xác nhận **bề mặt lộ diện ở lớp TLS ClientHello vẫn tồn tại** nếu đối thủ áp dụng lọc JA3/JA4 phía trước trước khi bắt tay HTTP.

#### 3) Thực nghiệm E4 — Rò rỉ Lượng thông tin Tương hỗ DDR (`N = 400` vé/tập) & *RRset Shadowing* Đa dạng (`N = 100`)

| Thử nghiệm DDR (`127.0.0.1`) | Thiết lập & Kích thước mẫu | Kết quả Baseline cũ | Kết quả Phiên bản Nâng cấp Vòng 2 | Ý nghĩa định lượng |
| :--- | :--- | :---: | :---: | :--- |
| **MI — Địa chỉ Relay ngắn (`20–30c`)** | `400` vé (`100` vé × `RelayCount ∈ {1..4}`) | `68` độ dài (`629,37 ± 59,89 B`), **`MI = 2,0000 bits`** | **`1` độ dài duy nhất (`335,00 ± 0,00 B`)**, **`MI = 0,0000 bits`** | Triệt tiêu hoàn toàn rò rỉ số lượng Relay khi toàn bộ `400/400` vé nằm trong cụm `256 B` |
| **MI — Địa chỉ dài / IPv6 (`55–70c`)** | `400` vé (`100` vé × `RelayCount ∈ {1..4}`, gồm IPv6 literals) | `68` độ dài (`765,36 ± 116,31 B`), **`MI = 2,0000 bits`** | **`2` cụm (`335 B`: `200/400` cho `rc=1..2`; `591 B`: `200/400` cho `rc=3..4`; `463,00 ± 128,16 B`)**, **`MI = 1,0000 bit`** | Giảm `50%` thông tin rò rỉ số lượng Relay và xóa chi tiết độ dài IPv6, đồng thời báo cáo trung thực ngưỡng tràn `256B -> 512B` |
| ***Multi-`tot` RRset Shadowing*** | `100` lần chèn `1..15` vé giả (`tot = 1, 3..16`) lên đầu RRset qua DoH mock | Dừng ở nhóm đầu (`Fail` khi tiêm `tot = 1`) | Khôi phục chính xác **`100/100` (`100,0%`)** | Không bị đánh lừa bởi vé giả khác số mảnh `tot` |
| ***Same-`tot` RRset Poisoning*** | `100` lần chèn `1..4` cặp vé giả **trùng `tot = 2`** lên đầu RRset trước mảnh thật `tot = 2` | Mảnh giả ghi đè `groups[2][idx]` → **DoS `100%`** ở Vòng 1 | Khôi phục chính xác **`100/100` (`100,0%`)** qua `map[int]map[int][][]byte` | Vá triệt để lỗ hổng DoS đồng `tot` trước đối thủ tiêm cùng tổng mảnh |

### 5.3. Đánh giá Hiệu lực (*Threats to Validity*), Giới hạn Tồn tại & Định hướng

#### 1) Đánh giá Hiệu lực theo Ba Trục (*Threats to Validity*)

- **Giá trị Nội tại (*Internal Validity*):** Để hạn chế sai số hệ thống, E1 chạy `N = 20` lần lặp độc lập với báo cáo đầy đủ Welch's *t* và Mann-Whitney *U*, phân tách rõ nhiễu lịch biểu OS/GC (`max 138,47 µs`) và độ lệch byte `VarLen` thay vì suy diễn phiến diện; các thử nghiệm E2–E4 chạy đồng thời trên cùng host với cấu hình ngẫu nhiên sạch; tuy vậy thành phần DoH/Worker chạy bằng mock trên bộ nhớ nên không phản ánh trễ mạng WAN hoặc lỗi bất định của DNS/Serverless thật, còn `unpatchedP02Handler` là mô phỏng đối chứng dựa trên lỗi cũ được tái dựng.
- **Giá trị Cấu trúc (*Construct Validity*):** Hai mẫu thăm dò Prober A (`7` truy vấn đơn kết nối) và Prober B (`105` / `1.200` truy vấn) được viết mô phỏng hóa dựa trên mô tả giao thức của *E-DoH* (Dong et al., Paper 09) cùng phần kiểm tra wire thô đối chứng NGINX, **chưa phải mã nguồn scanner nguyên bản của Dong et al. hay bộ luật phát hiện thương mại trên Zeek / Suricata**. Kết quả chứng minh hành vi khớp định dạng HTTP/1.1 Keep-Alive và giảm rò rỉ thông tin theo thiết kế, không đồng nghĩa trực tiếp với khả năng vượt mọi mô hình NIDS đa tầng.
- **Giá trị Ngoại suy (*External Validity*):** Toàn bộ thực nghiệm chỉ đo trên một máy Linux `amd64` (`Go 1.27.4`, `/usr/sbin/nginx 1.30.6`) qua `127.0.0.1`; kết quả không tự động khái quát hóa ra môi trường mạng xuyên biên giới với Anycast DNS công cộng, edge CDN biến động hành vi TLS/HTTP, hay phần cứng tường lửa quốc gia thực tế.

#### 2) Giới hạn Tồn tại, Định hướng Tiếp theo & Hàm ý Nghiên cứu NIDS/SOC

- **4 giới hạn mở cần giải quyết ở giai đoạn sau:** (i) Tích hợp `uTLS` (hoặc mô phỏng TLS `ClientHello` có GREASE/ALPN/extension `4588`) nhằm khép khoảng trống **JA3/JA4** chỉ ra tại E3; (ii) thay `PBKDF2 60k` bằng `Argon2id` khi bổ sung phụ thuộc mở rộng `golang.org/x/crypto/argon2` có kiểm toán chuỗi cung ứng; (iii) mở rộng giải pháp cho bài toán trao đổi bí mật khởi tạo ngoài băng (*bootstrap*); và (iv) sau khi đã triển khai **Hướng 2 (`pkg/relay_mesh`)** với Adaptive-FEC, `DialMesh` và `ShapedConn`, bước kiểm chứng tiếp theo là đánh giá đối kháng liên mạng cùng bộ luật **Zeek / Suricata** và bổ sung giao vận MPQUIC/UDP Datagram thực địa.
- **Hàm ý cho nghiên cứu phòng thủ NIDS/SOC:** Thực nghiệm cho thấy hệ thống phòng thủ dựa đơn thuần vào lỗi ngắt sớm HTTP hay kích thước vé thô sẽ bị suy giảm độ nhạy rõ rệt; thay vào đó, hệ thống NIDS/SOC cần: (i) đối chiếu tương quan giữa dấu vân tay **JA3/JA4** `ClientHello` (nhận diện stack client `231–258 B` không GREASE của Go ở E3) với chuỗi `User-Agent` HTTP; và (ii) tương quan hóa sự kiện tra cứu DoH / DNS TXT `TTL <= 60s` xảy ra ngay trước kết nối `101 Switching Protocols` mang luồng dữ liệu kéo dài.

### 5.4. Xem xét Đạo đức Nghiên cứu (*Ethical Considerations*)

- **Tuân thủ Khung Đạo đức Menlo Report (No Human Subjects / No PII):** Nghiên cứu **không thu thập, không lưu trữ và không phân tích dữ liệu người dùng thực, lưu lượng mạng sống hoặc dữ liệu định danh cá nhân (Personally Identifiable Information – PII)** của bất kỳ cá nhân nào; toàn bộ dữ liệu thử nghiệm đều là dữ liệu tổng hợp nhân tạo trong phòng thí nghiệm.
- **Cô lập Thử nghiệm (`127.0.0.1` Only):** Toàn bộ phép đo E1–E4 (kể cả máy chủ `/usr/sbin/nginx 1.30.6` tạm trong `mktemp -d` và giả lập DoH/Worker) chạy khép kín trên giao diện loopback `127.0.0.1` với chứng chỉ tự ký cục bộ; không gửi bất kỳ lưu lượng quét hoặc thử nghiệm nào tới máy chủ DNS, DoH, CDN hay hạ tầng công cộng của bên thứ ba.
- **Quản trị Phát hành Mã nguồn (*Dual-Use Release Governance*):** Mã nguồn và bộ kiểm định `eval/` được phát hành có kiểm soát như hiện vật nghiên cứu tái lập cơ chế phòng vệ điểm hẹn và đánh giá giới hạn NIDS, kèm cảnh báo tường minh chỉ sử dụng trên hạ tầng sở hữu hợp pháp hoặc cô lập cục bộ, không cung cấp công cụ khai thác tấn công mạng.
