# Đặc tả Hệ thống, Luồng hoạt động, Đóng góp Kỹ thuật và Cơ sở Khoa học — Hướng 1 (Cloud DDR & Probe-Resistant WebTunnel)

> **Phạm vi tài liệu:** Mô tả kiến trúc, luồng vận hành đầu–cuối, các đóng góp kỹ thuật đã hoàn thiện trong mã nguồn hai gói `pkg/ddr/` và `pkg/rendezvous/` của dự án `CROC_ADVANCED`, kết quả kiểm chứng thực nghiệm (`go test -v -count=1 -race -cover`, benchmark) và cơ sở khoa học trích xuất trực tiếp từ 10 bài báo xếp hạng CORE A\*/A & SCImago Q1 tại `docs/papers/huong_1_rendezvous/`.

---

## 1. Tổng quan & Hệ tính năng Lõi Hướng 1

Hướng 1 giải quyết bài toán **khởi tạo điểm hẹn và xuyên tường lửa kiểm duyệt không phụ thuộc địa chỉ IP tĩnh của trạm chuyển tiếp (Relay)**, thay thế mô hình máy chủ báo hiệu cố định cổng `9009` của `croc` nguyên bản bằng hai tầng phòng thủ phối hợp:

1. **Tầng Hòm thư chết Phân tán (Dead Drop Resolver – DDR, `pkg/ddr`):**

    - **Dẫn xuất khóa chống vét cạn & Cô lập theo Chu kỳ (Epoch):** Sử dụng Hàm Dẫn xuất Khóa theo Mật khẩu PBKDF2-HMAC-SHA256 (Password-Based Key Derivation Function 2 – PBKDF2, RFC 2898, `60.000` vòng lặp) kết hợp HKDF-SHA256 (HMAC-based Extract-and-Expand Key Derivation Function, RFC 5869) để biến mật khẩu phiên (Code Phrase) thành `encKey` (32 byte), `authKey` (32 byte) cô lập riêng cho từng Epoch `300s`, cùng `subKey` (32 byte) sinh tên miền phụ (Subdomain) giả ngẫu nhiên `20` ký tự hex xoay vòng mỗi 5 phút (`pkg/ddr/crypto.go:19-227`).
    - **Đóng gói Vé hẹn Bảo mật & Chống Phân tích Lưu lượng:** Mã hóa xác thực (Authenticated Encryption with Associated Data – AEAD) AES-256-GCM với Dữ liệu Xác thực Bổ sung (Additional Authenticated Data – AAD) ràng buộc `Version || SessionID || Subdomain`, bọc ngoài bằng HMAC-SHA256 (Hash-based Message Authentication Code) kiểm tra theo thời gian hằng trước giải mã. Dữ liệu bản rõ được chèn đệm ngẫu nhiên theo **cụm cố định 256 byte** (hoặc `512 / 768 / 1024 / 1280` byte) để che giấu số lượng địa chỉ Relay (`1..4`) trong vé (`pkg/ddr/crypto.go:254-439`).
    - **Điều phối Đa kênh DDR (`MultiProviderResolver`):** Đồng bộ xuất bản và tra cứu dự phòng chéo qua DNS TXT Anycast / DNS qua HTTPS (DNS over HTTPS – DoH, RFC 8484) và Serverless KV Gateway (Cloudflare Workers / AWS Lambda), bảo vệ chống tấn công cấy bản ghi giả (RRset Shadowing) qua `AuthenticatedDDRProvider.FetchVerifiedTicket` (`pkg/ddr/resolver.go:33-534`, `pkg/ddr/dns_provider.go:30-757`, `pkg/ddr/cf_worker_provider.go:26-419`).
    - **Bảo mật vòng đời khóa & chống lạm dụng:** Tẩy sạch vùng nhớ (Memory Zeroization) cho mọi bí mật tạm (`ZeroizeMemory`, `hkdfReader.Zeroize`, `Close()`), chặn IP nội bộ/loopback/link-local chống Giả mạo Yêu cầu Phía Máy chủ (Server-Side Request Forgery – SSRF) qua `ValidateRelayAddr`, giới hạn thời gian sống vé `MaxTicketTTL = 10m`, và chống phát lại `SessionID` qua `SessionReplayCache`.

2. **Tầng Đường hầm Ngụy trang Kháng Dò quét Chủ động (Probe-Resistant WebTunnel, `pkg/rendezvous`):**

    - **Bắt tay Bảo mật TLS 1.3 + SPKI Key Pinning:** Ép Giao thức Bảo mật Tầng Giao vận phiên bản 1.3 (Transport Layer Security 1.3 – TLS 1.3) với nhóm đường cong `X25519 / CurveP256`, xác minh dấu vân tay Khóa Công khai Thông tin Chủ thể (Subject Public Key Info – SPKI) SHA-256 theo từng Relay hoặc theo vé DDR (`pkg/rendezvous/client.go:74-367`).
    - **Xác thực Ngụy trang WebSocket RFC 6455 & Đường dẫn Xoay vòng:** Nâng cấp HTTP/1.1 Upgrade qua tiêu đề `X-Croc-Nonce` (16 byte ngẫu nhiên mã Base64URL), `X-Croc-Token` (HMAC-SHA256 cắt ngắn 16 byte trong cửa sổ trượt `[-2, +2]` bước 30 giây), `X-Croc-Session`, hỗ trợ xoay vòng đường dẫn endpoint `/assets/v2/<16-hex>.js` mỗi Epoch `300s` (`DeriveDynamicEndpointPath`) và bộ nhớ đệm chống phát lại giới hạn `maxNonces = 100.000` mục (`pkg/rendezvous/webtunnel.go:24-330`).
    - **Ngụy trang Máy chủ NGINX Hợp lệ kèm Giữ sống Kết nối (Persistent HTTP/1.1 Keep-Alive Mimicry):** Khi gặp lưu lượng dò quét chủ động (Active Probing) không mang token hợp lệ hoặc không nâng cấp WebSocket, Relay xuất tiêu đề đúng thứ tự của `nginx/1.16.1` (hỗ trợ cấu hình `MimicryProfile` và kiểm tra `RequireHost`) qua Socket Hijacking và phục vụ liên tiếp tối đa `100` truy vấn trên cùng một kết nối TLS/TCP (`KeepAliveIdle = 15s`), đồng thời cho phép nâng cấp sang WebTunnel ở yêu cầu tiếp theo ngay trên kết nối đó (`pkg/rendezvous/webtunnel.go:77-577`).
    - **Bảo toàn Luồng Byte Nâng cấp (`bufferedConn`):** Bọc `bufrw.Reader` vào `net.Conn` sau `http.Hijacker.Hijack()` để không nuốt byte dữ liệu nhị phân đầu tiên sau phản hồi `101 Switching Protocols` (`pkg/rendezvous/client.go:28-36, 467-470`).

---

## 2. Kiến trúc & Luồng Hoạt động Chi tiết (End-to-End Flow)

Sơ đồ dưới đây minh họa toàn bộ luồng tương tác từ lúc Sender phát hành vé hẹn lên DDR, Receiver tra cứu và xác thực, cho tới quá trình bắt tay TLS 1.3 + WebTunnel hoặc phản ứng trước bộ dò quét kiểm duyệt:

```text
  [Sender]                                [Ha tang DDR]                              [Relay WebTunnel]
     |                             (DNS TXT/DoH + Worker KV)                        (TLS 1.3 + Port 443)
     |                                         |                                             |
     | 1. Announce(Passphrase, RelayPubKey)    |                                             |
     |    - PBKDF2(60k) + HKDF -> enc/auth/sub |                                             |
     |    - Pad cum 256B -> AES-GCM + HMAC     |                                             |
     |--- PUT Binary Wire / RFC2136+TSIG ----->|                                             |
     |                                         |                                             |
  [Receiver]                                   |                                             |
     | 2. Join(Passphrase) [epoch, epoch-1]    |                                             |
     |--- DoH POST / Worker GET -------------->|                                             |
     |<-- Ung vien TXT/Binary Wire ------------|                                             |
     |    - FetchVerifiedTicket lọc HMAC       |                                             |
     |    - Decrypt + VerifyIntegrity + SSRF   |                                             |
     |    - SessionReplayCache + AutoRevoke -->| (DELETE + RFC2136 CLASS=ANY)                |
     |                                                                                       |
     | 3. Dial(Ticket) — TLS 1.3 Handshake + SPKI SHA-256 Pinning                            |
     |======================================================================================>|
     | 4. GET <path> HTTP/1.1 Upgrade: websocket                                             |
     |    + X-Croc-Nonce (16B) + X-Croc-Token (HMAC) + X-Croc-Session                        |
     |-------------------------------------------------------------------------------------->|
     |                                                         [probeCheck: Host/Path/±60s/  |
     |                                                          seenNonces anti-replay OK]   |
     |<-- HTTP/1.1 101 Switching Protocols + Sec-WebSocket-Accept ---------------------------|
     | 5. bufferedConn (Zero byte loss) <===> Truyen du lieu E2E (GPAKE + P2P/Relay Mesh)    |
     |                                                                                       |
  [Bo do quet Active Probing (VD: kieu E-DoH)]                                               |
     |--- TLS 1.3 -> Req #1 GET / (khong token) -------------------------------------------->|
     |<-- 200 OK (Server: nginx/1.16.1, Connection: keep-alive, 612B) -----------------------|
     |--- Req #2 GET /missing (CUNG ket noi TLS) ------------------------------------------->|
     |<-- 404 Not Found (Connection: keep-alive) --------------------------------------------|
     |--- Req #3 HEAD /index.html + Connection: close -------------------------------------->|
     |<-- 200 OK (0B body, Connection: close -> Server dong socket em dep) ------------------|
```

### Diễn giải chi tiết 5 pha vận hành

1. **Pha 1 — Chuẩn bị & Đăng ký Vé hẹn (`Client.Announce`, `client.go:154-232`):**

    - Kiểm tra khóa đầu vào (`Passphrase`, `RelayPubKey`, `FileHash` khác rỗng) và lọc danh sách `RelayAddrs` qua `ValidateRelayAddr`.
    - Sinh ngẫu nhiên `SessionID` 16 byte (UUID v4) và `PeerPubKey` 32 byte, đặt hạn `ExpiresAt ≤ now + 60s`.
    - Gọi `DeriveDDRKeys(passphrase, epoch)` (`epoch = unix_now / 300`): kéo giãn mật khẩu qua `pbkdf2SHA256` 60.000 vòng, trích xuất `MasterPRK`, rồi mở rộng thành `encKey` (ràng buộc `"croc-ddr-enc-key:" || epoch`), `authKey` (ràng buộc `"croc-ddr-auth-key:" || epoch`), `subKey`, và `subdomain` (10 byte hex đầu của `HMAC-SHA256(subKey, "CROC_MTD_SUBDOMAIN" || epoch)`).
    - Gọi `EncryptTicket` đệm vé lên bội số 256 byte cố định, mã hóa AES-256-GCM với `AAD = Version || SessionID || Subdomain`, gắn HMAC-SHA256 toàn gói (`Version || SessionID || Nonce || ctLen || Ciphertext`).
    - Đẩy vé lên `DDRProvider` (thường là `MultiProviderResolver` kết hợp `DNSTXTProvider` phân mảnh `180B/mảnh` ký `RFC 2136/8945 TSIG` và `CloudflareWorkerProvider` gửi Binary Wire `application/octet-stream` kèm `X-DDR-Revoke-Hash`). Tự động gọi `ZeroizeMemory` ngay khi kết thúc (`defer`).

2. **Pha 2 — Tra cứu, Lọc Giả mạo & Thu hồi Tự động (`Client.Join`, `client.go:235-296`):**

    - Thử lần lượt `epoch` hiện tại và `epoch - 1` (chịu sai lệch đồng hồ ranh giới 5 phút).
    - Nếu provider triển khai `AuthenticatedDDRProvider` (như `DNSTXTProvider` hay `MultiProviderResolver`), Receiver gọi `FetchVerifiedTicket(ctx, subdomain, authKey)` để giải ghép toàn bộ các nhóm mảnh `tot ∈ [1..16]` hợp chuẩn Wire và **chỉ giữ ứng viên vượt qua `VerifyTicketHMAC`** (loại trừ mảnh `tot=1` giả mạo của kẻ tấn công *RRset Shadowing*).
    - Giải mã bằng `DecryptTicket`, kiểm tra kích thước cụm padding 256B, `VerifyIntegrity` (chặn `ExpiresAt > 10m` và kiểm tra SSRF `blockPrivateRelays`), đối chiếu `SessionReplayCache`. Nếu bật `AutoRevokeOnJoin`, lập tức gọi `RevokeTicket` (gửi `DELETE` kèm `X-DDR-Revoke-Token` và `RFC 2136 Delete RRset CLASS=ANY`).

3. **Pha 3 — Kết nối TLS 1.3 & Bắt tay WebTunnel (`Client.Dial` ↔ `WebTunnelServer.ServeHTTP`, `client.go:299-473`, `webtunnel.go:220-403`):**

    - Khởi tạo TLS 1.3 (`X25519` / `CurveP256`), xác minh chứng chỉ máy chủ bằng `SHA-256(SPKI)` đối chiếu `relayPins[addr]` (ưu tiên) hoặc `ticket.RelayPubKey`.
    - Tính đường dẫn mục tiêu (`endpointPath` tĩnh hoặc `DeriveDynamicEndpointPath(wtKey, epoch)`), sinh `Nonce` 16 byte Base64URL, tính `tokenHex = ComputeWebTunnelToken(wtKey, path, now/30, nonceStr)` và gửi `HTTP/1.1 GET <path> Upgrade: websocket` với `User-Agent` trình duyệt.
    - `WebTunnelServer.probeCheck` xác thực `RequireHost` (nếu bật), đường dẫn trong 3 Epoch lân cận `[-1, 0, +1]`, chữ ký HMAC trong 5 cửa sổ 30 giây `[-2, +2]` và kiểm tra `seenNonces` chống phát lại (tự tỉa khi đạt `100.000` mục). Hợp lệ thì `Hijack()` socket, trả `101 Switching Protocols` với banner NGINX và bàn giao `bufferedConn` cho tầng truyền tải dữ liệu (`OnUpgrade`).

4. **Pha 4 — Phản ứng trước Máy quét Chủ động (Persistent Keep-Alive Mimicry, `webtunnel.go:406-577`):**

    - Mọi truy vấn sai đường dẫn, thiếu/sai `X-Croc-Token`, hoặc thiếu tiêu đề WebSocket hợp lệ đều chuyển qua `serveLegitimateMimicry`.
    - Trên socket đã `Hijack()`, Relay chạy vòng lặp đọc tuần tự tối đa `MaxKeepAlive = 100` yêu cầu HTTP/1.1 trên cùng một kết nối TLS/TCP (`KeepAliveIdle = 15s`), trả đúng phản hồi `200 OK` (612 byte), `404 Not Found` hoặc `405 Not Allowed` với thứ tự header chuẩn của NGINX, chỉ đóng khi gặp `Connection: close`, HTTP/1.0 hoặc hết thời gian chờ. Nếu một yêu cầu kế tiếp ngay trên kết nối giữ sống mang token hợp lệ, Relay chuyển tiếp sang nhánh `101 Switching Protocols` không cần ngắt kết nối.

5. **Pha 5 — Hủy phiên & Xóa sạch Bộ nhớ (`Close`, `crypto.go:38-42`, `client.go:483-489`, `webtunnel.go:181-187`):**

    - Gọi `Client.Close()`, `WebTunnelServer.Close()`, `DNSTXTProvider.Close()`, `CloudflareWorkerProvider.Close()` để ghi đè `0` vào `webTunnelKey`, `SharedSecret`, `TSIGSecret`, `RevokeCapSecret` cùng `runtime.KeepAlive` tránh tối ưu hóa loại bỏ của trình biên dịch.

---

## 3. Đóng góp Kỹ thuật (*Contributions*) & Kết quả Kiểm chứng Thực nghiệm

### 3.1. Bảng Tổng hợp các Nâng cấp & Vá lỗi đã Thực hiện

| Hạng mục | Thực trạng trước đây | Đóng góp & Giải pháp đã cài đặt (`file:line`) | Bài báo / Cơ sở dẫn đường |
| :--- | :--- | :--- | :--- |
| **P0-1: Sửa lệch bắt tay WebTunnel** | `Client` dùng Nonce **8B** & công thức <code>HMAC(wtKey, nonce &#124;&#124; stepBytes)</code>, còn `Server` đòi Nonce **16B** & `ComputeWebTunnelToken` → `Dial` lỗi 100%. | Đồng bộ `negotiateWebTunnel` sang Nonce **16B** Base64URL và `ComputeWebTunnelToken` (`pkg/rendezvous/client.go:386-473`); bọc deadline bắt tay & xác minh thông qua TLS 1.3 thật. | Bài 01, 09 (*WebSocket Tunnel & Handshake Consistency*) |
| **P0-2: Vá Keep-Alive trước dò quét đơn kết nối** | `serveLegitimateMimicry` in `Connection: keep-alive` nhưng `defer conn.Close()` ngay sau phản hồi đầu → lộ tức thì trước prober gửi ≥2 truy vấn/kết nối. | Viết vòng lặp HTTP/1.1 persistent keep-alive qua `Hijack()` (tối đa `100` req, idle `15s`, hỗ trợ HTTP/1.0, `HEAD`, `Connection: close`, và nâng cấp trong vòng lặp) kèm `MimicryProfile` & `RequireHost` (`pkg/rendezvous/webtunnel.go:77-187, 406-577`). | Bài 09 *E-DoH* §4, §8.2 |
| **P1-1: Gia cố KDF, Padding cụm & Zeroize** | HKDF 1 lượt salt tĩnh; `encKey`/`authKey` không gắn Epoch; padding `16–32B` (`% 17` lệch phân phối); sót xóa `hkdfReader`, `prk`, `aad`, `MAC`. | Thêm PBKDF2-HMAC-SHA256 `60.000` vòng (`pkg/ddr/crypto.go:19-89`), cô lập `encKey`/`authKey` theo `epoch` (`:184-199`), padding **cụm cố định 256B** che giấu số lượng Relay 1..4 (`:282-304, 401-410`), bổ sung `hkdfReader.Zeroize` & xóa sạch toàn bộ bộ đệm tạm (`:110-116, 230-252, 319-370`). | Bài 02 *VADER*, Bài 03 *Marsea* |
| **P1-2: Đa kênh DDR, Anti-Replay & Lọc SSRF** | Mới có `DDRProvider` đơn lẻ; chưa lọc IP nội bộ; chưa chặn vé quá hạn dài hoặc phát lại `SessionID`; 1 pin cho 4 relay. | Cài `MultiProviderResolver` dự phòng chéo (`pkg/ddr/resolver.go:425-534`), `AuthenticatedDDRProvider` (`:33-37`), `MaxTicketTTL = 10m` (`:19, 299-301`), `ValidateRelayAddr` chặn loopback/private/link-local/CGNAT/multicast (`:324-364`), `SessionReplayCache` giới hạn kích thước (`:366-423`), và `SetRelayPins` theo từng Relay (`pkg/rendezvous/client.go:113-121, 326-345`). | Bài 01 *Snowflake*, Bài 03 *Marsea*, Bài 06 *CensorLess* |
| **P1-3: DNS DoH RFC 8484, TSIG & Chống RRset Shadowing** | Chỉ chạy UDP:53 rõ; `reassembleTicket` dừng ở nhóm đầu không kiểm HMAC (dính RRset Shadowing); `RevokeTicket` không xóa trên PrimaryDNS; cache không TTL. | Thêm **DoH RFC 8484** (TLS 1.3 + HTTP/2 multi-endpoint fallback, parse con trỏ nén `0xC0`), `CheckCanary` (`pkg/ddr/dns_provider.go:372-571`), **RFC 2136 Delete RRset** (`CLASS=ANY`) & **RFC 8945 TSIG HMAC-SHA256** (`:169-370`), `ttlCacheEntry` (`:24-28, 575-586`), và `FetchVerifiedTicket` duyệt tất cả nhóm `tot=1..16` lọc theo `VerifyTicketHMAC` (`:634-735`). | Bài 02 *VADER*, Bài 03 *Marsea*, Bài 09 *E-DoH* §7.2 |
| **P1-4: Hardening Serverless Worker (Binary Wire & Capability)** | Gửi JSON Hex lộ `v/s/n/c/h/exp`; `FetchTicket` không kiểm hạn `exp` và không auth chống DoW; token tĩnh dễ bị Lateral Takedown; chưa chống redirect / lỗi 502 AWS. | Chuyển mặc định sang **Binary Wire `application/octet-stream`** (`pkg/ddr/cf_worker_provider.go:187-259`), thêm **Capability Revocation** (`X-DDR-Revoke-Hash`/`Token` qua `DeriveRevokeCapability`, `:73-88`), `X-DDR-Fetch-Auth`, chặn `Redirect`, TLS 1.3, retry `502/503`, `FallbackEndpoints`, `NewLambdaWorkerProvider` (15s), kiểm hạn `exp` JSON (`:44-71, 137-174, 336-339`), `AutoRevokeOnJoin` (`pkg/rendezvous/client.go:286-288`). | Bài 03 §5.5, Bài 04 *Serverless Abuse*, Bài 06 *CensorLess* |
| **P1-5: Xoay vòng URL Endpoint WebTunnel** | Cố định đường dẫn `/api/v1/telemetry/stream` trên mọi Relay, dễ bị quét chữ ký tĩnh. | Thêm `DeriveDynamicEndpointPath` xoay `/assets/v2/<16-hex>.js` mỗi 300s (`pkg/rendezvous/webtunnel.go:65-75`), kiểm tra cửa sổ `[-1, 0, +1]` Epoch trên Server (`:268-281`) và `Client.SetUseDynamicPath` (`pkg/rendezvous/client.go:92-97, 315-317`). | Bài 09 *E-DoH* §8.2 |

### 3.2. Kết quả Kiểm thử Tự động & Độ bao phủ Mã nguồn

Toàn bộ bộ kiểm thử hiện có (`pkg/ddr/crypto_test.go`, `pkg/rendezvous/webtunnel_test.go`) được giữ nguyên **100% không chỉnh sửa**; đồng thời bổ sung hai tệp kiểm thử tích hợp và gia cố mới là `pkg/ddr/ddr_hardening_test.go` và `pkg/rendezvous/integration_test.go`.

| Lệnh kiểm chứng (chạy thật trên máy cục bộ) | Phạm vi & Số lượng test | Trạng thái & Mã thoát | Độ bao phủ (Statement Coverage) |
| :--- | :--- | :--- | :--- |
| `go test -v -count=1 -race -cover ./pkg/ddr/...` | **20/20** test PASS (`10` gốc + `10` mới) | **PASS** (exit `0`, `3.951s`) | **`87.0%`** (vượt chuẩn `> 85%`, tăng từ `65.9%`) |
| `go test -v -count=1 -race -cover ./pkg/rendezvous/...` | **10/10** test PASS (`6` gốc + `4` tích hợp P0/P1 mới) | **PASS** (exit `0`, `2.954s`) | **`89.0%`** (vượt chuẩn `> 85%`, tăng từ `39.5%`) |
| `go test -count=1 -race -cover ./pkg/...` | Hồi quy toàn bộ **6/6** gói (`crypto_gpake`, `ddr`, `p2p_swarm`, `relay_mesh`, `rendezvous`, `streaming`) | **PASS** (exit `0`) | `crypto_gpake: 81.4%`, `ddr: 87.0%`, `p2p_swarm: 86.7%`, `relay_mesh: 84.4%`, `rendezvous: 89.0%`, `streaming: 75.5%` |
| `go build ./... && go vet ./...` | Biên dịch và kiểm tra tĩnh toàn dự án Go | **PASS** (exit `0`) | Không phát sinh cảnh báo/lỗi kiểu |

Các kịch bản kiểm thử tích hợp trọng tâm đã chứng minh thông qua `go test -race`:

- **Thông luồng E2E thật qua TLS 1.3 (`TestIntegration_FullEndToEnd_AnnounceJoinDial_DataTransfer`):** `Announce` → DDR → `Join` (Anti-Replay + Auto-Revoke) → `Dial` (TLS 1.3 + SPKI Pinning cả có lẫn không có `RootCAs`) → trao đổi dữ liệu hai chiều `PING/PONG` không mất byte đầu luồng.
- **Kháng DoS/Dò quét Đơn kết nối (`TestIntegration_KeepAliveMimicry_MultiRequestSameConn`):** Mở một kết nối TLS thô gửi liên tiếp 4 truy vấn (`GET /` → `200`, `GET /missing` → `404`, `POST /submit` → `405`, `HEAD /index.html` kèm `Connection: close` → `200` 0B body và EOF sạch); đồng thời kiểm chứng nâng cấp WebTunnel ngay ở yêu cầu thứ 2 trên cùng kết nối giữ sống.
- **Triệt tiêu RRset Shadowing & Tương thích giao thức (`TestDNSTXTProvider_RRsetShadowing_And_CacheExpiry`, `TestDNSTXTProvider_RFC2136_TSIG_PublishAndDelete`, `TestDNSTXTProvider_DoH_RFC8484_UDP_And_Canary`):** Mảnh giả `tot=1` hợp chuẩn Wire bị loại bỏ hoàn toàn; máy chủ UDP/TLS giả lập xác nhận đúng định dạng RFC 2136 UPDATE/DELETE, RFC 8945 TSIG HMAC-SHA256 và RFC 8484 `application/dns-message`.
- **Che giấu độ dài (`TestEncryptTicket_FixedBucketPadding_And_Failures`):** Vé chứa `1, 2, 3` hay `4` địa chỉ Relay đều cho kích thước ciphertext đồng nhất đúng **`272` byte** (`256B` cụm + `16B` GCM tag).

### 3.3. Số liệu Đo hiệu năng Thực nghiệm (Go Benchmark)

Đo bằng lệnh `go test -bench=. -benchmem -benchtime=200ms ./pkg/ddr/... ./pkg/rendezvous/...` trên CPU **Intel(R) Core(TM) i7-6820HQ @ 2.70GHz** (Linux `amd64`):

| Benchmark | Số vòng lặp (`N`) | Thời gian TB (`ns/op`) | Bộ nhớ cấp phát (`B/op`) | Số lần cấp phát (`allocs/op`) | Ý nghĩa thực tế |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `BenchmarkDeriveDDRKeys-8` | `7` | `34.670.526 ns` (~`34,67 ms`) | `4.170 B` | `62 allocs` | Đủ nặng chống vét cạn ngoại tuyến (`60.000` vòng PBKDF2-HMAC-SHA256) nhưng chỉ tốn ~35 ms/lần khi thiết lập phiên. |
| `BenchmarkEncryptDecryptTicket-8` | `24.490` | `10.066 ns` (~`10,07 µs`) | `5.608 B` | `41 allocs` | Đạt ~`99.300` vòng mã hóa + đệm 256B + HMAC + giải mã mỗi giây. |
| `BenchmarkWebTunnel_ProbeCheck-8` | `14.695` | `16.118 ns` (~`16,12 µs`) | `8.739 B` | `68 allocs` | Đạt ~`62.000` lượt kiểm tra token/anti-replay mỗi giây trên mỗi Relay. |

### 3.4. Ghi chú Giới hạn & Phạm vi Chưa thay đổi

1. **KDF thuần thư viện chuẩn Go (`PBKDF2-HMAC-SHA256`) thay cho `Argon2id`:** Tệp `go.mod` khai báo `golang.org/x/crypto v0.24.0` nhưng chưa có `go.sum` và gói chưa được tải về bộ nhớ đệm cục bộ (`go list` báo thiếu `go.sum`, không tự ý tải gói ngoài khi chưa có xác nhận người dùng). Hàm `pbkdf2SHA256` chuẩn RFC 2898 (`60.000` vòng, đã đối chiếu vector RFC 6070) được triển khai hoàn toàn bằng `crypto/hmac` + `crypto/sha256`; kiến trúc `DeriveDDRKeys` sẵn sàng thay thế bằng `Argon2id` ngay khi cấp phép tải `golang.org/x/crypto`.
2. **Dấu vân tay TLS (`uTLS`) & Khung Đa kênh ngoài phạm vi `pkg/ddr` / `pkg/rendezvous`:** `Client.Dial` hiện dùng `crypto/tls` chuẩn Go (tính năng `uTLS` ClientHello mimicry cần thêm thư viện `refraction-networking/utls`). Các nâng cấp thuộc **Hướng 2** (`pkg/relay_mesh/` bổ sung `WebTunnelTransporter`, chọn Relay đa ASN, Turbo Tunnel `ChunkOffset+ACK`) và **CLI** (`cmd/croc_advanced/main.go` thêm lệnh `relay`) nằm ngoài phạm vi sửa đổi lần này.

---

## 4. Cơ sở Khoa học từ 10 Bài báo CORE A\*/A & Q1 Nền tảng của Hướng 1

Bảng dưới đây ánh xạ trực tiếp **10 bài báo gốc** tại `docs/papers/huong_1_rendezvous/` sang từng nguyên lý và cấu phần mã nguồn của Hướng 1:

| STT | Tệp PDF & Nguồn công bố (Xếp hạng) | Tác giả chính | Phát hiện & Cơ chế Khoa học Gốc | Kế thừa & Hiện thực trong Hướng 1 (`pkg/ddr`, `pkg/rendezvous`) |
| :---: | :--- | :--- | :--- | :--- |
| **01** | `01_Snowflake_a_Censorship_Circumvention_System_Using_Temporary_WebRTC_Proxies.pdf`<br>*USENIX Security '24* (**CORE A\***) | C. Bocovich, A. Breault, D. Fifield, Serene, X. Wang | Điểm hẹn ~1.500B mô-đun hóa qua 3 kênh; mô hình *Untrusted Messengers*; sự cố sụt **~30%** lưu lượng ngày `01/03/2024` khi một CDN dừng fronting; chống SSRF 2 lớp ở Broker & Proxy. | Thiết kế khung DDR giới hạn `<= 1400B` Wire, đa kênh `MultiProviderResolver` tránh phụ thuộc 1 hạ tầng, cô lập SPKI Pin từng Relay và lọc `ValidateRelayAddr`. |
| **02** | `02_Enhanced_Web_Application_Security_Through_Proactive_Dead_Drop_Resolver_Remediation.pdf`<br>*ACM CCS '25* (**CORE A\***) | J. Fuller, M. Yao, B. Saltaformaggio et al. | Hệ thống VADER phân tích 100K mẫu tìm ra `8.906` mẫu DDR chỉ dùng 7 công thức biến đổi (XOR/Base64/StrPrs) và **0%** AEAD với khóa ngoài băng; hoàn toàn bất lực trước AEAD có khóa ngoài băng không nhúng trong binary. | Mã hóa toàn phần vé DDR bằng **AES-256-GCM + AAD + HMAC** với khóa dẫn xuất từ Code Phrase (`PBKDF2 + HKDF`), bỏ payload JSON Hex tĩnh sang **Binary Wire**, và padding cụm `256B`. |
| **03** | `03_Hiding_in_Plain_Sight_An_Empirical_Study_of_Web_Application_Abuse_in_Malware.pdf`<br>*USENIX Security '23* (**CORE A\***) | M. Yao, J. Fuller, B. Saltaformaggio et al. | Hệ thống Marsea chứng minh rủi ro *Lateral Remediation* (1 manh mối kéo sập **76** tài sản cùng Identity) và tồn dư tài sản trung bình **253 ngày** khi không thu hồi sớm hoặc lộ metadata tạo/sửa. | Thu hồi tức thì qua `AutoRevokeOnJoin` + **RFC 2136 Delete RRset** (`CLASS=ANY`), tách quyền xóa từng vé bằng `DeriveRevokeCapability` (`X-DDR-Revoke-Hash`/`Token`), và giới hạn trần `MaxTicketTTL = 10m`. |
| **04** | `04_Dive_into_the_Cloud_Unveiling_the_AbUsage_of_Serverless_Cloud_Function_in_the_Wild.pdf`<br>*ACM IMC '25* (**CORE A**) | Y. Liu, M. Liu, Y. Zhang, H. Duan, M. Yang et al. | Đo `531.089` hàm Serverless: AWS Lambda trả **`403`** cho hàm bị xóa và chiếm **`50,56%`** tổng lỗi **`502`**; chỉ **`0,13%`** hàm có xác thực (`401`) dẫn tới 394 bí mật rò rỉ và quét lạm dụng. | `CloudflareWorkerProvider` kiểm soát `X-DDR-Fetch-Auth` chống quét/đốt tiền, tự động thử lại khi gặp `502/503`, xử lý mã `403` như vé thu hồi, và chuyển mạch sang `FallbackEndpoints`. |
| **05** | `05_Evaluating_Practical_Enumeration_and_Blocking_Attacks_on_the_Snowflake_Circumvention_System.pdf`<br>*ACM CCS '26* (**CORE A\***) | L. Chen, R. Sangha, C. Bocovich, R. Sundara Raman | Thực địa 48 ngày & mô phỏng 30 ngày cho thấy chỉ `0,05%` prober liệt kê được **`94,65%`** bể proxy và đẩy lỗi lên **`86,16%`**; chặn Top 1% AS chặn được `>30%` proxy nhưng collateral Web chỉ `< 2,5%`. | Ràng buộc danh sách Relay được bảo vệ mật mã trong vé DDR xoay vòng mỗi 5 phút kèm **TLS SPKI Pinning** (`RelayPubKey`/`SetRelayPins`) thay vì mở Broker cho client vô danh poll. |
| **06** | `06_CensorLess_Cost_Efficient_Censorship_Circumvention_Through_Serverless_Cloud_Functions.pdf`<br>*PoPETS '26* (**CORE A**) | D. Kang, J. Sheffey, M. Wu, P. Datta, A. Houmansadr | Triển khai proxy trên AWS Lambda (`15s` timeout, cold start đầu tiên tới `4,56s–>6s`, ổn định `<1s`) đạt chi phí `$0,27–$3,41/tháng`, chặn IP nội bộ ở Private Mode chống SSRF và cảnh báo DoW (§7). | Thêm `NewLambdaWorkerProvider` (timeout `15s` chịu cold start), `ValidateRelayAddr` với cờ `blockPrivateRelays` chống SSRF, và kiểm soát xác thực `FetchAuthToken`. |
| **07** | `07_Differential_Degradation_Vulnerabilities_in_Censorship_Circumvention_Systems.pdf`<br>*ACM IMC* (**CORE A**) | Z. Sun, V. Shmatikov | Chứng minh đường hầm bọc giao thức không đồng nhất (như `WebRTC DTLS application_data` vs `DTLS-SRTP`) bị hủy chọn lọc bằng gói hằng định mà không cần ML hay gây thiệt hại phụ cho Discord/Meet. | Bọc WebTunnel trên **HTTPS/WebSocket TLS 1.3** cổng `443` đồng nhất toàn luồng thành TLS Application Data chuẩn (hiện thực chuẩn hóa phần handshake, chống phân biệt siêu dữ liệu luồng). |
| **08** | `08_QUICstep_Evaluating_Connection_Migration_Based_QUIC_Censorship_Circumvention.pdf`<br>*PoPETS '26* (**CORE A**) | S. Lee, M. Wang, W. Jia, Q. Wu, P. Mittal et al. | Phân tích khả năng vượt tường lửa SNI và cảnh báo rủi ro **theo dõi tương quan CID** khi không luân chuyển định danh kết nối (Connection ID). | Luân chuyển định danh `subdomain` và `DeriveDynamicEndpointPath` theo từng Epoch `300s`, kết hợp `SessionID` 16 byte ngẫu nhiên riêng mỗi phiên thay vì dùng mã tĩnh. |
| **09** | `09_E-DoH_Elegantly_Detecting_the_Depths_of_Open_DoH_Service_on_the_Internet.pdf`<br>*Cybersecurity* (**SCImago Q1**) | C. Dong, J. Yang, C. Li et al. | Máy quét đơn kết nối đa nhiệm trên toàn IPv4:443 tái sử dụng **1 kết nối TLS** để quét nhiều đường dẫn (`/dns-query` 76,99%, `/` 20,94%), nhưng bỏ sót dịch vụ dùng **Host/URI bí mật** (§8.2); đo độ tin cậy resolver qua canary (`~2%` lệch). | Khắc phục đứt gãy Keep-Alive bằng vòng lặp HTTP/1.1 thật (`serveLegitimateMimicry`), tích hợp **DoH RFC 8484**, kiểm tra **Canary** (`CheckCanary`), khóa **`RequireHost`** và xoay vòng URI động. |
| **10** | `10_MUFFLER_Secure_Tor_Traffic_Obfuscation_with_Dynamic_Connection_Shuffling_and_Splitting.pdf`<br>*IEEE INFOCOM '25* (**CORE A\***) | M. Seo, M. You, J. Kim, T. Park, S. Shin, J. Kim | Chứng minh nguy cơ tương quan luồng & lộ kích thước đặc trưng; hạ TPR của DeepCorr xuống **`1%`** với phụ phí `< 1%` khi tải tệp thông qua đa kết nối ảo và cảnh báo lộ mẫu khi chỉ có `N = 1` kết nối không che kích thước. | Che giấu kích thước gói vé hẹn DDR bằng **đệm cụm cố định 256B** (đồng nhất vé 1..4 Relay ở `272B`) làm nền sạch trước khi nối vào tầng đa đường truyền ở Hướng 2. |
