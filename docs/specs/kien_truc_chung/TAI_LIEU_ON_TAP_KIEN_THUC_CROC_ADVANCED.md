# Tài liệu Ôn tập và Làm chủ Kiến thức Dự án CROC_ADVANCED

> **Mục đích tài liệu:** Hệ thống hóa toàn bộ kiến thức nền tảng và chuyên sâu cần nắm vững để hiểu, triển khai mã nguồn Go, kiểm thử và bảo vệ thành công dự án **CROC_ADVANCED** (Giao thức truyền dữ liệu nhóm bảo mật 1-to-N, Đa Relay chịu lỗi, P2P Swarming và Báo hiệu kháng kiểm duyệt nâng cấp từ `schollz/croc`).  
> **Đối tượng:** Người mới bắt đầu tham gia dự án cần lộ trình học từ gốc và thành viên phát triển cần hệ thống hóa công thức, cơ chế giao thức, bẫy kỹ thuật cùng bộ câu hỏi tự lượng giá.  
> **Tài liệu đối chiếu nội bộ:** `README.md`, `AGENTS.md`, `pkg/README.md`, `TIM_HIEU_TOAN_DIEN_GIAO_THUC_CROC.pdf`, `DAC_TA_HUONG_1_DDR_WEBTUNNEL.pdf`.

---

## 1. Bức tranh Tổng thể: Để Làm được Dự án Này Cần những Mảng Kiến thức Nào?

Dự án `CROC_ADVANCED` giải quyết 4 giới hạn cốt tử của công cụ `croc` nguyên bản: (1) cổng TCP `9009` cố định và dấu vân tay giao thức dễ bị tường lửa/kiểm duyệt chặn; (2) phụ thuộc 1 Relay duy nhất gây Điểm lỗi đơn lẻ (Single Point of Failure – SPoF); (3) truyền đơn hướng 1-to-1 tốn băng thông máy gửi $O(N)$ và thiếu kiểm chứng khối độc lập; (4) thỏa thuận khóa mật khẩu mới chỉ hỗ trợ 2 bên (2-Party PAKE).

Để giải quyết trọn vẹn 4 bài toán này, bạn cần nắm vững **6 trụ cột kiến thức** theo thứ tự phụ thuộc từ dưới lên:

```mermaid
flowchart TB
    accTitle: Ban do 6 tru cot kien thuc du an CROC_ADVANCED
    accDescr: So do phan tang tu nen tang Mang va Go ben duoi, len Mat ma ung dung o giua, toi 4 huong chuyen sau DDR-WebTunnel, Multi-Relay Mesh, P2P Merkle Swarm va Group-PAKE, cung tang Kiem chung thuc nghiem tren cung.

    subgraph L4["Tang 4: Nghien cuu & Kiem chung Thuc nghiem"]
        k6["Tru cot 6: May trang thai huu han (FSM), Mo phong mang (tc/netem, NAT)<br/>Benchmark thong luong, Kiem thu canh tranh (-race) & Bao phu (>85%)"]
    end

    subgraph L3["Tang 3: Bon Huong Chuyen de CROC_ADVANCED"]
        h1["Huong 1 (pkg/ddr, pkg/rendezvous)<br/>DDR + WebTunnel TLS 1.3 / WSS"]
        h2["Huong 2 (pkg/relay_mesh)<br/>Multi-Relay Active-Active & Failover"]
        h3["Huong 3 (pkg/p2p_swarm, pkg/streaming)<br/>P2P Swarming, Bitfield & Merkle Tree"]
        h4["Huong 4 (pkg/crypto_gpake)<br/>1-to-N Group-PAKE & Forward Secrecy"]
    end

    subgraph L2["Tang 2: Mat ma Ung dung Cot loi"]
        k2["Tru cot 2: ECC (NIST P-256), SPAKE2, Argon2id, HKDF-SHA256,<br/>AES-256-GCM (Nonce & AAD), SPKI Pinning, Zeroize RAM"]
    end

    subgraph L1["Tang 1: Nen tang Mang & Lap trinh He thong Go"]
        k1["Tru cot 1 (Mang): TCP/UDP, NAT (Mapping/Filtering),<br/>STUN & TCP Hole Punching, DNS TXT / DoH, HTTP/1.1 Upgrade & WebSocket"]
        k5["Tru cot 5 (Go): Goroutines, Channels, context.Context,<br/>Mutex/Atomic, io.Reader/Writer, net.Conn Deadlines, Worker Pool"]
    end

    k1 --> k2
    k5 --> k2
    k1 --> h1
    k1 --> h2
    k1 --> h3
    k2 --> h1
    k2 --> h4
    k2 --> h3
    k5 --> h2
    k5 --> h3
    h1 & h2 & h3 & h4 --> k6
```

| Trụ cột kiến thức | Mức độ bắt buộc | Ánh xạ vào thư mục mã nguồn dự án | Thời lượng ôn tập gợi ý |
| :--- | :---: | :--- | :---: |
| **1. Mạng máy tính, Xuyên NAT & Giao vận** | Bắt buộc 100% | `pkg/ddr/`, `pkg/rendezvous/`, `pkg/relay_mesh/` | 4 – 5 ngày |
| **2. Mật mã ứng dụng & PAKE** | Bắt buộc 100% | `pkg/crypto_gpake/`, `pkg/ddr/crypto.go` | 5 – 6 ngày |
| **3. Báo hiệu DDR & Đường hầm WebTunnel** | Cốt lõi Hướng 1 | `pkg/ddr/`, `pkg/rendezvous/` | 3 – 4 ngày |
| **4. Hệ phân tán: Đa Relay & P2P Merkle Swarm** | Cốt lõi Hướng 2 & 3 | `pkg/relay_mesh/`, `pkg/p2p_swarm/`, `pkg/streaming/` | 5 – 6 ngày |
| **5. Lập trình hệ thống & Tương tranh trong Go** | Bắt buộc 100% | Toàn bộ `cmd/` và `pkg/` | 4 – 5 ngày |
| **6. Thiết kế FSM & Kiểm chứng thực nghiệm** | Bắt buộc nghiệm thu | `*_test.go`, `scripts/`, báo cáo thực nghiệm | 2 – 3 ngày |

---

## 2. Trụ cột 1: Mạng Máy tính, Xuyên NAT và Giao thức Giao vận

### 2.1. Bản chất cần hiểu rõ

1. **Biên dịch Địa chỉ Mạng (Network Address Translation – NAT) và Tường lửa trạng thái:**
   - Thiết bị người dùng nằm sau dải IP riêng (RFC 1918). Router NAT chỉ cho gói tin từ ngoài đi vào nếu khớp với một luồng đã mở từ trong ra.
   - Theo chuẩn RFC 4787 và RFC 5780, mọi loại NAT được đặc trưng bởi **2 hành vi độc lập**:
     - *Ánh xạ địa chỉ (Mapping):* **Độc lập điểm cuối (Endpoint-Independent – EI)** dùng lại cùng 1 cổng ngoài `IP_pub:Port_pub` khi gửi tới nhiều đích khác nhau; **Phụ thuộc điểm cuối (Endpoint-Dependent – ED / Symmetric NAT)** cấp một cổng ngoài hoàn toàn mới cho mỗi đích `(IP, Port)` khác nhau.
     - *Lọc gói đến (Filtering):* **EI** (ai gửi vào cổng đó cũng nhận), **AO** (chỉ nhận từ IP đã gửi ra), **AP** (chỉ nhận từ đúng cặp `IP:Port` đã gửi ra).
   - **Hệ quả sống còn:** Đục lỗ trực tiếp (Hole Punching) hoạt động tốt khi ít nhất một bên không bị ánh xạ `ED` kết hợp lọc chặt. Nếu cả hai bên đều ở sau Symmetric NAT (`ED`), kết nối ngang hàng trực tiếp sẽ thất bại và **bắt buộc phải chuyển mạch qua Relay**.

2. **STUN và Đục lỗ TCP đồng thời (Simultaneous TCP Hole Punching):**
   - Máy khách hỏi máy chủ Tiện ích Xuyên NAT theo Phiên (Session Traversal Utilities for NAT – STUN, RFC 5389/8489) để biết địa chỉ `IP_pub:Port_pub` của mình.
   - Hai máy khách trao đổi ứng viên địa chỉ qua kênh báo hiệu, sau đó cùng gửi gói `TCP SYN` cho nhau tại cùng thời điểm (sử dụng tùy chọn socket `SO_REUSEADDR` / `SO_REUSEPORT`). Gói `SYN` đi ra mở lỗ trên bảng trạng thái NAT nội bộ để gói `SYN` chiều ngược lại đi lọt vào, thiết lập trạng thái mở đồng thời theo RFC 793.

3. **Tách Mặt phẳng Điều khiển (Control Plane) khỏi Mặt phẳng Dữ liệu (Data Plane):**
   - *Control Plane:* Nhẹ (~vài trăm byte đến 1,5 KB), tần suất thấp, chịu trách nhiệm tìm điểm hẹn, trao đổi gói bắt tay mật mã và danh sách ứng viên mạng.
   - *Data Plane:* Thông lượng lớn (hàng trăm Mbps), duy trì nhiều luồng truyền khối dữ liệu đã mã hóa song song.

4. **DNS (RFC 1035 / RFC 2308) và WebSocket (RFC 6455) trên TLS 1.3:**
   - **DNS TXT:** Mỗi chuỗi con trong bản ghi `TXT` tối đa **255 byte** (nhiều chuỗi trong cùng bản ghi được ghép nối lại); cần nắm cơ chế Thời gian sống (Time-To-Live – TTL) và bộ đệm âm (Negative Caching – RFC 2308) để hiểu vì sao truy vấn quá sớm trước khi bản ghi xuất bản có thể bị lưu đệm lỗi `NXDOMAIN`.
   - **WebSocket (RFC 6455):** Bắt đầu bằng HTTP/1.1 `GET` kèm tiêu đề `Upgrade: websocket` và `Sec-WebSocket-Key`; máy chủ trả `101 Switching Protocols` với `Sec-WebSocket-Accept` (SHA-1 của khóa ghép GUID chuẩn). Sau khi nâng cấp, dữ liệu nhị phân đi trong khung `Binary Frame` (opcode `0x2`); khung từ Client lên Server **bắt buộc phải che mặt nạ (Masking 4 byte)** theo RFC 6455, còn Server về Client không che mặt nạ.

### 2.2. Bẫy kỹ thuật thường gặp khi lập trình mạng
- **Mất byte đầu luồng sau HTTP Upgrade:** Khi dùng `bufio.Reader` để đọc phản hồi `HTTP/1.1 101 Switching Protocols`, bộ đệm có thể đã đọc lố vài byte đầu tiên của khung WebSocket kế tiếp. Nếu bỏ `bufio.Reader` mà chỉ giữ `net.Conn` gốc, các byte đó sẽ biến mất làm hỏng khung nhị phân — bắt buộc bọc lại thành `bufferedConn` đọc hết phần dư trong `bufio.Reader` trước khi đọc xuống `net.Conn`.
- **Giả định 1 lần `Read()` bằng 1 gói `Write()`:** TCP là luồng byte không biên giới bản tin; bắt buộc thiết kế khung có tiền tố độ dài (Length-Prefixed Framing) và đọc đủ bằng `io.ReadFull`.

---

## 3. Trụ cột 2: Mật mã Ứng dụng và Thỏa thuận Khóa từ Mật khẩu

### 3.1. Công thức và Cơ chế Mật mã Bắt buộc Nắm chắc

1. **Đường cong Elliptic (Elliptic Curve Cryptography – ECC) trên NIST P-256 (`secp256r1`):**
   - Nhóm cyclic bậc nguyên tố $q$ sinh bởi điểm cơ sở $G$. Cho số nguyên bí mật $x \in [1, q-1]$, tính điểm công khai $X = x \cdot G$ rất nhanh, nhưng tìm lại $x$ từ $X$ là bài toán Logarit rời rạc trên đường cong Elliptic (ECDLP) bất khả thi về mặt tính toán.
   - **Bắt buộc kiểm tra điểm hợp lệ:** Mọi điểm công khai nhận từ mạng phải khác điểm vô cực $\mathcal{O}$ và nằm đúng trên đường cong P-256 trước khi nhân vô hướng (thư viện chuẩn `crypto/ecdh` của Go tự kiểm tra điều này).

2. **Từ SPAKE2 (2 bên) lên 1-to-N Group-PAKE (`pkg/crypto_gpake/`):**
   - **Vấn đề:** Cụm mật khẩu người dùng nhập (`7-lemon-rocket-car`) có entropy thấp (~40–50 bit). Nếu chỉ băm mật khẩu làm khóa hoặc trao đổi Diffie-Hellman không xác thực qua Relay, kẻ tấn công hoặc chính Relay có thể giả mạo (MitM) hoặc thu gói tin về dò mật khẩu ngoại tuyến (offline dictionary attack).
   - **Cơ chế SPAKE2:** Cả hai bên băm mật khẩu thành vô hướng $w = H(\text{pw}) \bmod q$, chọn hai điểm công khai cố định $M, N$ không biết quan hệ logarit rời rạc:
     - Sender chọn ngẫu nhiên tạm thời $x_s \xleftarrow{\$} [1, q-1]$, gửi điểm mù $X^* = x_s \cdot G + w \cdot M$.
     - Receiver chọn ngẫu nhiên tạm thời $y_r \xleftarrow{\$} [1, q-1]$, gửi điểm mù $Y^* = y_r \cdot G + w \cdot N$.
     - Khử mù đối xứng: Sender tính $K = x_s \cdot (Y^* - w \cdot N) = x_s \cdot y_r \cdot G$; Receiver tính $K = y_r \cdot (X^* - w \cdot M) = x_s \cdot y_r \cdot G$.
     - Kẻ nghe lén không biết $w$ nên không tách được $x_s \cdot G$; kẻ giả mạo đoán sai $w'$ chỉ được **đúng 1 lần thử trực tuyến** và bị phát hiện ngay ở bước **Xác nhận khóa đối ứng (Key Confirmation)** qua mã xác thực thông điệp HMAC trên bản ghi hội thoại (`transcript`).
   - **Mở rộng 1-to-N Group-PAKE & Bảo mật Chuyển tiếp (Forward Secrecy):**
     - Trong mô hình nhóm 1 người gửi – $N$ người nhận của `CROC_ADVANCED`, Sender sinh khóa phiên đối xứng nhóm ngẫu nhiên $K_{\text{group}} \xleftarrow{\$} \{0,1\}^{256}$ độc lập cho từng phiên.
     - Mỗi Receiver $i$ thực hiện thỏa thuận PAKE xác thực mật khẩu với Sender để dẫn xuất khóa cặp tạm thời $K_{s,i}$ (bảo đảm kẻ không có Code phrase không thể gia nhập phòng), sau đó nhận $K_{\text{group}}$ được bọc xác thực AEAD dưới $K_{s,i}$ (hoặc thỏa thuận nhóm theo Bresson et al.).
     - Nhờ số ngẫu nhiên tạm thời $x_s, y_i$ sinh mới mỗi phiên và xóa ngay sau khi xong, dù Code phrase bị lộ sau khi truyền xong tệp, kẻ tấn công **không thể giải mã lại** lưu lượng đã ghi âm trước đó (*Forward Secrecy*).

3. **Dẫn xuất khóa phân tách miền (Argon2id & HKDF-SHA256):**
   - **Argon2id (RFC 9106):** Hàm dẫn xuất khóa tiêu tốn bộ nhớ (memory-hard), dùng khi dẫn xuất trực tiếp từ chuỗi bí mật do người dùng nhập để tăng chi phí vét cạn bằng GPU/ASIC.
   - **HKDF-SHA256 (RFC 5869):** Gồm 2 bước `Extract(salt, IKM) -> PRK` và `Expand(PRK, info, L) -> OKM`. Luôn đặt chuỗi ngữ cảnh `info` khác nhau để tách các khóa con độc lập toán học (ví dụ khóa mã hóa $K_{\text{enc}}$, khóa xác thực ngoài $K_{\text{mac}}$, khóa che mặt nạ $K_{\text{mask}}$) — không bao giờ dùng chung 1 khóa cho hai thuật toán khác nhau!

4. **Mã hóa Xác thực AES-256-GCM (NIST SP 800-38D) và Quy tắc Nonce:**
   - Đầu vào gồm: Khóa 256-bit, `Nonce` 96-bit (12 byte), Bản rõ `Plaintext`, và **Dữ liệu liên kết bổ sung (Additional Authenticated Data – AAD)**.
   - `AAD` không bị mã hóa nhưng được đưa vào đa thức GHASH để sinh thẻ xác thực 128-bit (`Tag`). Gắn `ChunkID`, `Timestamp` hoặc `ProviderID` vào `AAD` giúp chống tấn công tráo thứ tự khối hoặc cắt dán bản mã giữa các kênh.
   - **Quy tắc sống còn:** Nếu hai bản tin khác nhau bị mã hóa dưới cùng `(Key, Nonce)` trong AES-GCM, kẻ tấn công XOR hai bản mã sẽ khôi phục được XOR hai bản rõ và **phá vỡ khóa xác thực GHASH** (cho phép giả mạo bản tin). Khi truyền tệp đa luồng, phải gắn bộ đếm tăng đơn điệu không trùng lặp (ví dụ ghép `StreamID || Counter` hoặc `ChunkIndex`) làm Nonce.

5. **Xóa sạch khóa trong RAM (Zeroize Memory – Quy tắc số 1 trong `AGENTS.md`):**
   - Khóa $K_{\text{group}}$ và bí mật tạm thời $x_s, y_i$ chỉ nằm trên RAM; khi đóng phiên (`defer`), phải ghi đè mảng byte về `0` trước khi giải phóng tham chiếu, tuyệt đối không ghi xuống tệp cấu hình hay nhật ký lỗi (`log`).

---

## 4. Trụ cột 3 & 4: Bốn Hướng Nâng cấp Chuyên sâu của `CROC_ADVANCED`

Sơ đồ dưới đây thể hiện cách cả 4 hướng phối hợp liền mạch trong một phiên truyền tệp thực tế của `CROC_ADVANCED`:

```mermaid
sequenceDiagram
    accTitle: Luong phoi hop toan trinh 4 huong trong CROC_ADVANCED
    accDescr: Trinh tu tu xuat ban diem hen qua DDR, mo duong ham WebTunnel toi da Relay, thoa thuan khoa nhom Group-PAKE den truyen phan khoi P2P Swarm xac thuc cay Merkle.

    participant S as Sender
    participant DDR as Huong 1: DDR<br/>(DNS TXT / CF Worker)
    participant RM as Huong 2: Multi-Relay<br/>(NGINX WebTunnel >=2)
    participant R1 as Receiver 1
    participant R2 as Receiver 2

    Note over S,DDR: Buoc 1 (Huong 1 - pkg/ddr): Xuat ban diem hen an xoay vong 5 phut
    S->>DDR: Publish ban ghi ma hoa (SaltXOR + AES-GCM + HMAC_Outer)
    R1->>DDR: Resolve song song -> xac thuc -> chon Relay theo trong so
    R2->>DDR: Resolve song song -> xac thuc -> chon Relay theo trong so

    Note over S,R2: Buoc 2 (Huong 1 & 2 - pkg/rendezvous, pkg/relay_mesh): Duong ham & Da Relay
    S<-->RM: Ket noi WSS qua NGINX TLS 1.3 (SPKI Pinning) + Heartbeat RTT
    R1<-->RM: Upgrade WebTunnel voi Ticket hop le (chong replay 7-bucket)
    R2<-->RM: Upgrade WebTunnel voi Ticket hop le (chong replay 7-bucket)

    Note over S,R2: Buoc 3 (Huong 4 - pkg/crypto_gpake): Thoa thuan khoa nhom 1-to-N
    S<-->R1: PAKE tren P-256 + Key Confirmation -> trao K_group + Merkle Root
    S<-->R2: PAKE tren P-256 + Key Confirmation -> trao K_group + Merkle Root

    Note over S,R2: Buoc 4 (Huong 3 - pkg/p2p_swarm, pkg/streaming): Chia se bay dan 1 MB
    S->>R1: Gui Chunk #0, #2 (AES-256-GCM dưới K_group)
    S->>R2: Gui Chunk #1, #3 (AES-256-GCM dưới K_group)
    R1<-->R2: Trao doi Bitfield + Rarest-First -> tai cheo Chunk & kiem tra SHA-256 Merkle
```

### 4.1. Hướng 1: Báo hiệu Điểm hẹn Phi tập trung & Đường hầm Kháng dò quét (`pkg/ddr`, `pkg/rendezvous`)
- **Mục tiêu:** Ẩn hoàn toàn địa chỉ Relay trước bộ kiểm duyệt và làm cho Relay nhìn từ ngoài giống hệt một máy chủ web HTTPS tĩnh thông thường.
- **Kiến thức trọng tâm cần ôn:**
  1. **Dead Drop Resolver (`pkg/ddr/`):** Thay vì cứng hóa IP Relay, thông tin điểm hẹn (IP, cổng, đường dẫn bí mật, khóa ghim SPKI) được mã hóa rồi đặt trên `DNS TXT` và `Cloudflare Workers KV` (`MultiProvider` truy vấn song song, hủy nhánh chậm).
  2. **Chống bóc tách tự động và chống liệt kê:** Rút kinh nghiệm từ công cụ phân tích VADER và tấn công liệt kê Snowflake: bản ghi DDR phải dùng che giấu có khóa `SaltXOR` (bảo mật IND-CPA), thẻ xác thực ngoài `HMAC_Outer` (loại gói rác trước khi giải mã), xoay vòng theo khung thời gian 5 phút (**Time-Slotted MTD**) và chọn Relay ngẫu nhiên có trọng số ($\alpha \in [0{,}5, 1{,}0]$) thay vì chọn tham lam độ trễ thấp nhất.
  3. **WebTunnel kháng dò quét chủ động (`pkg/rendezvous/`):** Đặt **NGINX** ở mặt trước cổng TCP 443 xử lý TLS 1.3. Nếu kẻ quét mạng gửi yêu cầu không có đường dẫn bí mật hoặc vé xác thực hợp lệ, chỉ thị `proxy_intercept_errors` trả về trang web tĩnh chuẩn giống hệt mọi đường dẫn khác trên máy chủ. Phía ứng dụng Go dùng bộ lọc chống phát lại **7 ngăn trượt (7-bucket Nonce Cache)** ở chế độ đóng an toàn (*fail-closed*) và ghim dấu vân tay chứng chỉ **SPKI Pinning** theo từng Relay.

### 4.2. Hướng 2: Lưới Đa Chuyển tiếp Chịu lỗi (`pkg/relay_mesh/`)
- **Mục tiêu:** Xóa bỏ điểm chết đơn lẻ (SPoF) khi 1 Relay bị chặn hoặc quá tải.
- **Kiến thức trọng tâm cần ôn:**
  1. **Quản lý đa kết nối ($M \ge 2$ Relay):** Duy trì đồng thời kết nối tới ít nhất 2 Relay độc lập hạ tầng mạng (khác Hệ thống tự trị – AS).
  2. **Giám sát chất lượng đường truyền:** Goroutine nền gửi bản tin nhịp tim `Ping/Pong` định kỳ (1–2 giây), tính trung bình trượt có trọng số hàm mũ (**EWMA**) cho độ trễ khứ hồi (`RTT`) và biến thiên độ trễ (`Jitter`).
  3. **Chuyển mạch không đứt phiên (Seamless Failover):** Khi Relay chính mất liên tiếp ngưỡng gói nhịp tim (ví dụ 3 lần) hoặc đóng socket, bộ điều phối cập nhật con trỏ `ActiveRelay` dưới khóa `sync.RWMutex` và đẩy lại các khối chưa nhận xác nhận qua Relay dự phòng mà không hủy phiên thỏa thuận khóa hay làm hỏng tệp đang truyền.

### 4.3. Hướng 3: Mạng Bầy đàn P2P & Toàn vẹn Cây Merkle (`pkg/p2p_swarm/`, `pkg/streaming/`)
- **Mục tiêu:** Giảm tải băng thông máy gửi từ $O(N)$ xuống $O(1)$ và chống đầu độc dữ liệu từ các máy nhận không tin cậy trong nhóm.
- **Kiến thức trọng tâm cần ôn:**
  1. **Cây Băm Merkle (Merkle Tree – SHA-256):**
     - Tệp kích thước $S$ được cắt thành $K = \lceil S / 1\text{ MB} \rceil$ khối; mỗi khối thứ $j$ có mã băm lá $h_j = \text{SHA-256}(\text{ domain\_leaf } \parallel \text{Chunk}_j)$, các nút cha băm ghép đôi $h_{\text{parent}} = \text{SHA-256}(\text{ domain\_node } \parallel h_L \parallel h_R)$ lên tới gốc duy nhất `Merkle Root` (tách tiền tố miền lá `0x00` và nút trong `0x01` để chống tấn công tiền ảnh thứ hai trên cây!).
     - Sender truyền `Merkle Root` qua kênh đã xác thực PAKE. Khi Receiver nhận một khối 1 MB từ bất kỳ peer nào, Receiver kiểm tra nhánh chứng thực Merkle (**Merkle Proof** dài $\lceil \log_2 K \rceil$ mã băm) khớp với `Merkle Root` **trước khi ghi xuống tệp đích**. Nếu lệch băm: hủy bỏ khối ngay trong RAM, đánh dấu peer vi phạm và tải lại từ peer khác.
  2. **Điều phối Swarm kiểu BitTorrent:**
     - `Bitfield`: Mảng bit gọn nhẹ (1.000 khối 1 MB $\approx 1\text{ GB}$ chỉ tốn **125 byte** bitfield!) cho biết mỗi peer đang có những khối nào; cập nhật tức thời bằng bản tin `HAVE(ChunkID)`.
     - `Rarest-First`: Ưu tiên yêu cầu khối đang xuất hiện ở ít peer nhất trong nhóm để tăng độ phân tán khối và tránh tắc nghẽn cuối phiên (*endgame mode* cho vài khối cuối cùng).
     - `Choking / Unchoking`: Giới hạn số khe tải lên đồng thời (ví dụ 4 khe ưu tiên peer có tốc độ trao đổi tốt nhất + 1 khe *Optimistic Unchoke* xoay vòng để khám phá peer mới và hỗ trợ máy nhận vừa vào nhóm).

---

## 5. Trụ cột 5 & 6: Kỹ thuật Lập trình Go, Máy Trạng thái và Kiểm chứng

### 5.1. Năm Mẫu Kỹ thuật Go Bắt buộc Thành thạo cho Dự án

1. **Quản lý vòng đời bằng `context.Context`:** Mọi hàm mạng (`Resolve`, `Dial`, `SendChunk`, `PingLoop`) đều phải nhận `ctx context.Context` ở tham số đầu tiên để hủy tức thời toàn bộ nhánh con khi hết hạn chờ hoặc người dùng bấm `Ctrl+C`.
2. **Worker Pool có giới hạn và kiểm soát áp lực ngược (Backpressure):** Dùng channel có kích thước cố định (`jobs := make(chan uint32, poolSize)`) cấp việc cho $W$ goroutine truyền khối; không bao giờ sinh hàng nghìn goroutine không giới hạn theo số lượng khối tệp.
3. **An toàn tương tranh tuyệt đối (`-race`):** Mọi trạng thái dùng chung (`Bitfield`, `NonceCache`, `ActiveRelay`, bảng peer) phải được bảo vệ bằng `sync.RWMutex` hoặc `sync/atomic`. Luôn sao chép dữ liệu slice khi truyền qua ranh giới goroutine nếu mảng nền có thể bị ghi lại.
4. **Xử lý I/O luồng bộ nhớ hằng số $O(1)$:** Đọc/ghi khối tệp qua `io.SectionReader` / `os.File.WriteAt(buf, offset)` để truyền tệp 50 GB mà mức tiêu thụ RAM vẫn giữ ổn định vài chục MB; tái sử dụng bộ đệm 1 MB qua `sync.Pool` (nhớ xóa sạch bộ đệm trước khi trả về pool nếu chứa bản rõ nhạy cảm).
5. **Xử lý lỗi tường minh và đóng an toàn (*Fail-Closed*):** Kiểm tra `if err != nil` ở mọi lời gọi hệ thống, bọc ngữ cảnh lỗi bằng `fmt.Errorf("...: %w", err)`, đặt `SetDeadline` trên mọi kết nối mạng để tránh treo vô hạn khi đối phương đứt cáp đột ngột (half-open TCP).

### 5.2. Khung Thực hành & Nghiệm thu 4 Bước (Theo `AGENTS.md`)

Mỗi tính năng hoặc bài tập chuyên đề trong dự án luôn thực hiện đủ 4 bước:

1. **Lý thuyết:** Trình bày ngắn gọn mô hình toán học / giao thức và mô hình đe dọa (kẻ tấn công biết gì, làm được gì).
2. **Sơ đồ Máy trạng thái Hữu hạn (Finite State Machine – FSM):** Vẽ rõ các trạng thái, điều kiện chuyển tiếp và nhánh lỗi/timeout của cả 3 thực thể **Sender**, **Relay**, **Receiver**.
3. **Mã nguồn Go:** Phân tách đúng gói độc lập (`pkg/crypto_gpake` không chứa mã mạng; `pkg/ddr` chỉ xử lý bản ghi điểm hẹn; `pkg/rendezvous` xử lý đường hầm; `pkg/relay_mesh` quản lý đa Relay; `pkg/p2p_swarm` quản lý chia khối).
4. **Kiểm chứng đo lường được:**
   - Chạy kiểm thử đơn vị và phát hiện tranh chấp: `go test -v -race -cover ./pkg/...` (mục tiêu độ bao phủ $> 85\%$ cho các hàm mật mã và chia khối).
   - Chạy đo kiểm hiệu năng: `go test -bench=. -benchmem ./pkg/...`.
   - Kiểm tra toàn vẹn tệp đầu-cuối: đối chiếu `sha256sum` giữa tệp gốc tại Sender và tệp nhận tại tất cả $N$ Receiver dưới điều kiện giả lập mất gói/chuyển mạch Relay.

---

## 6. Lộ trình Ôn tập 4 Tuần và Bộ Câu hỏi Tự Kiểm tra Nắm chắc Kiến thức

### 6.1. Lộ trình Học & Thực hành Đề xuất (4 Tuần)

| Tuần | Trọng tâm ôn tập | Tài liệu đọc ngay trong dự án | Bài thực hành tự code nhỏ để nắm chắc |
| :---: | :--- | :--- | :--- |
| **Tuần 1** | Mạng, NAT/STUN, WebSocket framing & Tương tranh Go | `TIM_HIEU_TOAN_DIEN_GIAO_THUC_CROC.pdf` (Chương 1, 2, 4, 6) | Viết chương trình Go bọc WebSocket thành `net.Conn` có `bufferedConn` và truyền thử tệp 100 MB qua `io.Copy` với `context.WithTimeout`. |
| **Tuần 2** | ECC P-256, SPAKE2 / Group-PAKE, Argon2id, HKDF, AES-256-GCM & Zeroize | `TIM_HIEU_TOAN_DIEN_GIAO_THUC_CROC.pdf` (Chương 3, 5, 7) + `AGENTS.md` | Tự viết bộ test trao đổi khóa SPAKE2 + mã hóa khối AES-256-GCM kèm AAD, kiểm chứng sửa 1 bit bản mã hoặc sai mật khẩu đều báo lỗi xác thực. |
| **Tuần 3** | Hướng 1 (`DDR-WebTunnel`) & Hướng 2 (`Multi-Relay Mesh`) | `DAC_TA_HUONG_1_DDR_WEBTUNNEL.pdf` + `PHAN_TICH_01_SNOWFLAKE_USENIX24.pdf` | Kiểm tra toàn bộ véc-tơ kiểm thử chuẩn của `pkg/ddr` và mô phỏng 2 Relay chạy local, rút phích cắm Relay 1 giữa lúc đang truyền để đo thời gian failover sang Relay 2. |
| **Tuần 4** | Hướng 3 (`P2P Swarming` + `Merkle Tree`) & Đo kiểm toàn trình | `README.md`, `pkg/README.md`, báo cáo Hướng 2–4 trong `docs/reports/` | Viết cây Merkle SHA-256 cho tệp 32 MB (32 khối), thử bơm 1 khối giả mạo từ peer độc hại để xác nhận bộ nhận phát hiện sai Merkle Proof và tải lại khối đúng. |

### 6.2. Bộ 10 Câu hỏi Tự Kiểm tra (Trả lời được trọn vẹn = Đã nắm chắc Dự án)

1. **[NAT & Giao vận]** Tại sao hai máy cùng nằm sau Symmetric NAT (`ED` mapping + `AP` filtering) thường không đục lỗ trực tiếp cho nhau được bằng STUN đơn thuần, và hệ thống xử lý tình huống đó như thế nào?  
   *Chốt ý:* Vì router cấp cổng công cộng mới cho mỗi đích khác nhau nên cổng đo được qua máy chủ STUN không khớp với cổng dùng khi nối sang peer; hệ thống phải phát hiện hết hạn đục lỗ và tự động chuyển sang đường hầm qua lưới Relay (`pkg/relay_mesh`).
2. **[WebSocket & Go I/O]** Vì sao khi nâng cấp kết nối HTTP/1.1 lên WebSocket bằng `bufio.Reader`, việc bỏ `bufio.Reader` đi và đọc tiếp trực tiếp trên `net.Conn` lại gây lỗi hỏng khung ngẫu nhiên?  
   *Chốt ý:* Do `bufio.Reader` có thể đã đọc trước (read-ahead) phần đầu của khung WebSocket đầu tiên vào bộ đệm RAM; phải giữ và rút cạn bộ đệm đó thông qua lớp bọc `bufferedConn`.
3. **[PAKE]** Điều gì làm cho SPAKE2 an toàn trước tấn công từ điển ngoại tuyến dù người dùng chỉ dùng mật khẩu ngắn 4 từ, khác với việc dùng mật khẩu để mã hóa trực tiếp gói tin?  
   *Chốt ý:* Điểm trao đổi trên mạng $X^* = x_s \cdot G + w \cdot M$ được làm mù bởi số ngẫu nhiên lớn $x_s \in [1, q-1]$ phân bố đều trên nhóm P-256, nên bản ghi mạng không chứa bất kỳ hàm xác định nào của riêng $w$ để kẻ nghe lén thử mật khẩu ngoại tuyến; mỗi lần đoán sai cần tương tác trực tuyến và bị khóa ở bước xác nhận khóa.
4. **[Forward Secrecy & Group-PAKE]** Nếu kẻ tấn công ghi âm toàn bộ gói tin truyền tệp hôm nay và ngày mai tìm được tờ giấy ghi Code phrase của phiên đó, tại sao chúng vẫn không giải mã được tệp đã truyền?  
   *Chốt ý:* Vì khóa phiên $K_{\text{group}}$ và khóa trao đổi cặp được dẫn xuất từ các bí mật tạm thời ngẫu nhiên ($x_s, y_i$) sinh mới cho phiên đó và đã bị xóa sạch khỏi RAM (zeroized); biết mật khẩu $w$ sau khi phiên kết thúc không giúp tính ngược lại $x_s \cdot y_i \cdot G$ (bài toán CDH/ECDLP).
5. **[AES-256-GCM]** Hậu quả toán học cụ thể nếu hai luồng worker vô tình dùng trùng một `Nonce` 12 byte dưới cùng khóa $K_{\text{group}}$ là gì, và cách thiết kế Nonce đúng khi truyền tệp phân khối là gì?  
   *Chốt ý:* Lộ XOR của hai bản rõ và làm lộ khóa xác thực đa thức GHASH, cho phép kẻ tấn công giả mạo thẻ xác thực cho bản tin tùy ý. Thiết kế đúng là ghép định danh duy nhất không bao giờ lặp trong phiên (ví dụ tiền tố ngẫu nhiên phiên + chỉ số khối `ChunkID` / bộ đếm nguyên tử 64-bit) đồng thời đưa `ChunkID` vào `AAD`.
6. **[Hướng 1 — DDR]** Tại sao chỉ mã hóa hoặc XOR tĩnh địa chỉ Relay trên trang web/DNS công cộng không đủ chống lại các hệ thống phân tích tự động như VADER, và `pkg/ddr` khắc phục bằng cơ chế gì?  
   *Chốt ý:* Công cụ phân tích ký hiệu/concolic có thể trích xuất công thức cố định từ mã nhị phân để quét hàng loạt điểm hẹn. `pkg/ddr` dùng khóa dẫn xuất từ bí mật phiên ngoài băng kết hợp `SaltXOR` ngẫu nhiên (IND-CPA), `HMAC_Outer`, AEAD kèm AAD và xoay vòng vị trí/bản ghi mỗi 5 phút.
7. **[Hướng 1 — WebTunnel]** Làm thế nào NGINX và ứng dụng Go ngăn bộ kiểm duyệt dùng dò quét chủ động (active probing) phát hiện ra máy chủ đang chạy Relay của `CROC_ADVANCED`?  
   *Chốt ý:* NGINX đảm nhiệm TLS 1.3 chuẩn web ở cổng 443 và bật `proxy_intercept_errors` để mọi yêu cầu sai đường dẫn bí mật, sai chữ ký vé hoặc bị phát lại (kiểm tra bởi Nonce Cache 7 ngăn đóng an toàn) đều nhận về cùng phản hồi trang tĩnh chuẩn giống hệt máy chủ web bình thường.
8. **[Hướng 2 — Multi-Relay]** Khác biệt giữa việc chỉ thử lại danh sách IP tĩnh tuần tự và kiến trúc `pkg/relay_mesh` là gì?  
   *Chốt ý:* `pkg/relay_mesh` duy trì kết nối chủ động tới $M \ge 2$ Relay, theo dõi liên tục RTT/Jitter qua nhịp tim và cho phép chuyển luồng khối chưa xác nhận sang Relay khỏe mạnh ngay giữa phiên truyền mà không phải bắt tay lại từ đầu.
9. **[Hướng 3 — Merkle Tree]** Tại sao chỉ kiểm tra mã băm `SHA-256` của toàn bộ tệp sau khi tải xong (như truyền thống) là thất bại trong mạng P2P Swarming nhiều người nhận?  
   *Chốt ý:* Nếu tệp 20 GB bị 1 peer độc hại bơm đúng 1 khối rác 1 MB mà chỉ kiểm tra cuối phiên, người nhận mất toàn bộ 20 GB băng thông và không biết khối nào hỏng hay peer nào phá hoại. Cây Merkle cho phép xác thực độc lập từng khối 1 MB ngay trong RAM bằng đường dẫn chứng thực $O(\log K)$ trước khi ghi đĩa và phát tán tiếp cho peer khác.
10. **[Go Concurrency & Bảo mật RAM]** Khi viết hàm Go xử lý khối bản rõ và khóa phiên, cần làm những gì để vừa đạt `go test -race` vừa tuân thủ quy tắc an toàn bộ nhớ của dự án?  
    *Chốt ý:* Không chia sẻ cùng mảng byte đệm chưa khóa giữa các goroutine; truyền `context.Context` để dừng sạch mọi goroutine con khi lỗi; bọc lệnh xóa mảng khóa về `0` trong `defer` ngay sau khi cấp phát khóa trên RAM; không bao giờ in khóa hay bí mật ra log/lỗi.
