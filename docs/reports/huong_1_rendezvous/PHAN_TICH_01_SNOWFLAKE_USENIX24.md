# Phân tích Bài báo 01: Snowflake — Hệ thống Vượt Kiểm duyệt Sử dụng Proxy WebRTC Tạm thời

> **Thông tin bài báo gốc:** Cecylia Bocovich (Tor Project), Arlo Breault (Wikimedia Foundation), David Fifield, Serene, Xiaokang Wang (Tor Project). *"Snowflake, a censorship circumvention system using temporary WebRTC proxies"*, Proceedings of the 33rd USENIX Security Symposium, 14–16/08/2024, Philadelphia, PA, USA, trang 2635–2652 (ISBN 978-1-939133-44-1, xếp hạng **CORE A\***).  
> **Tệp PDF lưu trữ:** [`01_Snowflake_a_Censorship_Circumvention_System_Using_Temporary_WebRTC_Proxies.pdf`](../../papers/huong_1_rendezvous/01_Snowflake_a_Censorship_Circumvention_System_Using_Temporary_WebRTC_Proxies.pdf)  
> **Mã nguồn & dữ liệu tái lập:** `https://snowflake.torproject.org/` | `https://archive.org/details/snowflake-paper`

> **Hướng dẫn đọc tài liệu theo đối tượng:**
>
> - **Người chưa từng tham gia dự án:** Đọc **Phần I (Mục 1–3)** để hiểu bản chất bài toán qua ví dụ đời thường, sơ đồ tổng quan và từ điển thuật ngữ.
> - **Thành viên dự án `CROC_ADVANCED` (lập trình viên / nghiên cứu viên):** Tập trung vào **Phần II (Mục 4–7)** để nắm sâu mô hình tương tác 6 thực thể, cơ chế tương tác giữa các giao thức, giải phẫu 7 lớp (layer) qua ví dụ thực tế, cấu trúc 6 loại gói tin vận chuyển, thực địa 4 quốc gia và ánh xạ trực tiếp vào `pkg/ddr/`, `pkg/rendezvous/`.

---

## PHẦN I: GIẢI THÍCH TRỰC QUAN CHO NGƯỜI CHƯA TỪNG THAM GIA DỰ ÁN

## 1. Bài toán Thực tế: Vì sao VPN Truyền thống Dễ bị Chặn và Snowflake Giải quyết Điều gì?

Khi một nhà mạng hoặc quốc gia thực hiện kiểm duyệt Internet, tường lửa ở biên mạng thường dùng hai biện pháp song song: **chặn theo địa chỉ** (lập danh sách đen địa chỉ IP hoặc tên miền máy chủ vượt tường lửa) và **chặn theo nội dung/dấu hiệu gói tin** (soi mẫu gói bắt tay để nhận diện giao thức VPN/proxy rồi cắt kết nối).

Các dịch vụ Mạng Riêng Ảo (Virtual Private Network – VPN) hoặc proxy truyền thống thường đặt trên một số ít máy chủ cố định trong trung tâm dữ liệu. Bộ kiểm duyệt chỉ cần phát hiện và chặn tập IP cố định đó là toàn bộ người dùng mất kết nối.

**Ý tưởng cốt lõi của Snowflake:** Thay vì duy trì ít máy chủ cố định đắt tiền, Snowflake đẩy ý tưởng **proxy phân tán, dùng một lần** lên mức cực hạn — mượn hàng trăm nghìn **trình duyệt web thông thường** của tình nguyện viên ở ngoài vùng kiểm duyệt làm "trạm trung chuyển tạm thời". Mỗi tình nguyện viên chỉ cần cài tiện ích mở rộng hoặc bật công tắc trên trang web là máy của họ tạm thời trở thành một nút chuyển tiếp ("bông tuyết"). Bông tuyết tan nhanh khi người tình nguyện đóng trình duyệt, nhưng có hàng trăm nghìn bông tuyết mới liên tục xuất hiện trên mạng dân cư khiến bộ kiểm duyệt không thể chặn kịp.

**Quy mô thực tế được báo cáo (tháng 3/2024):**

- Phục vụ trung bình **35.000 người dùng đồng thời** trong Tor Browser và Orbot (lướt web, nhắn tin qua mạng Tor).
- Tổng thông lượng trung bình **2,7 Gbit/s** (~**29 TB/ngày**); tổng lượng dữ liệu thực (*goodput*) tích lũy đến 01/03/2024 đạt **15 PB** (~1,2% tổng người dùng Tor, ~25% người dùng cầu nối Tor).
- Vận hành nhờ khoảng **140.000 địa chỉ IP proxy tình nguyện mỗi ngày** (~80% từ tiện ích mở rộng trình duyệt), nhiều gấp hơn 70 lần số cầu nối Tor truyền thống (~1.900 cầu nối).

---

## 2. Cách Snowflake Hoạt động qua Ví dụ Đời thường

Hãy hình dung một người trong khu vực bị kiểm soát cổng ra vào (**Client**) muốn trao đổi thông tin với thế giới bên ngoài. Hệ thống tách nhiệm vụ cho **4 vai trò chính** phối hợp theo **3 bước**:

| Vai trò trong Snowflake | Hình ảnh tương đương dễ hiểu | Vai trò thực tế trong hệ thống |
| :--- | :--- | :--- |
| **Client** *(Máy khách)* | Người gửi thư trong vùng bị kiểm soát | Phần mềm viết bằng Go trong Tor Browser / Orbot. **Không bao giờ nối trực tiếp tới Broker hay Bridge.** |
| **Broker** *(Máy chủ môi giới)* | Tổng đài ghép cặp | Máy chủ báo hiệu trung tâm nhận yêu cầu hai phía để ghép Client với một tình nguyện viên đang rảnh và tương thích NAT. |
| **Temporary Proxy** *(Proxy tạm thời)* | Người giao thư tình nguyện ngoài cổng | Mã JavaScript trong trình duyệt (hoặc Go CLI); chỉ cầm "phong bì niêm phong" chuyển qua lại giữa Client và Bridge. |
| **Bridge** *(Cầu nối trung tâm)* | Bưu cục trung tâm ngoài biên giới | Máy chủ cố định gom thư từ nhiều người giao thư liên tiếp, ghép lại đúng thứ tự rồi đưa vào mạng Tor tới đích cuối. |

### Ba bước vận hành cơ bản

1. **Bước 1 — Hẹn gặp gián tiếp (Rendezvous):**  
   Vì Client không thể gọi thẳng cho Tổng đài (Broker), Client gửi "mẩu giấy hẹn" (~1,5 KB) đi vòng qua hạ tầng đám mây lớn khó chặn (Mạng Phân phối Nội dung (Content Delivery Network – CDN), Google AMP Cache hoặc hàng đợi Amazon SQS). Phía bên ngoài, hàng nghìn Proxy tình nguyện liên tục hỏi vòng (long-polling) tới Broker. Broker ghép cặp và gửi trả địa chỉ liên lạc cho Client trong 1 vòng khứ hồi.
2. **Bước 2 — Nối đường truyền trực tiếp Client–Proxy và Proxy–Bridge:**  
   Client và Proxy nối thẳng với nhau bằng Giao tiếp Thời gian thực trên Web (Web Real-Time Communication – WebRTC) — giống hệt công nghệ gọi thoại/video trên trình duyệt. Song song đó, Proxy mở một kết nối WebSocket (HTTPS) tới Bridge.
3. **Bước 3 — Truyền dữ liệu khóa kín và tự đổi Proxy khi mất kết nối:**  
   Nội dung bên trong được mã hóa đầu-cuối bằng giao thức Tor nên Proxy không đọc được. Nếu tình nguyện viên số 1 tắt trình duyệt giữa chừng, Client tự lặp lại Bước 1 để mượn tình nguyện viên số 2; lớp giữ phiên bên trong (*Turbo Tunnel*) tự gửi bù các gói thiếu nên ứng dụng của người dùng không bị đứt kết nối.

```mermaid
flowchart LR
    accTitle: Kien truc tong the he thong Snowflake
    accDescr: Luong ket noi gom Client, STUN, kenh diem hen gian tiep, Broker, Temporary Proxy, Bridge va mang Tor.
    client["Snowflake Client"] --> rdv["Domain Fronting / AMP / SQS"] --> broker["Broker"]
    client <--> proxy["Temporary Proxy"] <--> bridge["Snowflake Bridge"] --> tor["Mang Tor"]
```

### Ba câu hỏi người mới thường đặt ra

- **Hỏi 1: Nếu tình nguyện viên tắt trình duyệt lúc đang tải tệp thì có phải tải lại từ đầu không?**  
  *Đáp:* Không. Client gắn một **mã định danh phiên (`Session ID`)** và đánh số thứ tự từng gói bên trong đường hầm (*Turbo Tunnel*). Khi đổi sang tình nguyện viên số 2, Bridge nhận ra đúng `Session ID` cũ, gửi bù các gói bị rớt và nối tiếp luồng tải bình thường.
- **Hỏi 2: Tình nguyện viên có soi được dữ liệu, hoặc người dùng làm việc xấu thì tình nguyện viên có bị vạ lây không?**  
  *Đáp:* Không. Đây là cơ chế **bảo vệ hai chiều (*Untrusted Messengers*)**: dữ liệu bên trong mã hóa đầu-cuối (Tor) nên Proxy không mở được; ngược lại, Proxy bị khóa cứng chỉ nối về Snowflake Bridge (không bao giờ tự mở trang web đích hộ Client) nên không bị quy trách nhiệm cho hoạt động của Client.
- **Hỏi 3: Kênh hẹn gặp (CDN/SQS) đã khó chặn sẵn, sao không đẩy hết dữ liệu qua đó luôn?**  
  *Đáp:* Băng thông CDN tính phí rất đắt và SQS chỉ truyền từng mẩu tin nhắn rời rạc nhỏ. Tách kênh hẹn (~1,5 KB/lần) ra khỏi kênh dữ liệu (hàng chục TB/ngày qua trình duyệt tình nguyện miễn phí) giúp hệ thống vừa rẻ vừa khó chặn.

---

## 3. Từ điển Thuật ngữ Rút gọn (Cầu nối sang Phần Kỹ thuật)

| Thuật ngữ | Giải thích ngắn gọn bằng ngôn ngữ phổ thông |
| :--- | :--- |
| **WebRTC** | Bộ giao thức chuẩn trên trình duyệt cho phép hai máy kết nối trực tiếp ngang hàng để gọi thoại/video hoặc truyền khung nhị phân (*Data Channel*). |
| **Biên dịch Địa chỉ Mạng (Network Address Translation – NAT)** | Cơ chế trên router chia sẻ 1 IP công cộng cho nhiều máy nội bộ; NAT chặt chặn các gói lạ từ ngoài gọi vào. |
| **STUN / ICE / TURN** | Bộ ba xuyên NAT của WebRTC: **STUN** hỏi IP/cổng công cộng của mình, **ICE** thử nối từng cặp ứng viên, **TURN** là máy chủ chuyển tiếp dự phòng (Snowflake **bỏ TURN** để tránh bị chặn). |
| **Giao thức Mô tả Phiên (Session Description Protocol – SDP)** | Gói "danh thiếp kỹ thuật" (~1,5 KB) trao đổi lúc điểm hẹn (`Offer` / `Answer`), mang danh sách địa chỉ ICE và dấu vân tay chứng chỉ mã hóa DTLS. |
| **Domain Fronting** | Kỹ thuật đặt tên miền lớn/thiết yếu ở nhãn ngoài TLS (`SNI`) để vượt tường lửa, nhưng đặt tên miền thật của Broker ở tiêu đề `Host` mã hóa bên trong cho CDN định tuyến. |
| **Turbo Tunnel (KCP/smux)** | Lớp phiên bền vững chạy trong không gian người dùng; dùng `Session ID`, số thứ tự và truyền lại ARQ để đổi Proxy giữa phiên không làm đứt kết nối ứng dụng. |
| **Protocol Fingerprinting** | Lấy dấu vân tay giao thức: soi các đặc điểm nhỏ ở phần bắt tay chưa mã hóa (như trường mở rộng TLS/DTLS) để nhận diện phần mềm cụ thể và chặn riêng nó. |
| **Churn** *(Tốc độ xoay vòng)* | Tốc độ thay cũ đổi mới địa chỉ IP trong tập Proxy theo thời gian; churn càng cao thì danh sách đen IP của bộ kiểm duyệt càng nhanh lỗi thời. |

---

## PHẦN II: PHÂN TÍCH KỸ THUẬT CHUYÊN SÂU CHO THÀNH VIÊN `CROC_ADVANCED`

## 4. Mô hình Tương tác 6 Thực thể và Cơ chế Tương tác Giao thức

Snowflake định vị ở góc **bắt chước (imitation)** giao thức WebRTC kết hợp **phân tán cực độ (diffuse)**, vận hành trên hai nguyên lý gốc: (1) **Mô hình Người đưa tin Không đáng tin cậy (*Untrusted Messengers*, Feamster et al., 2003)** bảo vệ an toàn hai chiều giữa Client và Proxy; và (2) **Không bí mật chia sẻ trước (*No Preshared Secret*)** — kẻ kiểm duyệt có thể tải phần mềm, đóng vai Client thật để thu thập dữ liệu nhưng hệ thống vẫn phải duy trì khả năng kháng chặn.

### 4.1. Sáu Thực thể Tham gia và Quan hệ Tương tác

| Thực thể | Ngôn ngữ / Nền tảng | Giao tiếp với ai & bằng giao thức nào | Ranh giới tin cậy (Biết gì / Không biết gì) |
| :--- | :--- | :--- | :--- |
| **1. Client** | Go + `Pion WebRTC` + `uTLS` | STUN (UDP); Kênh điểm hẹn (HTTPS); Proxy (WebRTC Data Channel). | Biết khóa danh tính Bridge và đích cuối; không bao giờ nối trực tiếp Broker/Bridge. |
| **2. STUN Server** | Dịch vụ công cộng bên thứ ba | Client & Proxy hỏi địa chỉ IP/cổng ngoài (UDP 3478/3479, RFC 8489/5780). | Chỉ thấy IP của bên hỏi; không biết nội dung phiên hay đối tác ghép cặp. |
| **3. Kênh điểm hẹn** *(CDN / AMP / SQS)* | Hạ tầng đám mây thương mại | Client $\leftrightarrow$ Broker (HTTPS, gói ~1,5 KB). | Chỉ thấy thông điệp signaling (SDP/NAT), không thấy luồng dữ liệu thực sau đó. |
| **4. Broker & NAT Testing Peer** | Go (máy chủ trung tâm) | Proxy hỏi vòng dài (HTTPS); Client qua kênh gián tiếp; Testing Peer đo NAT Proxy (WebRTC). | Ghép cặp Client–Proxy theo NAT và ánh xạ `Bridge ID` $\to$ WSS URL; không thấy dữ liệu thực. |
| **5. Temporary Proxy** | JavaScript (~80% extension, badge) / Go CLI / Orbot | Broker (HTTPS Poll); Client (WebRTC); Bridge (WebSocket HTTPS). | Biết IP Client và URL Bridge; **mù hoàn toàn nội dung & đích cuối** nhờ mã hóa Tor bên trong. |
| **6. Snowflake Bridge & Local Tor Bridge** | Go (`Turbo Tunnel`) + Tor daemon | Proxy (WebSocket HTTPS); đẩy dòng byte đã ghép phiên vào mạng Tor. | Bóc `WebSocket` + `KCP/smux`; nhờ có lớp Tor bên trong, **ngay cả Snowflake Bridge cũng không biết đích cuối**. |

```mermaid
sequenceDiagram
    accTitle: Mo hinh tuong tac 6 thuc the qua 4 pha
    accDescr: Trinh tu tu Pha 0 STUN va Testing Peer, Pha 1 long-polling va diem hen gian tiep, Pha 2 bat tay ICE/DTLS/WebSocket den Pha 3 Turbo Tunnel va phuc hoi phien khi Proxy 1 ngat ket noi.
    participant C as Client
    participant S as STUN/Testing
    participant B as Broker
    participant P1 as Proxy 1
    participant Br as Bridge
    C->>S: STUN RFC 5780
    P1->>S: NAT Testing Peer
    C->>B: SDP Offer (~1.5KB)
    B->>P1: Offer + WSS URL
    P1->>B: SDP Answer
    B->>C: SDP Answer
    C<-->P1: ICE + DTLS + SCTP
    P1<-->Br: WebSocket HTTPS
```

### 4.2. Cách các Giao thức Tương tác theo Từng Pha

#### 1) Pha 0 — Khám phá Địa chỉ & Tự phân loại NAT (STUN + WebRTC Testing Peer)

- **Phía Client:** Chọn ngẫu nhiên một tập con máy chủ Tiện ích Xuyên NAT theo Phiên (Session Traversal Utilities for NAT – STUN) công cộng (tránh phụ thuộc 1 STUN dễ bị chặn) để lấy ứng viên IP ngoài và chạy cơ chế khám phá hành vi NAT (RFC 5780) nhằm tự gán nhãn `Unrestricted` hoặc `Restricted`.
- **Phía Proxy trình duyệt:** Do trình duyệt không mở API STUN RFC 5780 cho JavaScript, Proxy thử bắt tay WebRTC với một **WebRTC testing peer** cố định đặt sau bộ NAT giả lập ánh xạ `ED` (kỹ thuật kế thừa từ MassBrowser): nối được là `Unrestricted`, thất bại là `Restricted`, lỗi bất thường báo `unknown` (Broker coi như `Restricted`).

#### 2) Pha 1 — Báo hiệu Long-Polling & Ba Mô-đun Điểm hẹn Gián tiếp

- **Proxy $\leftrightarrow$ Broker (Long-Polling HTTPS):** Proxy ở vùng tự do nên gọi HTTPS thẳng tới Broker, kèm nhãn loại NAT. Broker giữ kết nối mở vài giây; nếu chưa có Client thì trả `"no clients"` để Proxy nghỉ một nhịp rồi hỏi lại.
- **Client $\leftrightarrow$ Broker (1 vòng khứ hồi ~1.500 byte mỗi chiều):** Khi có Client gửi thông điệp điểm hẹn (`SDP Offer` + loại NAT + khóa danh tính Bridge), Broker ghép cặp, đẩy Offer xuống Proxy đang giữ kết nối, chờ Proxy kết nối lại gửi `SDP Answer`, rồi trả Answer về cho Client và ACK cho Proxy. Kênh trung gian hoàn toàn mô-đun hóa với 3 lựa chọn:

    1. **Domain Fronting:** Đặt Chỉ thị Tên Máy chủ (Server Name Indication – SNI) của Giao thức Bảo mật Tầng Giao vận (Transport Layer Security – TLS) ở ngoài là tên miền mặt tiền có giá trị cao đối với bộ kiểm duyệt; đặt tiêu đề HTTP `Host` mã hóa bên trong trỏ về Broker.
    2. **AMP Cache:** Đóng gói thông điệp điểm hẹn thành tài liệu hợp chuẩn AMP để mượn máy chủ bộ nhớ đệm AMP miễn phí làm proxy HTTP hạn chế (vẫn kết hợp fronting ở SNI nhưng mở rộng tập tên miền/trung gian).
    3. **Amazon SQS:** Client đẩy thông điệp vào hàng đợi công cộng để Broker đọc; Broker tạo động hàng đợi dùng một lần (*single-use queue*) để gửi trả Answer.

#### 3) Pha 2 — Đục lỗ NAT Không cần TURN & Ma trận Ghép cặp Bất đối xứng

Thay vì dựng máy chủ chuyển tiếp TURN (RFC 8656 — dễ trở thành điểm nghẽn bị chặn), Broker dựa vào **Bảng tương thích hành vi NAT `(Ánh xạ, Lọc)`** gồm **EI** (độc lập điểm cuối), **AO** (phụ thuộc địa chỉ), **AP** (phụ thuộc địa chỉ và cổng) và **ED** (AO hoặc AP – *Symmetric NAT*):

| Loại NAT của Proxy \ Loại NAT của Client | Không NAT / `(EI, EI)` / `(EI, AO)` | `(EI, AP)` | `(ED, ED)` *(Symmetric)* | Phân loại Proxy |
| :--- | :---: | :---: | :---: | :---: |
| **Không NAT / `(EI, EI)` / `(EI, AO)`** | Tương thích (`✓`) | Tương thích (`✓`) | Tương thích (`✓`) | `Unrestricted` |
| **`(EI, AP)`** | Tương thích (`✓`) | Tương thích (`✓`) | Không tương thích (`–`) | `Restricted` |
| **`(ED, ED)` *(Symmetric)*** | Tương thích (`✓`) | Không tương thích (`–`) | Không tương thích (`–`) | `Restricted` |
| **Phân loại Client** | `Unrestricted` | `Unrestricted` *(heuristic)* | `Restricted` | — |

- **Heuristic bất đối xứng & ưu tiên tiết kiệm Proxy:** `(EI, AP)` bị xếp là `Restricted` ở Proxy nhưng được coi là `Unrestricted` ở Client. Broker **ưu tiên ghép `Unrestricted client` với `Restricted proxy`** để để dành nguồn `Unrestricted proxy` khan hiếm cho `Restricted client` `(ED, ED)`. Trường hợp xung đột hiếm gặp giữa Client `(EI, AP)` và Proxy `(ED, ED)` chỉ cần điểm hẹn lại — thực tế tháng 3/2024 trung bình mỗi Client chỉ mất **1,01 lần điểm hẹn**.
- **Bắt tay P2P:** Sau khi có `SDP Offer/Answer`, giao thức Thiết lập Kết nối Tương tác (Interactive Connectivity Establishment – ICE, RFC 8445) thử các cặp địa chỉ ứng viên qua UDP; khi thông đường, hai bên bắt tay Bảo mật Tầng Giao vận Dạng Gói (Datagram Transport Layer Security – DTLS) và xác thực nhau bằng **dấu vân tay chứng chỉ DTLS** đã trao đổi trong SDP (RFC 8842), rồi mở kênh **SCTP** bên trong thành **WebRTC Data Channel** (RFC 8831). Đồng thời, Proxy mở kết nối **WebSocket** (RFC 6455) qua HTTPS tới Bridge.

#### 4) Mở rộng Đa Bridge và Bảo vệ Hai lớp Chống SSRF

- Khi Bridge đơn chạm trần phần cứng cuối 2022, Snowflake thêm Bridge thứ hai (đầu 2024 gánh ~15% người dùng, ~25% băng thông). Do trạng thái Turbo Tunnel không đồng bộ giữa các Bridge và mỗi Tor Bridge giữ khóa danh tính độc lập, **Client chọn Bridge** cố định suốt phiên.
- **Hai chốt danh sách trắng chống Tấn công Giả mạo Yêu cầu Phía Máy chủ (Server-Side Request Forgery – SSRF) / DDoS:**

    1. Client chỉ gửi **khóa công khai danh tính Bridge**, Broker tự tra cơ sở dữ liệu ánh xạ sang WebSocket URL và từ chối khóa lạ.
    2. Proxy tự kiểm tra hậu tố tên miền WebSocket URL phải thuộc vùng dành riêng cho Snowflake Bridge trước khi mở kết nối.

---

## 5. Ví dụ Cụ thể các Lớp Giao thức (7 Layer) và Gói tin Vận chuyển

### 5.1. Giải phẫu 7 Lớp trên Ngăn xếp Giao thức (Hình 4 Bài báo)

Bài báo quy ước trong Hình 4: các lớp ở **trên cùng là tầng ngoài (*Outer*)** sát dây mạng và thay mới theo từng Proxy (*ephemeral*); các lớp ở **dưới cùng là tầng trong (*Inner*)** sát ứng dụng và sống bền vững xuyên suốt phiên (*persistent*).

```mermaid
flowchart TB
    accTitle: Ngan xep 7 lop giao thuc cua Snowflake
    accDescr: So sanh chieu tu tang ngoai tam thoi UDP/DTLS/SCTP (hoac TCP/TLS/WebSocket) vao tang giua ben vung Turbo Tunnel KCP/smux va tang trong cung Tor + Application Streams.
    l1["UDP / DTLS / SCTP (ephemeral)"] --> l2["KCP / smux - Turbo Tunnel (persistent)"] --> l3["Tor Protocol + Application Streams"]
```

| Thứ tự (Ngoài $\to$ Trong) | Lớp giao thức | Thuộc nhóm / Vòng đời | Chức năng cụ thể & Ai xử lý lớp này |
| :---: | :--- | :--- | :--- |
| **1 (Ngoài cùng)** | **`UDP`** *(Client–Proxy)* / **`TCP`** *(Proxy–Bridge)* | `ephemeral, per proxy` | Vận chuyển gói tin qua mạng Internet; UDP giúp đục lỗ xuyên NAT ở chặng Client–Proxy. |
| **2** | **`DTLS`** *(Client–Proxy)* / **`TLS`** *(Proxy–Bridge)* | `ephemeral, per proxy` | Mã hóa & xác thực **chặng-tới-chặng** (xác thực qua dấu vân tay chứng chỉ trong SDP). **Proxy giải mã được lớp này** để chuyển tiếp sang chặng kế. |
| **3** | **`SCTP`** *(Client–Proxy)* / **`WebSocket`** *(Proxy–Bridge)* | `ephemeral, per proxy` | Đóng khung ranh giới thông điệp nhị phân và kiểm soát tắc nghẽn. Cụm `1+2+3` tạo thành **lớp vỏ chở (*carrier*)** thay mới mỗi khi đổi Proxy. |
| **4** | **`KCP`** *(Turbo Tunnel)* | `persistent, per session` | Giao thức tin cậy ở tầng ứng dụng: gắn số thứ tự (`seq`), xác nhận (`ACK`), và truyền lại gói mất (ARQ) khi Proxy đứt ngang. **Chỉ Client và Bridge đọc lớp này.** |
| **5** | **`smux`** *(Turbo Tunnel)* | `persistent, per session` | Ghép nhiều luồng con vào 1 đường hầm, phát hiện và ngắt các luồng bị quá hạn (`timeout`). *(Chọn `KCP+smux` thay QUIC vì quen thuộc và dễ bảo trì.)* |
| **6** | **`Tor protocol`** | `persistent, per session` | Mã hóa **đầu-cuối (E2EE)** bằng khóa Proxy không biết (và định tuyến củ hành khiến cả Snowflake Bridge cũng không thấy đích cuối). |
| **7 (Trong cùng)** | **`Application streams`** | Dữ liệu người dùng | Luồng ứng dụng thực tế (yêu cầu HTTP/HTTPS duyệt web, nhắn tin, tải tệp) đi trong đường hầm ảo. |

### 5.2. Quá trình Đóng gói – Bóc vỏ – Đóng lại tại Client, Proxy và Bridge

Điểm mấu chốt để hiểu rõ **cách các gói tin vận chuyển qua Proxy mà không lộ dữ liệu** là quan sát ranh giới bóc vỏ tại đúng **3 nút mạng**:

```mermaid
flowchart LR
    accTitle: Giai phau dong goi va boc vo goi tin qua Client, Proxy va Bridge
    accDescr: Minh hoa goi tin mang 7 lop roi Client, toi Proxy chi boc 3 lop vo WebRTC roi boc 3 lop WebSocket, toi Bridge boc WebSocket va KCP/smux de dua Tor Cell vao Local Tor Bridge.
    c["Client dong 7 lop"] --> p["Proxy: boc UDP/DTLS/SCTP, boc TCP/TLS/WSS"] --> b["Bridge: boc WSS, KCP/smux -> Local Tor"]
```

- **Tại Client:** Dữ liệu ứng dụng được bọc lần lượt qua `Tor` $\to$ `smux` $\to$ `KCP` (được tạo 1 lần suốt phiên) $\to$ rồi đóng vào lớp vỏ tạm thời `SCTP` $\to$ `DTLS` $\to$ `UDP` để đi ra tường lửa kiểm duyệt.
- **Tại Temporary Proxy (Chỉ đổi "áo khoác ngoài"):** Proxy nhận khung từ `WebRTC Data Channel` (tức bóc `UDP/DTLS/SCTP`), thu được một khối byte thô (`KCP | smux | Tor Cell` — hoàn toàn vô nghĩa vì lớp Tor bên trong đã mã hóa). Proxy **không giải mã, không kiểm tra nội dung**, chỉ đặt nguyên khối byte đó vào một khung `WebSocket Binary` bọc trong `TLS/TCP` gửi thẳng sang **Snowflake Bridge**.
- **Tại Snowflake Bridge:** Bóc `TCP/TLS/WebSocket`, đọc chuỗi **`Preamble [Session ID]`** ở đầu kết nối để tra bảng trạng thái phiên, đưa dòng byte vào động cơ **`KCP/smux`** để sắp xếp lại thứ tự/loại bỏ gói trùng, sau đó đẩy dòng **`Tor TLS`** tinh khiết sang tiến trình **Local Tor Bridge** chạy cục bộ đi vào mạng Tor.

### 5.3. Ví dụ Xuyên suốt 1 Phiên Tải Dữ liệu & Kịch bản Proxy 1 Tắt Trình duyệt Giữa chừng

Giả sử người dùng mở Tor Browser tải một tài liệu lớn (ví dụ minh họa cơ chế *Turbo Tunnel* ở Mục 2.3 bài báo). Trước khi gửi gói đầu tiên, Client sinh chuỗi ngẫu nhiên `Session ID = 0x8a3f...` và giữ nguyên cho cả phiên:

1. **Qua Proxy 1 (đang ổn định):**

   - Dữ liệu ứng dụng được Tor mã hóa thành các tế bào dữ liệu (`Tor Cell`), `smux` gắn mã luồng (`stream_id=1`), `KCP` cắt và đánh số thứ tự `seq=#41`, `seq=#42`, `seq=#43`.
   - Khi mới nối qua Proxy 1, Client gửi gói mở đầu mang `Preamble [Session ID = 0x8a3f...]` trước, rồi đẩy các gói `seq=#41..#43` qua WebRTC (`UDP/DTLS/SCTP`) $\to$ Proxy 1 $\to$ WebSocket (`TCP/TLS/WSS`) $\to$ Bridge.
   - Bridge nhận đủ `#41`, `#42` và gửi ngược `KCP ACK(#41, #42)` về Client.

2. **Sự cố xảy ra tại gói `seq=#43`:** Tình nguyện viên chạy Proxy 1 **đóng trình duyệt**. Cả kết nối WebRTC (Client–Proxy 1) lẫn WebSocket (Proxy 1–Bridge) lập tức chết; gói `seq=#43` bị rớt chưa kịp tới Bridge.
3. **Phục hồi tự động qua Proxy 2 (ứng dụng phía trên không hay biết):**

   - Tầng ngoài WebRTC báo ngắt, nhưng tầng trong `KCP/smux` và `Tor` tại Client **vẫn giữ nguyên trạng thái phiên** (bộ đệm KCP vẫn giữ bản sao gói `seq=#43` vì chưa nhận được ACK).
   - Client tự lặp lại Pha 1 gửi `SDP Offer` qua kênh điểm hẹn tới Broker (vẫn chỉ định **đúng `Bridge ID` ban đầu** để không mất trạng thái phiên), nhận về **Proxy 2**.
   - Ngay khi WebRTC tới Proxy 2 và WebSocket tới Bridge thông nhau, Client gửi lại **`Preamble [Session ID = 0x8a3f...]`**.
   - Bridge tra bảng trạng thái phiên thấy `0x8a3f...` đang chờ từ `#43`, đồng bộ lại cửa sổ KCP; Client truyền bù `seq=#43`, nhận `ACK(#43)`, rồi tiếp tục gửi `seq=#44, #45...`. Thanh tải tệp trên trình duyệt chỉ khựng vài giây chờ điểm hẹn lại rồi chạy tiếp hoàn chỉnh.

```mermaid
flowchart LR
    accTitle: Vi du phuc hoi phien khi Proxy 1 ngat giua chung
    accDescr: Minh hoa goi KCP seq 41 va 42 da duoc ACK qua Proxy 1, goi 43 bi rot khi Proxy 1 tat trinh duyet, Client chuyen sang Proxy 2 gui lai Session ID va truyen bu goi 43 roi tiep goi 44.
    a["Proxy 1: #41,#42 ACK; #43 rot"] --> b["Diem hen lai -> Proxy 2"] --> c["Gui lai Session ID -> truyen bu #43, tiep #44"]
```

### 5.4. Mổ xẻ 6 Loại Gói tin Vận chuyển Thực tế trên Mạng

| Loại gói tin | Chiều & Giao thức | Thành phần cốt lõi mang bên trong | Bộ kiểm duyệt nhìn thấy gì? | Rủi ro bị chặn thực tế đã ghi nhận |
| :--- | :--- | :--- | :--- | :--- |
| **1. Gói STUN** | Client $\leftrightarrow$ STUN công cộng (`UDP` cổng `3478` / `3479`) | Header STUN cố định + danh sách thuộc tính (RFC 8489/5780) để tìm IP/cổng ngoài và đo NAT. | **Bản rõ hoàn toàn:** thấy rõ IP máy chủ STUN, cổng UDP và thứ tự thuộc tính. | **Trung Quốc (05/2019):** chặn STUN mặc định duy nhất. **Turkmenistan (08/2022):** chặn thẳng cổng UDP `3478` (và cả `3479` ở Turkmentelecom). |
| **2. Gói Điểm hẹn (Rendezvous)** | Client $\leftrightarrow$ CDN/AMP/SQS $\leftrightarrow$ Broker (`HTTPS TCP 443`) | ~1.500 byte/chiều: `SDP Offer/Answer` (ứng viên ICE + dấu vân tay chứng chỉ DTLS), loại NAT, khóa danh tính `Bridge ID`. | Vỏ TLS (trường `SNI` của front domain + dấu vân tay `Client Hello`); nội dung HTTP bên trong mã hóa TLS. | **Iran (10/2022):** chặn dấu vân tay mặc định của Go `crypto/tls` (do quên bật `uTLS`). **Iran (01/2023) & Turkmenistan (10/2021):** chặn SNI front domain mặc định. |
| **3. Gói Poll của Proxy** | Proxy $\leftrightarrow$ Broker (`HTTPS TCP 443`) | Yêu cầu long-polling mang nhãn loại NAT; phản hồi chứa `"no clients"` hoặc `SDP Offer` + `Bridge WSS URL`. | Nằm ở vùng mạng tự do nên không lộ trước bộ kiểm duyệt của Client. | **Rủi ro liệt kê & đầu độc:** Kẻ tấn công giả làm Client/Proxy hỏi Broker (được mở rộng ở bài `05_ Snowflake Enumeration`). |
| **4. Gói Bắt tay ICE & DTLS** | Client $\leftrightarrow$ Proxy (`UDP` cổng động) | Các gói kiểm tra cặp IP ICE, nối tiếp là bắt tay DTLS (`Client Hello`, `Server Hello`, `Hello Verify Request`, trao đổi khóa phiên). | Thấy IP Proxy, cổng UDP và cấu trúc **chưa mã hóa của DTLS Handshake** (extensions, kích thước gói). | **Nga (12/2021 – 07/2022):** chặn 3 đợt dựa vào lỗi `supported_groups` ở `Server Hello`/`Client Hello` và gói `Hello Verify Request` riêng của `Pion`. |
| **5. Gói Mở đầu Phiên & Dữ liệu WebRTC** | Client $\leftrightarrow$ Proxy (`UDP/DTLS/SCTP`) | Mở đầu bằng `Preamble [Session ID]`, theo sau là khung `KCP(seq, ack)` + `smux(stream_id)` + `Tor Cell` (E2EE). | Chỉ thấy vỏ **DTLS** (phân biệt được với luồng video dùng **DTLS-SRTP**), kích thước gói và nhịp thời gian. | **Trung Quốc (05/2023):** nghi vấn bóp tốc độ cục bộ luồng `TLS-in-DTLS` theo kích thước gói. Tiềm ẩn tấn công suy giảm vi sai (bài `07_`). |
| **6. Gói Chuyển tiếp Proxy–Bridge** | Proxy $\leftrightarrow$ Bridge (`TCP/TLS/WebSocket`) | Khung `WebSocket Binary` chứa nguyên khối `Preamble / KCP / smux / Tor Cell` không hề sửa đổi. | Nằm hoàn toàn ngoài vùng kiểm duyệt của Client. | **Nút cổ chai phần cứng Bridge:** toàn bộ 29 TB/ngày dồn về 1–2 Bridge (lỗi hiệu năng 09/2022–03/2023 trước khi vá). |

---

## 6. Bề mặt Dấu vân tay, Tốc độ Xoay vòng và Thực địa 4 Quốc gia

### 6.1. Năm Điểm yếu Dấu vân tay & Đánh đổi `Chromium` (C++) vs. `Pion` (Go)

Snowflake từng trích thư viện WebRTC từ Chromium (C++) cho dấu vân tay giống Chrome thật nhưng quá khó biên dịch đa nền tảng; từ 2019 chuyển sang **`Pion WebRTC` (Go)** — nhẹ, an toàn bộ nhớ nhưng dấu vân tay không tự khớp trình duyệt. Triết lý của nhóm tác giả (*Mục 3*): *một lỗ hổng dấu vân tay không loại bỏ giá trị hệ thống nếu vá được mà không phá vỡ nền tảng cốt lõi.*

| Điểm yếu dấu vân tay | Nguyên nhân lộ diện | Biện pháp hiện tại của Snowflake |
| :--- | :--- | :--- |
| **Chọn máy chủ STUN** | STUN riêng dễ bị chặn không thiệt hại phụ | Chọn ngẫu nhiên tập con từ danh sách STUN công cộng đa mục đích mỗi phiên |
| **Định dạng gói STUN** | STUN chạy UDP bản rõ, thứ tự thuộc tính đặc trưng | Chưa che giấu (cân nhắc STUN trên DTLS nếu đủ phổ biến) |
| **TLS kênh điểm hẹn** | Go `crypto/tls` khác trình duyệt | Dùng gói `uTLS` giả lập trình duyệt hoặc ngẫu nhiên hóa |
| **DTLS của WebRTC** | `Pion DTLS` khác trình duyệt; chưa có thư viện như `uTLS` cho DTLS | Vá thụ động theo sự cố bằng bản vá gửi lên dự án `Pion` |
| **Data Channel vs Media** | Data Channel dùng `DTLS`, âm thanh/video dùng `DTLS-SRTP` | Chấp nhận dùng Data Channel; dự phòng chuyển sang nhúng SRTP (kiểu Protozoa/Stegozoa/TorKameleon) |

Về **phân tích lưu lượng bằng học máy (traffic analysis)** (Xie et al., Wails et al.), bài báo dẫn chứng tỷ lệ nền thấp ngoài thực tế làm tăng mạnh dương tính giả; bộ kiểm duyệt thực tế ưu tiên quy tắc đơn giản, xác định và ít trạng thái, đồng thời tập IP proxy thay đổi liên tục làm suy yếu kỹ thuật gom phiên theo máy chủ.

### 6.2. Đo Tốc độ Xoay vòng (Churn) bằng HyperLogLog++

Đo đạc giai đoạn 22/07/2022–16/10/2023 bằng cấu trúc xác suất **HyperLogLog++** (băm IP proxy với khóa bí mật hủy sau thí nghiệm, tính giao $|X| + |Y| - |X \cup Y|$ trên cửa sổ trượt 24 giờ):

| Khoảng thời gian dịch chuyển | Tỷ lệ IP Proxy còn trùng lặp | Ý nghĩa kháng chặn |
| :--- | :---: | :--- |
| Sau **1 giờ** | 97,3% | Ổn định ngắn hạn cho các phiên đang chạy |
| Sau **12 giờ** | 68,8% | Gần 1/3 tập IP đã thay mới |
| Sau **~20 giờ** | ~50,0% | Một nửa danh sách đen IP bị lỗi thời chưa đầy 1 ngày |
| Sau **24 giờ** | 38,2% | Hơn 61% địa chỉ IP đã thay mới sau 1 ngày |
| Sau **40 giờ** | 27,6% | Danh sách chặn IP tĩnh nhanh chóng vô hiệu |

### 6.3. Tổng kết Thực địa 4 Quốc gia và Sự cố Hạ tầng CDN

| Quốc gia / Sự kiện | Thời điểm | Kỹ thuật chặn / Sự cố ghi nhận | Biện pháp khắc phục & Bài học rút ra |
| :--- | :--- | :--- | :--- |
| **Nga** | 12/2021 – 02/2023 | 3 đợt chặn dấu vân tay `Pion DTLS`: (1) lỗi `supported_groups` trong `Server Hello` (12/2021); (2) giá trị `supported_groups` trong `Client Hello` (05/2022); (3) gói `Hello Verify Request` trình duyệt không gửi (07/2022). | Vá `Pion` và cập nhật Tor Browser (đợt 1 vài tuần; đợt 3 vá 02/2023). Sau đợt 1, người dùng Nga tăng từ ~400 lên >4.000, chiếm ~70% toàn cầu vào 05/2022. |
| **Iran** | 09/2022 – 01/2023 | Người dùng Iran vọt từ 1% (20/09) lên 67% (24/09/2022) rồi sụt mạnh ngày 04/10 do chặn dấu vân tay Go `crypto/tls` (**quên bật mặc định `uTLS`**). Tháng 01/2023 chặn SNI front domain mặc định. | Bật mặc định `uTLS` ở Tor Browser 11.5.6 và Orbot 16.6.3; kênh AMP cache vẫn hoạt động khi SNI bị chặn. Lỗi hiệu năng Bridge khi vá gấp tháng 09/2022 phải đến 03/2023 mới sửa dứt điểm. |
| **Trung Quốc** | 05/2019 & 05/2023 | 05/2019 chặn IP số ít proxy tĩnh và chặn máy chủ STUN duy nhất. 12–14/05/2023 gián đoạn domain fronting khi xuất hiện 2–3 kết nối HTTPS cùng SNI trong thời gian ngắn. | Mở rộng tập proxy trình duyệt và chọn ngẫu nhiên tập con STUN. Đợt tháng 05/2023 giảm nửa lượng người dùng trong 3 ngày rồi tự hết. |
| **Turkmenistan** | 10/2021 & 08/2022 | Tiêm DNS giả + TCP RST hai chiều lên front domain; chặn cổng STUN mặc định UDP `3478` (và cả `3479` ở ISP Turkmentelecom). | Đổi STUN sang cổng phụ `3479` (RFC 5780) phục hồi được ở ISP AGTS nhưng vẫn tắc ở Turkmentelecom $\to$ kháng chặn luôn tương đối theo ngưỡng chấp nhận thiệt hại phụ của bộ kiểm duyệt. |
| **Sự cố hạ tầng CDN** | 09/2023 & 03/2024 | Tên miền mặt tiền đổi CDN (20/09/2023) và CDN mặc định ngừng hỗ trợ domain fronting (01/03/2024). | Không do bộ kiểm duyệt nhưng làm tụt ngay **~30% người dùng** (03/2024) $\to$ rủi ro chí tử khi phụ thuộc 1 nhà cung cấp điểm hẹn duy nhất. |

---

## 7. Ánh xạ Trực tiếp vào Kiến trúc & Mã nguồn `CROC_ADVANCED`

Trong dự án `CROC_ADVANCED`, bài báo Snowflake định hình khung kiến trúc tách tầng và các quyết định phòng thủ cốt lõi của giải pháp **DDR-WebTunnel** ([DAC_TA_HUONG_1_DDR_WEBTUNNEL.tex](../../specs/huong_1_rendezvous/DAC_TA_HUONG_1_DDR_WEBTUNNEL.tex)):

| Cơ chế / Bài học từ Snowflake | Ánh xạ vào mã nguồn `CROC_ADVANCED` | Quyết định thiết kế cụ thể |
| :--- | :--- | :--- |
| Tách kênh điểm hẹn (~1,5 KB) khỏi kênh truyền dữ liệu lớn | `pkg/ddr/resolver.go`, `pkg/ddr/crypto.go` vs. `pkg/rendezvous/webtunnel.go` | Tách hẳn `pkg/ddr` (chỉ trao đổi bản ghi điểm hẹn gọn nhẹ) khỏi `pkg/rendezvous` (đường hầm WebSocket nhị phân truyền tệp lớn). |
| Sự cố CDN ngừng Domain Fronting (03/2024, tụt 30% người dùng) | `pkg/ddr/dns_provider.go`, `pkg/ddr/cf_worker_provider.go`, `pkg/ddr/resolver.go` | Không phụ thuộc 1 CDN đơn lẻ; dùng **DDR đa nhà cung cấp** (`DNS TXT` + `CloudflareWorkerProvider`), bảo vệ bản ghi bằng `SaltXOR` (IND-CPA), `HMAC_Outer` và xoay vòng 5 phút. |
| 3 đợt chặn `Pion DTLS` (Nga) & chặn cổng STUN `3478` (Turkmenistan) | `pkg/rendezvous/webtunnel.go`, `pkg/rendezvous/client.go` | Bỏ WebRTC/DTLS/STUN ở tầng truyền dữ liệu; đặt **NGINX/OpenSSL** chuẩn web làm mặt trước TLS 1.3 + WebSocket TCP 443 kèm đường dẫn bí mật (`proxy_intercept_errors`) và ghim SPKI. |
| Sự cố Go `crypto/tls` tại Iran (10/2022) do quên bật mặc định `uTLS` | `pkg/rendezvous/client.go`, cấu hình triển khai NGINX | Kiểm soát chặt cấu hình TLS máy khách Go, không mở cổng 443 Go trực tiếp ra Internet và kiểm thử bắt buộc cấu hình mặc định (*fail-closed*). |
| Bảo vệ 2 chiều *Untrusted Messengers* & 2 chốt chống SSRF đa Bridge | `pkg/crypto_gpake/`, `pkg/ddr/cf_worker_provider.go`, `pkg/rendezvous/` | Tách khóa phiên nhóm `K_group` (PAKE/AES-256-GCM) khỏi Relay; xác thực 2 lớp (`HMAC_Outer`/AEAD ở `pkg/ddr` + ghim SPKI ở `pkg/rendezvous`) cùng `Bearer AuthToken`. |
| Phục hồi phiên *Turbo Tunnel* & gợi ý *Traffic Splitting* (Mục 6) | `pkg/relay_mesh/`, `pkg/p2p_swarm/` | Dùng $M \ge 2$ Relay chủ động chuyển mạch khi rớt kết nối (`pkg/relay_mesh`) và chia mảnh 1 MB tải chéo kiểm chứng Cây Merkle SHA-256 (`pkg/p2p_swarm`) để đạt tốc độ cao thay vì nghẽn qua Tor. |

### Checklist Kỹ thuật 5 Điểm cho Lập trình viên `CROC_ADVANCED`

1. **Kiểm thử đường dẫn mặc định (*fail-closed*):** Không lặp lại sự cố quên bật `uTLS` tại Iran — các test trong `pkg/ddr/crypto_test.go` và `pkg/rendezvous/webtunnel_test.go` phải xác nhận bảo mật bật sẵn ngay cả khi không truyền cờ tùy chỉnh.
2. **Kiểm thử dự phòng đa nhà cung cấp DDR:** Giả lập 1 kênh (`DNS` hoặc `Cloudflare Worker`) trả lỗi/đổi chính sách (như vụ CDN 03/2024) để bảo đảm `pkg/ddr/resolver.go` chuyển nhánh mượt trong ngân sách độ trễ.
3. **Chặn SSRF và xác thực chéo 2 lớp:** Mọi địa chỉ Relay đọc từ `pkg/ddr` phải vượt qua `HMAC_Outer`/AEAD rồi khớp khóa ghim SPKI tại `pkg/rendezvous` trước khi truyền dữ liệu.
4. **Đo tải trước khi hợp nhất tối ưu:** Tránh vết xe đổ lỗi hiệu năng Bridge tháng 09/2022 — bắt buộc chạy `go test -v -race ./...` và `go test -bench=. -benchmem` cho mọi thay đổi đồng thời.
5. **Diễn tập ngắt Relay giữa phiên truyền:** Mô phỏng rớt Relay chính giữa lúc gửi tệp lớn để xác minh `pkg/relay_mesh` chuyển mạch không mất khối, không hỏng `sha256sum` và vẫn xóa sạch khóa trên RAM (`Zeroize`) khi đóng phiên.
