# BẢN KHẢO CỨU TOÀN DIỆN VÀ ĐẶC TẢ KỸ THUẬT GIAO THỨC CROC
## PHÂN TÍCH CHUYÊN SÂU NGUYÊN LÝ HOẠT ĐỘNG, MẬT MÃ SPAKE2, ĐỤC LỖ NAT TCP/STUN, TRUYỀN DỮ LIỆU ĐA KÊNH VÀ TIẾN HÓA LÊN CROC_ADVANCED

---

> **Dự án:** Hệ thống Truyền Dữ liệu Nhóm Bảo mật P2P Swarming và Đa Relay Chịu Lỗi (`CROC_ADVANCED`)  
> **Tài liệu tham chiếu gốc:** Giao thức truyền tệp mã nguồn mở `schollz/croc` (Zack Scholl, Ngôn ngữ Go)  
> **Phân loại tài liệu:** Đặc tả Kỹ thuật Nền tảng & Khảo cứu Giao thức (Foundational Architecture Specification)  
> **Cấp độ kỹ thuật:** Chuyên sâu Hệ thống Phân tán & Mật mã Ứng dụng (Deep Distributed Systems & Applied Cryptography)  
> **Trạng thái:** Bản Hoàn Thiện Sản Xuất (Production-Grade Master Specification)  

---

## MỤC LỤC HỆ THỐNG

- [**1. TỔNG QUAN BỐI CẢNH VÀ TRIẾT LÝ THIẾT KẾ**](#1-tong-quan-boi-canh-va-triet-ly-thiet-ke)
    - [1.1 Những thách thức cốt tử trong truyền dữ liệu điểm-điểm (P2P) qua Internet công cộng](#11-nhung-thach-thuc-cot-tu-trong-truyen-du-lieu-iem-iem-p2p-qua-internet-cong-cong)
    - [1.2 Triết lý thiết kế và sứ mệnh của Zack Scholl (`schollz/croc`)](#12-triet-ly-thiet-ke-va-su-menh-cua-zack-scholl-schollzcroc)
    - [1.3 Sơ đồ kiến trúc tổng thể của hệ thống Croc nguyên bản](#13-so-o-kien-truc-tong-the-cua-he-thong-croc-nguyen-ban)
- [**2. VÒNG ĐỜI TOÀN DIỆN CỦA MỘT PHIÊN TRUYỀN TỆP (LIFECYCLE & STATE MACHINES)**](#2-vong-oi-toan-dien-cua-mot-phien-truyen-tep-lifecycle-state-machines)
    - [2.1 Máy trạng thái của Thực thể Gửi (Sender State Machine)](#21-may-trang-thai-cua-thuc-the-gui-sender-state-machine)
    - [2.2 Máy trạng thái của Thực thể Nhận (Receiver State Machine)](#22-may-trang-thai-cua-thuc-the-nhan-receiver-state-machine)
    - [2.3 Máy trạng thái của Máy chủ Chuyển tiếp (Relay Server State Machine)](#23-may-trang-thai-cua-may-chu-chuyen-tiep-relay-server-state-machine)
    - [2.4 Biểu đồ tuần tự phân giải phiên chuẩn (End-to-End Sequence Diagram)](#24-bieu-o-tuan-tu-phan-giai-phien-chuan-end-to-end-sequence-diagram)
    - [2.5 Chi tiết 5 giai đoạn vận hành tuần tự](#25-chi-tiet-5-giai-oan-van-hanh-tuan-tu)
- [**3. GIẢI MÃ TOÁN HỌC VÀ CƠ CHẾ MẬT MÃ PAKE (SPAKE2 TRÊN NIST P-256)**](#3-giai-ma-toan-hoc-va-co-che-mat-ma-pake-spake2-tren-nist-p-256)
    - [3.1 Nền tảng lý thuyết: Tại sao PAKE là chìa khóa giải quyết bài toán mật khẩu yếu?](#31-nen-tang-ly-thuyet-tai-sao-pake-la-chia-khoa-giai-quyet-bai-toan-mat-khau-yeu)
    - [3.2 Thuật toán SPAKE2 chi tiết trên đường cong Elliptic NIST P-256 (secp256r1)](#32-thuat-toan-spake2-chi-tiet-tren-uong-cong-elliptic-nist-p-256-secp256r1)
    - [3.3 Chứng minh toán học tính đúng đắn đại số (Algebraic Correctness Proof)](#33-chung-minh-toan-hoc-tinh-ung-an-ai-so-algebraic-correctness-proof)
    - [3.4 Cơ chế Xác nhận Khóa Đối ứng (Key Confirmation Handshake)](#34-co-che-xac-nhan-khoa-oi-ung-key-confirmation-handshake)
    - [3.5 Phân tích an toàn mật mã và các rủi ro kênh kề (Side-Channel Vulnerabilities)](#35-phan-tich-an-toan-mat-ma-va-cac-rui-ro-kenh-ke-side-channel-vulnerabilities)
- [**4. CƠ CHẾ ĐỤC LỖ NAT TCP ĐỒNG THỜI VÀ CHUYỂN MẠCH DỰ PHÒNG RELAY**](#4-co-che-uc-lo-nat-tcp-ong-thoi-va-chuyen-mach-du-phong-relay)
    - [4.1 Phân loại NAT và hành vi tường lửa theo chuẩn RFC 3489 / RFC 4787 / RFC 5389](#41-phan-loai-nat-va-hanh-vi-tuong-lua-theo-chuan-rfc-3489-rfc-4787-rfc-5389)
    - [4.2 Giao thức STUN và thu thập ứng viên địa chỉ (Candidate Gathering)](#42-giao-thuc-stun-va-thu-thap-ung-vien-ia-chi-candidate-gathering)
    - [4.3 Kỹ thuật Đục Lỗ TCP Đồng Thời (Simultaneous TCP Hole Punching - RFC 793)](#43-ky-thuat-uc-lo-tcp-ong-thoi-simultaneous-tcp-hole-punching-rfc-793)
    - [4.4 Cơ chế Chuyển Mạch Dự Phòng Relay (Relay Fallback Subsystem)](#44-co-che-chuyen-mach-du-phong-relay-relay-fallback-subsystem)
- [**5. KIẾN TRÚC TẦNG DỮ LIỆU: ĐÓNG GÓI, NÉN, MÃ HÓA VÀ TRUYỀN ĐA LUỒNG**](#5-kien-truc-tang-du-lieu-ong-goi-nen-ma-hoa-va-truyen-a-luong)
    - [5.1 Pipeline xử lý khối dữ liệu (Data Processing Pipeline)](#51-pipeline-xu-ly-khoi-du-lieu-data-processing-pipeline)
    - [5.2 Quản lý Nonce và tính đơn điệu (Nonce Monotonicity & Replay Protection)](#52-quan-ly-nonce-va-tinh-on-ieu-nonce-monotonicity-replay-protection)
    - [5.3 Cơ chế ghép kênh truyền song song (TCP Multiplexing Worker Pool)](#53-co-che-ghep-kenh-truyen-song-song-tcp-multiplexing-worker-pool)
    - [5.4 Kiểm tra tính toàn vẹn và ghi đĩa nguyên tử (Atomic File Commitment)](#54-kiem-tra-tinh-toan-ven-va-ghi-ia-nguyen-tu-atomic-file-commitment)
- [**6. PHÂN TÍCH MÃ NGUỒN THỰC TẾ CỦA SCHOLLZ/CROC (CODE DEEP-DIVE)**](#6-phan-tich-ma-nguon-thuc-te-cua-schollzcroc-code-deep-dive)
    - [6.1 Cấu trúc Module và Phân tầng trách nhiệm trong Repo `schollz/croc`](#61-cau-truc-module-va-phan-tang-trach-nhiem-trong-repo-schollzcroc)
    - [6.2 Các Structs và Interfaces cốt lõi trong Go](#62-cac-structs-va-interfaces-cot-loi-trong-go)
    - [6.3 Phân tích mã nguồn luồng truyền (`send.go`) và luồng nhận (`receive.go`)](#63-phan-tich-ma-nguon-luong-truyen-sendgo-va-luong-nhan-receivego)
    - [6.4 Phân tích mã nguồn Relay Server (`relay.go`) và cơ chế quản lý phòng (Room Hub)](#64-phan-tich-ma-nguon-relay-server-relaygo-va-co-che-quan-ly-phong-room-hub)
- [**7. MÔ HÌNH ĐE DỌA VÀ PHÂN TÍCH AN NINH ĐỐI KHÁNG (ADVERSARIAL THREAT MODEL)**](#7-mo-hinh-e-doa-va-phan-tich-an-ninh-oi-khang-adversarial-threat-model)
    - [7.1 Mô hình đối thủ Dolev-Yao (Adversary Capabilities)](#71-mo-hinh-oi-thu-dolev-yao-adversary-capabilities)
    - [7.2 Phân tích các vector tấn công và biện pháp phòng vệ](#72-phan-tich-cac-vector-tan-cong-va-bien-phap-phong-ve)
    - [7.3 Bảng tổng hợp đánh giá an ninh toàn diện (Security Posture Matrix)](#73-bang-tong-hop-anh-gia-an-ninh-toan-dien-security-posture-matrix)
- [**8. CÁC GIỚI HẠN CHÍ TỬ CỦA CROC NGUYÊN BẢN**](#8-cac-gioi-han-chi-tu-cua-croc-nguyen-ban)
    - [8.1 Giới hạn 1: Đơn hướng 1-to-1 Unicast và nghẽn băng thông Sender](#81-gioi-han-1-on-huong-1-to-1-unicast-va-nghen-bang-thong-sender)
    - [8.2 Giới hạn 2: Cổng TCP 9009 cố định bị Tường lửa Doanh nghiệp chặn đứng](#82-gioi-han-2-cong-tcp-9009-co-inh-bi-tuong-lua-doanh-nghiep-chan-ung)
    - [8.3 Giới hạn 3: Điểm sụp đổ đơn lẻ (Single Relay SPOF)](#83-gioi-han-3-iem-sup-o-on-le-single-relay-spof)
    - [8.4 Giới hạn 4: Thiếu vắng cơ chế P2P Swarming](#84-gioi-han-4-thieu-vang-co-che-p2p-swarming)
    - [8.5 Giới hạn 5: Không có Cây Merkle (Rủi ro lỗi khối truyền)](#85-gioi-han-5-khong-co-cay-merkle-rui-ro-loi-khoi-truyen)
    - [8.6 Giới hạn 6: Chữ ký giao thức lộ rõ (Dễ bị IDS/IPS DPI nhận diện)](#86-gioi-han-6-chu-ky-giao-thuc-lo-ro-de-bi-idsips-dpi-nhan-dien)
- [**9. CHIẾC CẦU NỐI KIẾN TRÚC: TỪ CROC NGUYÊN BẢN ĐẾN CROC_ADVANCED**](#9-chiec-cau-noi-kien-truc-tu-croc-nguyen-ban-en-croc_advanced)
    - [9.1 Bảng so sánh đối đầu toàn diện (Head-to-Head Architectural Comparison)](#91-bang-so-sanh-oi-au-toan-dien-head-to-head-architectural-comparison)
    - [9.2 Trụ cột 1: Từ SPAKE2 lên 1-to-N Group PAKE & Hybrid Post-Quantum (`pkg/crypto_gpake/`)](#92-tru-cot-1-tu-spake2-len-1-to-n-group-pake-hybrid-post-quantum-pkgcrypto_gpake)
    - [9.3 Trụ cột 2: Từ Single Relay lên Multi-Relay RON Mesh (`pkg/relay_mesh/`)](#93-tru-cot-2-tu-single-relay-len-multi-relay-ron-mesh-pkgrelay_mesh)
    - [9.4 Trụ cột 3: Từ Truyền tuần tự lên P2P Swarming & Merkle Tree (`pkg/p2p_swarm/`)](#94-tru-cot-3-tu-truyen-tuan-tu-len-p2p-swarming-merkle-tree-pkgp2p_swarm)
    - [9.5 Trụ cột 4: Từ Cổng 9009 lên Cloud Rendezvous & DDR (`pkg/rendezvous_ddr/`)](#95-tru-cot-4-tu-cong-9009-len-cloud-rendezvous-ddr-pkgrendezvous_ddr)
    - [9.6 Sơ đồ tiến hóa kiến trúc đa tầng (Multi-Layer Evolutionary Blueprint)](#96-so-o-tien-hoa-kien-truc-a-tang-multi-layer-evolutionary-blueprint)
- [**10. BẢNG TRA CỨU NHANH VÀ MÔ HÌNH TƯ DUY (ENGINEER'S CHEATSHEET & FORMULA SUMMARY)**](#10-bang-tra-cuu-nhanh-va-mo-hinh-tu-duy-engineers-cheatsheet-formula-summary)
    - [10.1 Bảng thuật ngữ giao thức chuẩn hóa](#101-bang-thuat-ngu-giao-thuc-chuan-hoa)
    - [10.2 Tóm tắt công thức toán học và tham số mật mã](#102-tom-tat-cong-thuc-toan-hoc-va-tham-so-mat-ma)
    - [10.3 Hướng dẫn xử lý sự cố kết nối (Troubleshooting Playbook)](#103-huong-dan-xu-ly-su-co-ket-noi-troubleshooting-playbook)
    - [10.4 Danh mục tài liệu tham khảo học thuật và tiêu chuẩn kỹ thuật (RFCs & Papers)](#104-danh-muc-tai-lieu-tham-khao-hoc-thuat-va-tieu-chuan-ky-thuat-rfcs-papers)

---

# 1. TỔNG QUAN BỐI CẢNH VÀ TRIẾT LÝ THIẾT KẾ

## 1.1 Những thách thức cốt tử trong truyền dữ liệu điểm-điểm (P2P) qua Internet công cộng

Trong kiến trúc mạng Internet toàn cầu hiện đại, việc truyền trực tiếp một tệp tin dung lượng lớn từ một máy tính cá nhân $A$ đến một máy tính cá nhân $B$ mà không dựa vào máy chủ lưu trữ trung gian là một trong những bài toán phức tạp nhất của kỹ thuật mạng và mật mã học. Mặc dù giao thức IP sơ khai được thiết kế theo mô hình kết nối đầu cuối đối xứng (End-to-End Principle), thực tế hạ tầng mạng ngày nay đặt ra 4 rào cản kỹ thuật khổng lồ:

### 1.1.1 Rào cản Biên dịch Địa chỉ Mạng (NAT) và Tường lửa Doanh nghiệp
Do sự cạn kiệt của không gian địa chỉ IPv4, đại đa số các thiết bị người dùng cuối (máy trạm, máy tính xách tay, thiết bị di động) không sở hữu địa chỉ IPv4 công khai (Public IP). Chúng được định tuyến bên trong mạng nội bộ (LAN) sử dụng các dải địa chỉ riêng theo tiêu chuẩn RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) thông qua các thiết bị định tuyến biên dịch địa chỉ mạng (Network Address Translation – NAT).

- **Hành vi chặn kết nối chiều vào (Inbound Dropping):** Thiết bị NAT duy trì bảng trạng thái (State Table) để theo dõi các luồng kết nối khởi tạo từ bên trong ra bên ngoài (Outbound Traffic). Bất kỳ gói tin nào gửi từ Internet vào mạng nội bộ mà không khớp với một phiên Outbound đang hoạt động đều bị NAT âm thầm loại bỏ (Drop) hoặc gửi phản hồi TCP RST / ICMP Unreachable.
- **Tường lửa kiểm tra trạng thái sâu (Stateful Inspection Firewalls / NGFW):** Tại các mạng doanh nghiệp, cơ quan chính phủ hoặc trường học, các tường lửa thế hệ mới (Next-Generation Firewalls) chặn toàn bộ lưu lượng không thuộc các cổng tiêu chuẩn (như cổng 80 HTTP, 443 HTTPS), cô lập hoàn toàn các máy trạm với thế giới bên ngoài.

### 1.1.2 Rủi ro bảo mật và quyền riêng tư từ các dịch vụ lưu trữ trung gian đám mây
Để giải quyết bài toán truyền file, người dùng thường buộc phải sử dụng các dịch vụ lưu trữ đám mây của bên thứ ba (Google Drive, Dropbox, Microsoft OneDrive, WeTransfer). Mô hình này bộc lộ các yếu điểm nghiêm trọng:

1. **Vi phạm nguyên tắc Zero-Trust:** Dữ liệu người dùng được lưu trữ tạm thời hoặc vĩnh viễn trên máy chủ của nhà cung cấp. Nhà cung cấp dịch vụ nắm giữ khóa giải mã (hoặc dữ liệu không được mã hóa đầu cuối), mở ra nguy cơ quét nội dung tự động, bị cơ quan thực thi pháp luật trát lệnh yêu cầu bàn giao, hoặc bị rò rỉ khi tài khoản bị tấn công.
2. **Rò rỉ siêu dữ liệu (Metadata Leakage):** Máy chủ đám mây ghi nhận chi tiết: thời gian truyền, kích thước tệp, tên tệp, địa chỉ IP của các bên tham gia, loại thiết bị và tần suất giao tiếp.
3. **Chi phí độ trễ và tiêu hao băng thông gấp đôi (Double Latency & Bandwidth):** Người gửi phải tải toàn bộ tệp tin lên máy chủ (Upload Phase), sau đó người nhận mới bắt đầu tải từ máy chủ về (Download Phase). Tổng thời gian truyền ít nhất bằng $T_{\text{upload}} + T_{\text{download}}$, làm tăng gấp đôi độ trễ so với kết nối đường ống trực tiếp.

### 1.1.3 Hạn chế của các giao thức truyền thống và công cụ hiện hành

| Giao thức / Công cụ | Cơ chế hoạt động | Nhược điểm chí tử |
|:---|:---|:---|
| **FTP / Plain HTTP** | Truyền văn bản rõ qua cổng TCP mở tĩnh. | Không có mã hóa, dữ liệu truyền rõ trên mạng, yêu cầu một bên phải có Public IP và cấu hình Port Forwarding thủ công. |
| **SCP / SFTP / Rsync** | Chạy trên nền SSH (Cổng 22 mặc định). | Đòi hỏi một bên phải vận hành SSH Daemon liên tục; yêu cầu cấp phát tài khoản hệ điều hành, cấu hình SSH Keys; không thể tự vượt qua NAT kép hoặc Symmetric NAT. |
| **Magic-Wormhole (Python)** | Tiên phong sử dụng giao thức SPAKE2 qua máy chủ Rendezvous bằng WebSocket. | Được viết bằng Python đơn luồng; tốc độ truyền tệp lớn bị nghẽn ở mức 20–40 MB/s do chi phí xử lý runtime của Python; không hỗ trợ truyền đa luồng TCP song song để bão hòa băng thông mạng cáp quang hiện đại. |
| **WebRTC Data Channels** | Đục lỗ NAT bằng ICE / STUN / TURN và truyền dữ liệu qua SCTP trên DTLS. | Cực kỳ cồng kềnh; đòi hỏi trao đổi mô tả phiên phức tạp (SDP Exchange); phụ thuộc vào thư viện trình duyệt nặng nề; thông lượng truyền tệp lớn (hàng chục GB) qua SCTP thường không ổn định và suy giảm hiệu năng khi có tỷ lệ rớt gói nhỏ. |

---

## 1.2 Triết lý thiết kế và sứ mệnh của Zack Scholl (`schollz/croc`)

Nhà phát triển Zack Scholl đã thiết kế và công bố `croc` (viết hoàn toàn bằng ngôn ngữ Go) với một mục tiêu tối thượng: **"Truyền tệp dễ dàng, an toàn và nhanh nhất có thể giữa hai máy tính bất kỳ trên hành tinh"**.

Kiến trúc của `schollz/croc` được xây dựng vững chắc trên 4 trụ cột triết lý:

1. **Trải nghiệm Người Dùng Tối Giản (Zero-Configuration UX):** Người gửi chỉ cần thực thi một lệnh duy nhất: `croc send <tệp>`. Hệ thống tự động sinh ra một cụm mật mã ngắn thân thiện với con người (Code phrase, ví dụ: `7-lemon-rocket-car`). Người nhận chỉ cần gõ `croc 7-lemon-rocket-car` trên bất kỳ thiết bị nào (Linux, macOS, Windows, Android). Không cần tạo tài khoản, không cần cấu hình IP, không cần mở cổng Router.
2. **Mã Hóa Đầu Cuối Tuyệt Đối (End-to-End Encryption – E2EE):** Mã hóa phiên được thiết lập thông qua giao thức thỏa thuận khóa xác thực bằng mật khẩu (Password-Authenticated Key Exchange – PAKE), cụ thể là thuật toán SPAKE2 trên đường cong Elliptic NIST P-256. Máy chủ chuyển tiếp trung gian (Relay Server) đóng vai trò ghép nối ban đầu nhưng **hoàn toàn không thể giải mã dữ liệu** và **hoàn toàn không thể thực hiện tấn công Kẻ Đứng Giữa (MitM)**.
3. **Ưu Tiên Kết Nối Trực Tiếp Điểm-Điểm (Direct P2P Priority):** Croc chủ động thăm dò mạng nội bộ (LAN) bằng Multicast UDP và thực thi kỹ thuật đục lỗ NAT TCP đồng thời (Simultaneous TCP Hole Punching) qua máy chủ STUN. Chỉ khi mọi nỗ lực kết nối trực tiếp thất bại (do gặp Symmetric NAT hoặc tường lửa chặn), Croc mới chuyển sang chế độ chuyển tiếp qua Relay (Relay Fallback).
4. **Tối Đa Hóa Hiệu Năng và Bão Hòa Băng Thông (High Throughput Engine):** Khai thác tối đa mô hình xử lý đồng thời dựa trên Goroutines và Channels của Go. Tệp tin được chia nhỏ thành các khối (chunks) từ 64 KB đến 1 MB, nén tức thời bằng thuật toán Snappy của Google, mã hóa xác thực bằng AES-256-GCM, và truyền song song qua 4 đến 16 kênh TCP đồng thời, dễ dàng bão hòa đường truyền mạng gigabit.

### Phân tầng chức năng: Mặt phẳng Điều khiển vs Mặt phẳng Dữ liệu
Croc phân định rõ ràng giữa hai mặt phẳng:

- **Mặt phẳng Điều khiển (Control / Signaling Plane):** Sử dụng các kết nối WebSocket hoặc TCP kết nối tới Relay Server để đăng ký phòng (Room registration), trao đổi bản tin bắt tay mật mã SPAKE2, và trao đổi danh sách địa chỉ mạng ứng viên (Candidate IP/Port).
- **Mặt phẳng Dữ liệu (Data Plane):** Khi bắt tay mật mã thành công, hai máy khách thiết lập một hoặc nhiều kênh truyền nhị phân trực tiếp (P2P TCP) hoặc kênh truyền nhị phân bắc cầu qua Relay. Dữ liệu trên Data Plane được đóng gói thành các khung nhị phân độc lập mang mã xác thực toàn vẹn (AEAD Authentication Tag).

---

## 1.3 Sơ đồ kiến trúc tổng thể của hệ thống Croc nguyên bản

Sơ đồ dưới đây minh họa toàn bộ kiến trúc phân tầng, phân định rõ ranh giới giữa Mặt phẳng Điều khiển (Signaling) và Mặt phẳng Dữ liệu (Data Plane) trong phiên truyền tệp của Croc:

```text
+===================================================================================================+
|                                    KIẾN TRÚC TỔNG THỂ CỦA SCHOLLZ/CROC                            |
+===================================================================================================+

    MÁY GỬI (SENDER / ALICE)                                    MÁY NHẬN (RECEIVER / BOB)
 +-----------------------------+                             +-----------------------------+
 |  CLI Entry (croc send file) |                             | CLI Entry (croc <passcode>) |
 +-----------------------------+                             +-----------------------------+
 | State Machine: Coordinator  |                             | State Machine: Coordinator  |
 +-----------------------------+                             +-----------------------------+
 | SPAKE2 Crypto Engine (P-256)|                             | SPAKE2 Crypto Engine (P-256)|
 +-----------------------------+                             +-----------------------------+
 | Data Pipeline:              |                             | Data Pipeline:              |
 | - Chunking (64KB - 1MB)     |                             | - Out-of-order Reassembly   |
 | - Snappy Compression        |                             | - AES-256-GCM Decryption    |
 | - AES-256-GCM Encryption    |                             | - Snappy Decompression      |
 | - Worker Pool (4-16 Threads)|                             | - Atomic File Commit (.tmp) |
 +-----------------------------+                             +-----------------------------+
         |             |                                             |             |
         | (Signaling) | (Data)                               (Data) | (Signaling) |
         |             |                                             |             |
         v             |                                             |             v
 +---------------+     |                                             |     +---------------+
 |  Local STUN   |     |                                             |     |  Local STUN   |
 | Candidate Get |     |                                             |     | Candidate Get |
 +---------------+     |                                             |     +---------------+
         |             |                                             |             |
         |             |        +==========================+         |             |
         |             +======> |   KẾT NỐI TRỰC TIẾP P2P  | <=======+             |
         |                      |  (Đục lỗ TCP thành công) |                       |
         |                      +==========================+                       |
         |                                                                         |
         |                      +--------------------------+                       |
         +--------------------> |   MÁY CHỦ CHUYỂN TIẾP    | <---------------------+
         |   Signaling Port     |      (RELAY SERVER)      |    Signaling Port     |
         |      TCP 9009        | - Ghép cặp Room ID       |       TCP 9009        |
         |                      | - Relay Fallback Proxy   |                       |
         |                      +--------------------------+                       |
         |                                   |                                     |
         +===================================+=====================================+
                         Fallback Data Traffic (Kênh dự phòng)
```


# 2. VÒNG ĐỜI TOÀN DIỆN CỦA MỘT PHIÊN TRUYỀN TỆP (LIFECYCLE & STATE MACHINES)

Một phiên làm việc của `croc` được điều phối bởi các máy trạng thái hữu hạn (Finite State Machines – FSM) chạy độc lập nhưng đồng bộ hóa chặt chẽ giữa 3 thực thể: **Máy gửi (Sender)**, **Máy nhận (Receiver)**, và **Máy chủ chuyển tiếp (Relay Server)**.

---

## 2.1 Máy trạng thái của Thực thể Gửi (Sender State Machine)

```text
+-------------------+
|    STATE_INIT     | ---> Khởi tạo cấu hình, đọc tệp tin nguồn từ đĩa, tính kích thước.
+-------------------+
          |
          v
+-------------------+
|  STATE_GEN_CODE   | ---> Sinh ngẫu nhiên Room ID (1-3 chữ số) và 3 từ vựng (Code phrase).
+-------------------+
          |
          v
+-------------------+
| STATE_CONN_RELAY  | ---> Kết nối TCP socket tới Relay Server (Cổng mặc định 9009).
+-------------------+
          |
          v
+-------------------+
| STATE_REG_ROOM    | ---> Gửi bản tin JSON đăng ký phòng: {"room": "<RoomID>"}.
+-------------------+
          |
          v
+-------------------+
| STATE_AWAIT_PEER  | ---> Treo trên socket chờ Receiver tham gia (Polling / Blocking read).
+-------------------+
          | (Nhận tín hiệu PeerJoined từ Relay)
          v
+-------------------+
| STATE_PAKE_INIT   | ---> Sinh số vô hướng x, tính điểm che giấu X = x*G + w*M, gửi tới Peer.
+-------------------+
          | (Nhận điểm Y từ Receiver qua Relay)
          v
+-------------------+
| STATE_PAKE_VERIFY | ---> Hủy che giấu Y' = Y - w*N, tính K = x*Y', dẫn xuất khóa K_session, K_auth.
+-------------------+      Gửi bản tin Key Confirmation Auth_S và đối chiếu Auth_R từ Bob.
          | (Xác nhận khóa thành công)
          v
+-------------------+
| STATE_PROBE_NET   | ---> Truy vấn STUN, lấy địa chỉ Local IP và External IP:Port.
+-------------------+      Gửi danh sách Candidates cho Receiver qua kênh mã hóa.
          |
          v
+-------------------+
| STATE_HOLE_PUNCH  | ---> Kích hoạt đục lỗ TCP đồng thời (gửi SYN tới IP công khai của Bob).
+-------------------+
     /             \
    / (Thành công)  \ (Quá hạn 3s / Thất bại)
   v                 v
+----------------+ +----------------+
| DATA_P2P_DIRECT| | DATA_RELAY_PIPE| ---> Thiết lập kênh dữ liệu (Trực tiếp hoặc qua Relay).
+----------------+ +----------------+
         \          /
          \        /
           v      v
+-------------------+
|  STATE_SEND_META  | ---> Gửi Metadata: Tên file, Kích thước, Số Chunks, Băm SHA-256 toàn file.
+-------------------+
          | (Chờ Receiver gửi phản hồi Accept)
          v
+-------------------+
| STATE_XFER_CHUNKS | ---> Khởi tạo Worker Pool (4-16 Goroutines): Đọc tệp, nén Snappy,
+-------------------+      mã hóa AES-256-GCM, gửi tuần tự các Chunks qua các kết nối song song.
          | (Hoàn tất gửi 100% Chunks và nhận ACK xác nhận từ Receiver)
          v
+-------------------+
|  STATE_TERMINATE  | ---> Gửi thông điệp đóng phiên, đóng toàn bộ sockets, xóa khóa trong RAM.
+-------------------+
```

---

## 2.2 Máy trạng thái của Thực thể Nhận (Receiver State Machine)

```text
+-------------------+
|    STATE_INIT     | ---> Người dùng nhập lệnh: croc <passcode> (ví dụ: 7-lemon-rocket-car).
+-------------------+
          |
          v
+-------------------+
| STATE_PARSE_CODE  | ---> Phân tách chuỗi passcode: Lấy tiền tố số "7" làm Room ID,
+-------------------+      toàn bộ chuỗi "7-lemon-rocket-car" làm mật khẩu bí mật pw.
          |
          v
+-------------------+
| STATE_CONN_RELAY  | ---> Kết nối TCP socket tới Relay Server (Cổng 9009).
+-------------------+
          |
          v
+-------------------+
|  STATE_JOIN_ROOM  | ---> Gửi bản tin JSON xin gia nhập phòng: {"room": "7"}.
+-------------------+
          | (Relay ghép cặp thành công với Sender)
          v
+-------------------+
| STATE_PAKE_INIT   | ---> Sinh số vô hướng y, tính điểm che giấu Y = y*G + w*N, gửi tới Alice.
+-------------------+
          | (Nhận điểm X từ Alice qua Relay)
          v
+-------------------+
| STATE_PAKE_VERIFY | ---> Hủy che giấu X' = X - w*M, tính K = y*X', dẫn xuất khóa K_session, K_auth.
+-------------------+      Gửi Auth_R và xác thực Auth_S từ Alice. Nếu sai: HỦY NGAY LẬP TỨC.
          | (Xác nhận khóa thành công)
          v
+-------------------+
| STATE_PROBE_NET   | ---> Truy vấn STUN, trao đổi Network Candidates với Alice qua kênh mã hóa.
+-------------------+
          |
          v
+-------------------+
| STATE_HOLE_PUNCH  | ---> Bắt tay TCP đồng thời (gửi SYN tới IP công khai của Alice).
+-------------------+
     /             \
    / (Thành công)  \ (Thất bại)
   v                 v
+----------------+ +----------------+
| DATA_P2P_DIRECT| | DATA_RELAY_PIPE| ---> Thiết lập kênh dữ liệu tiếp nhận khối.
+----------------+ +----------------+
         \          /
          \        /
           v      v
+-------------------+
|  STATE_RECV_META  | ---> Nhận Metadata tệp tin (Tên file, Kích thước, SHA-256).
+-------------------+      Hiển thị giao diện hỏi người dùng: "Ok to receive? (y/N)".
          | (Người dùng đồng ý gõ 'y')
          v
+-------------------+
| STATE_RECV_CHUNKS | ---> Khởi tạo tệp tạm .<filename>.croc.tmp trên đĩa.
+-------------------+      Các Worker nhận khối: Giải mã AES-256-GCM, giải nén Snappy,
                           ghi khối vào đúng offset tương ứng trong tệp tạm.
          | (Đã nhận đủ 100% Chunks)
          v
+-------------------+
| STATE_VERIFY_HASH | ---> Tính toán SHA-256 toàn bộ tệp tạm vừa ghi trên đĩa.
+-------------------+      So sánh với trường Hash trong Metadata ban đầu.
     /             \
    / (Khớp 100%)   \ (Sai lệch băm)
   v                 v
+----------------+ +----------------+
|  COMMIT_FILE   | |   DISCARD_FILE | ---> Nếu khớp: Đổi tên .tmp thành tệp đích chính thức.
| (Atomic Rename)| | (Xóa tệp rác)  |      Nếu sai: Xóa tệp tạm, báo lỗi toàn vẹn tệp tin!
+----------------+ +----------------+
         \          /
          v        v
+-------------------+
|  STATE_TERMINATE  | ---> Gửi phản hồi kết thúc cho Sender, dọn dẹp bộ nhớ và đóng tiến trình.
+-------------------+
```

---

## 2.3 Máy trạng thái của Máy chủ Chuyển tiếp (Relay Server State Machine)

Relay Server là một tiến trình dịch vụ độc lập viết bằng Go, lắng nghe mặc định tại cổng TCP `9009` (và tùy chọn WebSocket cổng `9009/ws`).

- **Quản lý Phòng (Room Hub):** Relay duy trì một bảng băm an toàn luồng (`sync.Map`) ánh xạ giữa `RoomID` và cấu trúc `Room`:
  - Khi máy khách đầu tiên kết nối và gửi bản tin `{"room": "7"}`: Relay khởi tạo phòng `7`, gán socket này làm `client1`, và khởi động bộ đếm thời gian sống (TTL Timer, mặc định 3 phút). Nếu hết thời gian TTL mà không có máy thứ hai tham gia, phòng bị hủy và đóng socket để giải phóng tài nguyên.
  - Khi máy khách thứ hai kết nối và yêu cầu vào phòng `7`: Relay gán socket này làm `client2`, hủy bộ đếm thời gian TTL, và gửi bản tin xác nhận ghép cặp thành công (`{"status": "paired"}`) tới cả hai bên.
- **Chế độ Chuyển tiếp Dữ liệu Hai chiều (Bidirectional Piping Proxy):**
  Ngay sau khi ghép cặp, Relay không phân tích cú pháp bất kỳ gói tin nào nữa. Relay khởi chạy hai Goroutines độc lập thực thi hàm nối dữ liệu nhị phân:
  ```go
  go io.Copy(client1, client2)
  go io.Copy(client2, client1)
  ```
  Mọi byte dữ liệu từ Alice được chuyển tiếp trực tiếp sang Bob và ngược lại mà không bị can thiệp hay lưu vết vào bộ nhớ đệm của Relay.

---

## 2.4 Biểu đồ tuần tự phân giải phiên chuẩn (End-to-End Sequence Diagram)

Sơ đồ tuần tự dưới đây thể hiện toàn bộ quá trình trao đổi thông điệp chi tiết từ đầu đến cuối phiên:

```text
SENDER (Alice)                     RELAY SERVER (Port 9009)                  RECEIVER (Bob)
     |                                        |                                     |
     | [1. Sinh Passcode: 7-lemon-rocket]     |                                     |
     |--- TCP Connect (Port 9009) ----------->|                                     |
     |--- JSON: {"room":"7"} ---------------->|                                     |
     |    (Chờ đợi đối tác tham gia...)       |                                     |
     |                                        |<-- [2. croc 7-lemon-rocket] --------|
     |                                        |<-- TCP Connect (Port 9009) ---------|
     |                                        |<-- JSON: {"room":"7"} --------------|
     |                                        |                                     |
     |<-- PAIRED Event -----------------------|-- PAIRED Event -------------------->|
     |==============================================================================|
     |                       GIAI ĐOẠN 3: BẮT TAY MẬT MÃ SPAKE2                     |
     |==============================================================================|
     |--- Điểm mù X = x*G + w*M ------------->|--- (Relay chuyển tiếp X) ---------->|
     |<-- (Relay chuyển tiếp Y) --------------|<-- Điểm mù Y = y*G + w*N -----------|
     |                                        |                                     |
     | [Khử mù: Y' = Y - w*N]                 |         [Khử mù: X' = X - w*M]      |
     | [Tính K = x * Y' = (xy)*G]             |         [Tính K = y * X' = (xy)*G]  |
     | [Dẫn xuất K_session, K_auth qua HKDF]  |         [Dẫn xuất K_session, K_auth]|
     |                                        |                                     |
     |--- Bản tin Key Confirmation Auth_S --->|--- (Relay chuyển tiếp) ------------>|
     |<-- (Relay chuyển tiếp) ----------------|<-- Bản tin Key Confirmation Auth_R -|
     | [Xác thực Auth_R: HỢP LỆ]              |         [Xác thực Auth_S: HỢP LỆ]   |
     |==============================================================================|
     |                   GIAI ĐOẠN 4: THĂM DÒ MẠNG & ĐỤC LỖ NAT TCP                 |
     |==============================================================================|
     | [Truy vấn STUN: Local & Public IP:Port]|         [Truy vấn STUN]             |
     |--- Trao đổi Candidates (Mã hóa) ------>|--- (Relay chuyển tiếp) ------------>|
     |<-- (Relay chuyển tiếp) ----------------|<-- Trao đổi Candidates (Mã hóa) ----|
     |                                        |                                     |
     | - - - - - - - CẢ HAI GỬI GÓI TCP SYN TRỰC TIẾP CHO NHAU - - - - - - - - - - -|
     |========> TCP SYN (Port Bob) ==========>|                                     |
     |                                        |<======== TCP SYN (Port Alice) ======|
     |                                                                              |
     | [TRƯỜNG HỢP A: ĐỤC LỖ THÀNH CÔNG]                                            |
     |<=================== KẾT NỐI TRỰC TIẾP P2P THIẾT LẬP ========================>|
     | (Đóng kết nối tới Relay để tiết kiệm băng thông)                             |
     |                                                                              |
     | [TRƯỜNG HỢP B: ĐỤC LỖ THẤT BẠI (Sau 3s Timeout)]                             |
     | (Giữ nguyên kết nối Relay; Relay tiếp tục đóng vai trò Piping Proxy)         |
     |==============================================================================|
     |                    GIAI ĐOẠN 5: TRUYỀN DỮ LIỆU ĐA KÊNH MÃ HÓA                |
     |==============================================================================|
     |--- Metadata (Tên file, Size, SHA-256) -> (P2P hoặc Relay) ------------------>|
     |                                        |         [Hiển thị Prompt chấp nhận] |
     |<-- Đồng ý nhận: {"status":"ok"} <------- (P2P hoặc Relay) -------------------|
     |                                        |                                     |
     | [Mở Worker Pool: 4-16 kết nối song song]         [Tạo tệp .filename.croc.tmp]|
     |--- Chunk 1: [Nonce_1 | AES-GCM Payload]-> (Workers song song) -------------->|
     |--- Chunk 2: [Nonce_2 | AES-GCM Payload]->                               ---->|
     |--- Chunk N: [Nonce_N | AES-GCM Payload]->                               ---->|
     |                                        |         [Ghi khối vào đúng offset]  |
     |                                        |         [Xong 100%: Kiểm tra SHA-256|
     |                                        |         [Trùng khớp: Rename .tmp]   |
     |<-- Thông báo hoàn tất thành công <------ (P2P hoặc Relay) -------------------|
     | [Đóng phiên làm việc an toàn]          |         [Đóng phiên làm việc an toàn|
```

---

## 2.5 Chi tiết 5 giai đoạn vận hành tuần tự

### 2.5.1 Giai đoạn 1: Sinh Mật mã Phiên (Passcode Generation)
1. **Không gian Entropy:** Mật mã phiên gồm 2 phần:
   - Phần tiền tố (Room ID): Một số nguyên dương ngẫu nhiên từ 1 đến 3 chữ số ($1 \le \text{RoomID} \le 999$).
   - Phần cụm từ vựng (Mnemonic Words): Croc tích hợp một danh sách gồm 2.048 từ tiếng Anh thông dụng, dễ phát âm, không gây nhầm lẫn khi đọc qua điện thoại. Hệ thống bốc ngẫu nhiên 3 từ vựng ghép với nhau bằng dấu gạch ngang (ví dụ: `lemon-rocket-car`).
   - Tổng entropy của 3 từ vựng:
     $$\text{Entropy} = 3 \times \log_2(2048) = 3 \times 11 = 33 \text{ bits}$$
     Khi kết hợp với Room ID (khoảng 10 bits), tổng không gian tìm kiếm đạt khoảng $43 \text{ bits}$. Độ dài này đủ ngắn để con người đọc thuộc lòng trong 5 giây, nhưng hoàn toàn bất khả thi để kẻ tấn công trên mạng dò đoán trực tuyến trong giới hạn số lần thử cho phép.

2. **Khởi tạo dữ liệu tệp tin:** Phía Sender đọc tệp nguồn từ hệ thống tệp, truy xuất kích thước chính xác, và chia nhỏ dung lượng theo số lượng khối dự kiến.

### 2.5.2 Giai đoạn 2: Báo hiệu và Ghép cặp qua Relay (Signaling Phase)
1. Sender kết nối tới Relay Server qua cổng TCP 9009 (hoặc WebSocket).
2. Sender gửi chuỗi JSON đăng ký: `{"room": "7"}`. Relay ghi nhận phòng `7` và kích hoạt đồng hồ TTL.
3. Người nhận kích hoạt lệnh `croc 7-lemon-rocket-car`. Phần mềm phân giải chuỗi ký tự:
   - Trích xuất ký tự số đứng trước dấu gạch ngang đầu tiên làm Room ID: `"7"`.
   - Giữ nguyên toàn bộ chuỗi `"7-lemon-rocket-car"` làm mật khẩu đầu vào $pw$ cho bộ máy mật mã SPAKE2.
4. Receiver kết nối tới Relay, gửi bản tin xin gia nhập: `{"room": "7"}`.
5. Relay đối chiếu thấy phòng `7` đã có đủ 2 bên tham gia. Relay phản hồi tín hiệu xác nhận ghép cặp và kích hoạt cầu nối dữ liệu hai chiều.

### 2.5.3 Giai đoạn 3: Bắt tay Mật mã SPAKE2 và Xác nhận Khóa (PAKE & Key Confirmation)
Đây là giai đoạn then chốt bảo vệ an ninh tuyệt đối cho phiên truyền. Hai máy tính trao đổi các điểm công khai đã được che giấu $X$ và $Y$ qua Relay. Cả hai phía độc lập hủy che giấu để tính ra cùng một điểm bí mật chung $K$ trên đường cong Elliptic NIST P-256. Từ điểm $K$, cả hai dẫn xuất khóa phiên $K_{\text{session}}$ và gửi bản tin xác thực khóa (Key Confirmation) để chứng minh hai bên sở hữu cùng một mật khẩu $pw$ trước khi bước vào truyền dữ liệu thực tế.

### 2.5.4 Giai đoạn 4: Thăm dò mạng và Đục lỗ NAT TCP đồng thời
1. Hai máy gửi bản tin truy vấn tới máy chủ STUN (mặc định sử dụng `stun.l.google.com:19302` hoặc chính máy chủ Relay).
2. Mỗi bên thu thập được:
   - Địa chỉ IP nội bộ trên tất cả các card mạng (LAN Interfaces: ví dụ `192.168.1.10`, `10.0.0.5`).
   - Địa chỉ IP công khai và số cổng công khai do NAT Router ánh xạ ra ngoài (External Reflexive Endpoint: ví dụ `203.0.113.50:45892`).
3. Danh sách ứng viên này được mã hóa bằng $K_{\text{session}}$ và trao đổi an toàn qua Relay.
4. **Quy trình thử nghiệm kết nối:**
   - **Ưu tiên 1 (Cùng mạng LAN):** Nếu phát hiện địa chỉ Local IP của hai bên cùng nằm trong một subnet mặt nạ mạng (Subnet Mask), hai máy thử kết nối thẳng qua IP nội bộ.
   - **Ưu tiên 2 (TCP Simultaneous Hole Punching):** Nếu khác mạng, hai bên đồng thời gửi gói tin `TCP SYN` trực tiếp tới địa chỉ công khai của nhau theo kỹ thuật đục lỗ đồng thời.
   - **Ưu tiên 3 (Relay Fallback):** Nếu sau 3 giây đục lỗ không thành công, hai máy giữ nguyên kết nối tới Relay và chuyển toàn bộ lưu lượng dữ liệu qua kênh chuyển tiếp của Relay.

### 2.5.5 Giai đoạn 5: Truyền dữ liệu Mã hóa Đa luồng TCP
1. Sender gửi bản tin Metadata chứa: Tên tệp tin, kích thước byte, tổng số chunks, kích thước mỗi chunk, và mã băm SHA-256 của toàn bộ tệp tin gốc.
2. Receiver nhận Metadata, hiển thị câu hỏi xác nhận cho người dùng (Accept Prompt).
3. Người dùng đồng ý, Receiver gửi lại tín hiệu `{"status": "ok"}` và mở tệp tạm `.tên_tệp.croc.tmp` trên đĩa cứng với cờ cấp phát không gian trước (Pre-allocation).
4. Phía Sender khởi tạo Worker Pool (mặc định 4 đến 16 Goroutines):
   - Mỗi Worker đọc một khối dữ liệu từ đĩa.
   - Nén khối dữ liệu bằng thuật toán Snappy.
   - Sinh Nonce đơn điệu 96-bit duy nhất, mã hóa khối bằng thuật toán AES-256-GCM.
   - Đóng gói tiêu đề khối (Chunk Index, Payload Size, Nonce, Auth Tag) và gửi qua các kết nối TCP song song.
5. Receiver nhận các khối qua Worker Pool, giải mã AES-256-GCM, giải nén Snappy, và ghi khối vào đúng vị trí byte offset trong tệp tạm thời.
6. Khi nhận đủ 100% khối, Receiver đọc toàn bộ tệp tạm, tính mã băm SHA-256 đối chiếu với mã băm ban đầu. Nếu trùng khớp 100%, tệp tạm được đổi tên thành tên tệp chính thức bằng thao tác đổi tên nguyên tử (`atomic rename`).


# 3. GIẢI MÃ TOÁN HỌC VÀ CƠ CHẾ MẬT MÃ PAKE (SPAKE2 TRÊN NIST P-256)

Trọng tâm an ninh mang tính nền tảng của `schollz/croc` là việc triển khai giao thức **SPAKE2 (Simple Password-Authenticated Key Exchange)** chuẩn hóa theo **RFC 9382**. Đây là cơ chế giải quyết triệt để mâu thuẫn giữa tính tiện dụng (mật khẩu ngắn, dễ nhớ cho con người) và tính an toàn mật mã đỉnh cao (khóa mã hóa đối xứng 256-bit chống mọi dạng nghe lén).

---

## 3.1 Nền tảng lý thuyết: Tại sao PAKE là chìa khóa giải quyết bài toán mật khẩu yếu?

### 3.1.1 Hạn chế chết người của Diffie-Hellman truyền thống trước tấn công MitM
Trong giao thức trao đổi khóa Diffie-Hellman cổ điển (hoặc ECDH):

- Alice gửi cho Bob khóa công khai $A = g^a$.
- Bob gửi cho Alice khóa công khai $B = g^b$.
- Cả hai tính khóa chung $K = g^{ab}$.

Nếu Alice và Bob trao đổi qua một Relay trung gian không tin cậy mà không có chứng chỉ số X.509 hay hạ tầng khóa công khai (PKI):

- Relay đứng ở giữa dễ dàng mạo danh Bob để bắt tay với Alice ($K_{AR} = g^{ar}$), đồng thời mạo danh Alice để bắt tay với Bob ($K_{RB} = g^{rb}$).
- Relay giải mã toàn bộ dữ liệu từ Alice bằng $K_{AR}$, đọc trộm hoặc sửa đổi, rồi mã hóa lại bằng $K_{RB}$ gửi cho Bob. Alice và Bob hoàn toàn không hay biết mình đang bị nghe lén (Tấn công Kẻ Đứng Giữa – Man-in-the-Middle - MitM).

### 3.1.2 Nguy cơ tấn công vét cạn từ điển ngoại tuyến (Offline Dictionary Attack)
Nếu Alice và Bob cố gắng bảo vệ khóa Diffie-Hellman bằng cách mã hóa bản tin bắt tay bằng mật khẩu yếu $pw$:

- Kẻ tấn công ghi lại toàn bộ các gói tin bắt tay trên mạng.
- Về máy tính của mình, kẻ tấn công chạy một vòng lặp thử hàng tỷ từ vựng trong từ điển: Với mỗi mật khẩu $pw'$, kẻ tấn công giải mã gói tin và kiểm tra xem cấu trúc dữ liệu có hợp lệ hay không.
- Với tốc độ tính toán của GPU hiện đại (hàng tỷ phép băm mỗi giây), một mật khẩu ngắn 3 từ tiếng Anh sẽ bị bẻ gãy chỉ trong vòng vài phút mà không cần gửi bất kỳ gói tin nào tới Alice hay Bob.

### 3.1.3 Sứ mệnh đột phá của PAKE
Giao thức PAKE được thiết kế để thỏa mãn 2 đặc tính an ninh tuyệt đối:

1. **Kháng hoàn toàn Tấn công Từ điển Ngoại tuyến (Offline Attack Resistance):** Kẻ nghe lén lưu giữ toàn bộ lưu lượng trên mạng không thể thực hiện bất kỳ phép thử nghiệm nào trên máy tính của mình để xác minh xem một mật khẩu giả định $pw'$ là đúng hay sai.
2. **Giới hạn Tấn công Từ điển Trực tuyến (Online Attack Limitation):** Kẻ tấn công muốn đoán mật khẩu buộc phải trực tiếp tham gia vào một phiên bắt tay với một thực thể hợp lệ. Trong mỗi phiên, kẻ tấn công chỉ được đoán duy nhất một lần. Nếu đoán sai, quá trình bắt tay thất bại ngay lập tức, phiên bị hủy bỏ, và hệ thống ghi nhận cảnh báo.

---

## 3.2 Thuật toán SPAKE2 chi tiết trên đường cong Elliptic NIST P-256 (secp256r1)

Thư viện `schollz/pake/v3` tích hợp trong Croc triển khai thuật toán SPAKE2 trên đường cong Elliptic chuẩn **NIST P-256 (secp256r1)**.

### 3.2.1 Không gian tham số đường cong P-256
Đường cong Elliptic P-256 được định nghĩa bởi phương trình Weierstrass trên trường hữu hạn $\mathbb{F}_p$:
$$y^2 \equiv x^3 - 3x + b \pmod p$$
với các tham số chuẩn hóa:

- Số nguyên tố xác định trường hữu hạn:
  $$p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$$

- Hệ số $b$:
  $$b = \text{0x5ac635d8 aa3a93e7 b3ebbd55 769886bc 651d06b0 cc53b0f6 3bce3c3e 27d2604b}$$

- Điểm sinh chuẩn (Base Generator Point): $G = (G_x, G_y)$.
- Cấp số nguyên tố của điểm sinh $G$:
  $$n = \text{0xffffffff 00000000 ffffffff ffffffff bce6faad a7179e84 f3b9cac2 fc632551}$$

- Hệ số đồng dư (Cofactor): $h = 1$ (loại bỏ hoàn toàn rủi ro nhóm con nhỏ cofactor).

### 3.2.2 Thiết lập hai điểm che giấu công khai $M$ và $N$ (NUMS Points)
SPAKE2 yêu cầu hai điểm cố định đặc biệt $M$ và $N$ nằm trên đường cong P-256. Hai điểm này phải là điểm **NUMS (Nothing-Up-My-Sleeve)**, nghĩa là chúng được sinh ra từ việc băm các chuỗi văn bản xác định công khai sao cho:
$$\text{Không một ai trên thế giới biết được các giá trị vô hướng } m, n \text{ thỏa mãn } M = m \cdot G \text{ hay } N = n \cdot G$$
Nếu có ai biết được $m$ hoặc $n$, kẻ đó có thể phá vỡ cơ chế che giấu của SPAKE2.
Trong RFC 9382 và mã nguồn của `schollz/pake`, tọa độ của $M$ và $N$ được dẫn xuất chuẩn hóa thông qua giải thuật băm hằng số thời gian Hash-to-Curve từ các chuỗi định danh:

- Điểm $M$: Dành riêng cho phía Sender (Alice).
- Điểm $N$: Dành riêng cho phía Receiver (Bob).
- Hai điểm $M$ và $N$ hoàn toàn độc lập tuyến tính với $G$.

### 3.2.3 Các bước thực thi toán học của thuật toán SPAKE2

```text
       SENDER (Alice)                                                RECEIVER (Bob)
   Biết mật khẩu: pw                                              Biết mật khẩu: pw
          |                                                               |
1. Ánh xạ mật khẩu sang số nguyên:                              1. Ánh xạ mật khẩu sang số nguyên:
   w = KDF(pw) mod n                                               w = KDF(pw) mod n
          |                                                               |
2. Sinh số ngẫu nhiên bí mật:                                   2. Sinh số ngẫu nhiên bí mật:
   x in_R [1, n-1]                                                 y in_R [1, n-1]
          |                                                               |
3. Làm mù khóa công khai:                                       3. Làm mù khóa công khai:
   X = x * G + w * M                                               Y = y * G + w * N
          |                                                               |
          |-------------------- Gửi điểm X qua Relay -------------------->|
          |<------------------- Gửi điểm Y qua Relay ---------------------|
          |                                                               |
4. Khử mù và tính toán khóa chung:                              4. Khử mù và tính toán khóa chung:
   Y' = Y - w * N                                                  X' = X - w * M
   K_Alice = x * Y'                                                K_Bob = y * X'
          |                                                               |
          +====================== [ KẾT LUẬN TOÁN HỌC ] ==================+
          |             K_Alice = K_Bob = (x * y) * G                     |
          +===============================================================+
          |                                                               |
5. Dẫn xuất khóa phiên và xác nhận:                             5. Dẫn xuất khóa phiên và xác nhận:
   (K_session, K_auth) = HKDF(K, X, Y)                            (K_session, K_auth) = HKDF(K, X, Y)
   Auth_S = HMAC(K_auth, "sender" || X || Y)                      Auth_R = HMAC(K_auth, "receiver" || X || Y)
          |                                                               |
          |------------------------ Gửi Auth_S -------------------------->| (Bob kiểm tra Auth_S)
          |<----------------------- Gửi Auth_R ---------------------------| (Alice kiểm tra Auth_R)
```

---

## 3.3 Chứng minh toán học tính đúng đắn đại số (Algebraic Correctness Proof)

Ta chứng minh rằng dù Alice và Bob tính toán độc lập ở hai đầu mạng, điểm chung $K$ thu được là hoàn toàn trùng khớp nếu và chỉ nếu hai bên cùng sở hữu mật mã $w$.

### Khai triển phía Alice:
Alice nhận điểm $Y$ từ Bob. Theo giao thức, Bob tính $Y = y \cdot G + w_B \cdot N$ (với $w_B$ là mật khẩu phía Bob).  
Alice hủy che giấu bằng mật khẩu $w_A$ của mình:
$$Y' = Y - w_A \cdot N = (y \cdot G + w_B \cdot N) - w_A \cdot N$$
Nếu $w_A = w_B = w$:
$$Y' = y \cdot G + (w - w) \cdot N = y \cdot G + \mathcal{O} = y \cdot G$$
Sau đó Alice nhân với số bí mật tạm thời $x$ của mình:
$$K_{\text{Alice}} = x \cdot Y' = x \cdot (y \cdot G) = (x \cdot y) \cdot G$$

### Khai triển phía Bob:
Bob nhận điểm $X$ từ Alice. Alice tính $X = x \cdot G + w_A \cdot M$.  
Bob hủy che giấu bằng mật khẩu $w_B$ của mình:
$$X' = X - w_B \cdot M = (x \cdot G + w_A \cdot M) - w_B \cdot M$$
Nếu $w_A = w_B = w$:
$$X' = x \cdot G + (w - w) \cdot M = x \cdot G + \mathcal{O} = x \cdot G$$
Sau đó Bob nhân với số bí mật tạm thời $y$ của mình:
$$K_{\text{Bob}} = y \cdot X' = y \cdot (x \cdot G) = (y \cdot x) \cdot G$$

### Kết luận:
Do phép nhân vô hướng trên nhóm giao hoán của đường cong Elliptic có tính chất kết hợp và giao hoán:
$$(x \cdot y) \cdot G = (y \cdot x) \cdot G$$
Do đó:
$$K_{\text{Alice}} \equiv K_{\text{Bob}} = (x \cdot y) \cdot G$$
Cả Alice và Bob đã tính toán ra cùng một điểm $K \in E(\mathbb{F}_p)$ duy nhất trên đường cong!

---

## 3.4 Cơ chế Xác nhận Khóa Đối ứng (Key Confirmation Handshake)

Sau khi tính toán được điểm chung $K$, hai bên không dùng trực tiếp tọa độ của $K$ làm khóa mã hóa mà đưa qua hàm dẫn xuất khóa **HKDF (HMAC-based Key Derivation Function - RFC 5869)**:

### 3.4.1 Dẫn xuất khóa thông qua HKDF-SHA256
1. **Pha Trích xuất (HKDF-Extract):**
   $$\text{PRK} = \text{HKDF-Extract}(\text{salt}=\text{"croc-spake2-p256-v1"}, \text{IKM}=K_x \parallel X \parallel Y)$$
   trong đó $K_x$ là tọa độ hoành độ 32-byte của điểm chung $K$, và $X, Y$ là chuỗi byte nén của hai điểm công khai trao đổi. Việc liên kết $X$ và $Y$ vào IKM (Input Keying Material) đảm bảo rằng khóa phiên gắn chặt với phiên bắt tay cụ thể này, ngăn chặn các cuộc tấn công phát lại (Replay Attacks).

2. **Pha Mở rộng (HKDF-Expand):**
   Bộ máy dẫn xuất sinh ra hai khóa đối xứng 256-bit độc lập:

   - $K_{\text{session}}$ (32 bytes): Khóa bí mật dùng cho bộ mã hóa AEAD AES-256-GCM để mã hóa tầng dữ liệu.
   - $K_{\text{auth}}$ (32 bytes): Khóa bí mật dùng để xác nhận tính hợp lệ của mật khẩu giữa hai bên.

### 3.4.2 Trao đổi và kiểm tra mã xác thực MAC
Hai bên tính toán hai thẻ xác thực HMAC-SHA256:
$$\text{Auth}_S = \text{HMAC-SHA256}(K_{\text{auth}}, \text{"confirmation-sender"} \parallel X \parallel Y)$$
$$\text{Auth}_R = \text{HMAC-SHA256}(K_{\text{auth}}, \text{"confirmation-receiver"} \parallel Y \parallel X)$$

- Alice gửi $\text{Auth}_S$ cho Bob. Bob tính toán giá trị kỳ vọng và đối chiếu bằng phép so sánh hằng số thời gian (`subtle.ConstantTimeCompare`).
- Bob gửi $\text{Auth}_R$ cho Alice. Alice kiểm tra đối chiếu.
- **Xử lý khi mật khẩu không khớp:** Nếu Bob nhập sai mật mã (ví dụ `7-lemon-rocket-bike` thay vì `car`), giá trị $w_B \neq w_A$. Khi đó điểm $K_{\text{Bob}} \neq K_{\text{Alice}}$, dẫn đến $K_{\text{auth}}$ của Bob hoàn toàn sai lệch so với Alice. Thẻ xác thực $\text{Auth}_R$ gửi sang Alice sẽ không khớp. Alice lập tức đóng kết nối TCP, xóa sạch toàn bộ khóa trong RAM, và in thông báo lỗi: `Authentication failed: Passphrase mismatch`.

---

## 3.5 Phân tích an toàn mật mã và các rủi ro kênh kề (Side-Channel Vulnerabilities)

Mặc dù giao thức SPAKE2 có nền tảng toán học chứng minh an toàn trong mô hình Random Oracle, việc triển khai thực tế trên máy tính đòi hỏi phải phòng ngừa các rủi ro kênh kề sau:

### 3.5.1 Kiểm tra tính hợp lệ của điểm đường cong (Curve Point Validation)
Khi nhận một điểm $P = (x, y)$ từ mạng, một triển khai bất cẩn có thể nhân ngay số vô hướng bí mật với điểm đó mà không kiểm tra. Kẻ tấn công chủ động có thể gửi một điểm không nằm trên đường cong P-256 (Invalid Curve Attack) hoặc gửi điểm vô cực $\mathcal{O}$.
Trong Croc:

1. Kiểm tra điểm $P \neq \mathcal{O}$.
2. Kiểm tra tọa độ thỏa mãn phương trình đường cong: $y^2 \equiv x^3 - 3x + b \pmod p$.
3. Kiểm tra điểm nằm trên nhóm con cấp nguyên tố $n$: $n \cdot P = \mathcal{O}$. (Do cofactor $h=1$ trên P-256, mọi điểm hợp lệ trên đường cong đều có cấp $n$).

### 3.5.2 Phép nhân vô hướng hằng số thời gian (Constant-time Scalar Multiplication)
Nếu thuật toán nhân vô hướng sử dụng giải thuật "Nhân và Cộng" (Double-and-Add) thông thường:

- Khi bit của số bí mật $x$ bằng 1: máy tính thực hiện cả phép nhân đôi (Double) và phép cộng (Add).
- Khi bit bằng 0: máy tính chỉ thực hiện phép nhân đôi (Double).
Kẻ tấn công đo thời gian thực thi (Timing Attack) hoặc đo điện năng tiêu thụ qua CPU có thể khôi phục lại từng bit của số bí mật $x$.
Thư viện P-256 chuẩn của Go (`crypto/elliptic`) giải quyết vấn đề này bằng cách triển khai thuật toán nhân vô hướng hằng số thời gian hoàn toàn (Constant-time Montgomery Ladder / Precomputed Comb Table), đảm bảo mọi bit đều tiêu tốn số chu kỳ CPU như nhau.

### 3.5.3 Vấn đề Zeroize Bộ nhớ nhạy cảm
Ngay sau khi dẫn xuất thành công $K_{\text{session}}$, các số vô hướng bí mật $x, y$, các tọa độ điểm $K$, và khóa xác thực $K_{\text{auth}}$ phải được ghi đè bằng các byte số không (`0x00`) trong bộ nhớ RAM, tránh nguy cơ bị rò rỉ khi ứng dụng gặp sự cố (Core Dump) hoặc bị các tiến trình khác đọc trộm bộ nhớ.


# 4. CƠ CHẾ ĐỤC LỖ NAT TCP ĐỒNG THỜI VÀ CHUYỂN MẠCH DỰ PHÒNG RELAY

Khả năng kết nối thành công xuyên qua các bức tường lửa và bộ định tuyến gia đình mà không cần người dùng can thiệp cấu hình Port Forwarding chính là điểm vượt trội của Croc.

---

## 4.1 Phân loại NAT và hành vi tường lửa theo chuẩn RFC 3489 / RFC 4787 / RFC 5389

Để hiểu rõ tại sao đục lỗ NAT có thể thành công hoặc thất bại, ta xem xét bảng phân loại 4 loại NAT kinh điển:

```text
+-----------------------+-----------------------------------------------------------------------------------+
| LOẠI NAT              | ĐẶC TÍNH ÁNH XẠ VÀ HÀNH VI TƯỜNG LỬA (MAPPING & FILTERING BEHAVIOR)               |
+-----------------------+-----------------------------------------------------------------------------------+
| 1. Full-Cone NAT      | - Endpoint-Independent Mapping: Cổng nội bộ gán cố định với 1 Cổng công khai.     |
|    (Loại dễ nhất)     | - Endpoint-Independent Filtering: Bất kỳ máy nào ngoài Internet cũng gửi gói vào  |
|                       |   được sau khi máy trong đã gửi gói tin đầu tiên ra ngoài.                        |
+-----------------------+-----------------------------------------------------------------------------------+
| 2. Restricted-Cone    | - Endpoint-Independent Mapping: Ánh xạ cổng không đổi theo đích đến.             |
|    (Address-Restricted| - Address-Dependent Filtering: Chỉ IP ngoài nào ĐÃ TỪNG NHẬN gói tin từ máy trong |
|    NAT)               |   mới được phép gửi gói tin ngược trở lại vào cổng đó.                            |
+-----------------------+-----------------------------------------------------------------------------------+
| 3. Port-Restricted    | - Endpoint-Independent Mapping: Ánh xạ cổng không đổi theo đích đến.             |
|    Cone NAT           | - Address and Port-Dependent Filtering: Chỉ đúng cặp (IP + Port) bên ngoài nào     |
|                       |   ĐÃ TỪNG NHẬN gói tin mới được phép gửi phản hồi ngược lại.                      |
+-----------------------+-----------------------------------------------------------------------------------+
| 4. Symmetric NAT      | - Endpoint-Dependent Mapping: Với MỖI địa chỉ (IP:Port) đích khác nhau ngoài      |
|    (NAT Đối xứng -    |   Internet, Router mở một cổng công khai HOÀN TOÀN MỚI VÀ NGẪU NHIÊN.             |
|    Khó khăn nhất)     | - Address and Port-Dependent Filtering: Chặn tuyệt đối mọi kết nối lạ.            |
|                       |   ==> ĐỤC LỖ P2P TRUYỀN THỐNG THẤT BẠI 100%. Phổ biến trên mạng 4G/5G và Doanh nghiệp|
+-----------------------+-----------------------------------------------------------------------------------+
```

### Ma trận khả năng thiết lập kết nối P2P trực tiếp:

| Bên A \ Bên B | Full-Cone NAT | Restricted-Cone | Port-Restricted | Symmetric NAT |
|:---|:---:|:---:|:---:|:---:|
| **Full-Cone NAT** | **Thành công 100%** | **Thành công 100%** | **Thành công 100%** | **Thành công (Bob nối vào A)** |
| **Restricted-Cone** | **Thành công 100%** | **Thành công 100%** | **Thành công 100%** | Thất bại (Cần Relay) |
| **Port-Restricted** | **Thành công 100%** | **Thành công 100%** | **Thành công ~85%** | Thất bại (Cần Relay) |
| **Symmetric NAT** | **Thành công (A nối vào B)** | Thất bại (Cần Relay) | Thất bại (Cần Relay) | **Thất bại 100% (Bắt buộc Relay)** |

---

## 4.2 Giao thức STUN và thu thập ứng viên địa chỉ (Candidate Gathering)

Trước khi thực hiện đục lỗ NAT, hai máy khách Croc phải biết được địa chỉ mạng thực tế của mình:

1. **Thu thập Local Candidates:** Quét danh sách các interface mạng trên hệ điều hành (`net.Interfaces()`), lấy toàn bộ các địa chỉ IPv4 nội bộ (bỏ qua loopback `127.0.0.1` và interface ảo Docker).
2. **Thu thập Reflexive Candidates qua STUN (RFC 5389):**
   - Máy khách gửi bản tin UDP/TCP Binding Request tới máy chủ STUN (`stun.l.google.com:19302` hoặc địa chỉ Relay).
   - Máy chủ STUN quan sát tiêu đề IP và tiêu đề tầng truyền tải của gói tin đến, ghi nhận địa chỉ IP nguồn và cổng nguồn mà Router NAT đã biên dịch.
   - Máy chủ STUN đóng gói địa chỉ này vào trường `XOR-MAPPED-ADDRESS` trong bản tin Binding Response và gửi trả lại máy khách.
   - Máy khách đọc bản tin và biết được địa chỉ công khai ngoài Internet của mình: ví dụ `203.0.113.15:52410`.
3. **Trao đổi Candidates:** Danh sách địa chỉ (gồm cả Local IPs và Reflexive IP:Port) được mã hóa bằng khóa phiên $K_{\text{session}}$ và trao đổi với đối phương qua kênh điều khiển của Relay.

---

## 4.3 Kỹ thuật Đục Lỗ TCP Đồng Thời (Simultaneous TCP Hole Punching - RFC 793)

Đa số các phần mềm P2P (như BitTorrent) chọn đục lỗ qua UDP vì UDP không duy trì trạng thái kết nối. Tuy nhiên, Croc chọn **đục lỗ qua TCP (TCP Hole Punching)** vì TCP đảm bảo truyền tin cậy, có kiểm soát luồng (Flow Control) và kiểm soát tắc nghẽn (Congestion Control), đồng thời lưu lượng TCP ít bị các nhà mạng viễn thông (ISPs) bóp băng thông như lưu lượng UDP lạ.

### 4.3.1 Cơ chế mở kết nối TCP đồng thời (TCP Simultaneous Open)
Tiêu chuẩn TCP sơ khai (RFC 793, Section 3.4) đã định nghĩa trạng thái chuyển tiếp mở đồng thời giữa hai máy khách mà không cần một máy phải đóng vai trò máy chủ thụ động (Passive Listen):

```text
    MÁY A (Alice: 1.1.1.1:PortA)                               MÁY B (Bob: 2.2.2.2:PortB)
                 |                                                          |
                 | Trạng thái ban đầu: CLOSED                               | Trạng thái ban đầu: CLOSED
                 |                                                          |
                 |--- 1. Gửi gói TCP SYN (Seq=x) tới 2.2.2.2:PortB -------->| (Gói đi qua Router A)
                 |    (Router A mở ánh xạ cho phép nhận từ 2.2.2.2:PortB)   |
                 |    Chuyển trạng thái: SYN-SENT                           |
                 |                                                          |
                 |<-- 2. Gửi gói TCP SYN (Seq=y) tới 1.1.1.1:PortA ---------| (Gói đi qua Router B)
                 |    (Router B mở ánh xạ cho phép nhận từ 1.1.1.1:PortA)   |
                 |                                                          | Chuyển trạng thái: SYN-SENT
                 |                                                          |
                 | Hai gói SYN vượt qua hai Router đã mở lỗ và đến đích!    |
                 |                                                          |
                 |<=================== Nhận gói SYN (Seq=y) ================|
                 | Chuyển trạng thái: SYN-RECEIVED                          |
                 |--- 3. Gửi gói TCP SYN+ACK (Seq=x, Ack=y+1) ------------->|
                 |                                                          |
                 |==================== Nhận gói SYN (Seq=x) ===============>|
                 |                                                          | Chuyển trạng thái: SYN-RECEIVED
                 |<-- 4. Gửi gói TCP SYN+ACK (Seq=y, Ack=x+1) --------------|
                 |                                                          |
                 | Nhận SYN+ACK ==> ESTABLISHED                             | Nhận SYN+ACK ==> ESTABLISHED
                 +==========================================================+
                 |          KẾT NỐI TCP ĐƯỢC THIẾT LẬP THÀNH CÔNG!          |
                 +==========================================================+
```

### 4.3.2 Tái sử dụng cổng (Port Reuse qua `SO_REUSEADDR` / `SO_REUSEPORT`)
Để thực hiện đục lỗ NAT TCP thành công, cổng cục bộ (Local Port) mà Alice dùng để kết nối tới STUN Server phải **trùng khớp 100%** với cổng mà Alice dùng để kết nối tới Bob:

- Trong Go, socket mạng mặc định không cho phép một cổng vừa được lắng nghe (`Listen`) vừa được kết nối (`Dial`).
- Croc cấu hình các socket option cấp thấp của hệ điều hành:
  ```go
  syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
  syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
  ```
  Nhờ đó, tiến trình có thể mở kết nối tới STUN/Relay để Router NAT tạo bảng ánh xạ, sau đó dùng chính số cổng cục bộ đó để bắn gói `SYN` sang phía đối tác.

### 4.3.3 Đồng bộ hóa thời gian qua Relay
Nếu Alice gửi gói SYN quá sớm trước khi Bob kịp gửi SYN, Router của Bob sẽ thấy một gói SYN lạ từ bên ngoài ập vào và lập tức Drop hoặc gửi lại TCP RST (hủy kết nối).  
Do đó, Relay đóng vai trò "trọng tài phát lệnh": Relay gửi thông điệp bắt đầu (`{"action": "punch_now"}`) cho cả hai bên cùng một thời điểm, đảm bảo hai gói SYN được phóng ra gần như đồng thời trong cửa sổ thời gian vài chục mili-giây.

---

## 4.4 Cơ chế Chuyển Mạch Dự Phòng Relay (Relay Fallback Subsystem)

Dù kỹ thuật đục lỗ NAT TCP rất tinh vi, thực tế có khoảng 25–35% trường hợp kết nối P2P thất bại do:

1. Một hoặc cả hai bên nằm sau Symmetric NAT (Router sinh cổng ngẫu nhiên cho mỗi đích đến mới).
2. Tường lửa của doanh nghiệp chủ động gửi TCP RST khi thấy cờ SYN bất thường.
3. Nhà mạng áp dụng CGNAT (Carrier-Grade NAT) với chính sách lọc nghiêm ngặt.

### Thuật toán Fallback tự động:
- Khi bước vào pha kết nối dữ liệu, Croc khởi tạo một bộ đếm thời gian (Timeout Timer) có giá trị từ 3 đến 5 giây.
- Croc thử kết nối trực tiếp qua các ứng viên (Local IP trước, Public IP sau).
- Nếu hết thời gian Timeout mà kênh P2P chưa chuyển sang trạng thái `ESTABLISHED`:
  - Croc tự động hủy bỏ các tiến trình đục lỗ NAT.
  - Ghi log: `Direct connection failed. Falling back to relay...`
  - Tái sử dụng socket TCP sẵn có đang nối với Relay Server (hoặc mở thêm các kênh TCP phụ tới Relay).
  - Relay Server chuyển sang chế độ chuyển tiếp dòng byte (Byte Stream Piping).
  - Toàn bộ dữ liệu truyền qua Relay tiếp tục được mã hóa AES-256-GCM, bảo đảm tính an mật tuyệt đối: Relay phục vụ chuyển tiếp nhưng **không thể đọc được một byte nội dung nào**.


# 5. KIẾN TRÚC TẦNG DỮ LIỆU: ĐÓNG GÓI, NÉN, MÃ HÓA VÀ TRUYỀN ĐA LUỒNG

Khi kênh truyền vật lý (Direct P2P hoặc Relay Proxy) đã sẵn sàng, tầng dữ liệu (Data Plane) của Croc bước vào giai đoạn nạp và giải phóng dữ liệu với thông lượng cực đại.

---

## 5.1 Pipeline xử lý khối dữ liệu (Data Processing Pipeline)

Để tối ưu hóa hiệu năng, Croc không truyền tệp tin dưới dạng một dòng byte đơn lẻ mà sử dụng mô hình đường ống (Pipeline) đa tầng:

```text
[ TỆP NGUỒN TRÊN ĐĨA ]
         |
         v
[ 1. PHÂN KHỐI (CHUNKING) ] -------> Chia tệp thành các khối chuẩn: C_0, C_1, ..., C_N (64KB - 1MB)
         |
         v
[ 2. NÉN DỮ LIỆU (SNAPPY) ] -------> Nén tức thời từng khối (Tốc độ nén > 250 MB/s trên mỗi lõi CPU)
         |
         v
[ 3. MÃ HÓA XÁC THỰC AEAD ] -------> Mã hóa AES-256-GCM (Dùng K_session + Nonce đơn điệu 96-bit)
         |                           Sinh ra: Bản mã (Ciphertext) + Thẻ xác thực Auth Tag (16 Bytes)
         v
[ 4. ĐÓNG KHUNG TRUYỀN DÂY ] ------> Ghép Header: [ChunkIndex (4B) | PayloadLen (4B) | Nonce (12B)]
         |
         v
[ 5. GOROUTINE WORKER POOL ] ------> Phân phối các khối qua 4 đến 16 kết nối TCP song song
         |
         +=========================> [ ĐƯỜNG TRUYỀN MẠNG ]
```

### 5.1.1 Kích thước khối thích ứng (Adaptive Chunk Sizing)
- Với các tệp tin nhỏ ($< 10 \text{ MB}$): Croc chọn kích thước khối $64 \text{ KB}$ để giảm độ trễ hiển thị thanh tiến trình.
- Với các tệp tin lớn ($> 100 \text{ MB}$ đến hàng chục GB): Croc nâng kích thước khối lên $1 \text{ MB}$. Khối 1 MB giúp giảm thiểu chi phí tiêu đề (Overhead), giảm số lượng thao tác I/O trên đĩa, và tối ưu hóa bộ nhớ đệm CPU cache L2/L3.

### 5.1.2 Nén luồng tức thời bằng Snappy
Thuật toán Snappy (phát triển bởi Google) được chọn thay vì Gzip/Zstandard vì:

- Mục tiêu của Snappy không phải là tỷ lệ nén tối đa mà là **tốc độ xử lý siêu nhanh** (nén $\approx 250\text{--}500\text{ MB/s}$, giải nén $\approx 1.000\text{ MB/s}$).
- Tránh tình trạng CPU trở thành nút thắt cổ chai khi truyền tệp trên mạng nội bộ hoặc cáp quang tốc độ cao (1–10 Gbps). Nếu gặp tệp đã nén sẵn (như `.zip`, `.mp4`), Snappy tự động nhận diện và bỏ qua bước nén để bảo toàn hiệu năng.

### 5.1.3 Mã hóa xác thực AEAD AES-256-GCM
Mỗi khối dữ liệu được mã hóa bằng chuẩn mật mã đối xứng hiện đại **AES-256-GCM (Galois/Counter Mode)**:

- Cung cấp đồng thời cả tính bí mật (Confidentiality) và tính toàn vẹn (Integrity).
- Tận dụng tập lệnh phần cứng **AES-NI** tích hợp trên các bộ xử lý Intel/AMD và ARM Cryptography Extensions, đạt tốc độ mã hóa phần cứng hàng gigabyte mỗi giây.
- Phần thẻ xác thực (Authentication Tag - 16 bytes) đảm bảo rằng bất kỳ sự thay đổi dù chỉ 1 bit trên đường truyền đều bị phát hiện ngay lập tức ở đầu nhận.

---

## 5.2 Quản lý Nonce và tính đơn điệu (Nonce Monotonicity & Replay Protection)

### 5.2.1 Thảm họa rò rỉ khóa khi tái sử dụng Nonce trong AES-GCM (Nonce-Reuse Disaster)
Trong chế độ mã hóa GCM, Nonce (Number used once) có độ dài tiêu chuẩn là 96 bits (12 bytes).  
**Quy tắc bất biến:** Tuyệt đối không bao giờ được mã hóa hai khối dữ liệu khác nhau với cùng một Nonce dưới cùng một khóa bí mật $K$.
Nếu xảy ra va chạm Nonce ($Nonce_1 = Nonce_2$):

- Phép XOR hai bản mã sẽ làm lộ XOR của hai bản rõ: $C_1 \oplus C_2 = P_1 \oplus P_2$.
- Kẻ tấn công có thể giải mã trực tiếp khóa xác thực GHASH, dẫn đến việc giả mạo thẻ xác thực và bẻ gãy hoàn toàn tính an toàn của giao thức.

### 5.2.2 Cấu trúc Nonce 96-bit trong Croc
Để đảm bảo không bao giờ xảy ra va chạm Nonce trong môi trường đa luồng chạy song song:
```text
+-----------------------------------+---------------------------------------------------+
|     WORKER ID / CONNECTION ID     |             MONOTONIC CHUNK COUNTER               |
|            (32 bits)              |                    (64 bits)                      |
+-----------------------------------+---------------------------------------------------+
|<------------ 4 Bytes ------------>|<-------------------- 8 Bytes -------------------->|
```

- **32 bits đầu (Worker/Stream ID):** Định danh duy nhất kênh truyền hoặc luồng công việc đang xử lý.
- **64 bits sau (Monotonic Counter):** Bộ đếm khối tăng dần đơn điệu bắt đầu từ 0 cho mỗi khối mới.
- Không gian $2^{64}$ khối cho mỗi worker đảm bảo hệ thống có thể truyền liên tục hàng triệu Terabyte dữ liệu mà không bao giờ quay vòng hoặc lặp lại Nonce.

---

## 5.3 Cơ chế ghép kênh truyền song song (TCP Multiplexing Worker Pool)

Để đạt tốc độ truyền tải tối đa, Croc không bị giới hạn bởi thuật toán kiểm soát tắc nghẽn của một kết nối TCP đơn lẻ (TCP Congestion Window Bottleneck):

1. **Khởi tạo Pool kết nối:** Croc mở từ 4 đến 16 kết nối TCP song song (tùy cấu hình cờ `--threads` hoặc tự động điều chỉnh theo số nhân CPU).
2. **Mô hình Nhà sản xuất - Người tiêu dùng (Producer-Consumer):**
   - Luồng chính (Producer) đọc tuần tự các khối từ tệp, đóng gói số thứ tự `ChunkIndex` và đẩy vào một Go Channel có đệm (`buffered channel`).
   - Các Worker Goroutines (Consumers) lắng nghe Channel, lấy khối, mã hóa và đẩy qua kết nối TCP tương ứng của mình ra mạng.
3. **Lắp ráp không theo thứ tự (Out-of-Order Reassembly):**
   - Do độ trễ của các luồng TCP có thể khác nhau, các khối dữ liệu có thể đến đích không theo thứ tự tuần tự (ví dụ: khối 5 đến trước khối 2).
   - Receiver không chờ đợi tuần tự mà đọc `ChunkIndex` từ tiêu đề gói tin, giải mã ngay lập tức, và sử dụng hàm ghi có chỉ định vị trí (`pwrite` / `os.File.WriteAt`) để ghi trực tiếp khối dữ liệu vào đúng vị trí offset trên đĩa:
     $$\text{Byte Offset} = \text{ChunkIndex} \times \text{ChunkSize}$$

---

## 5.4 Kiểm tra tính toàn vẹn và ghi đĩa nguyên tử (Atomic File Commitment)

### 5.4.1 Băm SHA-256 toàn cục đối chiếu tệp gốc
Mặc dù từng khối dữ liệu đã được bảo vệ bởi thẻ xác thực 16-byte của AES-256-GCM, Croc vẫn duy trì thêm một tầng phòng thủ toàn vẹn tổng thể:

- Khi khởi tạo phiên, Sender tính mã băm SHA-256 của toàn bộ tệp tin gốc và gửi chuỗi băm 64 ký tự hex này trong bản tin Metadata ban đầu.
- Phía Receiver, sau khi nhận đủ 100% các khối và ghi vào đĩa, hệ thống đọc lại toàn bộ tệp tạm và tính toán mã băm SHA-256 độc lập.
- Hai giá trị băm được đối chiếu:
  - **Trùng khớp 100%:** Xác nhận tệp tin đã được truyền trọn vẹn, không mất mát dù chỉ một bit.
  - **Sai lệch:** Tệp tin bị coi là lỗi nghiêm trọng, hệ thống dừng xử lý và cảnh báo người dùng.

### 5.4.2 Quy trình ghi đĩa nguyên tử (Atomic Commit Pattern)
Để tránh tình trạng tệp tin đích bị hỏng hoặc ghi dở dang khi bị mất điện, rớt mạng hoặc người dùng ấn `Ctrl+C`:

1. Mọi byte dữ liệu nhận được đều được ghi vào một tệp tạm thời ẩn: `.<tên_tệp>.croc.tmp`.
2. Khi quá trình xác thực băm hoàn tất thành công, Receiver gọi lệnh đồng bộ bộ đệm đĩa vật lý: `file.Sync()`.
3. Receiver thực thi lệnh đổi tên tệp nguyên tử của hệ điều hành:
   ```go
   os.Rename(tempFileName, targetFileName)
   ```

4. Trên các hệ điều hành POSIX (Linux, macOS) và Windows NTFS, lệnh `rename` đối với tệp tin trên cùng một phân vùng đĩa là một thao tác nguyên tử (Atomic Operation). Tệp tin đích chỉ xuất hiện khi đã hoàn thiện 100%, bảo vệ tuyệt đối hệ thống tệp của người dùng.


# 6. PHÂN TÍCH MÃ NGUỒN THỰC TẾ CỦA SCHOLLZ/CROC (CODE DEEP-DIVE)

Để hiểu rõ bản chất kỹ thuật của `schollz/croc`, chúng ta phân tích trực tiếp cấu trúc mã nguồn Go và các khối lệnh then chốt trong kho lưu trữ gốc.

---

## 6.1 Cấu trúc Module và Phân tầng trách nhiệm trong Repo `schollz/croc`

```text
schollz/croc/ (Root)
│
├── main.go                       # Khởi tạo CLI với thư viện github.com/urfave/cli/v2
│
└── src/
    ├── croc/                     # Gói điều phối trung tâm của Croc
    │   ├── croc.go               # Khởi tạo struct Client, Options, hàm New()
    │   ├── send.go               # Logic máy phát: đọc file, bắt tay relay, đẩy chunk
    │   └── receive.go            # Logic máy thu: xác nhận tệp, gom chunk, verify SHA-256
    │
    ├── pake/                     # Bộ máy mật mã SPAKE2
    │   └── pake.go               # Bao bọc thư viện schollz/pake/v3, tính toán P-256
    │
    ├── crypt/                    # Đóng gói thuật toán mã hóa đối xứng
    │   └── crypt.go              # AES-256-GCM / ChaCha20-Poly1305, Encrypt/Decrypt
    │
    ├── tcp/                      # Tầng truyền tải mạng cấp thấp
    │   └── tcp.go                # Thiết lập socket, SO_REUSEADDR, đục lỗ NAT TCP
    │
    ├── comm/                     # Giao tiếp mạng mức cao
    │   └── comm.go               # Đóng gói bản tin Websocket/TCP, mã hóa payload
    │
    └── relay/                    # Máy chủ chuyển tiếp
        └── relay.go              # Quản lý danh sách Room, Hub điều phối cổng 9009
```

---

## 6.2 Các Structs và Interfaces cốt lõi trong Go

### 6.2.1 Cấu trúc cấu hình và điều phối: `croc.Client`
```go
// src/croc/croc.go
type Client struct {
    Options           Options
    Pake              *pake.Pake
    Key               []byte          // Khóa phiên đối xứng 32-byte (K_session)
    FileInfo          FileInfo        // Siêu dữ liệu tệp tin cần truyền
    ExternalIP        string          // Địa chỉ IP công khai thu thập từ STUN
    LocalIP           string          // Địa chỉ IP nội bộ card mạng LAN
    Step1             string          // Dữ liệu bắt tay PAKE bước 1
    Step2             string          // Dữ liệu bắt tay PAKE bước 2
    Connection        net.Conn        // Kết nối socket điều khiển tới Relay
    DataConnections   []net.Conn      // Danh sách các socket TCP truyền dữ liệu
    IsSender          bool            // Cờ xác định vai trò máy gửi hay máy nhận
}

type Options struct {
    SharedSecret  string              // Mật mã phiên (Code phrase do người dùng nhập/sinh)
    RelayAddress  string              // Địa chỉ máy chủ Relay (mặc định croc.schollz.com:9009)
    RelayPassword string              // Mật khẩu xác thực với Relay riêng (nếu có)
    NumThreads    int                 // Số luồng TCP song song (mặc định 4)
    DisableLocal  bool                // Cờ vô hiệu hóa kết nối mạng nội bộ LAN
    ForceRelay    bool                // Cờ ép buộc truyền qua Relay, bỏ qua đục lỗ NAT
}
```

### 6.2.2 Cấu trúc siêu dữ liệu tệp tin: `croc.FileInfo`
```go
// src/croc/croc.go
type FileInfo struct {
    Name         string   `json:"name"`          // Tên tệp tin gốc
    Size         int64    `json:"size"`          // Dung lượng tệp tin (Bytes)
    ModTime      time.Time`json:"mod_time"`      // Thời gian chỉnh sửa cuối cùng
    Hash         string   `json:"hash"`          // Mã băm SHA-256 của toàn bộ tệp tin
    TotalChunks  int      `json:"total_chunks"`  // Tổng số khối dữ liệu
    ChunkSize    int      `json:"chunk_size"`    // Kích thước của từng khối (bytes)
}
```

---

## 6.3 Phân tích mã nguồn luồng truyền (`send.go`) và luồng nhận (`receive.go`)

### 6.3.1 Quy trình thực thi phía Máy gửi (`send.go`)
Đoạn mã giả lập tái hiện chính xác luồng xử lý của Sender:
```go
// src/croc/send.go (Khái quát hóa luồng thực thi chuẩn)
func (c *Client) Send(files []string) error {
    // 1. Khởi tạo phiên và kết nối tới Relay
    c.Connection, err = tcp.Connect(c.Options.RelayAddress)
    if err != nil {
        return fmt.Errorf("không thể kết nối tới Relay: %w", err)
    }

    // 2. Sinh mã phòng và khởi tạo PAKE
    roomID, password := parseOrGenerateCode(c.Options.SharedSecret)
    c.Pake, err = pake.InitCurve([]byte(password), 0, "p256") // 0 = Sender Role

    // 3. Đăng ký phòng trên Relay
    comm.SendMessage(c.Connection, Message{Type: "register", Room: roomID})

    // 4. Chờ Receiver tham gia và bắt tay SPAKE2
    msg := comm.ReadMessage(c.Connection) // Chờ tín hiệu "paired"
    
    // Gửi điểm công khai đã che giấu X của Alice
    comm.SendMessage(c.Connection, Message{Type: "pake", Data: c.Pake.Bytes()})
    
    // Nhận điểm công khai đã che giấu Y của Bob
    peerMsg := comm.ReadMessage(c.Connection)
    err = c.Pake.Update(peerMsg.Data)
    if err != nil {
        return errors.New("bắt tay PAKE thất bại: mật mã không khớp!")
    }
    c.Key, err = c.Pake.SessionKey() // Trích xuất K_session 32 bytes

    // 5. Thăm dò mạng và Đục lỗ NAT TCP
    c.setupDataChannels()

    // 6. Gửi Metadata và truyền các Chunks qua Worker Pool
    return c.transmitChunks()
}
```

### 6.3.2 Quy trình thực thi phía Máy nhận (`receive.go`)
```go
// src/croc/receive.go (Khái quát hóa luồng thực thi chuẩn)
func (c *Client) Receive() error {
    // 1. Phân tích mật mã do người dùng nhập vào
    roomID, password := parseCode(c.Options.SharedSecret)
    
    // 2. Khởi tạo PAKE với vai trò Receiver (Role = 1)
    c.Pake, err = pake.InitCurve([]byte(password), 1, "p256")
    
    // 3. Kết nối tới Relay và gia nhập phòng
    c.Connection, _ = tcp.Connect(c.Options.RelayAddress)
    comm.SendMessage(c.Connection, Message{Type: "join", Room: roomID})

    // 4. Bắt tay trao đổi điểm SPAKE2 và tính khóa phiên
    peerMsg := comm.ReadMessage(c.Connection) // Nhận điểm X từ Alice
    comm.SendMessage(c.Connection, Message{Type: "pake", Data: c.Pake.Bytes()}) // Gửi điểm Y
    c.Pake.Update(peerMsg.Data)
    c.Key, _ = c.Pake.SessionKey()

    // 5. Nhận Metadata, hiển thị câu hỏi cho người dùng
    fileInfo := c.receiveMetadata()
    if !askUserConfirmation(fileInfo) {
        return errors.New("người dùng từ chối nhận tệp")
    }

    // 6. Nhận các Chunks, ghi vào file tạm và kiểm tra SHA-256
    return c.downloadAndVerify(fileInfo)
}
```

---

## 6.4 Phân tích mã nguồn Relay Server (`relay.go`) và cơ chế quản lý phòng (Room Hub)

Cơ chế định tuyến của máy chủ chuyển tiếp được tổ chức trong `src/relay/relay.go`:
```go
// src/relay/relay.go
type Relay struct {
    Rooms sync.Map // Bản đồ an toàn luồng: map[string]*Room
}

type Room struct {
    Clients   [2]net.Conn // Lưu trữ 2 socket của Sender và Receiver
    Ready     chan bool   // Kênh báo hiệu ghép cặp thành công
    CreatedAt time.Time   // Thời điểm tạo phòng để tính toán TTL
}

func (r *Relay) HandleConnection(conn net.Conn) {
    // Đọc thông điệp đăng ký ban đầu từ client
    msg := readRegistrationMessage(conn)
    
    val, loaded := r.Rooms.LoadOrStore(msg.Room, &Room{
        Clients:   [2]net.Conn{conn, nil},
        Ready:     make(chan bool),
        CreatedAt: time.Now(),
    })
    
    room := val.(*Room)
    if !loaded {
        // Đây là Client đầu tiên (Sender): Chờ Client thứ hai tham gia
        select {
        case <-room.Ready:
            // Client thứ hai đã tham gia, bắt đầu chuyển tiếp
        case <-time.After(3 * time.Minute): // TTL Timeout 3 phút
            conn.Close()
            r.Rooms.Delete(msg.Room)
            return
        }
    } else {
        // Đây là Client thứ hai (Receiver): Hoàn tất ghép cặp
        room.Clients[1] = conn
        close(room.Ready)
        r.Rooms.Delete(msg.Room) // Xóa phòng khỏi bộ nhớ để giải phóng RAM
        
        // KÍCH HOẠT CẦU NỐI DỮ LIỆU HAI CHIỀU (FULL DUPLEX PIPING)
        go func() {
            defer room.Clients[0].Close()
            defer room.Clients[1].Close()
            go io.Copy(room.Clients[0], room.Clients[1])
            io.Copy(room.Clients[1], room.Clients[0])
        }()
    }
}
```


# 7. MÔ HÌNH ĐE DỌA VÀ PHÂN TÍCH AN NINH ĐỐI KHÁNG (ADVERSARIAL THREAT MODEL)

Để đánh giá toàn diện mức độ an toàn của `schollz/croc`, chúng ta đặt giao thức vào **Mô hình Đối thủ Dolev-Yao** chuẩn hóa trong mật mã học hiện đại.

---

## 7.1 Mô hình đối thủ Dolev-Yao (Adversary Capabilities)

Trong mô hình Dolev-Yao, kẻ tấn công $\mathcal{A}$ có toàn quyền kiểm soát hạ tầng mạng Internet:

- $\mathcal{A}$ có thể nghe lén toàn bộ các gói tin truyền qua mạng (Eavesdropping).
- $\mathcal{A}$ có thể sửa đổi, xóa, chèn thêm gói tin giả mạo bất kỳ (Tampering & Injection).
- $\mathcal{A}$ có thể chuyển hướng gói tin, giả mạo địa chỉ IP nguồn (Spoofing).
- $\mathcal{A}$ có thể kiểm soát hoàn toàn máy chủ chuyển tiếp Relay Server (Compromised Relay).
- **Ranh giới an toàn:** $\mathcal{A}$ chỉ không thể bẻ gãy các nguyên hàm mật mã chuẩn (không thể đảo ngược SHA-256, không thể giải mã AES-256-GCM nếu không có khóa, và không thể giải bài toán Logarithm Rời rạc trên Đường cong Elliptic ECDLP).

---

## 7.2 Phân tích các vector tấn công và biện pháp phòng vệ

### 7.2.1 Kẻ nghe lén thụ động trên đường truyền (Passive Sniffing)
- **Kịch bản:** Kẻ tấn công hoặc nhà mạng ISP bắt trọn toàn bộ các gói tin trao đổi giữa Alice, Bob và Relay.
- **Phân tích:** 
  - Kẻ nghe lén thu được: Điểm che giấu $X$, điểm che giấu $Y$, thẻ xác thực $\text{Auth}_S, \text{Auth}_R$, và các khối bản mã AES-256-GCM.
  - Nhờ tính chất của bài toán ECDLP và cơ chế che giấu của SPAKE2, kẻ nghe lén không thể tính ra điểm bí mật $K = (xy) \cdot G$.
  - Mọi khối dữ liệu đều được mã hóa bằng AES-256-GCM với khóa $K_{\text{session}}$ 256-bit.
- **Kết luận:** **Miễn nhiễm 100%**. Dữ liệu hoàn toàn bí mật.

### 7.2.2 Kẻ Đứng Giữa tích cực tại Relay (Active MitM at Compromised Relay)
- **Kịch bản:** Kẻ tấn công chiếm quyền điều khiển máy chủ Relay Server công khai (hoặc vận hành một Relay độc hại). Relay tìm cách mạo danh Bob để lấy tệp tin từ Alice.
- **Phân tích:**
  - Relay nhận điểm $X = x \cdot G + w \cdot M$ từ Alice.
  - Để đóng vai Bob, Relay phải sinh ra điểm $Y' = y' \cdot G + w' \cdot N$ gửi cho Alice.
  - Tuy nhiên, Relay **hoàn toàn không biết mật khẩu** $w$. Nếu Relay đoán ngẫu nhiên một giá trị $w'$, điểm chung tính toán giữa Alice và Relay sẽ bị sai lệch.
  - Khi Alice gửi thẻ xác thực $\text{Auth}_S$, Relay không thể tạo ra thẻ đối ứng $\text{Auth}_R$ hợp lệ. Alice phát hiện ngay lập tức và ngắt kết nối.
- **Kết luận:** **Kháng MitM tuyệt đối**. Relay trung gian không thể giả mạo hay giải mã dù nắm giữ toàn bộ gói tin đi qua.

### 7.2.3 Tấn công vét cạn mật khẩu ngoại tuyến (Offline Dictionary Attack)
- **Kịch bản:** Kẻ tấn công lưu trữ các gói tin trao đổi $X$ và $Y$, sau đó sử dụng siêu máy tính để thử hàng tỷ mật khẩu trong từ điển ngoại tuyến.
- **Phân tích:**
  - Để kiểm tra xem mật khẩu ứng viên $w'$ có đúng hay không, kẻ tấn công phải kiểm tra xem giá trị $X' = X - w' \cdot M$ và $Y' = Y - w' \cdot N$ có thỏa mãn quan hệ Diffie-Hellman hay không (tức là giải bài toán Computational Diffie-Hellman – CDH).
  - Vì hai điểm che giấu $M$ và $N$ là các điểm NUMS không rõ quan hệ số nhân với $G$, không tồn tại bất kỳ thuật toán toán học nào trên đường cong P-256 cho phép kẻ tấn công phân biệt một điểm hủy che giấu ngẫu nhiên với một điểm hủy che giấu hợp lệ mà không có sự hợp tác tương tác của Alice hoặc Bob.
- **Kết luận:** **Miễn nhiễm toán học**. Kẻ tấn công không thể vét cạn ngoại tuyến.

### 7.2.4 Tấn công dò mật khẩu trực tuyến (Online Brute-Force Guessing)
- **Kịch bản:** Kẻ tấn công kết nối tới Relay, đoán thử mã phòng và mật mã để xin ghép cặp với Alice.
- **Phân tích:**
  - Vì mỗi phiên chỉ cho phép thực thi một lần bắt tay duy nhất: Nếu đoán sai $pw$, quá trình xác nhận khóa thất bại ngay lập tức và Alice hủy phiên. Kẻ tấn công chỉ có duy nhất **1 lần thử cho mỗi phiên**.
  - Không gian mật mã 3 từ vựng có độ phức tạp $2^{33} \approx 8.5 \times 10^9$ khả năng. Xác suất để kẻ tấn công đoán trúng trong một lần thử là:
    $$P_{\text{guess}} = \frac{1}{2^{33}} \approx 1.16 \times 10^{-10}$$
    Xác suất này nhỏ hơn xác suất trúng vé số độc đắc nhiều lần, loại bỏ hoàn toàn khả năng tấn công dò trực tuyến thành công trong thực tế.

### 7.2.5 Rủi ro Phân tích Lưu lượng và Nhận diện Chữ ký (Traffic Analysis & Fingerprinting)
- **Điểm yếu thực tế:** Mặc dù payload dữ liệu được mã hóa an toàn, Croc nguyên bản để lộ các thông tin siêu dữ liệu:
  1. Cổng kết nối mặc định `9009`: Các hệ thống tường lửa doanh nghiệp (NGFW) hoặc hệ thống phát hiện xâm nhập (IDS/IPS) dễ dàng gắn cờ lưu lượng cổng 9009.
  2. Bản tin đăng ký ban đầu là JSON văn bản rõ (`{"room": "..."}`).
  3. Phân tích kích thước gói tin và thời gian (Packet Sizing & Timing Analysis): Kẻ nghe lén có thể suy ra kích thước xấp xỉ của tệp tin đang truyền.

### 7.2.6 Nguy cơ từ Máy tính Lượng tử trong tương lai (Store-Now-Decrypt-Later - SNDL)
- **Hiểm họa dài hạn:** Thuật toán SPAKE2 của Croc dựa trên bài toán ECDLP trên đường cong P-256.
- Theo thuật toán Shor, một máy tính lượng tử đủ mạnh trong tương lai có thể giải bài toán Logarithm rời rạc trên P-256 trong thời gian đa thức. Nếu đối thủ thù địch ghi lại toàn bộ lưu lượng của phiên truyền Croc ngày hôm nay và lưu trữ vào kho dữ liệu, trong tương lai (khoảng 5–10 năm tới) khi máy tính lượng tử ra đời, họ có thể giải mã ngược lại toàn bộ tệp tin đã truyền trong quá khứ.

---

## 7.3 Bảng tổng hợp đánh giá an ninh toàn diện (Security Posture Matrix)

| Vector Tấn Công Đối Kháng | Trạng Thái Bảo Vệ | Cơ Chế Bảo Vệ Cốt Lõi Của Giao Thức |
|:---|:---:|:---|
| **1. Nghe lén nội dung file** | **AN TOÀN TUYỆT ĐỐI** | Khóa phiên AEAD AES-256-GCM 256-bit sinh ngẫu nhiên độc lập; Nonce đơn điệu 96-bit duy nhất chống trùng lặp; dữ liệu truyền qua Relay hoàn toàn là bản mã không thể giải mã. |
| **2. Kẻ Đứng Giữa (MitM) tại Relay** | **KHÁNG HOÀN TOÀN** | Giao thức SPAKE2 (P-256) che giấu khóa trao đổi bằng mật khẩu $w$. Relay chuyển tiếp nhưng không nắm mật khẩu nên không thể tính điểm chung $K$, không thể giải mã hay chèn khóa giả mạo. |
| **3. Tấn công từ điển ngoại tuyến** | **MIỄN NHIỄM 100%** | Mật khẩu $w$ được bảo vệ sau bài toán logarit rời rạc (ECDLP / CDH). Kẻ nghe lén bắt trọn gói $X, Y$ không thể kiểm tra thử mật khẩu ngoại tuyến mà không giải được bài toán đường cong elliptic. |
| **4. Đoán mật khẩu trực tuyến** | **AN TOÀN CAO** | Mỗi phiên bắt tay chỉ cho phép đoán duy nhất 1 lần. Đoán sai lập tức hủy phiên và xóa khóa. Với không gian entropy ~43 bits, xác suất đoán trúng ngẫu nhiên $P \approx 1.16 	imes 10^{-10}$. |
| **5. Sửa đổi / Chèn dữ liệu giả** | **KHÁNG HOÀN TOÀN** | Thẻ xác thực AEAD Auth Tag 16 bytes gắn trên từng chunk phát hiện ngay mọi can thiệp bit; mã băm SHA-256 toàn bộ tệp tin kiểm tra tính toàn vẹn cuối cùng trước khi ghi đĩa. |
| **6. Tấn công phát lại (Replay)** | **KHÁNG HOÀN TOÀN** | Số ngẫu nhiên tạm thời (ephemeral secrets $x, y$) sinh mới cho từng phiên; bộ dẫn xuất khóa HKDF gắn chặt phiên với $X \parallel Y$; Nonce đơn điệu loại trừ hoàn toàn việc phát lại gói tin. |
| **7. Rò rỉ siêu dữ liệu (Metadata)** | **CÒN TỒN TẠI RỦI RO** | Máy chủ Relay quan sát được: Room ID, địa chỉ IP công khai hai bên, thời điểm kết nối và dung lượng xấp xỉ của tệp tin đang truyền. |
| **8. Tấn công DPI nhận diện chữ ký** | **CHƯA ĐƯỢC BẢO VỆ** | Cổng TCP 9009 cố định và bản tin bắt tay JSON dạng rõ (`{"room":"..."}`) rất dễ bị các hệ thống IDS/IPS/NGFW nhận diện chữ ký và chặn luồng. |
| **9. Thám mã Lượng tử (SNDL)** | **CHƯA ĐƯỢC BẢO VỆ** | Đường cong NIST P-256 dễ bị phá vỡ bởi thuật toán Shor khi máy tính lượng tử quy mô lớn xuất hiện (nguy cơ Lưu trữ bây giờ, Giải mã sau - Store-Now-Decrypt-Later). |


# 8. CÁC GIỚI HẠN CHÍ TỬ CỦA CROC NGUYÊN BẢN

Mặc dù `schollz/croc` là một trong những công cụ truyền tệp cá nhân xuất sắc nhất từng được tạo ra, khi triển khai vào môi trường vận hành quy mô lớn, doanh nghiệp khắt khe hoặc các kịch bản đối kháng mạng phức tạp, giao thức bộc lộ **6 giới hạn chí tử**:

---

## 8.1 Giới hạn 1: Đơn hướng 1-to-1 Unicast và nghẽn băng thông Sender
- **Thiết kế nguyên bản:** Giao thức SPAKE2 chỉ hỗ trợ thỏa thuận khóa tay đôi giữa đúng 2 bên (1 Sender và 1 Receiver).
- **Hậu quả thực tế:** Khi một máy trạm cần phát tán một bản cập nhật phần mềm hoặc tệp tài liệu dung lượng $10 \text{ GB}$ cho một nhóm $N = 30$ thành viên:
  - Máy gửi buộc phải thực hiện 30 phiên truyền riêng biệt nối tiếp nhau.
  - Tổng lưu lượng đường truyền tải lên (Upload Bandwidth) tiêu tốn:
    $$\text{Total Upload} = N \times \text{FileSize} = 30 \times 10\text{ GB} = 300\text{ GB}$$

  - Đường truyền của Sender bị nghẽn hoàn toàn trong nhiều giờ liền, trong khi 30 người nhận phải xếp hàng chờ đợi lãng phí tài nguyên.

---

## 8.2 Giới hạn 2: Cổng TCP 9009 cố định bị Tường lửa Doanh nghiệp chặn đứng
- **Thiết kế nguyên bản:** Croc mặc định kết nối tới Relay Server qua cổng TCP cứng `9009`.
- **Hậu quả thực tế:** 
  - Tại các môi trường doanh nghiệp, ngân hàng, cơ quan nhà nước, hoặc các mạng Wi-Fi công cộng (sân bay, khách sạn), chính sách tường lửa nghiêm ngặt (Strict Egress Policy) chỉ mở cổng 80 (HTTP) và 443 (HTTPS), toàn bộ các cổng lạ khác bao gồm 9009 đều bị đóng hoàn toàn.
  - Người dùng tại các mạng này khi chạy Croc sẽ nhận lỗi `connection refused` hoặc `i/o timeout` mà không có cách nào vượt qua nếu không có quyền quản trị viên mở cổng.

---

## 8.3 Giới hạn 3: Điểm sụp đổ đơn lẻ (Single Relay SPOF)
- **Thiết kế nguyên bản:** Mỗi phiên truyền của Croc chỉ được cấu hình kết nối tới duy nhất một địa chỉ máy chủ Relay (mặc định là `croc.schollz.com:9009`).
- **Hậu quả thực tế:** 
  - Nếu máy chủ Relay công khai bị quá tải, bị tấn công từ chối dịch vụ (DDoS), hoặc bị nhà mạng chặn địa chỉ IP, toàn bộ người dùng Croc trên toàn cầu đều bị tê liệt đồng loạt.
  - Giao thức không có cơ chế chuyển mạch dự phòng đa máy chủ (Multi-Relay Mesh Failover) trong khi phiên đang diễn ra. Nếu Relay sập giữa chừng khi đang truyền tệp 99%, phiên truyền bị hủy và người dùng phải tải lại từ đầu.

---

## 8.4 Giới hạn 4: Thiếu vắng cơ chế P2P Swarming
- **Thiết kế nguyên bản:** Máy nhận dữ liệu trong Croc hoạt động hoàn toàn thụ động (Chỉ nhận từ Sender hoặc Relay).
- **Hậu quả thực tế:**
  - Nếu 10 máy tính trong cùng một văn phòng cùng cần nhận một tệp tin từ máy chủ ở xa, 10 máy này độc lập tải 10 luồng qua Internet công cộng, làm nghẽn đường truyền WAN của văn phòng.
  - Croc không có cơ chế bầy đàn P2P (Bitfield Sharing / Swarming) cho phép các máy nhận tự chia sẻ các khối dữ liệu đã tải cho nhau qua mạng LAN nội bộ tốc độ cao.

---

## 8.5 Giới hạn 5: Không có Cây Merkle (Rủi ro lỗi khối truyền)
- **Thiết kế nguyên bản:** Croc quản lý tính toàn vẹn bằng cách chỉ băm một giá trị SHA-256 duy nhất cho toàn bộ tệp tin ở cuối phiên.
- **Hậu quả thực tế:**
  - Nếu trong quá trình truyền có 1 khối bị lỗi đĩa hoặc sai lệch dữ liệu mà tầng AEAD không phát hiện được hoặc bị gián đoạn, người nhận không thể biết chính xác khối nào bị hỏng để yêu cầu gửi lại (Selective Retransmission).
  - Không có cấu trúc **Cây băm Merkle (Merkle Tree)** để xác thực tính đúng đắn của từng khối $1 \text{ MB}$ độc lập ngay khi vừa tải về từ các nút mạng không tin cậy.

---

## 8.6 Giới hạn 6: Chữ ký giao thức lộ rõ (Dễ bị IDS/IPS DPI nhận diện)
- **Thiết kế nguyên bản:** Bản tin ban đầu gửi qua cổng 9009 dưới dạng văn bản JSON rõ ràng (`{"room": "...", "pake": "..."}`).
- **Hậu quả thực tế:**
  - Các hệ thống giám sát gói tin sâu (Deep Packet Inspection – DPI) như Snort, Suricata hoặc Tường lửa Quốc gia dễ dàng tạo bộ lọc chữ ký (Signature Rule) nhận diện từ khóa `croc` và cấu trúc JSON để ngắt kết nối tự động.
  - Giao thức thiếu các cơ chế ngụy trang lưu lượng (Traffic Obfuscation / Domain Fronting / Encrypted Client Hello - ECH) để tồn tại trong môi trường kiểm duyệt đối kháng.


# 9. CHIẾC CẦU NỐI KIẾN TRÚC: TỪ CROC NGUYÊN BẢN ĐẾN CROC_ADVANCED

Dự án **CROC_ADVANCED** ra đời như một bước tiến hóa tất yếu, kế thừa trọn vẹn những ưu điểm tinh hoa của `schollz/croc` (trải nghiệm người dùng tối giản, mật mã PAKE, truyền đa luồng hiệu năng cao) đồng thời tái cấu trúc toàn diện để giải quyết triệt để 6 giới hạn cốt tử nêu trên.

---

## 9.1 Bảng so sánh đối đầu toàn diện (Head-to-Head Architectural Comparison)

| Tiêu Chí So Sánh | Croc Nguyên Bản (`schollz/croc`) | CROC_ADVANCED (Next-Gen Architecture) |
|:---|:---|:---|
| **1. Mô hình Phân phối** | 1-to-1 Unicast (1 Máy Gửi &rarr; 1 Máy Nhận) | 1-to-N Group Swarming (Bầy đàn P2P đa điểm) |
| **2. Giao thức Thỏa thuận Khóa** | SPAKE2 cặp đôi 1-to-1 trên NIST P-256 | 1-to-N Group PAKE (BD-GKE) kết hợp TreeKEM MLS (RFC 9420) |
| **3. Kháng Thám mã Lượng tử** | Chưa có (Dễ bị phá vỡ bởi thuật toán Shor) | Hybrid Post-Quantum: Cổ điển X25519 + Hậu lượng tử ML-KEM-768 |
| **4. Hạ tầng Chuyển tiếp Relay** | 1 Relay Server đơn lẻ (Cổng TCP 9009 cố định) | Multi-Relay RON Mesh ($M \ge 2$) định tuyến đa đường |
| **5. Cơ chế Chuyển mạch Dự phòng** | Không có (Phiên truyền lập tức chết khi Relay sập) | Seamless Failover (< 1s) dựa trên Heartbeat RTT liên tục |
| **6. Vượt Tường lửa Doanh nghiệp & DPI** | Yếu (Bị NGFW chặn 100% cổng 9009 lạ) | Tuyệt đối: Cloud Rendezvous (DDR), TLS 1.3 Cổng 443, WebTunnel + ECH |
| **7. Cấu trúc Toàn vẹn Tệp tin** | Tuyến tính: 1 mã băm SHA-256 duy nhất ở cuối | Cây Merkle SHA-256 / BLAKE3 chuẩn hóa khối 1 MB |
| **8. Tải chéo giữa các Peer** | Không hỗ trợ (Chỉ tải đơn hướng từ Sender) | Trao đổi Bitfield Map + Bộ lập lịch Rarest-First & Tit-for-Tat |
| **9. Bù lỗi gói tin đường truyền** | Phụ thuộc hoàn toàn vào cơ chế retransmit của TCP | Datagram-FEC chủ động (XOR / Reed-Solomon) bù gói tức thì |
| **10. Chữ ký Giao thức & Bảo mật Wire** | Bản tin JSON rõ, header hở, dễ bị DPI chặn | Binary Wire Encrypted Format, làm rối chữ ký lưu lượng |

---

## 9.2 Trụ cột 1: Từ SPAKE2 lên 1-to-N Group PAKE & Hybrid Post-Quantum (`pkg/crypto_gpake/`)

### 9.2.1 Thỏa thuận Khóa Nhóm 1-to-N (Burmester-Desmedt GKE & TreeKEM RFC 9420)
Thay vì chỉ kết nối tay đôi, `CROC_ADVANCED` cho phép một người gửi phát tệp đồng thời cho $N$ người nhận sử dụng chung một cụm mật mã ngắn (Passphrase):

- **Giao thức Burmester-Desmedt 2 vòng (2-Round BD-GKE):** Các thành viên trong nhóm thiết lập một vòng tròn logic, trao đổi khóa công khai đã che giấu $Z_i = r_i \cdot B$ ở Vòng 1 và tỷ số sai biệt $X_i = r_i(Z_{i+1} - Z_{i-1})$ ở Vòng 2. Toàn bộ $N$ thành viên độc lập tính ra cùng một khóa nhóm $K_{\text{group}}$ duy nhất với độ phức tạp tính toán tối ưu.
- **Mô hình Cây Khóa TreeKEM (RFC 9420 MLS):** Khi nhóm có quy mô lớn ($N > 32$), hệ thống chuyển sang mô hình cây khóa TreeKEM hỗ trợ xoay khóa và thêm/bớt thành viên động với chi phí bản tin chỉ $O(\log N)$.

### 9.2.2 Lược đồ Lai ghép Hậu Lượng tử (Hybrid Post-Quantum Scheme)
Bảo vệ dữ liệu trước nguy cơ "Thu thập hôm nay, Giải mã trong tương lai" (SNDL):

- Kết hợp thuật toán cổ điển **X25519** và thuật toán mạng tinh thể **ML-KEM-768 (Kyber-768 chuẩn NIST FIPS 203)**.
- Khóa bí mật chung được tổng hợp qua HKDF:
  $$K_{\text{hybrid}} = \text{HKDF-Extract}(\text{salt}, ss_{\text{x25519}} \parallel ss_{\text{ml-kem-768}})$$
  Hệ thống duy trì tính an toàn tuyệt đối ngay cả khi máy tính lượng tử bẻ gãy hoàn toàn đường cong Elliptic.

---

## 9.3 Trụ cột 2: Từ Single Relay lên Multi-Relay RON Mesh (`pkg/relay_mesh/`)

### 9.3.1 Mạng Lưới Chuyển Tiếp Đa Trạm (Resilient Overlay Network Mesh)
- Hệ thống quản lý đồng thời $M \ge 2$ máy chủ Relay độc lập đặt tại các vùng địa lý khác nhau.
- Các máy khách đo đạc độ trễ khứ hồi (Round-Trip Time – RTT) và tỷ lệ rớt gói thông qua nhịp tim Ping/Pong mỗi giây.

### 9.3.2 Chuyển Mạch Tức Thời Dự Phòng (Zero-Downtime Failover)
- Nếu Relay đang truyền dữ liệu gặp sự cố (mất kết nối, tắc nghẽn hoặc bị chặn IP):
  - Phân hệ `pkg/relay_mesh/` tự động chuyển mạch sang Relay dự phòng có RTT tốt nhất trong thời gian dưới 1 giây.
  - Nhờ cơ chế QUIC Connection Migration hoặc đánh số thứ tự khối độc lập, phiên truyền tệp tiếp tục mượt mà mà không làm rớt gói hay buộc người dùng tải lại từ đầu.

### 9.3.3 Bù lỗi gói Datagram-FEC và Điều phối MARS
- Tích hợp mã sửa lỗi chuyển tiếp (Forward Error Correction – FEC): Cứ mỗi $K$ khối dữ liệu được bổ sung thêm $M$ khối bù lỗi XOR/Reed-Solomon, cho phép khôi phục tức thời gói tin bị mất trên mạng mà không cần chờ gói tin phát lại (Zero-RTT Recovery).
- Thuật toán điều phối lưu lượng thích ứng MARS (Multi-Path Adaptive Rate Allocation) phân bổ động số lượng chunk gửi qua từng Relay dựa trên băng thông thực tế.

---

## 9.4 Trụ cột 3: Từ Truyền tuần tự lên P2P Swarming & Merkle Tree (`pkg/p2p_swarm/`)

### 9.4.1 Cây băm Merkle SHA-256 / BLAKE3 chuẩn hóa 1 MB
- Toàn bộ tệp tin được phân rã thành các khối chuẩn **1 MB**.
- Xây dựng Cây Merkle nhị phân: Mỗi nút lá là mã băm SHA-256 của một khối. Nút gốc (Merkle Root) đại diện cho toàn bộ tệp tin.
- **Xác thực khối độc lập:** Bất kỳ khối 1 MB nào nhận được từ bất kỳ Peer nào trong mạng bầy đàn đều được kiểm tra tính hợp lệ tức thì bằng chuỗi chứng thực Merkle (Merkle Audit Path). Nếu một khối bị lỗi hoặc bị nút mạng độc hại gửi sai, khối đó bị hủy ngay lập tức và tải lại từ nút khác mà không ảnh hưởng đến các khối còn lại.

### 9.4.2 Bầy đàn Phân phối Đa điểm (Bitfield Exchange & Rarest-First Scheduling)
- Các máy nhận gửi cho nhau bản đồ bit (Bitfield) thể hiện các khối mình đã sở hữu.
- Áp dụng thuật toán **Chọn khối hiếm nhất trước (Rarest-First Algorithm)** và chiến lược bầy đàn **Tit-for-Tat** (lấy cảm hứng từ BitTorrent nhưng bảo mật E2EE hoàn toàn):
  - Máy $B_1$ tải khối 1 từ Sender.
  - Máy $B_2$ tải khối 2 từ Sender.
  - Sau đó $B_1$ và $B_2$ tự truyền chéo khối 1 và khối 2 cho nhau qua mạng nội bộ LAN.
  - Băng thông tải lên của Sender giảm từ $O(N)$ xuống tiệm cận $O(1)$, giải phóng hoàn toàn nút thắt cổ chai của người gửi.

---

## 9.5 Trụ cột 4: Từ Cổng 9009 lên Cloud Rendezvous & DDR (`pkg/rendezvous_ddr/`)

### 9.5.1 Kênh Báo Hiệu Đám Mây Hợp Pháp (Dead Drop Resolver - DDR)
- Không dựa vào cổng 9009 dễ bị chặn: Bản tin báo hiệu bắt tay ban đầu được mã hóa và lưu trữ tạm thời trên các nền tảng đám mây công cộng quy mô lớn (GitHub Gist, Pastebin, Cloudflare Workers KV, AWS Lambda) thông qua HTTPS cổng 443.
- Tường lửa doanh nghiệp không thể chặn vì các tên miền này là các dịch vụ đám mây hợp pháp được nhân viên sử dụng hàng ngày.

### 9.5.2 Công nghệ Chống Kiểm duyệt Đối kháng (WebTunnel & ECH)
- Kết nối Relay được bọc trong giao thức WebSocket qua TLS 1.3 với tiêu đề HTTP chuẩn giấu sau máy chủ Web Nginx thật (WebTunnel Architecture).
- Tích hợp tiêu chuẩn **Encrypted Client Hello (ECH)**, che giấu hoàn toàn tên máy chủ (SNI) đối với các thiết bị giám sát mạng trung gian.

---

## 9.6 Sơ đồ tiến hóa kiến trúc đa tầng (Multi-Layer Evolutionary Blueprint)

| Tầng Kiến Trúc | CROC Nguyên Bản (`schollz/croc`) | `CROC_ADVANCED` (Hệ Thống Mới) |
|:---|:---|:---|
| **1. MẬT MÃ BẢO VỆ**<br>`pkg/crypto_gpake/` | &bull; SPAKE2 trên NIST P-256<br>&bull; Khóa cặp đôi 1-to-1<br>&bull; Bị đe dọa bởi máy tính lượng tử<br>&bull; Mật khẩu yếu 3 từ vựng | &bull; 1-to-N Group PAKE (Burmester-Desmedt GKE)<br>&bull; TreeKEM MLS (RFC 9420) nhóm động<br>&bull; Hybrid Post-Quantum: X25519 + ML-KEM-768<br>&bull; KDF hằng số thời gian Hash-to-Curve |
| **2. HẠ TẦNG CHUYỂN TIẾP**<br>`pkg/relay_mesh/` | &bull; 1 Relay Server đơn lẻ (SPOF)<br>&bull; Cổng TCP 9009 cố định<br>&bull; Chết phiên ngay khi Relay gặp sự cố<br>&bull; Không có kiểm soát tốc độ thích ứng | &bull; Multi-Relay RON Mesh ($M \ge 2$ nodes)<br>&bull; Heartbeat RTT & Seamless Failover (< 1s)<br>&bull; Datagram-FEC bù lỗi gói không chờ trễ<br>&bull; Bộ điều phối tắc nghẽn thông minh MARS |
| **3. PHÂN PHỐI DỮ LIỆU**<br>`pkg/p2p_swarm/` | &bull; Truyền tuần tự Unicast 1-1<br>&bull; Máy gửi gánh 100% băng thông Upload<br>&bull; 1 SHA-256 kiểm tra ở cuối phiên<br>&bull; Lỗi 1 byte phải tải lại toàn bộ tệp | &bull; P2P Swarming bầy đàn đa nút đồng thời<br>&bull; Tải chéo nội bộ chia sẻ Bitfield Map<br>&bull; Lập lịch khối hiếm nhất (Rarest-First)<br>&bull; Cây băm Merkle SHA-256/BLAKE3 khối 1 MB |
| **4. VƯỢT TƯỜNG LỬA & DPI**<br>`pkg/rendezvous_ddr/` | &bull; Thăm dò STUN cổng đơn giản<br>&bull; Gói tin bắt tay JSON dạng rõ<br>&bull; Bị NGFW chặn cổng 9009 lạ<br>&bull; Không chống được phân tích lưu lượng DPI | &bull; Cloud Rendezvous / Dead Drop Resolver (DDR)<br>&bull; Serverless FaaS (Cloudflare Workers / Gist)<br>&bull; WebSocket / TLS 1.3 Cổng 443 tiêu chuẩn<br>&bull; Encrypted Client Hello (ECH) + WebTunnel |


# 10. BẢNG TRA CỨU NHANH VÀ MÔ HÌNH TƯ DUY (ENGINEER'S CHEATSHEET & FORMULA SUMMARY)

Phần tra cứu nhanh dành cho kỹ sư hệ thống, nhà nghiên cứu mật mã và chuyên viên phát triển dự án.

---

## 10.1 Bảng thuật ngữ giao thức chuẩn hóa

| Thuật ngữ | Tiếng Anh đầy đủ / Viết tắt | Định nghĩa kỹ thuật trong hệ thống |
|:---|:---|:---|
| **PAKE** | Password-Authenticated Key Exchange | Giao thức thỏa thuận khóa đối xứng bảo mật cao thông qua một mật khẩu ngắn yếu mà không để lộ mật khẩu cho kẻ nghe lén hay trung gian. |
| **SPAKE2** | Simple PAKE, Version 2 (RFC 9382) | Biến thể PAKE dựa trên đường cong Elliptic, sử dụng 2 điểm che giấu công khai $M, N$ để bảo vệ khóa trao đổi. |
| **NUMS** | Nothing-Up-My-Sleeve | Các điểm hoặc số hằng mật mã được tạo ra từ chuỗi ngẫu nhiên công khai có thể kiểm chứng, chứng minh không có cửa sau (Backdoor). |
| **NAT** | Network Address Translation (RFC 3022) | Cơ chế biên dịch dải địa chỉ IP riêng của mạng nội bộ thành địa chỉ IP công khai trên Router biên. |
| **STUN** | Session Traversal Utilities for NAT (RFC 5389) | Giao thức cho phép máy khách sau NAT phát hiện địa chỉ IP và số cổng công khai do Router ánh xạ ra ngoài. |
| **Simultaneous Open**| TCP Simultaneous Open (RFC 793) | Cơ chế của giao thức TCP cho phép hai máy cùng gửi gói `SYN` và chuyển thẳng từ trạng thái `SYN-SENT` sang `SYN-RECEIVED` để tạo kết nối. |
| **AEAD** | Authenticated Encryption with Associated Data | Lớp thuật toán mã hóa đối xứng cung cấp đồng thời cả tính bảo mật và tính toàn vẹn (ví dụ AES-256-GCM, ChaCha20-Poly1305). |
| **TreeKEM** | Tree-based Key Encapsulation Mechanism | Cấu trúc cây nhị phân quản lý khóa nhóm theo chuẩn RFC 9420 MLS, giảm chi phí cập nhật khóa từ $O(N)$ xuống $O(\log N)$. |
| **Merkle Tree** | Merkle Hash Tree | Cây băm nhị phân cho phép xác minh tính toàn vẹn của từng khối dữ liệu độc lập với bằng chứng kích thước $O(\log N)$. |

---

## 10.2 Tóm tắt công thức toán học và tham số mật mã

### 1. Không gian tham số đường cong NIST P-256 (secp256r1)
- **Phương trình Weierstrass:**
  $$y^2 \equiv x^3 - 3x + b \pmod p$$

- **Số nguyên tố trường hữu hạn:**
  $$p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$$

- **Bậc điểm sinh $n$:**
  $$n = \text{0xffffffff 00000000 ffffffff ffffffff bce6faad a7179e84 f3b9cac2 fc632551}$$

- **Hệ số đồng dư:** Cofactor $h = 1$ (Miễn nhiễm tấn công Small Subgroup).

### 2. Thuật toán thỏa thuận khóa SPAKE2 (RFC 9382)
- **Ánh xạ mật mã:** $w = \text{KDF}(\text{passphrase}) \pmod n$
- **Khóa gửi Alice:** $X = x \cdot G + w \cdot M \quad (x \in_R [1, n-1])$
- **Khóa gửi Bob:** $Y = y \cdot G + w \cdot N \quad (y \in_R [1, n-1])$
- **Khử mù Alice:** $Y' = Y - w \cdot N \implies K = x \cdot Y' = (x \cdot y) \cdot G$
- **Khử mù Bob:** $X' = X - w \cdot M \implies K = y \cdot X' = (y \cdot x) \cdot G$

### 3. Bộ dẫn xuất khóa HKDF-SHA256 (RFC 5869)
- **Trích xuất:** $\text{PRK} = \text{HMAC-SHA256}(\text{salt}=\text{"croc-spake2"}, \text{IKM} = K_x \parallel X \parallel Y)$
- **Mở rộng:** $K_{\text{session}} \parallel K_{\text{auth}} = \text{HKDF-Expand}(\text{PRK}, \text{info}=\text{"croc-session-keys"}, \text{length}=64)$

### 4. Mã hóa khối dữ liệu AEAD AES-256-GCM
- **Bản mã & Thẻ xác thực:**
  $$C_i, \text{Tag}_i = \text{AES-GCM-Encrypt}(K_{\text{session}}, \text{Nonce}_i, \text{Snappy}(\text{Chunk}_i))$$

- **Cấu trúc Nonce 96-bit:** $\text{Nonce}_i = \text{WorkerID (4B)} \parallel \text{Counter (8B)}$

### 5. Cây băm Merkle (Toàn vẹn khối 1 MB)
- **Nút lá:** $\text{Leaf}_i = \text{SHA-256}(\text{Chunk}_i)$
- **Nút cha:** $\text{Node}_{\text{parent}} = \text{SHA-256}(\text{Node}_L \parallel \text{Node}_R)$

---

## 10.3 Hướng dẫn xử lý sự cố kết nối (Troubleshooting Playbook)

| Hiện Tượng Sự Cố | Nguyên Nhân Gốc Rễ (Root Cause) | Giải Pháp Khắc Phục Kỹ Thuật |
|:---|:---|:---|
| **1. Lỗi "Authentication failed" ngay sau khi kết nối** | Người nhận nhập sai ký tự trong cụm mật mã; khóa đối xứng $K$ không khớp. | Kiểm tra lại từng từ trong cụm mật mã. Đảm bảo đúng số phòng Room ID. |
| **2. Quá trình dừng ở "Waiting for peer" không ghép cặp** | Hai bên kết nối tới 2 Relay khác nhau; hoặc nhập sai Room ID. | Sử dụng cờ `--relay` trỏ chung về một máy chủ Relay: `--relay myrelay:9009`. |
| **3. Báo lỗi "connection refused" khi kết nối tới Relay** | Cổng TCP 9009 bị tường lửa chặn; hoặc máy chủ Relay bị sập. | Mở cổng 9009 trên Firewall; hoặc nâng cấp sang `CROC_ADVANCED` (DDR qua HTTPS/WebSocket cổng 443). |
| **4. Tốc độ truyền chậm bất thường (< 1 MB/s)** | Đục lỗ NAT thất bại, lưu lượng đang đi qua Relay công khai bị nghẽn băng thông. | Kiểm tra mạng có Symmetric NAT? Đảm bảo hai máy kết nối cùng mạng LAN nội bộ nếu ở gần nhau. |
| **5. Lỗi "Hash mismatch" sau khi nhận đủ 100% dữ liệu** | Ổ đĩa bị lỗi bad sector hoặc tệp tin bị ứng dụng khác can thiệp trên đĩa cứng. | Tải lại tệp tin; kiểm tra ổ cứng. `CROC_ADVANCED` tự cô lập và tải lại chính xác khối 1 MB lỗi thay vì tải lại toàn bộ tệp. |

---

## 10.4 Danh mục tài liệu tham khảo học thuật và tiêu chuẩn kỹ thuật (RFCs & Papers)

1. **RFC 9382:** Abdalla, M., & Pointcheval, D. *"SPAKE2: Simple Password-Authenticated Key Exchange"*, Internet Engineering Task Force (IETF), 2023.
2. **RFC 5389:** Rosenberg, J., Mahy, R., Matthews, P., & Wing, D. *"Session Traversal Utilities for NAT (STUN)"*, IETF RFC 5389, 2008.
3. **RFC 793 / STD 7:** Postel, J. *"Transmission Control Protocol"*, Defense Advanced Research Projects Agency (DARPA), 1981.
4. **RFC 5869:** Krawczyk, H., & Eronen, P. *"HMAC-based Extract-and-Expand Key Derivation Function (HKDF)"*, IETF RFC 5869, 2010.
5. **RFC 9420:** Barnes, R., Beurdouche, B., Robert, R., et al. *"The Messaging Layer Security (MLS) Protocol"*, IETF RFC 9420, 2023.
6. **Burmester & Desmedt (Eurocrypt):** Burmester, M., & Desmedt, Y. *"A secure and efficient conference key distribution system"*, Advances in Cryptology — EUROCRYPT '94, Springer, 1994.
7. **NIST FIPS 203:** National Institute of Standards and Technology. *"Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)"*, Federal Information Processing Standards Publication, August 2024.
8. **Zack Scholl Repository:** Scholl, Z. *"croc: Easily and securely send things from one computer to another"*, GitHub repository: `https://github.com/schollz/croc`, 2018–2026.

---

*Tài liệu đặc tả toàn diện hoàn thành và ban hành chính thức nhằm phục vụ công tác nghiên cứu, đào tạo học thuật, kiểm toán an ninh mật mã và làm nền tảng triển khai hệ thống CROC_ADVANCED.*