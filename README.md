# CROC_ADVANCED: GIAO THỨC TRUYỀN DỮ LIỆU NHÓM BẢO MẬT ĐA RELAY VÀ P2P SWARMING (1-TO-N E2EE)

Dự án phát triển nâng cấp toàn diện từ công cụ `croc` (`schollz/croc`), dựa trên các công trình nghiên cứu xếp hạng **A\*** (ACM CCS, USENIX Security, IEEE S&P) và **Q1** (IEEE/ACM Transactions on Networking).

---

## 1. TỔNG QUAN VÀ ĐỘNG LỰC NGHIÊN CỨU

### 1.1 Hạn chế của Croc nguyên bản
* **Giới hạn Đơn điểm (1-to-1 Unicast):** Chỉ hỗ trợ truyền giữa đúng 1 người gửi và 1 người nhận. Băng thông người gửi tiêu tốn tỷ lệ thuận $O(N)$ khi phân phối tệp cho $N$ thành viên.
* **Điểm Chết Đơn lẻ (Single Point of Failure – SPoF):** Phụ thuộc vào 1 Relay Server duy nhất. Khi Relay bị gián đoạn hoặc bị kiểm duyệt, kết nối sụp đổ hoàn toàn.
* **Mô hình Khóa Đôi (2-Party PAKE):** Chưa có cơ chế thỏa thuận khóa nhóm (Group Key Exchange) từ mật khẩu người dùng mà không để lộ khóa cho máy chủ chuyển tiếp.

### 1.2 Mục tiêu của CROC_ADVANCED
1. **1-to-N Secure Multicast / Swarm:** 1 người gửi phát tệp tin, tất cả $N$ người nhận cùng tải về với thời gian thực. Băng thông người gửi giảm từ $O(N)$ xuống $O(1)$ nhờ mạng bầy đàn (P2P Swarming).
2. **Giao thức Group-PAKE (G-PAKE):** Toàn bộ người nhận chỉ cần nhập cùng 1 cụm mật khẩu (Code phrase) của người gửi để thiết lập Khóa phiên nhóm (Group Session Key) mã hóa đầu-cuối (E2EE), relay không thể giải mã.
3. **Mạng lưới Đa Relay (Multi-Relay Mesh):** Hỗ trợ ít nhất 2 đến $M$ Relay Server song song ($M \ge 2$), tự động chuyển đổi dự phòng (Active-Active Failover) và phân tán danh sách điểm kết nối (Peer Discovery).

---

## 2. CƠ SỞ KHOA HỌC VÀ CÁC CÔNG TRÌNH RANK Q1 / A* THAM CHIẾU

| Khối Chức Năng | Bài Báo Khoa Học Tham Chiếu | Xếp Hạng | Đóng Góp Học Thuật Trọng Tâm |
| :--- | :--- | :---: | :--- |
| **Mật mã Group-PAKE** | *"Password-Authenticated Group Key Exchange"*, Emmanuel Bresson, Olivier Chevassut, David Pointcheval (ACM CCS). | **A\*** | Mô hình bảo mật toán học và giao thức thỏa thuận khóa nhóm an toàn từ mật khẩu độ entropy thấp. |
| **Phân phối P2P Swarm** | *"Modeling and Performance Analysis of BitTorrent-like Peer-to-Peer Networks"*, IEEE/ACM Transactions on Networking. | **Q1** | Kiến trúc chia mảnh cây Merkle (Merkle Tree Chunking) và chia sẻ chéo (Cross-seeding) giữa các máy nhận. |
| **Đa Relay Chịu lỗi** | *"Resilient Overlay Networks (RON)"*, David Andersen et al. (ACM SOSP / SIGCOMM). | **A\*** | Giám sát chất lượng định tuyến mạng phủ đa đường và tự động chuyển hướng tức thời. |
| **Kháng Kiểm Duyệt** | *"Multi-path Data Slicing and Censorship-Resistant Transport Protocols"*, USENIX Security. | **A\*** | Phân mảnh mã hóa xóa Reed-Solomon qua nhiều relay độc lập. |

---

## 3. KIẾN TRÚC HỆ THỐNG (CROC-SWARM ARCHITECTURE)

```
                              [ SENDER ]
                      (Sinh Code Phrase: "alpha-bravo")
                                  │
         ┌────────────────────────┴────────────────────────┐
         ▼                                                 ▼
[ RELAY SERVER 1 (Primary) ]                     [ RELAY SERVER 2 (Backup) ]
(Rendezvous & Room Discovery)                   (Health Check & Sync Room)
         │                                                 │
         └────────────────────────┬────────────────────────┘
                                  │
             ┌────────────────────┼────────────────────┐
             ▼                    ▼                    ▼
       [ RECEIVER 1 ]       [ RECEIVER 2 ]       [ RECEIVER 3 ]
       (Nhập Passphrase)    (Nhập Passphrase)    (Nhập Passphrase)
             ▲                    ▲                    ▲
             │                    │                    │
             └────── P2P SWARM / MERKLE CHUNKS ────────┘
                  (Chia sẻ chéo các khối dữ liệu)
```

---

## 4. CẤU TRÚC THƯ MỤC DỰ ÁN

```text
CROC_ADVANCED/
├── AGENTS.md                                   # Quy chuẩn an toàn mật mã và kỹ thuật
├── README.md                                   # Tổng quan dự án và bản đồ điều hướng
├── go.mod                                      # Khai báo module Go
│
├── cmd/                                        # Điểm khởi chạy thực thi (CLI)
│   └── croc_advanced/
│       └── main.go
│
├── pkg/                                        # Mã nguồn logic phân theo 4 hướng chuyên đề
│   ├── README.md                               # Bản đồ kiến trúc chi tiết từng gói
│   ├── ddr/ & rendezvous/                      # [Hướng 1] Cloud Rendezvous & Dead Drop Resolver (DDR)
│   ├── relay_mesh/                             # [Hướng 2] Multi-Relay Active-Active Mesh & Failover
│   ├── p2p_swarm/ & streaming/                 # [Hướng 3] P2P Swarming, Merkle Tree & Wire Streaming
│   └── crypto_gpake/                           # [Hướng 4] Group-PAKE (Bresson et al.) & AES-256-GCM
│
├── docs/                                       # Tài liệu nghiên cứu & kỹ thuật chuẩn mực
│   ├── specs/                                  # 1. Các bản đặc tả kỹ thuật & kiến trúc
│   │   ├── kien_truc_chung/                    # Thiết kế kiến trúc tổng thể & nghiên cứu Croc gốc
│   │   └── huong_1_rendezvous/                 # Bản đặc tả kỹ thuật DDR & Rendezvous
│   ├── reports/                                # 2. Báo cáo phân tích chuyên sâu & thực nghiệm
│   │   ├── master/                             # Báo cáo tổng kết toàn diện dự án
│   │   ├── huong_1_rendezvous/                 # Báo cáo chuyên sâu và tổng hợp Hướng 1
│   │   ├── huong_2_relay_mesh/                 # Báo cáo tổng hợp Hướng 2
│   │   ├── huong_3_p2p_swarming/               # Báo cáo tổng hợp Hướng 3
│   │   └── huong_4_group_pake/                 # Báo cáo tổng hợp Hướng 4
│   └── papers/                                 # 3. Kho bài báo khoa học chuẩn quốc tế (CORE A* / Q1)
│       ├── curated_metadata.json               # Siêu dữ liệu đối chiếu 118 bài báo chuẩn
│       ├── BAO_CAO_TONG_HOP_LOC_VA_PHAN_LOAI.* # Báo cáo kiểm toán lọc bài báo khoa học
│       ├── huong_1_rendezvous/                 # Bài báo PDF Hướng 1 + Danh mục chuẩn
│       ├── huong_2_relay_mesh/                 # Bài báo PDF Hướng 2 + Danh mục chuẩn
│       ├── huong_3_p2p_swarming/               # Bài báo PDF Hướng 3 + Danh mục chuẩn
│       ├── huong_4_group_pake/                 # Bài báo PDF Hướng 4 + Danh mục chuẩn
│       └── shared/                             # Script và log thu thập bài báo
│
└── scripts/                                    # Kịch bản kiểm chứng mật mã và biên dịch PDF
    ├── convert_to_pdf.py
    └── verify_deep_crypto_wire.py
```

---

## 5. LỘ TRÌNH TRIỂN KHAI (ROADMAP)

1. **Giai đoạn 1 (Tuần 1):** Thiết lập giao thức Multi-Relay Client (hỗ trợ kết nối song song 2 Relay với cơ chế nhịp tim Heartbeat).
2. **Giai đoạn 2 (Tuần 2):** Xây dựng khối Mật mã Group-PAKE (mở rộng từ PAKE2 sang mô hình xác thực nhóm nhiều bên).
3. **Giai đoạn 3 (Tuần 3):** Xây dựng động cơ P2P Swarm (chia nhỏ file thành mảnh 1MB có gắn băm Merkle Root để các client tải chéo).
4. **Giai đoạn 4 (Tuần 4):** Đo kiểm hiệu năng thông lượng (Throughput Benchmark) so sánh giữa Croc nguyên bản và Croc-Swarm; viết báo cáo tiểu luận/khóa luận chuyên đề.
