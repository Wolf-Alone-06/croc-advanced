# QUY CHUẨN PHÁT TRIỂN DỰ ÁN CROC_ADVANCED VÀ BÀI TẬP THỰC HÀNH

Dự án nghiên cứu và phát triển giao thức truyền dữ liệu nhóm bảo mật P2P Swarming và Đa Relay chịu lỗi, nâng cấp từ `schollz/croc`.

---

## 1. NGUYÊN TẮC AN TOÀN VÀ MẬT MÃ (CRYPTOGRAPHY RULES)
* **Không lưu khóa xuống đĩa:** Khóa phiên nhóm $K_{group}$ và các bí mật tạm thời (Ephemeral Secrets $x_s, y_i$) chỉ được lưu trữ trong RAM, phải được xóa sạch khỏi bộ nhớ đệm (Zeroize memory) khi kết thúc phiên.
* **Toàn vẹn Cây Merkle:** Mọi khối dữ liệu (Chunk 1 MB) nhận từ mạng P2P phải được kiểm tra khớp mã băm SHA-256 đối chiếu với Merkle Root trước khi ghi vào tệp đích. Nếu sai lệch băm, lập tức hủy bỏ khối đó và yêu cầu tải lại từ peer khác.
* **Bảo mật chuyển tiếp (Forward Secrecy):** Mỗi phiên truyền tệp phải sinh số ngẫu nhiên mới, việc lộ mật khẩu Code phrase sau khi phiên hoàn tất không được làm giải mã được dữ liệu đã truyền.

---

## 2. QUY CHUẨN LẬP TRÌNH GO (GO ENGINEERING STANDARDS)
* **Cấu trúc Package độc lập:**
  * `pkg/crypto_gpake/`: Chỉ chứa toán học đường cong Elliptic, ánh xạ mật khẩu và đóng gói AES-256-GCM. Không chứa logic kết nối mạng.
  * `pkg/relay_mesh/`: Quản lý các kết nối WebSocket/TCP tới $M \ge 2$ Relay, nhịp tim Ping/Pong, phát hiện sự cố và chuyển mạch dự phòng.
  * `pkg/p2p_swarm/`: Quản lý danh sách Peer, bảng bit đánh dấu khối (Bitfield), trao đổi khối (Choking/Unchoking logic).
* **Độ bao phủ kiểm thử (Test Coverage):** Mọi hàm mật mã và phân chia khối phải có Unit Test đạt độ bao phủ $> 85\%$. Bắt buộc chạy `go test -v -race ./...` trước khi hoàn thiện tính năng.

---

## 3. KHUNG BÀI TẬP THỰC HÀNH CHUYÊN ĐỀ (LAB FRAMEWORK)
Khi thực hiện các bài tập liên quan đến Croc, phải tuân thủ cấu trúc 4 bước:
1. **Lý thuyết:** Giải thích cơ chế giao thức (PAKE, STUN/TURN đục lỗ NAT, Merkle Tree).
2. **Sơ đồ giải thuật:** Vẽ máy trạng thái (State Machine) của Sender, Relay và Receiver.
3. **Mã nguồn mẫu:** Viết mã Go rõ ràng, có xử lý lỗi đầy đủ (`err != nil`).
4. **Kiểm chứng:** Đo kiểm thông lượng (Mbps), tỷ lệ tiêu hao CPU, và xác thực tính toàn vẹn tệp sau khi nhận (`sha256sum`).
