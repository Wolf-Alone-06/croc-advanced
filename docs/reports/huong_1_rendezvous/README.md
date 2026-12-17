# THƯ MỤC CHUYÊN ĐỀ HƯỚNG 1: KÊNH BÁO HIỆU ĐÁM MÂY HỢP PHÁP
## (CLOUD RENDEZVOUS / DEAD DROP RESOLVER – DDR / SERVERLESS RELAY)
### DỰ ÁN CROC_ADVANCED (RED TEAM EVOLUTION & SECURE P2P SWARMING)

Thư mục này tập hợp toàn bộ các công trình khoa học đỉnh cao (**CORE A\***, **CORE A**, **ISI/Scopus Q1**) giai đoạn **2015–2026** và tài liệu phân tích kỹ thuật chuyên sâu phục vụ cho **Hướng 1: Kênh Báo Hiệu Đám Mây Hợp Pháp (Cloud Rendezvous / Dead Drop Resolver – DDR)**.

---

## 1. DANH MỤC CÁC BÀI BÁO KHOA HỌC TRONG THƯ MỤC

| STT | Tên Tệp PDF | Tiêu Đề Bài Báo | Tác Giả & Đơn Vị | Hội Nghị / Tạp Chí | Xếp Hạng | Năm | Trọng Tâm Kỹ Thuật |
|:---:|:---|:---|:---|:---:|:---:|:---:|:---|
| **01** | [`01_Snowflake_USENIX_Sec24.pdf`](./01_Snowflake_USENIX_Sec24.pdf) | *Snowflake, a Censorship Circumvention System Using Temporary WebRTC Proxies* | Cecylia Bocovich, David Fifield et al. (The Tor Project) | **USENIX Security 2024** | **CORE A\*** | 2024 | Kiến trúc WebRTC Ephemeral Proxy & Broker Rendezvous qua Domain Fronting/SQS/AMP |
| **02** | [`02_DomainShadowing_USENIX_Sec21.pdf`](./02_DomainShadowing_USENIX_Sec21.pdf) | *Domain Shadowing: Leveraging Content Delivery Networks for Robust Blocking-Resistant Communications* | Milad Nasr, Amir Houmansadr et al. (UMass Amherst) | **USENIX Security 2021** | **CORE A\*** | 2021 | Lạm dụng CDN Cloudflare/Fastly để định tuyến lưu lượng qua SNI hợp pháp |
| **03** | [`03_DomainFronting_PoPETS15.pdf`](./03_DomainFronting_PoPETS15.pdf) | *Blocking-resistant Communication Through Domain Fronting* | David Fifield, Vern Paxson et al. (UC Berkeley, ICIR) | **PoPETS 2015** | **CORE A / Q1** | 2015 | Nền tảng kỹ thuật Domain Fronting (phân tách SNI ngoài và HTTP Host Header trong) |
| **04** | [`18_DeadDropResolver_ACM_CCS25.pdf`](./18_DeadDropResolver_ACM_CCS25.pdf) | *Enhanced Web Application Security Through Proactive Dead Drop Resolver Remediation* | Jonathan Fuller, Brendan Saltaformaggio et al. (Georgia Tech, USMA) | **ACM CCS 2025** | **CORE A\*** | 2025 | Phân tích 100k mẫu mã độc DDR (VADER), 12 công thức giải mã nhẹ (Base64+Rot+XOR) chống EDR |
| **05** | [`19_WebAppAbuse_USENIX_Sec23.pdf`](./19_WebAppAbuse_USENIX_Sec23.pdf) | *Hiding in Plain Sight: An Empirical Study of Web Application Abuse in Malware* | Mingxuan Yao, Brendan Saltaformaggio et al. (Georgia Tech, USMA) | **USENIX Security 2023** | **CORE A\*** | 2023 | Đo kiểm 10k mẫu mã độc (Marsea), xu hướng WAE tăng 226%, véc-tơ Jump Server qua Google Drive |
| **06** | [`20_ServerlessAbuse_ACM_IMC25.pdf`](./20_ServerlessAbuse_ACM_IMC25.pdf) | *Dive into the Cloud: Unveiling the (Ab)Usage of Serverless Cloud Function in the Wild* | Yijing Liu, Min Yang et al. (Tsinghua University, Fudan) | **ACM IMC 2025** | **CORE A** | 2025 | Đo kiểm 531k tên miền FaaS, Covert C2 qua Serverless Reverse Proxy & Dynamic Egress Hopping |
| **07** | [`21_SnowflakeEnumeration_ACM_CCS26.pdf`](./21_SnowflakeEnumeration_ACM_CCS26.pdf) | *Evaluating Practical Enumeration and Blocking Attacks on the Snowflake Circumvention System* | Linden Chen, Ram Sundara Raman et al. (UC Santa Cruz, Tor) | **ACM CCS 2026** | **CORE A\*** | 2026 | Tấn công vét cạn 21,000 proxy trên 1,000 ASN; giải pháp Broker-scheduled Polling & High Churn |

---

## 2. BÁO CÁO PHÂN TÍCH VÀ THIẾT KẾ MÃ NGUỒN LIÊN QUAN

* **Tài liệu phân tích chuyên sâu:** [`PHAN_TICH_CHUYEN_SAU_HUONG_1_CLOUD_RENDEZVOUS.md`](./PHAN_TICH_CHUYEN_SAU_HUONG_1_CLOUD_RENDEZVOUS.md) (36 KB, 510 dòng):
  * **Cơ chế hoạt động:** Kết hợp Dead Drop Resolver (MITRE ATT&CK T1102.001) và Serverless WebSocket Proxy.
  * **Thiết kế module Go:**
    - `pkg/rendezvous_ddr/ddr.go`: Giao diện chuẩn hóa cho các hòm thư chết (GitHub Gist, Google Drive, Pastebin).
    - `pkg/rendezvous_ddr/recipe.go`: Engine giải mã chuỗi đa tầng (Base64 + Caesar Rotation + Bitwise XOR bằng SHA-256 của CodePhrase), không phụ thuộc vào CryptoAPI của hệ điều hành, chống lại sự giám sát của EDR.
    - `pkg/serverless_relay/worker.js`: Mã nguồn hoàn chỉnh Cloudflare Worker WebSocket Reverse Proxy hỗ trợ Egress Hopping.
    - `pkg/relay_mesh/broker_hardened.go`: Thuật toán ghép cặp ngẫu nhiên hóa và ép buộc xoay vòng Relay mỗi 300 giây ($TTL \le 300\text{s}$) chống tấn công lập danh sách đen IP.
