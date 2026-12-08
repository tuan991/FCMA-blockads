<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=0:060b16,50:0c2444,100:083344&height=240&section=header&text=FCMA%20BLOCKADS&fontSize=56&fontColor=38BDF8&fontAlignY=38&desc=RFC%208484%20DNS-over-HTTPS%20(Rust)%20%E2%80%A2%209%20%C4%90%E1%BB%8Bnh%20D%E1%BA%A1ng%20Ch%E1%BA%B7n%20Qu%E1%BA%A3ng%20C%C3%A1o%20%26%20Tracker&descAlignY=62&descSize=18&descColor=E2E8F0" alt="FCMA Blockads Banner" />

<br />

<a href="https://github.com/tuan991/FCMA-blockads/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/tuan991/FCMA-blockads/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=38BDF8&label=CI%20BUILD&color=10B981&labelColor=0F172A" alt="CI Status" /></a>
&nbsp;
<a href="https://tuan991.github.io/FCMA-blockads/"><img src="https://img.shields.io/badge/WEB_PORTAL-FCMA_PAGES-38BDF8?style=for-the-badge&logo=cloudflarepages&logoColor=0F172A&labelColor=0F172A" alt="Web Portal" /></a>
&nbsp;
<img src="https://img.shields.io/badge/RUST-RFC_8484_DoH-F97316?style=for-the-badge&logo=rust&logoColor=white&labelColor=0F172A" alt="Rust RFC 8484" />
&nbsp;
<img src="https://img.shields.io/badge/RULES-127_DOMAINS_%E2%80%A2_9_FORMATS-10B981?style=for-the-badge&labelColor=0F172A" alt="Rule Count" />
&nbsp;
<img src="https://img.shields.io/badge/LICENSE-MIT-818CF8?style=for-the-badge&labelColor=0F172A" alt="MIT License" />

<br /><br />

**Máy chủ DNS-over-HTTPS (DoH) chuẩn RFC 8484 viết bằng Rust & bộ lọc chặn quảng cáo / trình theo dõi đa nền tảng cho iOS, Android, Windows, macOS và Linux.**

[Web Portal](https://tuan991.github.io/FCMA-blockads/) · [Danh Sách Rule](#2-danh-sách-rule--module-công-khai) · [Cài Đặt iOS](#3-hướng-dẫn-cài-đặt-trên-ios) · [Cài Đặt Android](#4-hướng-dẫn-cài-đặt-trên-android) · [Cài Đặt PC](#5-hướng-dẫn-cài-đặt-trên-máy-tính) · [Tự Chạy DoH Server](#6-tự-chạy-máy-chủ-doh-fcma-doh-rust)

</div>

---

> **Nguyên tắc minh bạch:** `FCMA-blockads` chỉ thực hiện phân giải DNS chuẩn **RFC 8484** và chặn tên miền quảng cáo/theo dõi (Ads & Trackers) theo danh sách công khai. Không cài chứng chỉ MITM, không giải mã HTTPS, không giả mạo API bản quyền của bên thứ ba và không chứa script can thiệp ứng dụng.

---

## Tổng Quan Nhanh

| Hạng mục | Chi tiết |
| :--- | :--- |
| **Máy chủ DoH (`fcma-doh`)** | Rust + Axum + Tokio + DashMap, hỗ trợ đầy đủ `GET /dns-query` & `POST /dns-query` (`application/dns-message`) |
| **Chế độ chặn** | `zero-ip` (`0.0.0.0` / `::`, mặc định giúp ngắt kết nối ngay) hoặc `nxdomain` |
| **Bộ lọc đồng bộ** | **127 tên miền** quảng cáo toàn cầu, Mobile Ad SDK, mạng quảng cáo Việt Nam & tracker/telemetry |
| **Định dạng xuất ra** | **9 định dạng rule/module** tự động đồng bộ từ `blocklist.txt` qua `scripts/generate_rules.py` |
| **Web Portal** | Trang `index.html` có nút copy URL 1 chạm, tra cứu tên miền và trình tạo `.mobileconfig` tại trình duyệt |

---

## 1. Cách Thức Hoạt Động

**FCMA-blockads** hỗ trợ 2 cách dùng độc lập hoặc kết hợp:

- **Cách A — Dùng trực tiếp bộ Rule công khai (Không cần VPS):** Ứng dụng trên thiết bị (Shadowrocket, Surge, Loon, Stash, Egern, Quantumult X, RethinkDNS, AdAway hoặc file `hosts`) tải danh sách chặn trực tiếp từ GitHub Raw.
- **Cách B — Tự chạy DoH Server `fcma-doh` (Chặn tập trung mọi thiết bị):** Thiết bị gửi truy vấn DNS mã hóa HTTPS tới `https://<domain-cua-ban>/dns-query`.

```mermaid
flowchart LR
    A["Thiết bị (iOS / Android / PC)"] -->|"HTTPS RFC 8484 (/dns-query)"| B["Reverse Proxy TLS (Caddy / Cloudflare Tunnel)"]
    B --> C["fcma-doh (Rust Server)"]
    C --> D{"Kiểm tra Allowlist"}
    D -->|"Khớp @@||domain^"| F{"Kiểm tra TTL Cache"}
    D -->|"Không khớp"| E{"Kiểm tra Blocklist"}
    E -->|"Khớp Ads/Tracker"| G["Trả 0.0.0.0 / :: hoặc NXDOMAIN"]
    E -->|"Tên miền bình thường"| F
    F -->|"Cache Hit"| H["Trả phản hồi ngay (cập nhật txid)"]
    F -->|"Cache Miss"| I["Chuyển tiếp Upstream (1.1.1.1 / 8.8.8.8 / 9.9.9.9)"]
    I --> J["Lưu TTL Cache & trả về thiết bị"]
```

---

## 2. Danh Sách Rule & Module Công Khai

Tất cả các tệp bên dưới đều là quy tắc chặn tên miền thuần DNS/Rule và được sinh tự động từ [`blocklist.txt`](blocklist.txt):

| Nền tảng / Ứng dụng | File trong repo | Link Raw công khai |
| :--- | :--- | :--- |
| **iOS — Shadowrocket Module** | [`rules/FCMA_Ads_Shadowrocket.module`](rules/FCMA_Ads_Shadowrocket.module) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Shadowrocket.module` |
| **iOS / macOS — Surge Module** | [`rules/FCMA_Ads_Surge.sgmodule`](rules/FCMA_Ads_Surge.sgmodule) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Surge.sgmodule` |
| **iOS — Loon Plugin** | [`rules/FCMA_Ads_Loon.plugin`](rules/FCMA_Ads_Loon.plugin) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Loon.plugin` |
| **iOS / macOS — Stash Override** | [`rules/FCMA_Ads_Stash.stoverride`](rules/FCMA_Ads_Stash.stoverride) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Stash.stoverride` |
| **iOS — Egern Module (YAML)** | [`rules/FCMA_Ads_Egern.yaml`](rules/FCMA_Ads_Egern.yaml) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Egern.yaml` |
| **iOS — Quantumult X Filter** | [`rules/FCMA_Ads_QuantumultX.snippet`](rules/FCMA_Ads_QuantumultX.snippet) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_QuantumultX.snippet` |
| **Universal Rule-Set (Clash / Surge / Shadowrocket)** | [`rules/FCMA_Ads.list`](rules/FCMA_Ads.list) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads.list` |
| **Android (RethinkDNS / AdGuard) / AdGuard Home** | [`rules/FCMA_AdGuard.txt`](rules/FCMA_AdGuard.txt) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_AdGuard.txt` |
| **Android (AdAway) / Windows / macOS / Linux Hosts** | [`rules/FCMA_Hosts.txt`](rules/FCMA_Hosts.txt) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Hosts.txt` |
| **iOS 14+ / macOS 11+ Native DoH Profile (Mẫu)** | [`profiles/FCMA_DoH_iOS.mobileconfig`](profiles/FCMA_DoH_iOS.mobileconfig) | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/profiles/FCMA_DoH_iOS.mobileconfig` |

---

## 3. Hướng Dẫn Cài Đặt Trên iOS

### Cách 1: Cài bằng Shadowrocket (Nhanh nhất — Không cần chạy server)

1. Mở **Shadowrocket** → chọn tab **Config (Cấu hình)** → **Module (Mô-đun)** → nhấn **`+`**.
2. Dán URL Raw:
   ```text
   https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Shadowrocket.module
   ```
3. Nhấn **Download**, bật công tắc **FCMA Ad & Tracker Blocker**.
4. Tại tab **Home**, đặt **Global Routing** là **Config** rồi bật VPN cục bộ. Không cần bật MITM / HTTPS Decryption.

> **Surge / Loon / Stash / Egern / Quantumult X:** Dùng link tương ứng trong bảng ở [Mục 2](#2-danh-sách-rule--module-công-khai).

### Cách 2: Cài DoH gốc trên iOS 14+ / macOS 11+ (Không cần app bên thứ ba)

1. Mở Web Portal (`index.html`) mục **Tạo Apple DoH Profile** hoặc sửa trực tiếp [`profiles/FCMA_DoH_iOS.mobileconfig`](profiles/FCMA_DoH_iOS.mobileconfig) để thay `https://doh.example.com/dns-query` bằng URL DoH HTTPS của bạn.
2. Cài hồ sơ tại **Cài đặt → Đã tải về hồ sơ → Cài đặt**.
3. Kích hoạt tại **Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị → DNS → FCMA DNS-over-HTTPS**.

---

## 4. Hướng Dẫn Cài Đặt Trên Android

> **Lưu ý:** *Private DNS* mặc định của Android 9+ chỉ dùng DNS-over-TLS (DoT), chưa nhập trực tiếp URL DoH RFC 8484. Chọn một trong 3 ứng dụng mã nguồn mở (không cần root) dưới đây:

- **RethinkDNS (Khuyên dùng — hỗ trợ cả Blocklist & DoH):**
  - Dùng Rule công khai: **Configure → DNS → Custom Blocklist** → thêm `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_AdGuard.txt`.
  - Dùng DoH tự chạy: **Configure → DNS → Other DNS → Add DNS-over-HTTPS** → nhập `https://doh.tenmiencuaban.com/dns-query`.
- **AdAway (Chế độ VPN không root):**
  - Vào **Hosts sources → `+`** → thêm `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Hosts.txt` → nhấn **Update**.
- **Intra (Chuyên cho DoH Server):**
  - Vào **Settings → Select DNS-over-HTTPS server → Custom server URL** → nhập `https://doh.tenmiencuaban.com/dns-query`.

---

## 5. Hướng Dẫn Cài Đặt Trên Máy Tính

- **Trình duyệt (Chrome / Edge / Brave / Firefox):** Bật **Secure DNS / DNS over HTTPS** → chế độ **Custom** → nhập `https://doh.tenmiencuaban.com/dns-query`.
- **Windows 11 toàn hệ thống (DoH):** **Settings → Network & internet → Hardware properties → DNS server assignment → Edit (Manual)** → bật **DNS over HTTPS (On, manual template)** → nhập URL DoH của bạn.
- **macOS 11+ toàn hệ thống (DoH):** Nhấp đúp file `.mobileconfig` đã điền URL DoH → cài trong **System Settings → Privacy & Security → Profiles**.
- **Chặn qua file Hosts (Không cần server):** Tải `rules/FCMA_Hosts.txt`, nối vào `C:\Windows\System32\drivers\etc\hosts` (Windows) hoặc `/etc/hosts` (macOS/Linux), sau đó xóa cache DNS (`ipconfig /flushdns` trên Windows).

---

## 6. Tự Chạy Máy Chủ DoH `fcma-doh` (Rust)

### Biên dịch và chạy cục bộ

Yêu cầu [Rust toolchain](https://rustup.rs/):

```bash
git clone https://github.com/tuan991/FCMA-blockads.git
cd FCMA-blockads
cargo build --release
./target/release/fcma-doh --bind 127.0.0.1:8053 --blocklist blocklist.txt --block-mode zero-ip
```

Trên Windows PowerShell:

```powershell
cargo build --release
.\target\release\fcma-doh.exe --bind 127.0.0.1:8053 --blocklist blocklist.txt --block-mode zero-ip
```

### Bọc HTTPS công khai bằng Caddy hoặc Cloudflare Tunnel

```caddyfile
doh.tenmiencuaban.com {
    reverse_proxy 127.0.0.1:8053
}
```

```bash
cloudflared tunnel --url http://127.0.0.1:8053
```

### Tham số cấu hình & biến môi trường

| Tham số CLI | Biến môi trường | Mặc định | Mô tả |
| :--- | :--- | :--- | :--- |
| `--bind` | `FCMA_DOH_BIND` | `127.0.0.1:8053` | Địa chỉ và cổng lắng nghe |
| `--upstreams` | `FCMA_DOH_UPSTREAMS` | `1.1.1.1:53,8.8.8.8:53,9.9.9.9:53` | Danh sách DNS upstream UDP dự phòng |
| `--blocklist` | `FCMA_DOH_BLOCKLIST` | `blocklist.txt` (nếu có) | Đường dẫn một hoặc nhiều file blocklist |
| `--block-mode` | `FCMA_DOH_BLOCK_MODE` | `zero-ip` | `zero-ip` (`0.0.0.0`/`::`) hoặc `nxdomain` |
| `--block-ttl` | `FCMA_DOH_BLOCK_TTL` | `300` | TTL (giây) cho phản hồi bị chặn |
| `--upstream-timeout-ms` | `FCMA_DOH_UPSTREAM_TIMEOUT_MS` | `3000` | Thời gian chờ mỗi upstream (ms) |
| `--cache-capacity` | `FCMA_DOH_CACHE_CAPACITY` | `10000` | Số lượng bản ghi tối đa trong cache |
| `--min-ttl` / `--max-ttl` | `FCMA_DOH_MIN_TTL` / `FCMA_DOH_MAX_TTL` | `30` / `3600` | Giới hạn TTL bộ nhớ đệm |

### Endpoint giám sát

```bash
curl http://127.0.0.1:8053/        # Trang tổng quan HTML
curl http://127.0.0.1:8053/health  # Kiểm tra sức khỏe JSON
curl http://127.0.0.1:8053/stats   # Thống kê truy vấn & quảng cáo đã chặn
```

---

## 7. Đồng Bộ Rule & Kiểm Thử (Dành Cho Lập Trình Viên)

Sau khi thêm hoặc sửa tên miền trong `blocklist.txt`, chạy script đồng bộ để cập nhật toàn bộ 9 file trong `rules/`:

```bash
python scripts/generate_rules.py
python scripts/generate_rules.py --check
```

Kiểm thử mã nguồn Rust:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## Giấy Phép

Phát hành theo giấy phép **MIT**.
