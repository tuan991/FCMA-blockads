# FCMA-blockads — RFC 8484 DNS-over-HTTPS (DoH) Server & Ad/Tracker Blocker (Rust)

Máy chủ **DNS-over-HTTPS (DoH)** chuẩn **RFC 8484** viết bằng Rust kèm bộ danh sách chặn quảng cáo & trình theo dõi (Ads & Trackers) công khai cho **iOS (Shadowrocket / Native DNS)**, **Android** và **Máy tính (Windows / macOS / Linux)**.

> **Nguyên tắc minh bạch:** Dự án chỉ thực hiện phân giải DNS chuẩn RFC 8484 và chặn tên miền quảng cáo/theo dõi theo danh sách công khai. Không cài chứng chỉ MITM, không giả mạo API bản quyền của bên thứ ba và không chứa script can thiệp ứng dụng.

---

## 1. Cách thức hoạt động

Mọi thiết bị (điện thoại, máy tính) khi truy cập web hoặc mở ứng dụng đều phải gửi yêu cầu **DNS** để đổi tên miền (ví dụ `doubleclick.net` hoặc `example.com`) thành địa chỉ IP.

**FCMA-blockads** hoạt động ở tầng DNS theo 2 cách:

### Cách A — Dùng trực tiếp bộ Rule công khai (Không cần tự chạy server)
Ứng dụng mạng trên thiết bị (Shadowrocket, AdAway, RethinkDNS, AdGuard, hoặc file `hosts`) tải danh sách tên miền quảng cáo trực tiếp từ GitHub Raw của repo này. Khi ứng dụng gọi tới tên miền quảng cáo/tracker, kết nối bị chặn ngay trên máy.

### Cách B — Tự chạy DoH Server `fcma-doh` (Chặn tập trung cho mọi thiết bị)
Thiết bị gửi truy vấn DNS được mã hóa qua HTTPS tới `https://<domain-cua-ban>/dns-query`:

```mermaid
flowchart LR
    A["Thiết bị (iOS / Android / PC)"] -->|"HTTPS RFC 8484 (GET/POST /dns-query)"| B["Reverse Proxy TLS (Caddy / Nginx / Cloudflare Tunnel)"]
    B --> C["fcma-doh (Rust Server)"]
    C --> D{"Kiểm tra Allowlist"}
    D -->|"Khớp @@||domain^"| F{"Kiểm tra TTL Cache"}
    D -->|"Không khớp"| E{"Kiểm tra Blocklist"}
    E -->|"Khớp quảng cáo/tracker"| G["Trả 0.0.0.0 / :: hoặc NXDOMAIN"]
    E -->|"Tên miền bình thường"| F
    F -->|"Cache Hit"| H["Trả phản hồi ngay (cập nhật txid)"]
    F -->|"Cache Miss"| I["Chuyển tiếp Upstream DNS (1.1.1.1 / 8.8.8.8 / 9.9.9.9)"]
    I --> J["Lưu TTL Cache & trả về thiết bị"]
```

- **Nhanh & nhẹ:** Viết bằng Rust + Tokio + DashMap, lưu cache theo TTL thực tế và tự chuyển sang DNS dự phòng khi upstream lỗi.
- **Chặn toàn bộ subdomain:** Chặn `doubleclick.net` sẽ tự động chặn `ad.doubleclick.net`, `pagead.doubleclick.net`... trừ khi có ngoại lệ `@@||...^`.
- **Hỗ trợ 2 chế độ chặn:**
  - `zero-ip` (mặc định): trả `0.0.0.0` (IPv4) / `::` (IPv6) giúp ứng dụng từ chối kết nối quảng cáo ngay lập tức mà không bị treo chờ timeout.
  - `nxdomain`: trả mã `NXDOMAIN` (tên miền không tồn tại).

---

## 2. Danh sách Rule công khai (Dùng ngay qua GitHub Raw)

| Nền tảng / Ứng dụng | File trong repo | Link Raw công khai |
|---|---|---|
| **iOS — Shadowrocket Module** | `rules/FCMA_Ads_Shadowrocket.module` | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Shadowrocket.module` |
| **Shadowrocket / Surge / Clash / Stash / Loon (Rule-Set)** | `rules/FCMA_Ads.list` | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads.list` |
| **Android (AdAway) / Windows / macOS / Linux (Hosts)** | `rules/FCMA_Hosts.txt` | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Hosts.txt` |
| **Android (RethinkDNS / AdGuard) / AdGuard Home** | `rules/FCMA_AdGuard.txt` | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_AdGuard.txt` |
| **iOS / macOS Native DoH Profile (Mẫu)** | `profiles/FCMA_DoH_iOS.mobileconfig` | `https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/profiles/FCMA_DoH_iOS.mobileconfig` |

---

## 3. Hướng dẫn cài đặt trên iOS

### Cách 1: Cài qua Shadowrocket (Nhanh nhất — Không cần chạy server)

1. Mở ứng dụng **Shadowrocket** trên iPhone/iPad.
2. Chuyển sang tab **Config (Cấu hình)** ở thanh dưới cùng.
3. Chọn mục **Module (Mô-đun)** → nhấn dấu **`+`** ở góc trên bên phải.
4. Dán link Raw công khai sau vào ô URL:
   ```text
   https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Ads_Shadowrocket.module
   ```
5. Nhấn **Download (Tải về)**, đảm bảo công tắc của **FCMA Ad & Tracker Blocker** đã bật (màu xanh).
6. Quay lại tab **Home (Trang chủ)**:
   - Mục **Global Routing (Định tuyến toàn cầu)** chọn **Config (Cấu hình)**.
   - Bật công tắc kết nối VPN của Shadowrocket (chỉ cần bật kết nối cục bộ/cấu hình, không bắt buộc mua proxy nếu bạn chỉ dùng quy tắc `REJECT`/`DIRECT`).
7. **Cập nhật rule sau này:** Vào **Config → Module**, vuốt giữ hoặc chọn **Update All**.

### Cách 2: Cài qua Shadowrocket kết hợp DoH Server tự chạy (`fcma-doh`)

Nếu bạn đã triển khai `fcma-doh` lên VPS với HTTPS (xem mục 6):

1. Mở **Shadowrocket** → tab **Settings (Cài đặt)** → **DNS**.
2. Bật **Override System DNS**.
3. Chọn **Encrypted DNS → HTTPS (DoH)** và nhập:
   ```text
   https://doh.tenmiencuaban.com/dns-query
   ```
4. Quay về **Home** và bật kết nối.

### Cách 3: Cài DoH gốc trên iOS 14+ (Không cần Shadowrocket)

1. Tải file [`profiles/FCMA_DoH_iOS.mobileconfig`](profiles/FCMA_DoH_iOS.mobileconfig).
2. Mở bằng trình soạn thảo văn bản, thay `https://doh.example.com/dns-query` bằng URL DoH HTTPS thực tế của bạn.
3. Gửi file sang iPhone (AirDrop / Safari) → mở **Cài đặt → Đã tải về hồ sơ → Cài đặt**.
4. Kiểm tra tại **Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị → DNS** và chọn **FCMA DNS-over-HTTPS**.

---

## 4. Hướng dẫn cài đặt trên Android

> **Lưu ý kỹ thuật:** Tính năng *Private DNS (DNS riêng tư)* có sẵn trong Cài đặt Android 9+ chỉ hỗ trợ giao thức **DNS-over-TLS (DoT)**, chưa hỗ trợ trực tiếp URL **DNS-over-HTTPS (RFC 8484)**. Để chặn quảng cáo trên Android với FCMA-blockads, chọn một trong 3 cách không cần root bên dưới:

### Cách 1: Dùng RethinkDNS (Miễn phí, mã nguồn mở — Hỗ trợ cả Rule Raw & DoH)

1. Tải **RethinkDNS** (từ F-Droid hoặc Google Play).
2. **Nếu dùng Rule công khai (không cần server):**
   - Vào **Configure → DNS → On-device Blocklists** (hoặc **Custom Blocklist**) và thêm URL:
     ```text
     https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_AdGuard.txt
     ```
3. **Nếu dùng DoH Server tự chạy (`fcma-doh`):**
   - Vào **Configure → DNS → Other DNS → Add DNS-over-HTTPS (DoH)**.
   - Nhập URL: `https://doh.tenmiencuaban.com/dns-query` → Lưu và kích hoạt.
4. Quay về màn hình chính nhấn **Start** (RethinkDNS tạo VPN cục bộ trên máy, không gửi lưu lượng qua máy chủ trung gian).

### Cách 2: Dùng AdAway (Miễn phí, không cần root — Dùng file Hosts công khai)

1. Tải **AdAway** từ F-Droid hoặc GitHub chính thức.
2. Khi mở lần đầu, chọn chế độ **VPN based ad blocker** (không cần root).
3. Vào mục **Hosts sources (Nguồn tệp tin máy chủ)** → nhấn dấu **`+`**.
4. Nhập:
   - Tên: `FCMA Blockads`
   - URL:
     ```text
     https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Hosts.txt
     ```
5. Quay lại màn hình chính và nhấn **Update / Enable** để áp dụng.

### Cách 3: Dùng Intra (Nhẹ nhất — Chuyên dùng cho DoH Server tự chạy)

1. Cài ứng dụng **Intra** (mã nguồn mở từ Jigsaw/Google) trên Google Play.
2. Vào **Settings → Select DNS-over-HTTPS server → Custom server URL**.
3. Nhập `https://doh.tenmiencuaban.com/dns-query` rồi bật công tắc ở màn hình chính.

---

## 5. Hướng dẫn cài đặt trên Máy tính (Windows / macOS / Linux)

### Cách 1: Cài DoH trực tiếp trên Trình duyệt (Chrome / Edge / Brave / Firefox)

- **Chrome / Edge / Brave:**
  1. Vào **Settings → Privacy and security → Security** (Cài đặt → Quyền riêng tư và bảo mật → Bảo mật).
  2. Bật **Use secure DNS (Sử dụng DNS bảo mật)**.
  3. Chọn **With Custom (Tùy chỉnh)** và nhập:
     ```text
     https://doh.tenmiencuaban.com/dns-query
     ```
- **Firefox:**
  1. Vào **Settings → Privacy & Security → DNS over HTTPS**.
  2. Chọn **Max Protection (Bảo vệ tối đa)** → **Custom** → nhập `https://doh.tenmiencuaban.com/dns-query`.

### Cách 2: Cài toàn hệ thống trên Windows 11 (DoH)

1. Mở **Settings → Network & internet → Wi-Fi / Ethernet → Hardware properties**.
2. Ở mục **DNS server assignment**, nhấn **Edit** → chọn **Manual** → bật **IPv4**.
3. Nhập IP máy chủ DoH của bạn → mục **DNS over HTTPS** chọn **On (manual template)** → nhập:
   ```text
   https://doh.tenmiencuaban.com/dns-query
   ```
4. Nhấn **Save**.

### Cách 3: Cài toàn hệ thống trên macOS 11+ (DoH)

Sử dụng file [`profiles/FCMA_DoH_iOS.mobileconfig`](profiles/FCMA_DoH_iOS.mobileconfig) (sau khi điền URL DoH của bạn): nhấp đúp file → mở **System Settings → Privacy & Security → Profiles** để cài đặt.

### Cách 4: Chặn quảng cáo toàn máy tính bằng file Hosts (Không cần server)

1. Tải nội dung từ:
   ```text
   https://raw.githubusercontent.com/tuan991/FCMA-blockads/main/rules/FCMA_Hosts.txt
   ```
2. Thêm vào cuối file hosts của hệ điều hành:
   - **Windows** (mở Notepad / PowerShell bằng quyền Administrator):
     `C:\Windows\System32\drivers\etc\hosts`
   - **macOS / Linux** (dùng `sudo`):
     `/etc/hosts`
3. Xóa cache DNS để có hiệu lực ngay:
   - Windows: `ipconfig /flushdns`
   - macOS: `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`

---

## 6. Tự chạy máy chủ DoH `fcma-doh` công khai (VPS / Máy cá nhân)

### Biên dịch và chạy trực tiếp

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

### Mở HTTPS công khai bằng Caddy (tự cấp chứng chỉ SSL miễn phí)

Chuẩn RFC 8484 yêu cầu HTTPS có chứng chỉ hợp lệ trên iOS/Android/Trình duyệt. Cài **Caddy** trên VPS và tạo `Caddyfile`:

```caddyfile
doh.tenmiencuaban.com {
    reverse_proxy 127.0.0.1:8053
}
```

Hoặc dùng **Cloudflare Tunnel** (không cần mở cổng VPS):

```bash
cloudflared tunnel --url http://127.0.0.1:8053
```

Sau khi có HTTPS, endpoint DoH của bạn là `https://doh.tenmiencuaban.com/dns-query`.

### Các tham số dòng lệnh & biến môi trường

| Tham số | Biến môi trường | Mặc định | Mô tả |
|---|---|---|---|
| `--bind` | `FCMA_DOH_BIND` | `127.0.0.1:8053` | Địa chỉ và cổng lắng nghe |
| `--upstreams` | `FCMA_DOH_UPSTREAMS` | `1.1.1.1:53,8.8.8.8:53,9.9.9.9:53` | Danh sách DNS upstream UDP |
| `--blocklist` | `FCMA_DOH_BLOCKLIST` | `blocklist.txt` (nếu có) | Đường dẫn tới một hoặc nhiều file blocklist |
| `--block-mode` | `FCMA_DOH_BLOCK_MODE` | `zero-ip` | `zero-ip` (`0.0.0.0`/`::`) hoặc `nxdomain` |
| `--block-ttl` | `FCMA_DOH_BLOCK_TTL` | `300` | TTL (giây) cho phản hồi bị chặn |
| `--upstream-timeout-ms` | `FCMA_DOH_UPSTREAM_TIMEOUT_MS` | `3000` | Thời gian chờ mỗi upstream (ms) |
| `--cache-capacity` | `FCMA_DOH_CACHE_CAPACITY` | `10000` | Số lượng mục tối đa trong cache |
| `--min-ttl` / `--max-ttl` | `FCMA_DOH_MIN_TTL` / `FCMA_DOH_MAX_TTL` | `30` / `3600` | Giới hạn TTL cache |

### Kiểm tra hoạt động & Giám sát

```bash
# Trang tổng quan
curl http://127.0.0.1:8053/

# Kiểm tra sức khỏe
curl http://127.0.0.1:8053/health

# Xem thống kê truy vấn & số lượng quảng cáo đã chặn
curl http://127.0.0.1:8053/stats
```

---

## 7. Kiểm thử tự động (Dành cho lập trình viên)

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Giấy phép

Phát hành theo giấy phép **MIT**.
