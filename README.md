# FCMA DoH — RFC 8484 DNS-over-HTTPS Server & Ad/Tracker Blocker (Rust)

Máy chủ **DNS-over-HTTPS (DoH)** chuẩn **RFC 8484** viết hoàn toàn bằng Rust, tích hợp bộ lọc tên miền quảng cáo/tracker và bộ nhớ đệm DNS theo TTL.

> Dự án chỉ thực hiện phân giải DNS chuẩn và chặn tên miền quảng cáo/tracker theo danh sách do người dùng cấu hình — không giả mạo bản ghi của API dịch vụ bên thứ ba và không can thiệp kiểm tra bản quyền.

## Tính năng chính

- **Chuẩn RFC 8484**:
  - `GET /dns-query?dns=<base64url-no-pad>`
  - `POST /dns-query` với header `Content-Type: application/dns-message`
  - Tự động trả `Content-Type: application/dns-message` và `Cache-Control: max-age=<ttl>`
  - Mã lỗi HTTP chuẩn (`400`, `413`, `415`, `502`)
- **Bộ lọc quảng cáo & tracker (`blocklist.txt`)**:
  - Hỗ trợ nhiều định dạng: tên miền thuần (`ads.example.com`), định dạng hosts (`0.0.0.0 tracker.example.com`), cú pháp Adblock DNS (`||doubleclick.net^`) và ngoại lệ allowlist (`@@||allowed.example.com^`).
  - Tự động chặn toàn bộ tên miền con (subdomain) của tên miền bị chặn, ưu tiên allowlist trước.
  - Hỗ trợ 2 chế độ phản hồi chặn: `--block-mode zero-ip` (`0.0.0.0` / `::`) hoặc `--block-mode nxdomain` (`NXDOMAIN`).
- **Bộ nhớ đệm DNS theo TTL**:
  - Lưu đệm phản hồi `NOERROR` / `NXDOMAIN` với giới hạn dung lượng, tự cập nhật DNS Transaction ID (`txid`) khi cache hit.
- **Chuyển tiếp Upstream UDP dự phòng**:
  - Tự động chuyển sang upstream tiếp theo khi timeout/lỗi (mặc định `1.1.1.1:53`, `8.8.8.8:53`, `9.9.9.9:53`).
- **Giám sát**:
  - `GET /` — Trang trạng thái tổng quan
  - `GET /health` — Kiểm tra sức khỏe dịch vụ
  - `GET /stats` — Thống kê JSON (tổng truy vấn, số truy vấn bị chặn, cache hit, upstream, lỗi)

## Cài đặt & Chạy

```powershell
cargo build --release
.\target\release\fcma-doh.exe --bind 127.0.0.1:8053 --blocklist blocklist.txt --block-mode zero-ip
```

### Các tùy chọn dòng lệnh (và biến môi trường)

| Tham số | Biến môi trường | Mặc định | Mô tả |
|---|---|---|---|
| `--bind` | `FCMA_DOH_BIND` | `127.0.0.1:8053` | Địa chỉ và cổng lắng nghe |
| `--upstreams` | `FCMA_DOH_UPSTREAMS` | `1.1.1.1:53,8.8.8.8:53,9.9.9.9:53` | Danh sách DNS upstream UDP |
| `--blocklist` | `FCMA_DOH_BLOCKLIST` | `blocklist.txt` (nếu có) | Đường dẫn tới một hoặc nhiều file blocklist |
| `--block-mode` | `FCMA_DOH_BLOCK_MODE` | `zero-ip` | `zero-ip` (`0.0.0.0`/`::`) hoặc `nxdomain` |
| `--block-ttl` | `FCMA_DOH_BLOCK_TTL` | `300` | TTL (giây) cho phản hồi bị chặn |
| `--upstream-timeout-ms` | `FCMA_DOH_UPSTREAM_TIMEOUT_MS` | `3000` | Thời gian chờ mỗi upstream (ms) |
| `--cache-capacity` | `FCMA_DOH_CACHE_CAPACITY` | `10000` | Số lượng mục tối đa trong cache |
| `--min-ttl` / `--max-ttl` | `FCMA_DOH_MIN_TTL` / `FCMA_DOH_MAX_TTL` | `30` / `3600` | Khoảng giới hạn TTL cache |

## Kiểm thử nhanh với `curl`

```powershell
# Kiểm tra sức khỏe
curl http://127.0.0.1:8053/health

# Xem thống kê
curl http://127.0.0.1:8053/stats
```

## Triển khai HTTPS (Production)

RFC 8484 yêu cầu HTTPS cho các trình duyệt và hệ điều hành (iOS/Android/Windows). Khuyến nghị đặt `fcma-doh` phía sau reverse proxy TLS như **Caddy**, **Nginx** hoặc **Cloudflare Tunnel**:

```caddyfile
doh.example.com {
    reverse_proxy 127.0.0.1:8053
}
```

## Chạy kiểm thử tự động

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
```
