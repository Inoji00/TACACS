# TNAC+ v1.2.2

[English](README.md) · **Tiếng Việt**

[Giấy phép MIT](LICENSE) · [Sử dụng có trách nhiệm và miễn trừ trách nhiệm](DISCLAIMER.vi.md)

TNAC+ giúp kỹ sư mạng quản lý quyền truy cập thiết bị, theo dõi phiên quản trị và tìm sự kiện Syslog từ một Web console. Người vận hành có thể gửi cảnh báo đến Slack hoặc Mattermost.

**[Kiểm chứng bảo mật](SECURITY-VALIDATION.vi.md)** · [Kết quả CI theo commit](https://github.com/Inoji00/TACACS/actions/workflows/ci.yml) · [Chạy lại kiểm thử và quét image](TESTING.vi.md)

> [!IMPORTANT]
> **Đã kiểm chứng trên switch Cisco.** TNAC+ đã được thử trên Cisco Catalyst 2960X trong lab với đăng nhập TACACS+, cấp quyền EXEC, ghi log phiên và lệnh, và thu Syslog vận hành. Khả năng tương thích phụ thuộc model, hệ điều hành, firmware và cấu hình switch.
>
> **Cần hỗ trợ tích hợp hãng khác?** Nếu chưa kết nối được, gửi email đến **[lehoangtuansang@gmail.com](mailto:lehoangtuansang@gmail.com)**. Ghi rõ hãng, model, OS/firmware, tính năng cần dùng và lỗi hoặc log mẫu đã che thông tin nhạy cảm. Phản hồi của bạn giúp xử lý vướng mắc, mở rộng phạm vi kiểm thử và cải thiện TNAC+ cho cộng đồng.

## Cài mới trên Ubuntu

Clone nhánh mặc định bên dưới để lấy bộ cài hiện tại.

Cần Ubuntu amd64, Python 3.12 trở lên có venv, Docker Engine, Buildx, Compose v2 và IPv4 quản trị. VM cần Internet để tải image nền và dependency.

```bash
git clone https://github.com/Inoji00/TACACS.git 'TNAC+'
cd 'TNAC+'
sudo bash install.sh
sudo bash tnac status
```

Khi được hỏi subnet, nhập CIDR chứa IPv4 của VM. Mở URL HTTPS trình cài hiển thị. Chạy `sudo bash tnac credentials` trong terminal riêng để lấy tài khoản khởi tạo và đổi mật khẩu sau khi đăng nhập.

## Kiến trúc triển khai

Ba điểm vào trên IP quản trị phục vụ ba nhu cầu riêng. Web Admin đọc Syslog qua volume gắn ở chế độ chỉ đọc.

```mermaid
flowchart LR
    Browser -->|HTTPS 8443| Proxy -->|Unix socket| Admin["Web Admin"]
    Device -->|TACACS+ TCP 49| AAA
    Device -->|Syslog UDP 514| Collector
    AAA --> PG[(PostgreSQL)]
    Admin --> PG
    Collector --> Logs[(Syslog volume)]
    Admin -->|read only| Logs
```

## Xác minh sau khi cài

Kiểm tra sức khỏe container bằng `sudo bash tnac status`, sau đó đăng nhập Web Admin. Dùng tài khoản thử để mở một phiên SSH mới tới thiết bị đã đăng ký. Đối chiếu kết quả trong AAA logs. Muốn thấy từng lệnh, bật command accounting trên thiết bị. Với Syslog, gửi một sự kiện rồi tìm theo IP nguồn trong **Device Syslog**.

```mermaid
flowchart TD
    S["Device AAA requests"] --> A["Authentication: check credentials"]
    S --> E["EXEC authorization: resolve group mapping"]
    S --> C["Command authorization: evaluate active policy"]
    S --> R["Accounting: record session or command"]
```

Thiết bị quyết định gửi loại yêu cầu nào. Cấp quyền EXEC qua ánh xạ nhóm có thể hoạt động độc lập với command authorization.

## Hướng dẫn

- [Cài đặt và xác minh HTTPS](INSTALL.vi.md)
- [CLI vận hành và xử lý sự cố](OPERATIONS.vi.md)
- [Kiểm soát bảo mật, bản vá CVE và phạm vi kiểm thử](SECURITY.vi.md)
- [Nâng cấp appliance v1.0 đang sử dụng](UPGRADE.vi.md)
- [Lịch sử phát hành](CHANGELOG.vi.md)
- [Kết nối switch Cisco với TNAC+ (Anh–Việt)](CISCO-AAA.md)
- [Triển khai và rollback Device Syslog](DEVICE-SYSLOG.md)
