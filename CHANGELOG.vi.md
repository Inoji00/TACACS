# Lịch sử thay đổi

[English](CHANGELOG.md) · **Tiếng Việt**

## v1.2.2 — 01/12/2026

- Image PostgreSQL yêu cầu libxml2 của Alpine từ 2.13.9-r2 trở lên khi build.
- Image thử nghiệm dùng r2 đã đạt Compose smoke test và khôi phục bản sao lưu dữ liệu thật với 37 migration khớp. Trivy ghi nhận 0 High và 0 Critical trên image này. Sau triển khai đã xác nhận xác thực, cấp quyền và ghi accounting từ thiết bị.

## v1.2.1 — 26/11/2026

- Tách điều phối Admin API thành các handler riêng cho đăng nhập, thiết bị, tài khoản, policy, log, Syslog và cảnh báo.
- Dùng chung kiểm tra trùng khóa JSON cho sáu nhánh xử lý. Giữ giới hạn body, session, CSRF và phân quyền hiện hành.
- Kiểm thử local: 33 bài Admin API đạt, gồm từ chối khóa JSON trùng và body thiếu. Ruff và test frontend cũng đạt.

## v1.1.9 — 26/11/2026

- Đưa source React gốc và lockfile vào repository. GitHub Actions kiểm tra kiểu dữ liệu, chạy test và build riêng. Bộ cài tiếp tục dùng console hiện hành.
- Mở rộng Ruff lint và kiểm tra định dạng sang toàn bộ tệp Python trong src/ và scripts/.
- Nghiệm thu với stack tạm: build và test React, Compose TLS và cô lập mount, sao lưu và khôi phục PostgreSQL, đối chiếu migration và 534 bài regression đều đạt. Không có bài bị bỏ qua.

## v1.1.8 — 26/11/2026

- Tính hạn mức đăng nhập Web theo IP nguồn do HTTPS relay đã xác thực cung cấp. Kết nối trực tiếp dùng IP của socket.
- Bỏ qua truy vấn PostgreSQL khi nguồn TCP/49 đã có bucket và hết token. Nguồn mới vẫn cần qua ACL trước khi được cấp bucket.
- Đổi tên gói source trong CI thành TNAC-source-<tag>.zip để phân biệt với gói cài đặt và checksum tương ứng.

## v1.1.7 — 26/11/2026

- Chuyển tra cứu thiết bị PostgreSQL vào worker có giới hạn. Nguồn bị ACL từ chối không chiếm bucket.
- Yêu cầu tài khoản TACACS+ có nhóm thiết bị. Tài khoản chỉ dùng Web không bị tăng bộ đếm khóa từ thiết bị. Tài khoản dùng cả hai luồng vẫn chia sẻ bộ đếm.
- Chờ slot xử lý mật khẩu tối đa 1,5 giây. Quá tải trả TACACS+ ERROR hoặc HTTP 503 và không cập nhật bộ đếm xác thực.
- Dùng chung helper đọc body Admin API, đặt tên trường challenge và thêm Ruff cho các module đã chuẩn hóa.
- Chặn cơ sở dữ liệu profile trình duyệt khi kiểm tra phát hành. Gói ZIP được tạo từ tệp Git theo dõi.
- Bằng chứng cho bản vá runtime trên VM lab: 531 bài Python và PostgreSQL đã đạt, gồm TCP/49 với quyền DB giới hạn. Fallback trên switch tùy thuộc cấu hình.

## v1.1.6 — 26/11/2026

- Tái sử dụng lớp thư viện Docker khi build lại sau khi sửa mã nguồn hoặc giao diện.
- Chỉ chạy thu hồi trang SQLite khi cơ sở dữ liệu Device Syslog có trang trống.
- Giữ giao diện đã phát hành, cấu trúc dịch vụ và toàn bộ migration.

## v1.1.5 — 20/11/2026

- Thêm Mattermost làm lựa chọn nhận cảnh báo bên cạnh Slack. Máy Linux chỉ gửi webhook Mattermost đến tên DNS do quản trị viên phê duyệt.

- Rút gọn bảng Device Syslog còn bốn cột. Bấm mở nội dung log ngay trong bảng để đọc đầy đủ.
- Kiểm tra đích Mattermost, chặn chuyển hướng và vô hiệu hóa thông báo nhắc tên từ nội dung log.

## v1.1.4 — 20/11/2026

- Thêm biểu tượng đầu dòng theo loại cảnh báo. Giới hạn hàng đợi Slack ở 5 sự kiện TACACS+ cho mỗi IP thiết bị và loại sự kiện trong cửa sổ trượt 60 giây. Nhật ký audit vẫn lưu đầy đủ.
- Rút gọn tag mặc định của image cập nhật Syslog thành `tnac:syslog`.
- Cập nhật dữ liệu mẫu kiểm thử PostgreSQL theo chính sách mật khẩu mới.

- Rút gọn cảnh báo Slack bằng tiếng Anh. Gửi riêng tin đăng nhập, đăng xuất, khóa tài khoản và cảnh báo vận hành. Gộp các hoạt động TACACS+ còn lại theo user và thiết bị trong cùng lượt đọc.

- Khôi phục mật khẩu admin khởi tạo bằng `tnac reset-admin` trong terminal root riêng. Thu hồi phiên Web hiện có và giữ MFA.

- Mật khẩu mới phải có tối thiểu 12 ký tự, gồm chữ hoa, chữ thường, chữ số và ký hiệu ASCII. Mật khẩu hiện tại vẫn dùng được đến khi đổi.
- Áp dụng khi tạo hoặc đặt lại mật khẩu device user, đổi mật khẩu Web và khởi tạo admin. Giao diện hiển thị yêu cầu bằng cả hai ngôn ngữ.
- Căn đều bộ lọc Syslog theo chiều rộng màn hình, giữ mỗi bản ghi trên một dòng.
- Ghi lại ranh giới các thành phần, phạm vi triển khai và phần source frontend cần đồng bộ với bundle. Xem [biên bản rà soát kiến trúc](ARCHITECTURE-REVIEW.md).

## v1.1.3 — 20/11/2026

- Cài mới tự bật Device Syslog sau khi kiểm tra UDP/514.
- Admin quản lý profile Switch, Router hoặc Firewall theo IPv4 nguồn và lọc cả log đang lưu.
- Hiển thị mỗi bản ghi Syslog trên một dòng, cuộn ngang để đọc nội dung dài.
- Bổ sung hướng dẫn CLI Anh–Việt để kiểm tra và lọc file theo ngày.

- Xuất Device Syslog còn hạn thành file theo IPv4 nguồn và ngày nhận UTC+07. Dùng tên container ngắn, giữ đủ cột trạng thái Compose. Cài mới dùng volume `tnac-syslog`; nâng cấp giữ log hiện có.

## v1.1.2 — 19/11/2026

- Thêm Device Syslog để nhận log vận hành UDP/514, kể cả thiết bị chưa đăng ký TACACS+. Admin lọc theo IP nguồn, thời gian nhận, severity và nội dung.
- Giữ log 30 ngày trong volume riêng. Dọn bản ghi hết hạn theo lô và giới hạn mỗi trang ở 100 dòng.
- Thêm hướng dẫn kết nối Cisco Anh–Việt trong Devices, đọc offline và sao chép CLI mẫu.
- ZIP cài đặt chỉ chứa thành phần vận hành và tài liệu. Source clone giữ test và workflow để tái hiện CI.

## v1.1.1 — 19/11/2026

- Chuyển runtime TNAC sang Python 3.12 trên Alpine 3.23.
- Loại binary Go `gosu` cũ khỏi các layer PostgreSQL phát hành và giữ `su-exec` cùng UID 70.
- Thêm hồi quy PostgreSQL thật, Compose smoke, dump/restore, Trivy và kiểm tra dữ liệu nhạy cảm trong CI.
- Giữ nguyên 37 migration. Clone mặc định lấy nhánh `main`; ZIP cố định theo tag.

## v1.1.0 — 18/11/2026

- Thêm cấu hình Slack Incoming Webhook, gửi tin thử qua hàng đợi, trạng thái gửi và các nhóm sự kiện trên Web Admin.
- Chuyển tiếp xác thực thiết bị thành công, xác thực thất bại và kết quả AAA khác, lệnh được ghi nhận và thao tác Web có audit.
- Thêm worker hoạt động trên host mỗi 3 giây. Khóa/mở khóa tài khoản dùng worker nhanh và được ưu tiên trước tin hoạt động thường. Mục tiêu gửi khoảng 3–5 giây, phụ thuộc mạng, hàng đợi và giới hạn Slack.
- Giữ kiểm tra Docker, kết nối, ngưỡng tài nguyên và tổng số lần xác thực thất bại theo snapshot khoảng một phút.
- Lưu hàng đợi có giới hạn và con trỏ audit bền vững. Thử lại khi lỗi, áp dụng thời gian chờ cho toàn webhook và giữ vị trí đọc khi hàng đợi đầy.
- Liên kết audit accounting mới bằng đúng ID bản ghi trong cùng giao dịch. Lệnh được áp dụng redaction trước khi gửi.
- Khóa tài khoản thiết bị ngay lần sai mật khẩu liên tiếp thứ 4. Bộ đếm lưu xuyên các phiên SSH. Xác thực Web giữ ngưỡng hiện có và dùng chung trạng thái khóa tài khoản.
- Khai báo external cho volume cấu hình và secret do bộ cài tạo. Thêm helper sao lưu và kiểm tra Compose khi nâng cấp.
- Cho phép bấm ô Inventory, giữ danh sách Users đầy đủ cùng cột Status và căn đồng nhất thời gian cập nhật Dashboard.
- Tách luồng hoạt động nhanh khỏi dữ liệu sức khỏe để tránh báo phục hồi/mở khóa sai khi chưa thu thập dữ liệu tương ứng.
- Minify UI đóng gói, giữ tên identifier. Gói cài loại trừ ZIP vá tạm, trạng thái triển khai local, thông tin đăng nhập và dữ liệu địa điểm thử nghiệm.

### Phạm vi kiểm chứng

Kiểm thử local bao phủ phân quyền repository/API, CSRF, redaction, phục hồi hàng đợi, con trỏ khi đầy hàng đợi, cooldown, lịch worker nhanh và render UI Anh/Việt. Tổng hợp kết quả phát hành nằm trong SECURITY.vi.md.

Bằng chứng do người vận hành cung cấp xác nhận tin thử Slack, xác thực PASS/FAIL, EXEC authorization allow, accounting start và cảnh báo khóa. Người vận hành đã chấp nhận các bản cập nhật hoạt động nhanh và khóa nhanh cuối cùng. Kết quả này có phạm vi theo môi trường đã thử. Chưa quét CVE lại các image v1.1.0 trong đợt xuất bản.

## v1.0

Gói cài online ban đầu, hướng dẫn cài đặt/vận hành/bảo mật song ngữ, mở khóa tài khoản, phân quyền AAA log theo phạm vi và điều chỉnh giới hạn API quản trị.
