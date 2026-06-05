# Phần 1: Phân tích logic - Access Token bị lộ: Hậu quả và cách phòng tránh

## 1. Phân tích chi tiết đoạn code `InsecureTokenService`
Đoạn code trong `InsecureTokenService` sử dụng thư viện `io.jsonwebtoken` để sinh và xác thực JSON Web Token (JWT). Tuy nhiên, người lập trình đã mắc hai lỗi cấu hình cơ bản đi ngược lại các nguyên tắc bảo mật:
- **Lưu trữ trực tiếp khóa bí mật (Hardcode Secret Key):** Khóa `HARDCODED_SECRET_KEY` được khai báo trực tiếp dưới dạng một biến static string (`"ThisIsAVerySecretKeyButItsHardcodedAndTooShort"`). Hơn nữa, độ dài khóa này có thể không đủ mạnh theo chuẩn 256-bit của thuật toán HS256.
- **Thời gian hết hạn của token quá lớn (Excessive Expiration Time):** Biến `ACCESS_TOKEN_EXPIRATION_DAYS` được set lên tới 30 ngày, dẫn đến việc bất kỳ Access Token nào được cấp phát cũng sẽ tồn tại hợp lệ trong 30 ngày mà không cần cấp lại (refresh).

## 2. Các lỗ hổng bảo mật chính
### a. Lỗ hổng Hardcode Secret Key
Khóa bí mật là thành phần dùng để tạo ra chữ ký (Signature) phần đuôi của JWT. Chữ ký này được server dùng để xác minh tính toàn vẹn (token không bị sửa đổi) và nguồn gốc của token (do chính server phát hành).
- **Hậu quả:** Bằng việc hardcode, kẻ tấn công dễ dàng đọc được mã khóa này thông qua dịch ngược ứng dụng (nếu là ứng dụng client), xâm nhập vào kho lưu trữ mã nguồn, hoặc rò rỉ từ các kênh phân phối không an toàn. Khi nắm được Secret Key, kẻ tấn công có thể **tự do ký và tạo ra vô số các token giả mạo hợp lệ** (Forged Tokens). Chúng có thể thay đổi `subject` thành `admin` hoặc bất kỳ user đặc quyền nào khác để thực hiện các hành động phá hoại, đánh cắp tiền, thông tin trên hệ thống chứng khoán.

### b. Lỗ hổng Access Token Expiration Time quá dài
Access Token thường là loại stateless (không lưu trạng thái ở server). Máy chủ chỉ dựa vào thời gian `exp` (Expiration) bên trong token và chữ ký hợp lệ để chấp nhận.
- **Hậu quả:** Nếu một Access Token bị đánh cắp bởi kẻ tấn công (thông qua rò rỉ log, thiết bị nhiễm mã độc, tấn công XSS hoặc đánh chặn mạng bằng tấn công Man-In-The-Middle), thời gian khai thác của chúng sẽ là toàn bộ thời gian sống còn lại của token. Với 30 ngày, kẻ tấn công có dư dả thời gian để liên tục gọi api để rút tiền, hay thay đổi sổ lệnh chứng khoán, vượt ra ngoài sự phát hiện tức thì của hệ thống. Thời gian sống nên được giữ ngắn (dưới 15-30 phút) để kết thúc sớm mọi thiệt hại của một token rò rỉ.

## 3. Kịch bản khai thác cụ thể
1. **Trích xuất Secret Key & Nâng quyền:** Kẻ tấn công mở mã nguồn bị rò rỉ, tìm thấy chỗi `"ThisIsAVerySecretKeyButItsHardcodedAndTooShort"`. Từ máy cá nhân, kẻ tấn công sinh ra một JWT với quyền "Admin" và hạn dùng 30 ngày. Hệ thống lúc này hoàn toàn chấp nhận các request trái phép từ kẻ tấn công này.
2. **Chiếm đoạt phiên giao dịch dài hạn:** Nạn nhân đăng nhập tại một mạng công cộng. Kẻ gian đánh cắp được JWT của nạn nhân. Token này sống 30 ngày, kẻ tấn công có thể thao túng các lệnh mua bán cổ phiếu của nạn nhân mỗi ngày, rút hoặc huỷ tiền gây ra thiệt hại tài chính vô cùng nghiêm trọng.

