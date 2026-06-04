Phần 1 - Phân tích logic

Lỗ hổng 1: Hardcode Secret Keyprivate static final String HARDCODED_SECRET_KEY = "ThisIsAVerySecretKeyButItsHardcodedAndTooShort";

Key nằm trực tiếp trong code → ai có source code là đọc được → tự tạo token giả mạo quyền admin → hệ thống chấp nhận vì cùng key.

Sửa: Lấy key từ biến môi trường ‎⁠System.getenv("JWT_SECRET_KEY")⁠, không lộ trong code.

Lỗ hổng 2: Token sống 30 ngàyprivate static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30;

Token bị lộ → kẻ tấn công dùng được 30 ngày, không thu hồi được vì JWT là stateless.

Sửa: Đổi thành 15 phút ‎⁠ACCESS_TOKEN_EXPIRATION_MINUTES = 15⁠, kết hợp Refresh Token để không ảnh hưởng trải nghiệm người dùng.