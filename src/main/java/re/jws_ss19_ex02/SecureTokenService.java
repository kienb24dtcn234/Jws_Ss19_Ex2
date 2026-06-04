package re.jws_ss19_ex02;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import java.security.Key;
import java.util.Date;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.TimeUnit;

public class SecureTokenService {

    // FIX 1: Lấy secret key từ biến môi trường thay vì hardcode
    private static final String SECRET_KEY_STRING = System.getenv("JWT_SECRET_KEY") != null
            ? System.getenv("JWT_SECRET_KEY")
            : "DefaultFallbackSecretKeyForDev!!"; // fallback cho dev, >= 32 ký tự

    // FIX 2: Đổi từ 30 ngày sang 15 phút
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(SECRET_KEY_STRING.getBytes());
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(getSigningKey()).build().parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            System.out.println("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        SecureTokenService service = new SecureTokenService();
        String username = "testUser";

        // === 1. Tạo token hợp lệ ===
        String validToken = service.generateAccessToken(username);
        System.out.println("=== Token hợp lệ ===");
        System.out.println("Token: " + validToken);
        System.out.println("Valid: " + service.validateToken(validToken));

        // Chứng minh token hết hạn đúng 15 phút
        Claims claims = Jwts.parserBuilder()
                .setSigningKey(service.getSigningKey())
                .build()
                .parseClaimsJws(validToken)
                .getBody();
        long durationMs = claims.getExpiration().getTime() - claims.getIssuedAt().getTime();
        long durationMinutes = TimeUnit.MILLISECONDS.toMinutes(durationMs);
        System.out.println("Issued At: " + claims.getIssuedAt());
        System.out.println("Expiration: " + claims.getExpiration());
        System.out.println("Duration: " + durationMinutes + " phút");

        // === 2. Mô phỏng kẻ tấn công tạo token giả mạo với key sai ===
        System.out.println("\n=== Kẻ tấn công tạo token giả mạo ===");
        String attackerKeyString = "AttackerFakeSecretKeyThatIsWrong!";
        Key attackerKey = Keys.hmacShaKeyFor(attackerKeyString.getBytes());

        String forgedToken = Jwts.builder()
                .setSubject("admin")
                .setIssuedAt(new Date())
                .setExpiration(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
                .signWith(attackerKey, SignatureAlgorithm.HS256)
                .compact();

        System.out.println("Forged Token: " + forgedToken);
        System.out.println("Forged Token valid? " + service.validateToken(forgedToken));
        // Kết quả: false — hệ thống từ chối token giả mạo

        // === 3. Mô phỏng token hết hạn (dùng Thread.sleep) ===
        System.out.println("\n=== Mô phỏng token hết hạn ===");
        // Tạo token với thời hạn 2 giây để demo nhanh
        String shortToken = Jwts.builder()
                .setSubject(username)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + 2000)) // 2 giây
                .signWith(service.getSigningKey(), SignatureAlgorithm.HS256)
                .compact();

        System.out.println("Short-lived token valid (trước khi hết hạn): " + service.validateToken(shortToken));
        System.out.println("Đợi 3 giây...");
        Thread.sleep(3000);
        System.out.println("Short-lived token valid (sau khi hết hạn): " + service.validateToken(shortToken));
        // Kết quả: false — token đã hết hạn
    }
}
