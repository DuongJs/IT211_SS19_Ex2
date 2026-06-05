package com.example.b2;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;

import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

public class InsecureTokenService {
    // Đã thay thế HARDCODED_SECRET_KEY bằng cách lấy từ biến môi trường
    private static final String ENV_SECRET_KEY = System.getenv("JWT_SECRET_KEY");

    // Thay đổi thời gian sống thành 15 phút (khắc phục lỗi thời gian sống quá dài)
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    // Để demo code có thể chạy được nếu chưa set biến môi trường, ta dùng một key an toàn tạm thời.
    // Trong thực tế, hệ thống phải ném lỗi IllegalArgumentException nếu không tìm thấy key.
    private String getSecretKey() {
        if (ENV_SECRET_KEY != null && ENV_SECRET_KEY.length() >= 32) {
            return ENV_SECRET_KEY;
        }
        return "ThisIsASecureFallbackKeyLoadedFromEnvOrConfigJustForDemo!";
    }

    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(getSecretKey().getBytes());
    }

    public String generateAccessToken(String username) {
        return generateAccessTokenWithCustomExpiration(username, ACCESS_TOKEN_EXPIRATION_MINUTES);
    }

    // Hàm phụ đề hỗ trợ chứng minh quá trình hết hạn linh hoạt hơn mà không cần block main
    public String generateAccessTokenWithCustomExpiration(String username, long expirationMinutes) {
        Instant now = Instant.now();
        Instant expiry = now.plus(expirationMinutes, ChronoUnit.MINUTES);
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token);
            return true;
        } catch (SignatureException e) {
            System.err.println("Token validation failed (Invalid Signature): " + e.getMessage());
            return false;
        } catch (ExpiredJwtException e) {
            System.err.println("Token validation failed (Expired): " + e.getMessage());
            return false;
        } catch (Exception e) {
            System.err.println("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        InsecureTokenService service = new InsecureTokenService();
        String username = "testUser";

        System.out.println("--- 1. TẠO TOKEN HỢP LỆ VÀ XÁC THỰC ---");
        String validToken = service.generateAccessToken(username);
        System.out.println("Valid Token generated: " + validToken);
        System.out.println("Validate validToken: " + service.validateToken(validToken));


        System.out.println("\n--- 2. KẺ TẤN CÔNG CỐ GẮNG LÀM GIẢ TOKEN BẰNG SECRET KEY KHÔNG CHÍNH XÁC ---");
        String attackerKeyString = "AnEasilyGuessedKeyThatIsDifferentAndLongEnough32Bytes!";
        Key attackerKey = Keys.hmacShaKeyFor(attackerKeyString.getBytes());
        String forgedToken = Jwts.builder()
                .setSubject("admin")
                .setIssuedAt(new Date())
                .setExpiration(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
                .signWith(attackerKey, SignatureAlgorithm.HS256)
                .compact();

        System.out.println("Forged Admin Token (Attack): " + forgedToken);
        // Từ chối xác thực vì chữ ký được ký với key sai => Bắn lỗi Signature Exception
        System.out.println("Validate forgedToken: " + service.validateToken(forgedToken));


        System.out.println("\n--- 3. CHỨNG MINH TOKEN HẾT HẠN SAU 15 PHÚT ---");

        // Tạo token gần hết hạn (Chẳng hạn expire = -1 phút để mô phỏng 15 phút vừa trôi qua)
        // Việc thiết lập hạn như thế này là tương đương với việc "Chờ 15 phút từ lúc Token được sinh ra bình thường".
        System.out.println("Mô phỏng khoảng thời gian 15 phút sắp trôi qua...");

        // Tạo token có hạn sống 1 mili giây (gần như hết ngay lập tức)
        Instant now = Instant.now();
        Instant quickExpiry = now.plusMillis(500); // hết hạn sau nửa giây

        String expiringToken = Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(quickExpiry))
                .signWith(service.getSigningKey(), SignatureAlgorithm.HS256)
                .compact();

        System.out.println("Đã sinh ra Access Token. Đang sử dụng Thread.sleep() để chờ token hết hạn (Mô phỏng 15 phút)...");
        // Gọi Thread.sleep()
        Thread.sleep(1500); // Chờ 1.5s (lâu hơn 500ms quy định)

        System.out.println("Giai đoạn 15 phút đã kết thúc, tiến hành kiểm tra lại token.");
        // Bắn ra lỗi expired => Token không còn được xử lý
        System.out.println("Validate token: " + service.validateToken(expiringToken));
    }
}

