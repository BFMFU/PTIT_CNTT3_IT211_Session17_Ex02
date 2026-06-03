package app.product.ex02.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.Date;
import java.util.function.Function;

@Component
public class JwtTokenProvider {

	private final Key secretKey = Keys.secretKeyFor(SignatureAlgorithm.HS512);

	// Thời gian hiệu lực của token (ví dụ: 10 giờ)
	private final long jwtExpirationInMs = 10 * 60 * 60 * 1000; // 10 tiếng * 60 phút * 60 giây * 1000 mili giây

	public String generateToken(Authentication authentication) {
		UserDetails userDetails = (UserDetails) authentication.getPrincipal();
		Date now = new Date(); // Thời điểm hiện tại
		Date expiryDate = new Date(now.getTime() + jwtExpirationInMs);
		return Jwts.builder() // Bắt đầu xây dựng JWT
				       .setSubject(userDetails.getUsername())
				       .setIssuedAt(new Date())
				       .setExpiration(expiryDate)
				       .signWith(secretKey, SignatureAlgorithm.HS512)
				       .compact();
	}

	public String getUsernameFromJWT(String token) {
		return getClaimFromToken(token, Claims::getSubject);
	}


	private Claims getAllClaimsFromToken(String token) {
		return Jwts.parserBuilder() // Bắt đầu phân tích cú pháp JWT
				       .setSigningKey(secretKey) // Đặt khóa bí mật dùng để xác thực chữ ký
				       .build() // Xây dựng parser
				       .parseClaimsJws(token) // Phân tích chuỗi JWT đã ký
				       .getBody(); // Lấy phần body (payload/claims)
	}

	public <T> T getClaimFromToken(String token, Function<Claims, T> claimsResolver) {
		final Claims claims = getAllClaimsFromToken(token); // Lấy tất cả claims
		return claimsResolver.apply(claims); // Áp dụng hàm resolver để lấy claim cụ thể
	}

	public boolean validateToken(String token, UserDetails userDetails) {
		final String username = getUsernameFromJWT(token); // Lấy username từ token
		return (username.equals(userDetails.getUsername()) && !isTokenExpired(token)); // So sánh username và kiểm tra hết hạn
	}

	private boolean isTokenExpired(String token) {
		final Date expiration = getExpirationDateFromToken(token); // Lấy ngày hết hạn
		return expiration.before(new Date()); // So sánh với thời điểm hiện tại
	}

	public Date getExpirationDateFromToken(String token) {
		return getClaimFromToken(token, Claims::getExpiration); // Trích xuất ngày hết hạn
	}
}