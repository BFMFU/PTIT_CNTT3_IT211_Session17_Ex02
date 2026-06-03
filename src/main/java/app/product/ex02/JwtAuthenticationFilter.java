package app.product.ex02;

import app.product.ex02.jwt.JwtTokenProvider;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

	@Autowired
	private JwtTokenProvider tokenProvider;

	@Autowired
	private UserDetailsService userDetailsService;

	@Override
	protected void doFilterInternal(HttpServletRequest request,
	                                HttpServletResponse response,
	                                FilterChain filterChain) throws ServletException, IOException {
		try {
			String jwt = getJwtFromRequest(request);
			if (StringUtils.hasText(jwt)) {
				try {
					// Bước 1: Trích xuất username từ JWT
					String username = tokenProvider.getUsernameFromJWT(jwt);
					
					// Bước 2: Load UserDetails dựa trên username
					UserDetails userDetails = userDetailsService.loadUserByUsername(username);
					
					// Bước 3: Xác thực token với UserDetails đã load (KHÔNG truyền null)
					if (tokenProvider.validateToken(jwt, userDetails)) {
						// Bước 4: Tạo Authentication token
						UsernamePasswordAuthenticationToken authentication = 
							new UsernamePasswordAuthenticationToken(
								userDetails, 
								null, 
								userDetails.getAuthorities()
							);
						
						// Bước 5: Đặt Authentication vào SecurityContextHolder
						SecurityContextHolder.getContext().setAuthentication(authentication);
						logger.debug("Set user authentication in security context for user: " + username);
					} else {
						logger.debug("JWT token validation failed for user: " + username);
					}
				} catch (Exception ex) {
					logger.error("Could not set user authentication in security context", ex);
				}
			}
		} catch (Exception ex) {
			logger.error("Error processing JWT token", ex);
		}
		filterChain.doFilter(request, response);
	}

	private String getJwtFromRequest(HttpServletRequest request) {
		String bearerToken = request.getHeader("Authorization");
		if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
			return bearerToken.substring(7);
		}
		return null;
	}
}