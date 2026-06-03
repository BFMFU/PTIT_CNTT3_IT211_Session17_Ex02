# Phân Tích Lỗi Logic JWT Authentication Filter

## Vấn Đề Chính

### 1. Inconsistency trong Tương Tác Giữa JwtAuthenticationFilter và JwtTokenProvider

#### Lỗi tại Dòng 31 - JwtAuthenticationFilter.java:
```java
if (StringUtils.hasText(jwt) && tokenProvider.validateToken(jwt, null)) {
```

**Vấn đề:**
- Phương thức `validateToken()` được gọi với `null` làm tham số `UserDetails`
- Tuy nhiên, signature của `validateToken()` trong `JwtTokenProvider` (dòng 53) là:
  ```java
  public boolean validateToken(String token, UserDetails userDetails)
  ```
- Phương thức này yêu cầu `UserDetails` để thực hiện kiểm tra: `username.equals(userDetails.getUsername())`

#### Hậu Quả NullPointerException:
Khi `tokenProvider.validateToken(jwt, null)` được gọi:
1. Tại dòng 54 của JwtTokenProvider: `getUsernameFromJWT(token)` thành công, lấy username từ JWT
2. Tại dòng 55 của JwtTokenProvider: `username.equals(userDetails.getUsername())` sẽ gây ra **NullPointerException** vì `userDetails` là `null`
3. Ngoại lệ được catch tại dòng 36 của JwtAuthenticationFilter
4. Do đó, người dùng KHÔNG được xác thực

### 2. Logic Flow Bị Incomplete

#### Thiếu Thiết lập Authentication:
Ngay cả khi `validateToken()` thành công (nếu không gặp lỗi):
- Dòng 34 loads UserDetails: `UserDetails userDetails = userDetailsService.loadUserByUsername(username);`
- **TBTẤT người dùng không được set vào SecurityContextHolder**
- Không có `UsernamePasswordAuthenticationToken` được tạo và set vào `SecurityContext`
- Kết quả: Request vẫn không được xác thực mặc dù logic JWT hợp lệ

### 3. Luồng Xác Thực Chính Xác:

Luồng đúng phải là:
```
1. Extract JWT from request header (Authorization: Bearer <token>)
   ↓
2. Extract username from JWT
   ↓
3. Load UserDetails từ username
   ↓
4. Validate JWT with loaded UserDetails
   - Check username matches
   - Check token not expired
   ↓
5. Create UsernamePasswordAuthenticationToken
   ↓
6. Set Authentication into SecurityContextHolder
   ↓
7. Continue filter chain
```
