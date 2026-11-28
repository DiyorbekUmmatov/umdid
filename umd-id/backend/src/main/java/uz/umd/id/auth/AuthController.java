package uz.umd.id.auth;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.dto.AuthRequests.*;
import uz.umd.id.dto.AuthResponses.*;
import uz.umd.id.repository.EmailVerificationTokenRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.util.CookieUtils;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication", description = "User registration, password login, tokens, and email verification")
public class AuthController {

    private final AuthService authService;
    private final EmailVerificationTokenRepository emailVerificationTokenRepository;
    private final UserRepository userRepository;

    public AuthController(
            AuthService authService,
            EmailVerificationTokenRepository emailVerificationTokenRepository,
            UserRepository userRepository) {
        this.authService = authService;
        this.emailVerificationTokenRepository = emailVerificationTokenRepository;
        this.userRepository = userRepository;
    }

    @PostMapping("/register")
    @Operation(summary = "Register new account with email, phone, and password")
    public ResponseEntity<ApiResponse<RegistrationResponse>> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest servletRequest) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        RegistrationResponse resp = authService.register(request, ip, ua);
        return ResponseEntity.ok(ApiResponse.ok("Registration successful", resp));
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate with email/phone and password")
    public ResponseEntity<ApiResponse<AuthResponse>> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        AuthResponse resp = authService.login(request, ip, ua);

        // Attach secure HttpOnly cookies
        attachAuthCookies(servletResponse, resp.accessToken(), resp.refreshToken(), resp.expiresInMs() / 1000);
        return ResponseEntity.ok(ApiResponse.ok("Authentication successful", resp));
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate refresh token and obtain new access token")
    public ResponseEntity<ApiResponse<AuthResponse>> refresh(
            @RequestBody(required = false) RefreshTokenRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String rawToken = (request != null && request.refreshToken() != null && !request.refreshToken().isBlank())
                ? request.refreshToken()
                : CookieUtils.getCookieValue(servletRequest, CookieUtils.REFRESH_TOKEN_COOKIE_NAME).orElse(null);

        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);

        AuthResponse resp = authService.refreshToken(rawToken, ip, ua);
        attachAuthCookies(servletResponse, resp.accessToken(), resp.refreshToken(), resp.expiresInMs() / 1000);
        return ResponseEntity.ok(ApiResponse.ok("Token refreshed successfully", resp));
    }

    @PostMapping("/logout")
    @Operation(summary = "Revoke session and clear authentication cookies")
    public ResponseEntity<ApiResponse<String>> logout(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody(required = false) RefreshTokenRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String rawToken = (request != null && request.refreshToken() != null)
                ? request.refreshToken()
                : CookieUtils.getCookieValue(servletRequest, CookieUtils.REFRESH_TOKEN_COOKIE_NAME).orElse(null);

        authService.logout(rawToken, principal != null ? principal.getId() : null);

        // Clear cookies
        ResponseCookie clearAccess = CookieUtils.createClearCookie(CookieUtils.ACCESS_TOKEN_COOKIE_NAME, false);
        ResponseCookie clearRefresh = CookieUtils.createClearCookie(CookieUtils.REFRESH_TOKEN_COOKIE_NAME, false);
        servletResponse.addHeader(HttpHeaders.SET_COOKIE, clearAccess.toString());
        servletResponse.addHeader(HttpHeaders.SET_COOKIE, clearRefresh.toString());

        return ResponseEntity.ok(ApiResponse.ok("Logged out successfully", "Session revoked"));
    }

    @PostMapping("/verify-email")
    @Operation(summary = "Verify account email with 6-digit code")
    public ResponseEntity<ApiResponse<String>> verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        authService.verifyEmail(request);
        return ResponseEntity.ok(ApiResponse.ok("Email verified successfully", "Account verified"));
    }

    @PostMapping("/forgot-password")
    @Operation(summary = "Request password reset via configured private delivery channel")
    public ResponseEntity<ApiResponse<Map<String, String>>> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request,
            HttpServletRequest servletRequest) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        authService.requestPasswordReset(request, ip, ua);

        return ResponseEntity.ok(ApiResponse.ok("Password reset request processed", Map.of(
                "message", "If an account matching that email exists, password reset instructions have been sent."
        )));
    }

    @PostMapping("/reset-password")
    @Operation(summary = "Reset password using valid reset token")
    public ResponseEntity<ApiResponse<String>> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request,
            HttpServletRequest servletRequest) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        authService.resetPassword(request, ip, ua);
        return ResponseEntity.ok(ApiResponse.ok("Password changed successfully", "Please log in with your new password"));
    }

    private void attachAuthCookies(HttpServletResponse response, String accessToken, String refreshToken, long accessAgeSec) {
        ResponseCookie accessCookie = CookieUtils.createHttpOnlyCookie(CookieUtils.ACCESS_TOKEN_COOKIE_NAME, accessToken, accessAgeSec, false);
        ResponseCookie refreshCookie = CookieUtils.createHttpOnlyCookie(CookieUtils.REFRESH_TOKEN_COOKIE_NAME, refreshToken, 7 * 86400, false);
        response.addHeader(HttpHeaders.SET_COOKIE, accessCookie.toString());
        response.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());
    }
}
