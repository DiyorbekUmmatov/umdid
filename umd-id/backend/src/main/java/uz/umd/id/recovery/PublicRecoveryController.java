package uz.umd.id.recovery;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.AuthResponses.AuthResponse;
import uz.umd.id.dto.RecoveryDtos.*;
import uz.umd.id.util.CookieUtils;

/**
 * Unauthenticated Phase 6 recovery endpoints mounted under /api/v1/auth/**
 * (covered by existing permitAll configuration without modifying frozen WebSecurityConfig).
 */
@RestController
@RequestMapping("/api/v1/auth/recovery")
@Tag(name = "Account Recovery (Public)", description = "Emergency backup recovery code verification, passkey re-enrollment, and policy-guarded account fallbacks")
public class PublicRecoveryController {

    private final RecoveryService recoveryService;

    public PublicRecoveryController(RecoveryService recoveryService) {
        this.recoveryService = recoveryService;
    }

    @PostMapping("/initiate")
    @Operation(summary = "Verify single-use emergency backup code, invalidate all sessions across all devices, and start recovery ceremony")
    public ResponseEntity<ApiResponse<RecoveryInitiateResponse>> initiateRecovery(
            @Valid @RequestBody RecoveryInitiateRequest request,
            HttpServletRequest servletRequest) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        RecoveryInitiateResponse resp = recoveryService.initiateBackupCodeRecovery(request, ip, ua);
        return ResponseEntity.ok(ApiResponse.ok(resp.message(), resp));
    }

    @PostMapping("/complete-passkey")
    @Operation(summary = "Complete device replacement by enrolling replacement WebAuthn Passkey and revoking old credentials/sessions")
    public ResponseEntity<ApiResponse<RecoveryCompletionResponse>> completePasskeyReplacement(
            @Valid @RequestBody RecoveryCompletePasskeyRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        RecoveryCompletionResponse resp = recoveryService.completePasskeyReplacement(request, ip, ua);

        if (resp.authResponse() != null) {
            attachAuthCookies(servletResponse, resp.authResponse());
        }
        return ResponseEntity.ok(ApiResponse.ok(resp.message(), resp));
    }

    @PostMapping("/complete-password")
    @Operation(summary = "Complete password fallback recovery (blocked with 403 under HIGH_SECURITY or passwordless policies)")
    public ResponseEntity<ApiResponse<RecoveryCompletionResponse>> completePasswordRecovery(
            @Valid @RequestBody RecoveryCompletePasswordRequest request,
            HttpServletRequest servletRequest) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        RecoveryCompletionResponse resp = recoveryService.completePasswordRecovery(request, ip, ua);
        return ResponseEntity.ok(ApiResponse.ok(resp.message(), resp));
    }

    private static void attachAuthCookies(HttpServletResponse response, AuthResponse authResponse) {
        ResponseCookie accessCookie = CookieUtils.createHttpOnlyCookie(
                CookieUtils.ACCESS_TOKEN_COOKIE_NAME, authResponse.accessToken(), authResponse.expiresInMs() / 1000, false);
        ResponseCookie refreshCookie = CookieUtils.createHttpOnlyCookie(
                CookieUtils.REFRESH_TOKEN_COOKIE_NAME, authResponse.refreshToken(), 7 * 86400, false);
        response.addHeader(HttpHeaders.SET_COOKIE, accessCookie.toString());
        response.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());
    }
}
