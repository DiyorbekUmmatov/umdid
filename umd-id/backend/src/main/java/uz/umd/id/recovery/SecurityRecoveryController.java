package uz.umd.id.recovery;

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
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.AuthResponses.AuthResponse;
import uz.umd.id.dto.RecoveryDtos.*;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.util.CookieUtils;

/**
 * Authenticated Phase 6 recovery management endpoints mounted under /api/v1/security/recovery/**
 */
@RestController
@RequestMapping("/api/v1/security/recovery")
@Tag(name = "Account Recovery Management", description = "Emergency backup code generation/rotation and authenticated device replacement workflows")
public class SecurityRecoveryController {

    private final RecoveryService recoveryService;

    public SecurityRecoveryController(RecoveryService recoveryService) {
        this.recoveryService = recoveryService;
    }

    @GetMapping("/status")
    @Operation(summary = "Get active emergency backup codes count, policy posture, and recovery ceremony history")
    public ResponseEntity<ApiResponse<RecoveryStatusDto>> getRecoveryStatus(
            @AuthenticationPrincipal SecurityUser principal) {
        RecoveryStatusDto status = recoveryService.getRecoveryStatus(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok("Recovery status loaded", status));
    }

    @PostMapping("/backup-codes/generate")
    @Operation(summary = "Generate 10 new single-use cryptographic emergency backup codes (rotates unused older batches)")
    public ResponseEntity<ApiResponse<RecoveryCodeBatchResponse>> generateBackupCodes(
            @AuthenticationPrincipal SecurityUser principal,
            HttpServletRequest servletRequest) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        RecoveryCodeBatchResponse batch = recoveryService.generateBackupCodes(principal.getId(), ip, ua);
        return ResponseEntity.ok(ApiResponse.ok("Emergency backup recovery codes generated", batch));
    }

    @PostMapping("/device-replacement/initiate")
    @Operation(summary = "Authorize device replacement / Passkey rotation ceremony from an authenticated session")
    public ResponseEntity<ApiResponse<RecoveryInitiateResponse>> initiateDeviceReplacement(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody(required = false) DeviceReplacementInitiateRequest request,
            HttpServletRequest servletRequest) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        RecoveryInitiateResponse resp = recoveryService.initiateAuthenticatedDeviceReplacement(
                principal.getId(), request, ip, ua);
        return ResponseEntity.ok(ApiResponse.ok("Device replacement ceremony authorized", resp));
    }

    @PostMapping("/device-replacement/complete")
    @Operation(summary = "Complete authorized device replacement by enrolling new Passkey, revoking replaced credentials, and rotating all sessions")
    public ResponseEntity<ApiResponse<RecoveryCompletionResponse>> completeDeviceReplacement(
            @Valid @RequestBody RecoveryCompletePasskeyRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        RecoveryCompletionResponse resp = recoveryService.completePasskeyReplacement(request, ip, ua);

        if (resp.authResponse() != null) {
            ResponseCookie accessCookie = CookieUtils.createHttpOnlyCookie(
                    CookieUtils.ACCESS_TOKEN_COOKIE_NAME, resp.authResponse().accessToken(), resp.authResponse().expiresInMs() / 1000, false);
            ResponseCookie refreshCookie = CookieUtils.createHttpOnlyCookie(
                    CookieUtils.REFRESH_TOKEN_COOKIE_NAME, resp.authResponse().refreshToken(), 7 * 86400, false);
            servletResponse.addHeader(HttpHeaders.SET_COOKIE, accessCookie.toString());
            servletResponse.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());
        }
        return ResponseEntity.ok(ApiResponse.ok(resp.message(), resp));
    }
}
