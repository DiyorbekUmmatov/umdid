package uz.umd.id.passkey;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.auth.AuthService;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.AuthResponses.AuthResponse;
import uz.umd.id.dto.PasskeyDtos.*;
import uz.umd.id.entity.User;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.util.CookieUtils;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/passkeys")
@Tag(name = "Passkeys / WebAuthn", description = "FIDO2 / WebAuthn credential registration, passkey authentication, and developer playground")
public class PasskeyController {

    private final PasskeyService passkeyService;
    private final AuthService authService;

    public PasskeyController(PasskeyService passkeyService, AuthService authService) {
        this.passkeyService = passkeyService;
        this.authService = authService;
    }

    @PostMapping("/register/options")
    @Operation(summary = "Generate WebAuthn registration options for current user")
    public ResponseEntity<ApiResponse<RegistrationOptionsResponse>> getRegistrationOptions(
            @AuthenticationPrincipal SecurityUser principal) {
        RegistrationOptionsResponse options = passkeyService.generateRegistrationOptions(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok("Registration challenge generated", options));
    }

    @PostMapping("/register/verify")
    @Operation(summary = "Verify WebAuthn attestation and register passkey")
    public ResponseEntity<ApiResponse<PasskeyDto>> verifyRegistration(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody RegistrationVerifyRequest request) {
        PasskeyDto passkey = passkeyService.verifyAndSaveRegistration(principal.getId(), request);
        return ResponseEntity.ok(ApiResponse.ok("Passkey registered successfully", passkey));
    }

    @PostMapping("/login/options")
    @Operation(summary = "Generate WebAuthn authentication assertion options")
    public ResponseEntity<ApiResponse<LoginOptionsResponse>> getLoginOptions(
            @RequestBody(required = false) PasskeyLoginOptionsRequest request) {
        String email = request != null ? request.email() : null;
        LoginOptionsResponse options = passkeyService.generateLoginOptions(email);
        return ResponseEntity.ok(ApiResponse.ok("Authentication challenge generated", options));
    }

    @PostMapping("/login/verify")
    @Operation(summary = "Verify WebAuthn assertion signature and authenticate user")
    public ResponseEntity<ApiResponse<AuthResponse>> verifyLogin(
            @RequestBody LoginVerifyRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        User user = passkeyService.verifyAndAuthenticate(request);

        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);

        AuthResponse authResponse = authService.loginWithVerifiedUser(
                user, "PASSKEY", "Passkey Authenticator", request.deviceFingerprint(), ip, ua);

        // Set HttpOnly cookies
        ResponseCookie accessCookie = CookieUtils.createHttpOnlyCookie(
                CookieUtils.ACCESS_TOKEN_COOKIE_NAME, authResponse.accessToken(), authResponse.expiresInMs() / 1000, false);
        ResponseCookie refreshCookie = CookieUtils.createHttpOnlyCookie(
                CookieUtils.REFRESH_TOKEN_COOKIE_NAME, authResponse.refreshToken(), 7 * 86400, false);
        servletResponse.addHeader(HttpHeaders.SET_COOKIE, accessCookie.toString());
        servletResponse.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());

        return ResponseEntity.ok(ApiResponse.ok("Passkey authentication successful", authResponse));
    }

    @GetMapping
    @Operation(summary = "List all registered passkeys for current user")
    public ResponseEntity<ApiResponse<List<PasskeyDto>>> listPasskeys(
            @AuthenticationPrincipal SecurityUser principal) {
        List<PasskeyDto> passkeys = passkeyService.getUserPasskeys(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok("Passkeys retrieved", passkeys));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Revoke a registered passkey with safeguards")
    public ResponseEntity<ApiResponse<String>> revokePasskey(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable("id") UUID id,
            @RequestBody(required = false) RevokePasskeyRequest request,
            HttpServletRequest servletRequest) {
        String reason = request != null ? request.reason() : "User revocation";
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);

        passkeyService.revokePasskey(principal.getId(), id, reason, ip, ua);
        return ResponseEntity.ok(ApiResponse.ok("Passkey revoked successfully", "Passkey disabled"));
    }

    // --- Developer Playground Endpoints ---
    @GetMapping("/playground/config")
    @Operation(summary = "Get developer playground configuration and capabilities")
    public ResponseEntity<ApiResponse<PlaygroundConfigDto>> getPlaygroundConfig() {
        return ResponseEntity.ok(ApiResponse.ok("Playground configuration retrieved", passkeyService.getPlaygroundConfig()));
    }

    @PostMapping("/playground/test-registration")
    @Operation(summary = "Test and parse WebAuthn registration attestation with detailed diagnostics")
    public ResponseEntity<ApiResponse<PlaygroundVerificationResultDto>> testPlaygroundRegistration(
            @RequestBody RegistrationVerifyRequest request,
            @RequestParam(defaultValue = "true") boolean dryRun) {
        PlaygroundVerificationResultDto result = passkeyService.testPlaygroundRegistration(request, dryRun);
        return ResponseEntity.ok(ApiResponse.ok("Playground registration test completed", result));
    }
}
