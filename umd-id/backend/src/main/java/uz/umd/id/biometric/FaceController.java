package uz.umd.id.biometric;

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
import uz.umd.id.auth.AuthService;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.AuthResponses.AuthResponse;
import uz.umd.id.dto.FaceDtos.*;
import uz.umd.id.entity.User;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.util.CookieUtils;

@RestController
@RequestMapping("/api/v1/face")
@Tag(name = "Face Biometrics", description = "Independent camera-based facial biometric enrollment, vector matching, and liveness verification")
public class FaceController {

    private final FaceBiometricService faceService;
    private final FaceIdentificationService identificationService;
    private final AuthService authService;

    public FaceController(FaceBiometricService faceService, FaceIdentificationService identificationService,
                          AuthService authService) {
        this.faceService = faceService;
        this.identificationService = identificationService;
        this.authService = authService;
    }

    @PostMapping("/identification/start")
    @Operation(summary = "Start a sign-in without an email: the account is found from the face (1:N)")
    public ResponseEntity<ApiResponse<FaceIdentifyStartResponse>> startIdentification(HttpServletRequest servletRequest) {
        var resp = identificationService.start(servletRequest.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Follow the head movements shown on screen", resp));
    }

    @PostMapping("/identification/complete")
    @Operation(summary = "Submit the camera frames; signs in the recognised account")
    public ResponseEntity<ApiResponse<AuthResponse>> completeIdentification(
            @RequestBody FaceIdentifyCompleteRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        User user = identificationService.identify(request, ip, ua);
        AuthResponse authResponse = authService.loginWithVerifiedUser(
                user, "FACE", "Face Recognition Camera", request.deviceFingerprint(), ip, ua);
        attachAuthCookies(servletResponse, authResponse);
        return ResponseEntity.ok(ApiResponse.ok("Signed in by face", authResponse));
    }

    @PostMapping("/enrollment/start")
    @Operation(summary = "Initiate face enrollment session with explicit consent")
    public ResponseEntity<ApiResponse<FaceEnrollmentStartResponse>> startEnrollment(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody FaceEnrollmentStartRequest request) {
        FaceEnrollmentStartResponse resp = faceService.startEnrollment(principal.getId(), request);
        return ResponseEntity.ok(ApiResponse.ok("Face enrollment initialized", resp));
    }

    @PostMapping("/enrollment/complete")
    @Operation(summary = "Complete face enrollment with encrypted template storage")
    public ResponseEntity<ApiResponse<String>> completeEnrollment(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody FaceEnrollmentCompleteRequest request) {
        faceService.completeEnrollment(principal.getId(), request);
        return ResponseEntity.ok(ApiResponse.ok("Face profile enrolled and encrypted successfully", "Enrolled"));
    }

    @PostMapping("/verification/start")
    @Operation(summary = "Start face verification session for login")
    public ResponseEntity<ApiResponse<FaceVerificationStartResponse>> startVerification(
            @RequestBody FaceVerificationStartRequest request) {
        FaceVerificationStartResponse resp = faceService.startVerification(request);
        return ResponseEntity.ok(ApiResponse.ok("Face verification challenge generated", resp));
    }

    @PostMapping("/verification/complete")
    @Operation(summary = "Submit face template and liveness proof for authentication")
    public ResponseEntity<ApiResponse<AuthResponse>> completeVerification(
            @RequestBody FaceVerificationCompleteRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);

        User user = faceService.verifyFaceAndAuthenticate(request, ip, ua);

        AuthResponse authResponse = authService.loginWithVerifiedUser(
                user, "FACE", "Face Recognition Camera", request.deviceFingerprint(), ip, ua);
        attachAuthCookies(servletResponse, authResponse);

        return ResponseEntity.ok(ApiResponse.ok("Biometric face authentication successful", authResponse));
    }

    @PostMapping("/verification/risk-evaluate")
    @Operation(summary = "Stage 4.4/4.5 calibrated risk fusion, stream provenance verification, Passkey step-up & gated standalone session issuance")
    public ResponseEntity<ApiResponse<FaceRiskEvaluateResponse>> evaluateRiskVerification(
            @RequestBody FaceRiskEvaluateRequest request,
            HttpServletRequest servletRequest,
            HttpServletResponse servletResponse) {
        String ip = servletRequest.getRemoteAddr();
        String ua = servletRequest.getHeader(HttpHeaders.USER_AGENT);
        FaceBiometricService.RiskEvaluationExecution exec = faceService.evaluateRiskVerificationWithPrincipal(request, ip, ua);
        FaceRiskEvaluateResponse resp = exec.response();
        if (exec.standaloneAuthorizedUser() != null) {
            AuthResponse authResponse = authService.loginWithVerifiedUser(
                    exec.standaloneAuthorizedUser(), "FACE_STANDALONE_FUSED", "Face Multi-Modal PAD Camera",
                    request.deviceFingerprint(), ip, ua);
            attachAuthCookies(servletResponse, authResponse);
            resp = new FaceRiskEvaluateResponse(
                    resp.decisionOutcome(), resp.stepUpRequired(), resp.allowFaceStandalone(), true,
                    resp.stepUpTransactionToken(), resp.authTransactionState(), resp.matchScore(),
                    resp.jointPosteriorProbability(), resp.mahalanobisDistance(), resp.reasonCode(),
                    resp.message(), resp.missingSignalsObserved(), resp.outOfDistribution(),
                    resp.consumedStreamEvidenceId(), authResponse);
        }
        return ResponseEntity.ok(ApiResponse.ok("Stage 4.4/4.5 biometric risk evaluation completed", resp));
    }

    @PostMapping("/playground/risk-inspect")
    @Operation(summary = "Stage 4.5 Developer Playground risk fusion, OOD & spoof simulation inspector (advisory only)")
    public ResponseEntity<ApiResponse<FacePlaygroundRiskInspectResponse>> inspectRiskPlayground(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody FacePlaygroundRiskInspectRequest request) {
        if (principal == null) {
            throw new uz.umd.id.exception.UnauthorizedException("Authentication required to access face risk playground");
        }
        var result = faceService.inspectRiskPlayground(principal.getId(), request);
        return ResponseEntity.ok(ApiResponse.ok("Risk fusion playground evaluated", result));
    }

    @GetMapping("/playground/gate-status")
    @Operation(summary = "Stage 4.5 Developer Playground PAD & standalone gate readiness inspection")
    public ResponseEntity<ApiResponse<FaceGateReadinessResponse>> getPlaygroundGateStatus(
            @AuthenticationPrincipal SecurityUser principal) {
        if (principal == null) {
            throw new uz.umd.id.exception.UnauthorizedException("Authentication required to view standalone gate status");
        }
        var status = faceService.getPlaygroundGateReadiness(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok("Gate readiness retrieved", status));
    }

    private static void attachAuthCookies(HttpServletResponse servletResponse, AuthResponse authResponse) {
        ResponseCookie accessCookie = CookieUtils.createHttpOnlyCookie(
                CookieUtils.ACCESS_TOKEN_COOKIE_NAME, authResponse.accessToken(), authResponse.expiresInMs() / 1000, false);
        ResponseCookie refreshCookie = CookieUtils.createHttpOnlyCookie(
                CookieUtils.REFRESH_TOKEN_COOKIE_NAME, authResponse.refreshToken(), 7 * 86400, false);
        servletResponse.addHeader(HttpHeaders.SET_COOKIE, accessCookie.toString());
        servletResponse.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());
    }

    @PostMapping("/playground/verify")
    @Operation(summary = "Test 1:1 face verification in developer playground with score inspector")
    public ResponseEntity<ApiResponse<FaceVerificationResultDto>> testPlaygroundVerification(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody FacePlaygroundVerifyRequest request) {
        if (principal == null) {
            throw new uz.umd.id.exception.UnauthorizedException("Authentication required to access face verification playground");
        }
        var result = faceService.testVerificationPlayground(
                principal.getId(),
                request.templateVector(),
                request.customThreshold(),
                request.confidencePolicy(),
                request.livenessPassed()
        );
        return ResponseEntity.ok(ApiResponse.ok("Verification evaluated", result));
    }

    @GetMapping("/status")
    @Operation(summary = "Get current biometric engine status and enrollment state")
    public ResponseEntity<ApiResponse<FaceStatusResponse>> getStatus(
            @AuthenticationPrincipal SecurityUser principal) {
        var status = faceService.getStatus(principal != null ? principal.getId() : null);
        return ResponseEntity.ok(ApiResponse.ok("Biometric status retrieved", status));
    }

    @DeleteMapping("/profile")
    @Operation(summary = "Delete and sanitize enrolled biometric face template")
    public ResponseEntity<ApiResponse<String>> deleteProfile(
            @AuthenticationPrincipal SecurityUser principal) {
        faceService.deleteFaceProfile(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok("Biometric face template permanently deleted", "Deleted"));
    }
}
