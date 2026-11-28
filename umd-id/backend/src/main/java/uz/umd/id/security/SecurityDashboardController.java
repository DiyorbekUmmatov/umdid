package uz.umd.id.security;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.audit.AuditService;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.AuthResponses.SessionDto;
import uz.umd.id.dto.SecurityDtos.*;
import uz.umd.id.entity.AuthSession;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.LoginHistory;
import uz.umd.id.entity.RefreshToken;
import uz.umd.id.entity.SecurityEvent;
import uz.umd.id.entity.TrustedDevice;
import uz.umd.id.entity.User;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;
import uz.umd.id.security.risk.SecurityRiskEngine;
import uz.umd.id.security.risk.SecurityRiskEngine.RiskAssessment;
import uz.umd.id.security.risk.SecurityRiskEngine.RiskEvaluationContext;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/security")
@Tag(name = "Security & Devices", description = "Explainable risk assessment, active sessions, trusted devices, login history, and immutable security events")
public class SecurityDashboardController {

    private final AuthSessionRepository sessionRepository;
    private final TrustedDeviceRepository trustedDeviceRepository;
    private final LoginHistoryRepository loginHistoryRepository;
    private final SecurityEventRepository securityEventRepository;
    private final PasskeyCredentialRepository passkeyRepository;
    private final FaceProfileRepository faceProfileRepository;
    private final UserRepository userRepository;

    private final RefreshTokenRepository refreshTokenRepository;
    private final AuthenticationPolicyRepository policyRepository;
    private final SecurityRiskEngine securityRiskEngine;
    private final AuditService auditService;

    public SecurityDashboardController(
            AuthSessionRepository sessionRepository,
            TrustedDeviceRepository trustedDeviceRepository,
            LoginHistoryRepository loginHistoryRepository,
            SecurityEventRepository securityEventRepository,
            PasskeyCredentialRepository passkeyRepository,
            FaceProfileRepository faceProfileRepository,
            UserRepository userRepository) {
        this(
                sessionRepository,
                trustedDeviceRepository,
                loginHistoryRepository,
                securityEventRepository,
                passkeyRepository,
                faceProfileRepository,
                userRepository,
                null,
                null,
                new SecurityRiskEngine(),
                null
        );
    }

    @Autowired
    public SecurityDashboardController(
            AuthSessionRepository sessionRepository,
            TrustedDeviceRepository trustedDeviceRepository,
            LoginHistoryRepository loginHistoryRepository,
            SecurityEventRepository securityEventRepository,
            PasskeyCredentialRepository passkeyRepository,
            FaceProfileRepository faceProfileRepository,
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            AuthenticationPolicyRepository policyRepository,
            SecurityRiskEngine securityRiskEngine,
            AuditService auditService) {
        this.sessionRepository = sessionRepository;
        this.trustedDeviceRepository = trustedDeviceRepository;
        this.loginHistoryRepository = loginHistoryRepository;
        this.securityEventRepository = securityEventRepository;
        this.passkeyRepository = passkeyRepository;
        this.faceProfileRepository = faceProfileRepository;
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.policyRepository = policyRepository;
        this.securityRiskEngine = securityRiskEngine != null ? securityRiskEngine : new SecurityRiskEngine();
        this.auditService = auditService;
    }

    @GetMapping("/overview")
    @Operation(summary = "Get high-level security score, risk posture, and recommendations")
    @Transactional(readOnly = true)
    public ResponseEntity<ApiResponse<SecurityOverviewDto>> getSecurityOverview(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestParam(value = "deviceFingerprint", required = false) String deviceFingerprint,
            HttpServletRequest servletRequest) {
        UUID userId = principal.getId();
        User user = userRepository.findById(userId).orElseThrow();

        long passkeyCount = passkeyRepository.countByUserIdAndRevokedAtIsNull(userId);
        boolean hasPasskeys = passkeyCount > 0;
        boolean hasFace = faceProfileRepository.existsByUserIdAndRevokedAtIsNull(userId);
        List<AuthSession> sessions = sessionRepository.findAllByUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(userId);
        List<TrustedDevice> devices = trustedDeviceRepository.findAllByUserIdOrderByLastSeenAtDesc(userId);

        int trustedDevices = (int) devices.stream().filter(d -> d.isTrusted() && d.getRevokedAt() == null).count();
        int untrustedDevices = devices.size() - trustedDevices;

        AuthenticationPolicy policy = resolvePolicy(user);
        RiskAssessment risk = assessRequestRisk(user, policy, servletRequest, deviceFingerprint, devices, passkeyCount, hasFace);

        int score = 40;
        List<String> recs = new ArrayList<>();

        if (user.isEmailVerified()) {
            score += 15;
        } else {
            recs.add("Verify your email address to protect account recovery.");
        }

        if (hasPasskeys) {
            score += 25;
        } else {
            recs.add("Register a Passkey (Touch ID, Face ID, or Windows Hello) for phishing-resistant login.");
        }

        if (hasFace) {
            score += 20;
        } else {
            recs.add("Enroll your camera-based Face Recognition for seamless biometric access.");
        }

        if (untrustedDevices > 0) {
            recs.add("Review " + untrustedDevices + " unrecognized or untrusted device(s) on your Devices page.");
            score = Math.max(20, score - Math.min(15, untrustedDevices * 5));
        }

        SecurityOverviewDto overview = new SecurityOverviewDto(
                score,
                hasPasskeys,
                (int) passkeyCount,
                hasFace,
                user.isEmailVerified(),
                sessions.size(),
                recs,
                trustedDevices,
                untrustedDevices,
                risk.riskScore(),
                risk.riskLevel(),
                risk.policyMode()
        );

        return ResponseEntity.ok(ApiResponse.ok("Security overview loaded", overview));
    }

    @GetMapping("/risk-assessment")
    @Operation(summary = "Compute explainable Phase 5 security risk assessment and active policy posture")
    @Transactional(readOnly = true)
    public ResponseEntity<ApiResponse<SecurityRiskAssessmentDto>> getRiskAssessment(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestParam(value = "deviceFingerprint", required = false) String deviceFingerprint,
            HttpServletRequest servletRequest) {
        UUID userId = principal.getId();
        User user = userRepository.findById(userId).orElseThrow();

        long passkeyCount = passkeyRepository.countByUserIdAndRevokedAtIsNull(userId);
        boolean hasFace = faceProfileRepository.existsByUserIdAndRevokedAtIsNull(userId);
        List<AuthSession> sessions = sessionRepository.findAllByUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(userId);
        List<TrustedDevice> devices = trustedDeviceRepository.findAllByUserIdOrderByLastSeenAtDesc(userId);

        int trustedDevices = (int) devices.stream().filter(d -> d.isTrusted() && d.getRevokedAt() == null).count();
        int untrustedOrRevoked = devices.size() - trustedDevices;

        AuthenticationPolicy policy = resolvePolicy(user);
        RiskAssessment risk = assessRequestRisk(user, policy, servletRequest, deviceFingerprint, devices, passkeyCount, hasFace);

        long recentFailures24h = loginHistoryRepository.countByUserIdAndSuccessFalseAndCreatedAtAfter(
                userId, Instant.now().minus(24, ChronoUnit.HOURS));
        long highRiskEvents = securityEventRepository.findTop30ByUserIdOrderByCreatedAtDesc(userId).stream()
                .filter(e -> "HIGH".equalsIgnoreCase(e.getSeverity()) || "CRITICAL".equalsIgnoreCase(e.getSeverity()))
                .count();

        List<RiskFactorDto> factorDtos = risk.factors().stream()
                .map(f -> new RiskFactorDto(f.code(), f.weight(), f.severity(), f.description()))
                .toList();

        List<String> recommendations = new ArrayList<>();
        if (passkeyCount == 0) {
            recommendations.add("Enroll a hardware-backed Passkey so high-risk password escalation can step up seamlessly.");
        }
        if (untrustedOrRevoked > 0) {
            recommendations.add("Approve recognized devices you own or revoke unfamiliar devices.");
        }
        if (recentFailures24h > 0) {
            recommendations.add("Monitor Activity Logs: " + recentFailures24h + " failed sign-in attempt(s) recorded in the last 24 hours.");
        }
        if ("STANDARD".equalsIgnoreCase(risk.policyMode())) {
            recommendations.add("Tenant policy is STANDARD; upgrading to ADVANCED or HIGH_SECURITY enforces automatic MFA escalation on anomalies.");
        }

        SecurityRiskAssessmentDto dto = new SecurityRiskAssessmentDto(
                risk.riskScore(),
                risk.riskLevel(),
                risk.decision(),
                risk.policyMode(),
                risk.allowPasswordFallback(),
                sessions.size(),
                trustedDevices,
                untrustedOrRevoked,
                (int) passkeyCount,
                hasFace,
                recentFailures24h,
                highRiskEvents,
                factorDtos,
                recommendations
        );

        return ResponseEntity.ok(ApiResponse.ok("Explainable risk assessment calculated", dto));
    }

    @GetMapping("/sessions")
    @Operation(summary = "List all active authenticated sessions for current user")
    public ResponseEntity<ApiResponse<List<SessionDto>>> getSessions(
            @AuthenticationPrincipal SecurityUser principal) {
        List<SessionDto> sessions = sessionRepository.findAllByUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(principal.getId())
                .stream()
                .map(s -> new SessionDto(
                        s.getId(),
                        s.getDeviceName(),
                        s.getIpAddress(),
                        s.getUserAgent(),
                        false,
                        s.getLastActiveAt(),
                        s.getExpiresAt(),
                        s.getRiskScore(),
                        s.getRiskLevel(),
                        s.getTokenFamilyId()
                ))
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Active sessions retrieved", sessions));
    }

    @DeleteMapping("/sessions/{id}")
    @Operation(summary = "Revoke an active session and invalidate its refresh token family")
    @Transactional
    public ResponseEntity<ApiResponse<String>> revokeSession(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable("id") UUID sessionId,
            HttpServletRequest servletRequest) {
        AuthSession session = sessionRepository.findById(sessionId)
                .orElseThrow(() -> new ResourceNotFoundException("Session not found"));

        if (!session.getUser().getId().equals(principal.getId())) {
            throw new UnauthorizedException("Cannot revoke session of another user");
        }

        Instant now = Instant.now();
        session.setRevokedAt(now);
        session.setRevokedReason("REVOKED_BY_USER");
        sessionRepository.save(session);

        revokeRefreshTokensForSession(sessionId, session.getTokenFamilyId(), "SESSION_REVOKED", now);

        if (auditService != null) {
            auditService.logSecurityEvent(
                    session.getUser(),
                    "SESSION_REVOKED",
                    "User revoked session " + sessionId + " (" + session.getDeviceName() + ")",
                    "INFO",
                    servletRequest != null ? servletRequest.getRemoteAddr() : null,
                    servletRequest != null ? servletRequest.getHeader(HttpHeaders.USER_AGENT) : null
            );
        }
        return ResponseEntity.ok(ApiResponse.ok("Session revoked successfully", "Revoked"));
    }

    @PostMapping("/logout-all")
    @Operation(summary = "Revoke all active sessions and refresh tokens across every device")
    @Transactional
    public ResponseEntity<ApiResponse<String>> logoutAll(
            @AuthenticationPrincipal SecurityUser principal,
            HttpServletRequest servletRequest) {
        Instant now = Instant.now();
        sessionRepository.findAllByUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(principal.getId())
                .forEach(s -> {
                    s.setRevokedAt(now);
                    s.setRevokedReason("LOGOUT_ALL");
                    sessionRepository.save(s);
                });

        if (refreshTokenRepository != null) {
            List<RefreshToken> activeTokens = refreshTokenRepository.findAllByUserIdAndRevokedAtIsNull(principal.getId());
            if (activeTokens != null && !activeTokens.isEmpty()) {
                for (RefreshToken rt : activeTokens) {
                    rt.setRevokedAt(now);
                    rt.setRevokedReason("LOGOUT_ALL");
                }
                refreshTokenRepository.saveAll(activeTokens);
            }
        }

        if (auditService != null) {
            userRepository.findById(principal.getId()).ifPresent(user ->
                    auditService.logSecurityEvent(
                            user,
                            "ALL_SESSIONS_REVOKED",
                            "User executed global logout across all active sessions and refresh token families",
                            "WARNING",
                            servletRequest != null ? servletRequest.getRemoteAddr() : null,
                            servletRequest != null ? servletRequest.getHeader(HttpHeaders.USER_AGENT) : null
                    )
            );
        }
        return ResponseEntity.ok(ApiResponse.ok("All sessions revoked", "Logged out from all devices"));
    }

    @GetMapping("/devices")
    @Operation(summary = "List registered, trusted, and revoked devices")
    public ResponseEntity<ApiResponse<List<DeviceDto>>> getDevices(
            @AuthenticationPrincipal SecurityUser principal) {
        List<DeviceDto> devices = trustedDeviceRepository.findAllByUserIdOrderByLastSeenAtDesc(principal.getId())
                .stream()
                .map(SecurityDashboardController::toDeviceDto)
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Devices retrieved", devices));
    }

    @PostMapping("/devices/{id}/trust")
    @Operation(summary = "Explicitly approve and trust a recognized device")
    @Transactional
    public ResponseEntity<ApiResponse<DeviceDto>> trustDevice(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable("id") UUID deviceId,
            HttpServletRequest servletRequest) {
        TrustedDevice device = trustedDeviceRepository.findById(deviceId)
                .orElseThrow(() -> new ResourceNotFoundException("Device not found"));
        if (!device.getUser().getId().equals(principal.getId())) {
            throw new UnauthorizedException("Cannot manage device belonging to another user");
        }

        Instant now = Instant.now();
        device.setTrusted(true);
        device.setTrustLevel("TRUSTED");
        device.setApprovedAt(now);
        device.setRevokedAt(null);
        trustedDeviceRepository.save(device);

        if (auditService != null) {
            auditService.logSecurityEvent(
                    device.getUser(),
                    "DEVICE_TRUST_APPROVED",
                    "User approved trust for device: " + device.getDeviceName() + " (" + device.getDeviceFingerprint() + ")",
                    "INFO",
                    servletRequest != null ? servletRequest.getRemoteAddr() : null,
                    servletRequest != null ? servletRequest.getHeader(HttpHeaders.USER_AGENT) : null
            );
        }
        return ResponseEntity.ok(ApiResponse.ok("Device trusted", toDeviceDto(device)));
    }

    @PostMapping("/devices/{id}/untrust")
    @Operation(summary = "Mark a device untrusted so future logins trigger elevated risk and MFA escalation")
    @Transactional
    public ResponseEntity<ApiResponse<DeviceDto>> untrustDevice(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable("id") UUID deviceId,
            HttpServletRequest servletRequest) {
        TrustedDevice device = trustedDeviceRepository.findById(deviceId)
                .orElseThrow(() -> new ResourceNotFoundException("Device not found"));
        if (!device.getUser().getId().equals(principal.getId())) {
            throw new UnauthorizedException("Cannot manage device belonging to another user");
        }

        Instant now = Instant.now();
        device.setTrusted(false);
        device.setTrustLevel("UNTRUSTED");
        device.setRevokedAt(now);
        trustedDeviceRepository.save(device);

        if (auditService != null) {
            auditService.logSecurityEvent(
                    device.getUser(),
                    "DEVICE_UNTRUSTED",
                    "User revoked trust for device: " + device.getDeviceName() + " (" + device.getDeviceFingerprint() + ")",
                    "WARNING",
                    servletRequest != null ? servletRequest.getRemoteAddr() : null,
                    servletRequest != null ? servletRequest.getHeader(HttpHeaders.USER_AGENT) : null
            );
        }
        return ResponseEntity.ok(ApiResponse.ok("Device marked untrusted", toDeviceDto(device)));
    }

    @DeleteMapping("/devices/{id}")
    @Operation(summary = "Revoke a trusted device and block automatic silent recognition")
    @Transactional
    public ResponseEntity<ApiResponse<String>> revokeDevice(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable("id") UUID deviceId,
            HttpServletRequest servletRequest) {
        TrustedDevice device = trustedDeviceRepository.findById(deviceId)
                .orElseThrow(() -> new ResourceNotFoundException("Device not found"));
        if (!device.getUser().getId().equals(principal.getId())) {
            throw new UnauthorizedException("Cannot revoke device belonging to another user");
        }

        Instant now = Instant.now();
        device.setTrusted(false);
        device.setTrustLevel("REVOKED");
        device.setRevokedAt(now);
        trustedDeviceRepository.save(device);

        if (auditService != null) {
            auditService.logSecurityEvent(
                    device.getUser(),
                    "DEVICE_REVOKED",
                    "User permanently revoked trusted status for device: " + device.getDeviceName(),
                    "WARNING",
                    servletRequest != null ? servletRequest.getRemoteAddr() : null,
                    servletRequest != null ? servletRequest.getHeader(HttpHeaders.USER_AGENT) : null
            );
        }
        return ResponseEntity.ok(ApiResponse.ok("Device trust revoked", "Revoked"));
    }

    @GetMapping("/login-history")
    @Operation(summary = "Retrieve recent login history records with explainable risk factors")
    public ResponseEntity<ApiResponse<List<LoginHistoryDto>>> getLoginHistory(
            @AuthenticationPrincipal SecurityUser principal) {
        List<LoginHistoryDto> history = loginHistoryRepository.findTop30ByUserIdOrderByCreatedAtDesc(principal.getId())
                .stream()
                .map(h -> new LoginHistoryDto(
                        h.getId(),
                        h.getAuthMethod(),
                        h.isSuccess(),
                        h.getFailureReason(),
                        h.getIpAddress(),
                        h.getUserAgent(),
                        h.getLocation(),
                        h.getCreatedAt(),
                        h.getRiskScore(),
                        h.getRiskLevel(),
                        h.getRiskFactors(),
                        h.getDeviceFingerprint(),
                        h.isEscalated()
                ))
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Login history retrieved", history));
    }

    @GetMapping("/events")
    @Operation(summary = "Retrieve immutable security events and audit log")
    public ResponseEntity<ApiResponse<List<SecurityEventDto>>> getSecurityEvents(
            @AuthenticationPrincipal SecurityUser principal) {
        List<SecurityEventDto> events = securityEventRepository.findTop30ByUserIdOrderByCreatedAtDesc(principal.getId())
                .stream()
                .map(e -> new SecurityEventDto(
                        e.getId(),
                        e.getEventType(),
                        e.getDescription(),
                        e.getSeverity(),
                        e.getIpAddress(),
                        e.getCreatedAt(),
                        e.getMetadataJson()
                ))
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Security events retrieved", events));
    }

    private AuthenticationPolicy resolvePolicy(User user) {
        if (policyRepository == null || user.getProject() == null) {
            return null;
        }
        return policyRepository.findByProjectId(user.getProject().getId()).orElse(null);
    }

    private RiskAssessment assessRequestRisk(
            User user,
            AuthenticationPolicy policy,
            HttpServletRequest servletRequest,
            String deviceFingerprint,
            List<TrustedDevice> devices,
            long passkeyCount,
            boolean hasFace) {
        String ip = servletRequest != null ? servletRequest.getRemoteAddr() : null;
        String ua = servletRequest != null ? servletRequest.getHeader(HttpHeaders.USER_AGENT) : null;
        TrustedDevice matched = (deviceFingerprint != null && !deviceFingerprint.isBlank())
                ? devices.stream().filter(d -> deviceFingerprint.equals(d.getDeviceFingerprint())).findFirst().orElse(null)
                : (devices.isEmpty() ? null : devices.get(0));

        LoginHistory lastSuccess = loginHistoryRepository.findFirstByUserIdAndSuccessTrueOrderByCreatedAtDesc(user.getId()).orElse(null);
        Instant windowStart = Instant.now().minus(15, ChronoUnit.MINUTES);
        long recentUserFailures = loginHistoryRepository.countByUserIdAndSuccessFalseAndCreatedAtAfter(user.getId(), windowStart);
        long recentIpFailures = (ip != null && !ip.isBlank())
                ? loginHistoryRepository.countByIpAddressAndSuccessFalseAndCreatedAtAfter(ip, windowStart)
                : 0L;

        return securityRiskEngine.evaluate(new RiskEvaluationContext(
                user,
                "SESSION_POSTURE",
                ip,
                ua,
                deviceFingerprint != null && !deviceFingerprint.isBlank()
                        ? deviceFingerprint
                        : (matched != null ? matched.getDeviceFingerprint() : null),
                matched,
                !devices.isEmpty(),
                lastSuccess != null,
                lastSuccess,
                recentUserFailures,
                recentIpFailures,
                passkeyCount > 0,
                hasFace,
                policy
        ));
    }

    private void revokeRefreshTokensForSession(UUID sessionId, UUID familyId, String reason, Instant now) {
        if (refreshTokenRepository == null) return;
        List<RefreshToken> sessionTokens = refreshTokenRepository.findAllBySessionIdAndRevokedAtIsNull(sessionId);
        if (sessionTokens != null && !sessionTokens.isEmpty()) {
            for (RefreshToken rt : sessionTokens) {
                rt.setRevokedAt(now);
                rt.setRevokedReason(reason);
            }
            refreshTokenRepository.saveAll(sessionTokens);
        }
        if (familyId != null) {
            List<RefreshToken> familyTokens = refreshTokenRepository.findAllByFamilyIdAndRevokedAtIsNull(familyId);
            if (familyTokens != null && !familyTokens.isEmpty()) {
                for (RefreshToken rt : familyTokens) {
                    rt.setRevokedAt(now);
                    rt.setRevokedReason(reason);
                }
                refreshTokenRepository.saveAll(familyTokens);
            }
        }
    }

    private static DeviceDto toDeviceDto(TrustedDevice d) {
        return new DeviceDto(
                d.getId(),
                d.getDeviceName(),
                d.getOperatingSystem(),
                d.getBrowser(),
                d.getLastIp(),
                d.isTrusted(),
                d.getLastSeenAt(),
                d.getTrustLevel(),
                d.getApprovedAt(),
                d.getRevokedAt(),
                d.getDeviceFingerprint()
        );
    }
}
