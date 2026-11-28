package uz.umd.id.core.tenant;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.dto.SecurityDtos.LoginHistoryDto;
import uz.umd.id.dto.SecurityDtos.SecurityEventDto;
import uz.umd.id.dto.TenantDtos.ProjectAnalyticsResponse;
import uz.umd.id.dto.TenantDtos.ProjectSessionSummaryDto;
import uz.umd.id.entity.AuthSession;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.RefreshToken;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.repository.*;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

/**
 * Phase 7 Project Portal Service providing tenant-scoped usage analytics,
 * active session monitoring, administrative session revocation, and security audit streams.
 */
@Service
public class ProjectAnalyticsService {

    private final ProjectRepository projectRepository;
    private final AuthenticationPolicyRepository policyRepository;
    private final UserRepository userRepository;
    private final AuthSessionRepository sessionRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasskeyCredentialRepository passkeyRepository;
    private final FaceProfileRepository faceProfileRepository;
    private final ProjectCredentialRepository credentialRepository;
    private final ProjectOriginRepository originRepository;
    private final LoginHistoryRepository loginHistoryRepository;
    private final SecurityEventRepository securityEventRepository;

    public ProjectAnalyticsService(
            ProjectRepository projectRepository,
            AuthenticationPolicyRepository policyRepository,
            UserRepository userRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasskeyCredentialRepository passkeyRepository,
            FaceProfileRepository faceProfileRepository,
            ProjectCredentialRepository credentialRepository,
            ProjectOriginRepository originRepository,
            LoginHistoryRepository loginHistoryRepository,
            SecurityEventRepository securityEventRepository) {
        this.projectRepository = projectRepository;
        this.policyRepository = policyRepository;
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passkeyRepository = passkeyRepository;
        this.faceProfileRepository = faceProfileRepository;
        this.credentialRepository = credentialRepository;
        this.originRepository = originRepository;
        this.loginHistoryRepository = loginHistoryRepository;
        this.securityEventRepository = securityEventRepository;
    }

    @Transactional(readOnly = true)
    public ProjectAnalyticsResponse getProjectAnalytics(UUID projectId) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found"));
        String policyMode = policyRepository.findByProjectId(projectId)
                .map(AuthenticationPolicy::getPolicyMode)
                .orElse("STANDARD");

        Instant last24h = Instant.now().minus(24, ChronoUnit.HOURS);
        Instant last7d = Instant.now().minus(7, ChronoUnit.DAYS);

        long totalUsers = userRepository.countByProjectId(projectId);
        long activeSessionsCount = sessionRepository.countByProjectIdAndRevokedAtIsNull(projectId);
        long enrolledPasskeys = passkeyRepository.countByProjectIdAndRevokedAtIsNull(projectId);
        long enrolledFaces = faceProfileRepository.countByProjectIdAndRevokedAtIsNull(projectId);
        long activeApiKeys = credentialRepository.findAllByProjectIdAndRevokedAtIsNull(projectId).size();
        long allowedOriginsCount = originRepository.findAllByProjectId(projectId).size();

        long logins24h = loginHistoryRepository.countByProjectIdAndCreatedAtAfter(projectId, last24h);
        long successfulLogins24h = loginHistoryRepository.countByProjectIdAndSuccessTrueAndCreatedAtAfter(projectId, last24h);
        long failedLogins24h = loginHistoryRepository.countByProjectIdAndSuccessFalseAndCreatedAtAfter(projectId, last24h);
        long securityEvents7d = securityEventRepository.countByProjectIdAndCreatedAtAfter(projectId, last7d);
        long highRiskEvents7d = securityEventRepository.countByProjectIdAndSeverityInAndCreatedAtAfter(
                projectId, List.of("HIGH", "CRITICAL"), last7d);

        List<ProjectSessionSummaryDto> sessions = sessionRepository
                .findTop30ByProjectIdAndRevokedAtIsNullOrderByLastActiveAtDesc(projectId)
                .stream()
                .map(s -> new ProjectSessionSummaryDto(
                        s.getId(),
                        s.getUser().getId(),
                        s.getUser().getEmail(),
                        s.getDeviceName(),
                        s.getIpAddress(),
                        s.getRiskScore(),
                        s.getRiskLevel(),
                        s.getLastActiveAt(),
                        s.getExpiresAt()
                ))
                .toList();

        List<LoginHistoryDto> logins = loginHistoryRepository.findTop30ByProjectIdOrderByCreatedAtDesc(projectId)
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

        List<SecurityEventDto> events = securityEventRepository.findTop30ByProjectIdOrderByCreatedAtDesc(projectId)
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

        return new ProjectAnalyticsResponse(
                project.getId(),
                project.getName(),
                project.getEnvironment(),
                policyMode,
                totalUsers,
                activeSessionsCount,
                enrolledPasskeys,
                enrolledFaces,
                activeApiKeys,
                allowedOriginsCount,
                logins24h,
                successfulLogins24h,
                failedLogins24h,
                securityEvents7d,
                highRiskEvents7d,
                sessions,
                logins,
                events
        );
    }

    @Transactional
    public void revokeProjectSession(UUID projectId, UUID sessionId) {
        AuthSession session = sessionRepository.findByIdAndProjectId(sessionId, projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Session not found in project"));
        if (!session.getProject().getId().equals(projectId)) {
            throw new TenantAccessDeniedException("Session does not belong to specified project");
        }
        Instant now = Instant.now();
        if (session.getRevokedAt() == null) {
            session.setRevokedAt(now);
            session.setRevokedReason("ADMIN_REVOKED");
            sessionRepository.save(session);
        }
        List<RefreshToken> activeTokens = refreshTokenRepository.findAllBySessionIdAndRevokedAtIsNull(sessionId);
        if (!activeTokens.isEmpty()) {
            for (RefreshToken rt : activeTokens) {
                rt.setRevokedAt(now);
                rt.setRevokedReason("ADMIN_REVOKED");
            }
            refreshTokenRepository.saveAll(activeTokens);
        }
    }
}
