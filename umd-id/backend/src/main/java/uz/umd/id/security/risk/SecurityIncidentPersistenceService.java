package uz.umd.id.security.risk;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.AuthSession;
import uz.umd.id.entity.LoginHistory;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.RefreshToken;
import uz.umd.id.entity.SecurityEvent;
import uz.umd.id.entity.User;
import uz.umd.id.repository.AuthSessionRepository;
import uz.umd.id.repository.LoginHistoryRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.RefreshTokenRepository;
import uz.umd.id.repository.SecurityEventRepository;
import uz.umd.id.repository.UserRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Commits critical Phase 5 security state mutations and immutable audit events in independent
 * REQUIRES_NEW transactions so callers that subsequently throw 401/403 exceptions
 * never roll back token family revocations, lockout counters, or forensic alerts.
 */
@Service
public class SecurityIncidentPersistenceService {

    private static final Logger log = LoggerFactory.getLogger(SecurityIncidentPersistenceService.class);

    private final RefreshTokenRepository refreshTokenRepository;
    private final AuthSessionRepository sessionRepository;
    private final LoginHistoryRepository loginHistoryRepository;
    private final SecurityEventRepository securityEventRepository;
    private final UserRepository userRepository;
    private final ProjectRepository projectRepository;

    public SecurityIncidentPersistenceService(
            RefreshTokenRepository refreshTokenRepository,
            AuthSessionRepository sessionRepository,
            LoginHistoryRepository loginHistoryRepository,
            SecurityEventRepository securityEventRepository,
            UserRepository userRepository,
            ProjectRepository projectRepository) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.sessionRepository = sessionRepository;
        this.loginHistoryRepository = loginHistoryRepository;
        this.securityEventRepository = securityEventRepository;
        this.userRepository = userRepository;
        this.projectRepository = projectRepository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordReuseAttackAndRevokeFamily(
            UUID replayedTokenId,
            UUID familyId,
            UUID sessionId,
            UUID userId,
            UUID projectId,
            String ipAddress,
            String userAgent) {
        Instant now = Instant.now();

        int revokedTokensCount = 0;
        if (familyId != null) {
            List<RefreshToken> familyTokens = refreshTokenRepository.findAllByFamilyIdAndRevokedAtIsNull(familyId);
            for (RefreshToken rt : familyTokens) {
                rt.setRevokedAt(now);
                rt.setRevokedReason("REFRESH_TOKEN_REUSE_DETECTED");
            }
            if (!familyTokens.isEmpty()) {
                refreshTokenRepository.saveAll(familyTokens);
                revokedTokensCount = familyTokens.size();
            }
        }

        if (sessionId != null) {
            sessionRepository.findById(sessionId).ifPresent(s -> {
                if (s.getRevokedAt() == null) {
                    s.setRevokedAt(now);
                    s.setRevokedReason("REFRESH_TOKEN_REUSE_DETECTED");
                    sessionRepository.save(s);
                }
            });
            List<RefreshToken> sessionTokens = refreshTokenRepository.findAllBySessionIdAndRevokedAtIsNull(sessionId);
            for (RefreshToken rt : sessionTokens) {
                rt.setRevokedAt(now);
                rt.setRevokedReason("REFRESH_TOKEN_REUSE_DETECTED");
            }
            if (!sessionTokens.isEmpty()) {
                refreshTokenRepository.saveAll(sessionTokens);
                revokedTokensCount += sessionTokens.size();
            }
        }

        if (familyId != null) {
            List<AuthSession> familySessions = sessionRepository.findAllByTokenFamilyIdAndRevokedAtIsNull(familyId);
            for (AuthSession s : familySessions) {
                s.setRevokedAt(now);
                s.setRevokedReason("REFRESH_TOKEN_REUSE_DETECTED");
            }
            if (!familySessions.isEmpty()) {
                sessionRepository.saveAll(familySessions);
            }
        }

        User user = userId != null ? userRepository.findById(userId).orElse(null) : null;
        Project project = resolveProject(projectId, user);
        if (project != null) {
            String metadata = String.format(
                    "{\"familyId\":\"%s\",\"sessionId\":\"%s\",\"replayedTokenId\":\"%s\",\"revokedSiblingTokens\":%d}",
                    familyId, sessionId, replayedTokenId, revokedTokensCount
            );
            SecurityEvent event = new SecurityEvent(
                    project,
                    user,
                    "REFRESH_TOKEN_REUSE_DETECTED",
                    "Previously rotated refresh token was replayed; entire session family (" + familyId + ") revoked immediately.",
                    "CRITICAL",
                    ipAddress,
                    userAgent
            );
            event.setMetadataJson(metadata);
            securityEventRepository.save(event);
        }

        log.error("SECURITY ALERT: Refresh token reuse detected for user={} family={} replayedToken={} revokedSiblings={}",
                userId, familyId, replayedTokenId, revokedTokensCount);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordEscalatedLoginAttempt(
            UUID projectId,
            UUID userId,
            String emailAttempted,
            String authMethod,
            String failureReason,
            String ipAddress,
            String userAgent,
            String deviceFingerprint,
            SecurityRiskEngine.RiskAssessment assessment,
            String eventType,
            String severity) {
        User user = userId != null ? userRepository.findById(userId).orElse(null) : null;
        Project project = resolveProject(projectId, user);
        if (project == null) {
            return;
        }

        LoginHistory lh = new LoginHistory(
                project,
                user,
                emailAttempted,
                authMethod,
                false,
                failureReason,
                ipAddress,
                userAgent,
                assessment.resolvedLocation()
        );
        lh.setRiskScore(assessment.riskScore());
        lh.setRiskLevel(assessment.riskLevel());
        lh.setRiskFactors(assessment.factorsSummary());
        lh.setDeviceFingerprint(deviceFingerprint);
        lh.setEscalated(true);
        loginHistoryRepository.save(lh);

        SecurityEvent event = new SecurityEvent(
                project,
                user,
                eventType,
                "MFA step-up escalation triggered (" + assessment.decision() + ", risk="
                        + assessment.riskScore() + " [" + assessment.riskLevel() + "]): " + assessment.factorsSummary(),
                severity,
                ipAddress,
                userAgent
        );
        event.setMetadataJson(String.format(
                "{\"riskScore\":%d,\"riskLevel\":\"%s\",\"policyMode\":\"%s\",\"authMethod\":\"%s\"}",
                assessment.riskScore(), assessment.riskLevel(), assessment.policyMode(), authMethod
        ));
        securityEventRepository.save(event);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFailedPasswordAttempt(
            UUID projectId,
            UUID userId,
            String identifier,
            String ipAddress,
            String userAgent,
            String deviceFingerprint,
            int lockoutThreshold) {
        User user = userId != null ? userRepository.findById(userId).orElse(null) : null;
        Project project = resolveProject(projectId, user);
        int threshold = lockoutThreshold > 0 ? lockoutThreshold : 5;

        int updatedAttempts = 0;
        Instant lockedUntil = null;
        if (user != null) {
            updatedAttempts = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(updatedAttempts);
            if (updatedAttempts >= threshold) {
                lockedUntil = Instant.now().plusSeconds(900);
                user.setLockedUntil(lockedUntil);
            }
            userRepository.save(user);
        }

        if (project != null) {
            LoginHistory lh = new LoginHistory(
                    project,
                    user,
                    identifier,
                    "PASSWORD",
                    false,
                    "Incorrect password",
                    ipAddress,
                    userAgent,
                    SecurityRiskEngine.resolveApproximateLocation(SecurityRiskEngine.normalizeIp(ipAddress))
            );
            lh.setDeviceFingerprint(deviceFingerprint);
            lh.setRiskScore(updatedAttempts >= 3 ? 30 : 15);
            lh.setRiskLevel(updatedAttempts >= 3 ? "MEDIUM" : "LOW");
            lh.setRiskFactors("INCORRECT_PASSWORD_ATTEMPT(attempt=" + Math.max(1, updatedAttempts) + ")");
            loginHistoryRepository.save(lh);

            if (lockedUntil != null) {
                SecurityEvent lockEvent = new SecurityEvent(
                        project,
                        user,
                        "ACCOUNT_LOCKED_BRUTE_FORCE",
                        "Account temporarily locked for 15 minutes after " + updatedAttempts + " failed password attempts.",
                        "HIGH",
                        ipAddress,
                        userAgent
                );
                securityEventRepository.save(lockEvent);
            } else if (updatedAttempts >= 3) {
                SecurityEvent warnEvent = new SecurityEvent(
                        project,
                        user,
                        "REPEATED_FAILED_LOGINS",
                        updatedAttempts + " consecutive failed password attempts recorded.",
                        "WARNING",
                        ipAddress,
                        userAgent
                );
                securityEventRepository.save(warnEvent);
            }
        }
    }

    private Project resolveProject(UUID projectId, User user) {
        if (user != null && user.getProject() != null) {
            return user.getProject();
        }
        if (projectId != null) {
            return projectRepository.findById(projectId).orElse(null);
        }
        return projectRepository.findAll().stream().findFirst().orElse(null);
    }
}
