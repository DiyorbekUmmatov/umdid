package uz.umd.id.recovery;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.RecoveryAttempt;
import uz.umd.id.entity.SecurityEvent;
import uz.umd.id.entity.User;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.RecoveryAttemptRepository;
import uz.umd.id.repository.SecurityEventRepository;
import uz.umd.id.repository.UserRepository;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

/**
 * Enforces sliding-window abuse rate limiting and commits forensic recovery telemetry
 * inside independent REQUIRES_NEW transactions so 429/403/401 rejections never lose audit history.
 */
@Service
public class RecoveryRateLimitAndAuditService {

    private static final Logger log = LoggerFactory.getLogger(RecoveryRateLimitAndAuditService.class);

    private final RecoveryAttemptRepository attemptRepository;
    private final SecurityEventRepository securityEventRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final int maxAttemptsPerWindow;
    private final int windowMinutes;
    private final int maxGenerationsPerDay;

    public RecoveryRateLimitAndAuditService(
            RecoveryAttemptRepository attemptRepository,
            SecurityEventRepository securityEventRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository,
            @Value("${app.recovery.max-attempts-per-window:5}") int maxAttemptsPerWindow,
            @Value("${app.recovery.window-minutes:15}") int windowMinutes,
            @Value("${app.recovery.max-generations-per-day:5}") int maxGenerationsPerDay) {
        this.attemptRepository = attemptRepository;
        this.securityEventRepository = securityEventRepository;
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
        this.maxAttemptsPerWindow = Math.max(1, maxAttemptsPerWindow);
        this.windowMinutes = Math.max(1, windowMinutes);
        this.maxGenerationsPerDay = Math.max(1, maxGenerationsPerDay);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, noRollbackFor = RecoveryRateLimitException.class)
    public void assertNotRateLimited(
            UUID projectId,
            UUID userId,
            String emailAttempted,
            String ipAddress,
            String attemptType,
            AuthenticationPolicy policy) {
        boolean isHighSec = policy != null && "HIGH_SECURITY".equalsIgnoreCase(policy.getPolicyMode());
        int limit = isHighSec ? Math.min(maxAttemptsPerWindow, 3) : maxAttemptsPerWindow;
        Instant windowStart = Instant.now().minus(windowMinutes, ChronoUnit.MINUTES);

        String normalizedEmail = emailAttempted != null ? emailAttempted.trim().toLowerCase() : null;
        long emailFailures = countScopedEmailFailures(projectId, normalizedEmail, windowStart);
        long ipFailures = countScopedIpFailures(projectId, ipAddress, windowStart);

        if (emailFailures >= limit || ipFailures >= limit) {
            String scope = emailFailures >= limit ? "EMAIL" : "IP";
            User user = userId != null ? userRepository.findById(userId).orElse(null) : null;
            Project project = resolveProject(projectId, user);

            RecoveryAttempt attempt = new RecoveryAttempt();
            attempt.setProject(project);
            attempt.setUser(user);
            attempt.setEmailAttempted(normalizedEmail);
            attempt.setIpAddress(ipAddress);
            attempt.setAttemptType(attemptType);
            attempt.setSuccess(false);
            attempt.setRateLimited(true);
            attempt.setFailureReason("RATE_LIMIT_EXCEEDED_" + scope);
            attemptRepository.save(attempt);

            if (project != null) {
                String severity = (emailFailures >= limit + 2 || ipFailures >= limit + 2) ? "CRITICAL" : "HIGH";
                SecurityEvent event = new SecurityEvent(
                        project,
                        user,
                        "RECOVERY_RATE_LIMIT_EXCEEDED",
                        "Recovery abuse rate limit triggered (" + scope + ", window=" + windowMinutes
                                + "m, emailFailures=" + emailFailures + ", ipFailures=" + ipFailures + ")",
                        severity,
                        ipAddress,
                        null
                );
                event.setMetadataJson(String.format(
                        "{\"scope\":\"%s\",\"attemptType\":\"%s\",\"emailFailures\":%d,\"ipFailures\":%d,\"limit\":%d}",
                        scope, attemptType, emailFailures, ipFailures, limit
                ));
                securityEventRepository.save(event);
            }

            long retryAfter = windowMinutes * 60L;
            log.warn("Recovery rate limit blocked {} (emailFailures={}, ipFailures={}, limit={})",
                    attemptType, emailFailures, ipFailures, limit);
            throw new RecoveryRateLimitException(
                    scope,
                    retryAfter,
                    "Too many failed account recovery attempts. Please wait before trying again."
            );
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, noRollbackFor = RecoveryRateLimitException.class)
    public void assertPasswordResetNotRateLimited(
            UUID projectId,
            String emailAttempted,
            String ipAddress,
            AuthenticationPolicy policy) {
        boolean isHighSec = policy != null && "HIGH_SECURITY".equalsIgnoreCase(policy.getPolicyMode());
        int limit = isHighSec ? Math.min(maxAttemptsPerWindow, 3) : maxAttemptsPerWindow;
        Instant windowStart = Instant.now().minus(windowMinutes, ChronoUnit.MINUTES);
        java.util.List<String> resetTypes = java.util.List.of("PASSWORD_RESET_REQUEST", "PASSWORD_RESET_REDEEM");

        String normalizedEmail = emailAttempted != null ? emailAttempted.trim().toLowerCase() : null;
        long emailCount = normalizedEmail != null && !normalizedEmail.isBlank()
                ? (projectId != null
                        ? attemptRepository.countByProjectIdAndAttemptTypeInAndEmailAttemptedAndCreatedAtAfter(
                                projectId, resetTypes, normalizedEmail, windowStart)
                        : attemptRepository.countByAttemptTypeInAndEmailAttemptedAndCreatedAtAfter(
                                resetTypes, normalizedEmail, windowStart))
                : 0;
        long ipCount = ipAddress != null && !ipAddress.isBlank()
                ? (projectId != null
                        ? attemptRepository.countByProjectIdAndAttemptTypeInAndIpAddressAndCreatedAtAfter(
                                projectId, resetTypes, ipAddress, windowStart)
                        : attemptRepository.countByAttemptTypeInAndIpAddressAndCreatedAtAfter(
                                resetTypes, ipAddress, windowStart))
                : 0;

        if (emailCount >= limit || ipCount >= limit) {
            String scope = emailCount >= limit ? "EMAIL" : "IP";
            Project project = resolveProject(projectId, null);

            RecoveryAttempt attempt = new RecoveryAttempt();
            attempt.setProject(project);
            attempt.setUser(null);
            attempt.setEmailAttempted(normalizedEmail);
            attempt.setIpAddress(ipAddress);
            attempt.setAttemptType("PASSWORD_RESET_REQUEST");
            attempt.setSuccess(false);
            attempt.setRateLimited(true);
            attempt.setFailureReason("RATE_LIMIT_EXCEEDED_" + scope);
            attemptRepository.save(attempt);

            if (project != null) {
                SecurityEvent event = new SecurityEvent(
                        project,
                        null,
                        "RECOVERY_RATE_LIMIT_EXCEEDED",
                        "Password reset request rate limit triggered (" + scope + ", window=" + windowMinutes + "m)",
                        "HIGH",
                        ipAddress,
                        null
                );
                securityEventRepository.save(event);
            }

            long retryAfter = windowMinutes * 60L;
            throw new RecoveryRateLimitException(
                    scope,
                    retryAfter,
                    "Too many password reset requests. Please wait before trying again."
            );
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, noRollbackFor = RecoveryRateLimitException.class)
    public void assertCodeGenerationNotRateLimited(UUID projectId, UUID userId, String ipAddress) {
        Instant windowStart = Instant.now().minus(24, ChronoUnit.HOURS);
        long count = attemptRepository.countByUserIdAndAttemptTypeAndCreatedAtAfter(userId, "GENERATE_CODES", windowStart);
        if (count >= maxGenerationsPerDay) {
            User user = userRepository.findById(userId).orElse(null);
            Project project = resolveProject(projectId, user);

            RecoveryAttempt attempt = new RecoveryAttempt();
            attempt.setProject(project);
            attempt.setUser(user);
            attempt.setEmailAttempted(user != null ? user.getEmail() : null);
            attempt.setIpAddress(ipAddress);
            attempt.setAttemptType("GENERATE_CODES");
            attempt.setSuccess(false);
            attempt.setRateLimited(true);
            attempt.setFailureReason("DAILY_GENERATION_LIMIT_EXCEEDED");
            attemptRepository.save(attempt);

            if (project != null) {
                SecurityEvent event = new SecurityEvent(
                        project,
                        user,
                        "RECOVERY_GENERATION_RATE_LIMITED",
                        "Emergency backup code rotation exceeded daily limit (" + maxGenerationsPerDay + "/24h)",
                        "HIGH",
                        ipAddress,
                        null
                );
                securityEventRepository.save(event);
            }

            throw new RecoveryRateLimitException(
                    "CODE_GENERATION",
                    3600L,
                    "Backup recovery code rotation limit reached for today."
            );
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordAttempt(
            UUID projectId,
            UUID userId,
            String emailAttempted,
            String ipAddress,
            String attemptType,
            boolean success,
            String failureReason) {
        User user = userId != null ? userRepository.findById(userId).orElse(null) : null;
        Project project = resolveProject(projectId, user);
        String normalizedEmail = emailAttempted != null ? emailAttempted.trim().toLowerCase() : null;

        RecoveryAttempt attempt = new RecoveryAttempt();
        attempt.setProject(project);
        attempt.setUser(user);
        attempt.setEmailAttempted(normalizedEmail);
        attempt.setIpAddress(ipAddress);
        attempt.setAttemptType(attemptType);
        attempt.setSuccess(success);
        attempt.setRateLimited(false);
        attempt.setFailureReason(failureReason);
        attemptRepository.save(attempt);

        if (!success && project != null) {
            Instant windowStart = Instant.now().minus(windowMinutes, ChronoUnit.MINUTES);
            long recentFails = normalizedEmail != null
                    ? countScopedEmailFailures(project.getId(), normalizedEmail, windowStart)
                    : 1;
            if (recentFails >= 3) {
                SecurityEvent warn = new SecurityEvent(
                        project,
                        user,
                        "RECOVERY_ABUSE_ALERT",
                        "Multiple failed recovery attempts detected (" + recentFails + " in " + windowMinutes + "m): " + failureReason,
                        "HIGH",
                        ipAddress,
                        null
                );
                securityEventRepository.save(warn);
            }
        }
    }

    private long countScopedEmailFailures(UUID projectId, String normalizedEmail, Instant windowStart) {
        if (normalizedEmail == null || normalizedEmail.isBlank()) {
            return 0;
        }
        return projectId != null
                ? attemptRepository.countByProjectIdAndEmailAttemptedAndSuccessFalseAndCreatedAtAfter(
                        projectId, normalizedEmail, windowStart)
                : attemptRepository.countByEmailAttemptedAndSuccessFalseAndCreatedAtAfter(
                        normalizedEmail, windowStart);
    }

    private long countScopedIpFailures(UUID projectId, String ipAddress, Instant windowStart) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return 0;
        }
        return projectId != null
                ? attemptRepository.countByProjectIdAndIpAddressAndSuccessFalseAndCreatedAtAfter(
                        projectId, ipAddress, windowStart)
                : attemptRepository.countByIpAddressAndSuccessFalseAndCreatedAtAfter(
                        ipAddress, windowStart);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logRecoverySecurityEvent(
            UUID projectId,
            UUID userId,
            String eventType,
            String description,
            String severity,
            String ipAddress,
            String userAgent,
            String metadataJson) {
        User user = userId != null ? userRepository.findById(userId).orElse(null) : null;
        Project project = resolveProject(projectId, user);
        if (project == null) {
            return;
        }
        SecurityEvent event = new SecurityEvent(project, user, eventType, description, severity, ipAddress, userAgent);
        event.setMetadataJson(metadataJson);
        securityEventRepository.save(event);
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
