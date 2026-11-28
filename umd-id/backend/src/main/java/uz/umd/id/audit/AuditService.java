package uz.umd.id.audit;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.LoginHistory;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.SecurityEvent;
import uz.umd.id.entity.User;
import uz.umd.id.repository.LoginHistoryRepository;
import uz.umd.id.repository.SecurityEventRepository;
import uz.umd.id.security.risk.SecurityRiskEngine;

@Service
public class AuditService {

    private final LoginHistoryRepository loginHistoryRepository;
    private final SecurityEventRepository securityEventRepository;

    public AuditService(
            LoginHistoryRepository loginHistoryRepository,
            SecurityEventRepository securityEventRepository) {
        this.loginHistoryRepository = loginHistoryRepository;
        this.securityEventRepository = securityEventRepository;
    }

    @Transactional
    public void recordLogin(User user, String emailAttempted, String authMethod, boolean success,
                            String failureReason, String ipAddress, String userAgent) {
        String resolvedLoc = SecurityRiskEngine.resolveApproximateLocation(SecurityRiskEngine.normalizeIp(ipAddress));
        recordLogin(user, emailAttempted, authMethod, success, failureReason, ipAddress, userAgent,
                resolvedLoc, 0, "LOW", null, null, false);
    }

    @Transactional
    public void recordLogin(User user, String emailAttempted, String authMethod, boolean success,
                            String failureReason, String ipAddress, String userAgent, String location,
                            int riskScore, String riskLevel, String riskFactors,
                            String deviceFingerprint, boolean escalated) {
        LoginHistory history = new LoginHistory(
                user,
                emailAttempted,
                authMethod,
                success,
                failureReason,
                ipAddress,
                userAgent,
                location != null ? location : SecurityRiskEngine.resolveApproximateLocation(SecurityRiskEngine.normalizeIp(ipAddress))
        );
        history.setRiskScore(riskScore);
        history.setRiskLevel(riskLevel != null ? riskLevel : "LOW");
        history.setRiskFactors(riskFactors);
        history.setDeviceFingerprint(deviceFingerprint);
        history.setEscalated(escalated);
        loginHistoryRepository.save(history);
    }

    @Transactional
    public void logSecurityEvent(User user, String eventType, String description,
                                 String severity, String ipAddress, String userAgent) {
        logSecurityEvent(user, eventType, description, severity, ipAddress, userAgent, null);
    }

    @Transactional
    public void logSecurityEvent(User user, String eventType, String description,
                                 String severity, String ipAddress, String userAgent, String metadataJson) {
        Project project = user != null ? user.getProject() : null;
        SecurityEvent event = new SecurityEvent(project, user, eventType, description, severity, ipAddress, userAgent);
        event.setMetadataJson(metadataJson);
        securityEventRepository.save(event);
    }
}
