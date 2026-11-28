package uz.umd.id.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class SecurityDtos {

    private SecurityDtos() {}

    public record RiskFactorDto(
            String code,
            int weight,
            String severity,
            String description
    ) {}

    public record SecurityRiskAssessmentDto(
            int currentRiskScore,
            String currentRiskLevel,
            String decision,
            String policyMode,
            boolean allowPasswordFallback,
            int activeSessionCount,
            int trustedDeviceCount,
            int unrecognizedOrRevokedDeviceCount,
            int passkeyCount,
            boolean faceEnrolled,
            long recentFailedLogins24h,
            long recentHighRiskEvents,
            List<RiskFactorDto> factors,
            List<String> recommendations
    ) {}

    public record SecurityOverviewDto(
            int score,
            boolean hasPasskeys,
            int passkeyCount,
            boolean hasFaceRecognition,
            boolean emailVerified,
            int activeSessionCount,
            List<String> recommendations,
            int trustedDeviceCount,
            int untrustedDeviceCount,
            int currentRiskScore,
            String currentRiskLevel,
            String policyMode
    ) {
        public SecurityOverviewDto(
                int score,
                boolean hasPasskeys,
                int passkeyCount,
                boolean hasFaceRecognition,
                boolean emailVerified,
                int activeSessionCount,
                List<String> recommendations) {
            this(score, hasPasskeys, passkeyCount, hasFaceRecognition, emailVerified, activeSessionCount, recommendations,
                    0, 0, 0, "LOW", "STANDARD");
        }
    }

    public record ConsentDto(
            UUID id,
            String consentType,
            String policyVersion,
            boolean granted,
            Instant createdAt
    ) {}

    public record ConsentActionRequest(
            String consentType,
            String policyVersion,
            boolean granted
    ) {}

    public record LoginHistoryDto(
            UUID id,
            String authMethod,
            boolean success,
            String failureReason,
            String ipAddress,
            String userAgent,
            String location,
            Instant createdAt,
            int riskScore,
            String riskLevel,
            String riskFactors,
            String deviceFingerprint,
            boolean escalated
    ) {
        public LoginHistoryDto(UUID id, String authMethod, boolean success, String failureReason,
                               String ipAddress, String userAgent, String location, Instant createdAt) {
            this(id, authMethod, success, failureReason, ipAddress, userAgent, location, createdAt,
                    0, "LOW", null, null, false);
        }
    }

    public record SecurityEventDto(
            UUID id,
            String eventType,
            String description,
            String severity,
            String ipAddress,
            Instant createdAt,
            String metadataJson
    ) {
        public SecurityEventDto(UUID id, String eventType, String description, String severity,
                                String ipAddress, Instant createdAt) {
            this(id, eventType, description, severity, ipAddress, createdAt, null);
        }
    }

    public record DeviceDto(
            UUID id,
            String deviceName,
            String operatingSystem,
            String browser,
            String lastIp,
            boolean isTrusted,
            Instant lastSeenAt,
            String trustLevel,
            Instant approvedAt,
            Instant revokedAt,
            String deviceFingerprint
    ) {
        public DeviceDto(UUID id, String deviceName, String operatingSystem, String browser,
                         String lastIp, boolean isTrusted, Instant lastSeenAt) {
            this(id, deviceName, operatingSystem, browser, lastIp, isTrusted, lastSeenAt,
                    isTrusted ? "TRUSTED" : "UNTRUSTED", null, null, null);
        }
    }
}
