package uz.umd.id.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

public class TenantDtos {

    // --- Organization DTOs ---
    public record CreateOrganizationRequest(
            @NotBlank @Size(min = 2, max = 150) String name,
            @NotBlank @Size(min = 2, max = 100) String slug,
            String billingTier
    ) {}

    public record UpdateOrganizationRequest(
            @NotBlank @Size(min = 2, max = 150) String name,
            String billingTier,
            String status
    ) {}

    public record OrganizationResponse(
            UUID id,
            String name,
            String slug,
            String billingTier,
            String status,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record OrganizationSummaryResponse(
            UUID id,
            String name,
            String slug,
            String billingTier,
            String status,
            String myRole,
            int projectCount,
            int memberCount,
            Instant createdAt,
            Instant updatedAt
    ) {}

    // --- Organization Member DTOs ---
    public record AddMemberRequest(
            @NotNull UUID userId,
            @NotBlank String role
    ) {}

    public record InviteMemberRequest(
            @NotBlank String email,
            @NotBlank String role
    ) {}

    public record UpdateMemberRoleRequest(
            @NotBlank String role
    ) {}

    public record MemberResponse(
            UUID id,
            UUID organizationId,
            UUID userId,
            String email,
            String role,
            Instant invitedAt,
            Instant joinedAt
    ) {}

    // --- Project DTOs ---
    public record CreateProjectRequest(
            @NotNull UUID organizationId,
            @NotBlank @Size(min = 2, max = 150) String name,
            @NotBlank @Size(min = 2, max = 100) String identifier,
            String environment
    ) {}

    public record UpdateProjectRequest(
            @NotBlank @Size(min = 2, max = 150) String name,
            String environment,
            String status
    ) {}

    public record ProjectResponse(
            UUID id,
            UUID organizationId,
            String name,
            String identifier,
            String environment,
            String status,
            Instant createdAt,
            Instant updatedAt
    ) {}

    // --- API Key / Project Credential DTOs ---
    public record CreateApiKeyRequest(
            @NotBlank @Size(min = 1, max = 150) String name
    ) {}

    public record ApiKeyCreatedResponse(
            UUID id,
            UUID projectId,
            String clientId,
            String keyPrefix,
            String name,
            Instant createdAt,
            String rawSecretKey // Displayed ONLY ONCE at creation time
    ) {}

    public record ApiKeyResponse(
            UUID id,
            UUID projectId,
            String clientId,
            String keyPrefix,
            String name,
            Instant createdAt,
            Instant revokedAt,
            boolean active
    ) {}

    // --- Origin DTOs ---
    public record AddOriginRequest(
            @NotBlank String originUrl,
            boolean isWildcardAllowed
    ) {}

    public record OriginResponse(
            UUID id,
            UUID projectId,
            String originUrl,
            boolean isWildcardAllowed,
            Instant createdAt
    ) {}

    // --- Enabled Module DTOs ---
    public record ToggleModuleRequest(
            @NotBlank String moduleName,
            boolean active,
            String configJson
    ) {}

    public record ModuleResponse(
            UUID id,
            UUID projectId,
            String moduleName,
            String moduleVersion,
            boolean active,
            String configJson,
            Instant updatedAt
    ) {}

    public record ModuleStatusResponse(
            UUID id,
            UUID projectId,
            String moduleName,
            String moduleVersion,
            boolean active,
            String configJson,
            Instant updatedAt,
            List<String> dependsOn,
            List<String> requiredBy,
            boolean productionBlocked,
            String dependencyNote
    ) {}

    public record ProjectSessionSummaryDto(
            UUID id,
            UUID userId,
            String userEmail,
            String deviceName,
            String ipAddress,
            int riskScore,
            String riskLevel,
            Instant lastActiveAt,
            Instant expiresAt
    ) {}

    public record ProjectAnalyticsResponse(
            UUID projectId,
            String projectName,
            String environment,
            String policyMode,
            long totalUsers,
            long activeSessionsCount,
            long enrolledPasskeys,
            long enrolledFaces,
            long activeApiKeys,
            long allowedOriginsCount,
            long logins24h,
            long successfulLogins24h,
            long failedLogins24h,
            long securityEvents7d,
            long highRiskEvents7d,
            List<ProjectSessionSummaryDto> activeSessions,
            List<SecurityDtos.LoginHistoryDto> recentLoginHistory,
            List<SecurityDtos.SecurityEventDto> recentSecurityEvents
    ) {}

    // --- Policy DTOs ---
    public record UpdatePolicyRequest(
            @NotBlank String policyMode,
            boolean requireLiveness,
            boolean allowPasswordFallback,
            int lockoutThreshold,
            int sessionDurationMinutes
    ) {}

    public record PolicyResponse(
            UUID id,
            UUID projectId,
            String policyMode,
            boolean requireLiveness,
            boolean allowPasswordFallback,
            int lockoutThreshold,
            int sessionDurationMinutes,
            Instant updatedAt
    ) {}

    public record BiometricPolicyUpdateRequest(
            String policyMode,
            Boolean requireLiveness,
            Boolean allowPasswordFallback,
            Integer lockoutThreshold,
            Integer sessionDurationMinutes,
            Double faceMatchThreshold,
            String faceConfidencePolicy,
            Boolean allowFaceStandalone,
            String faceAntiSpoofingMode,
            Double padMinLivenessScore,
            Integer padActionCount,
            Boolean riskDisclaimerAccepted,
            String disclaimerVersion,
            String disclaimerAcknowledgement
    ) {}

    public record BiometricPolicyResponse(
            UUID id,
            UUID projectId,
            String policyMode,
            boolean requireLiveness,
            boolean allowPasswordFallback,
            int lockoutThreshold,
            int sessionDurationMinutes,
            double faceMatchThreshold,
            String faceConfidencePolicy,
            boolean allowFaceStandalone,
            String faceAntiSpoofingMode,
            double padMinLivenessScore,
            int padActionCount,
            boolean standaloneRiskDisclaimerAccepted,
            String standaloneDisclaimerVersion,
            Instant standaloneActivatedAt,
            UUID standaloneActivatedBy,
            boolean evaluationGateVerified,
            Integer evaluationGateTotalComparisons,
            Instant evaluationGateExpiresAt,
            Instant updatedAt
    ) {}

    public record EvaluationGateRegistrationRequest(
            @NotBlank String evaluationRunId,
            @NotBlank String datasetIdentity,
            @NotBlank String modelVersion,
            @NotBlank String calibrationVersion,
            @NotBlank String calibrationOrigin,
            @NotBlank String modelArtifactSha256,
            @NotBlank String reportSha256,
            int totalComparisons,
            int bonaFideCount,
            int attackCount,
            double apcer,
            double bpcer,
            double apcerCiUpper,
            boolean datasetDisjointVerified,
            Instant evaluatedAt,
            Integer validDays,
            @NotBlank String authorityKeyId,
            @NotBlank String attestationSignatureBase64
    ) {}

    public record EvaluationGateResponse(
            UUID id,
            UUID projectId,
            String evaluationRunId,
            String datasetIdentity,
            String modelVersion,
            String calibrationVersion,
            String calibrationOrigin,
            String modelArtifactSha256,
            String reportSha256,
            int totalComparisons,
            double apcer,
            double bpcer,
            double apcerCiUpper,
            boolean datasetDisjointVerified,
            Instant evaluatedAt,
            Instant expiresAt,
            String authorityKeyId,
            String payloadDigestSha256,
            boolean active
    ) {}
}
