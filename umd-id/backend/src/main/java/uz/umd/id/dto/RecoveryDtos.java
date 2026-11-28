package uz.umd.id.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import uz.umd.id.dto.AuthResponses.AuthResponse;
import uz.umd.id.dto.PasskeyDtos.PasskeyDto;
import uz.umd.id.dto.PasskeyDtos.RegistrationOptionsResponse;
import uz.umd.id.dto.PasskeyDtos.RegistrationVerifyRequest;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class RecoveryDtos {

    private RecoveryDtos() {}

    public record RecoveryCeremonySummaryDto(
            UUID id,
            String ceremonyType,
            String state,
            String policyModeSnapshot,
            String verificationMethod,
            boolean sessionsInvalidated,
            int invalidatedSessionCount,
            Instant createdAt,
            Instant completedAt
    ) {}

    public record RecoveryStatusDto(
            boolean moduleActive,
            int activeBackupCodeCount,
            int latestBatchVersion,
            Instant lastGeneratedAt,
            String policyMode,
            boolean allowPasswordFallback,
            List<String> activeCodeHints,
            List<RecoveryCeremonySummaryDto> recentCeremonies
    ) {}

    public record RecoveryCodeBatchResponse(
            UUID batchId,
            int batchVersion,
            int codeCount,
            Instant generatedAt,
            List<String> codes,
            String message
    ) {}

    public record RecoveryInitiateRequest(
            @NotBlank(message = "Account email is required")
            @Email(message = "Please provide a valid email address")
            String email,

            @NotBlank(message = "Emergency backup recovery code is required")
            String backupCode,

            String deviceFingerprint,
            String deviceName,
            Boolean untrustExistingDevices,
            String reason
    ) {}

    public record RecoveryInitiateResponse(
            UUID ceremonyId,
            String ceremonyToken,
            String state,
            String policyMode,
            boolean passkeyReplacementRequired,
            boolean passwordResetPermitted,
            int invalidatedSessionsCount,
            RegistrationOptionsResponse passkeyRegistrationOptions,
            Instant expiresAt,
            String message
    ) {}

    public record RecoveryCompletePasskeyRequest(
            @NotBlank(message = "Recovery ceremony token is required")
            String ceremonyToken,

            @NotNull(message = "Passkey attestation payload is required")
            RegistrationVerifyRequest passkeyRegistration,

            List<UUID> revokePasskeyIds,
            Boolean revokeOtherPasskeys,
            String deviceFingerprint,
            String deviceName
    ) {}

    public record RecoveryCompletePasswordRequest(
            @NotBlank(message = "Recovery ceremony token is required")
            String ceremonyToken,

            @NotBlank(message = "New password is required")
            @Size(min = 8, max = 100, message = "Password must be at least 8 characters long")
            String newPassword,

            String deviceFingerprint
    ) {}

    public record RecoveryCompletionResponse(
            UUID ceremonyId,
            String state,
            String policyMode,
            int invalidatedSessionsCount,
            List<UUID> revokedPasskeyIds,
            PasskeyDto enrolledPasskey,
            AuthResponse authResponse,
            String message
    ) {}

    public record DeviceReplacementInitiateRequest(
            List<UUID> targetPasskeyIdsToReplace,
            String reason
    ) {}
}
