package uz.umd.id.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class PasskeyDtos {

    private PasskeyDtos() {}

    public record RelyingPartyDto(String id, String name) {}

    public record UserEntityDto(String id, String name, String displayName) {}

    public record PubKeyCredParamDto(String type, int alg) {}

    public record CredentialDescriptorDto(String type, String id, List<String> transports) {}

    public record AuthenticatorSelectionDto(
            String authenticatorAttachment,
            String residentKey,
            boolean requireResidentKey,
            String userVerification
    ) {}

    public record RegistrationOptionsResponse(
            String challenge,
            RelyingPartyDto rp,
            UserEntityDto user,
            List<PubKeyCredParamDto> pubKeyCredParams,
            long timeout,
            String attestation,
            AuthenticatorSelectionDto authenticatorSelection,
            List<CredentialDescriptorDto> excludeCredentials
    ) {}

    public record RegistrationVerifyRequest(
            String id,
            String rawId,
            RegistrationResponsePayload response,
            String type,
            String deviceLabel
    ) {}

    public record RegistrationResponsePayload(
            String clientDataJSON,
            String attestationObject,
            List<String> transports
    ) {}

    public record LoginOptionsResponse(
            String challenge,
            long timeout,
            String rpId,
            String userVerification,
            List<CredentialDescriptorDto> allowCredentials
    ) {}

    public record PasskeyLoginOptionsRequest(
            String email,
            String userVerification
    ) {}

    public record LoginVerifyRequest(
            String id,
            String rawId,
            LoginResponsePayload response,
            String type,
            String email,
            String deviceFingerprint
    ) {}

    public record LoginResponsePayload(
            String clientDataJSON,
            String authenticatorData,
            String signature,
            String userHandle
    ) {}

    public record PasskeyDto(
            UUID id,
            String credentialId,
            String deviceLabel,
            String aaguid,
            String attestationType,
            long signatureCounter,
            boolean backedUp,
            boolean userVerified,
            Instant lastUsedAt,
            Instant createdAt
    ) {}

    public record RevokePasskeyRequest(
            String reason
    ) {}

    // --- Developer Playground DTOs ---
    public record PlaygroundConfigDto(
            String rpId,
            String rpName,
            String serverOrigin,
            List<String> allowedOrigins,
            List<String> supportedAttestationFormats,
            List<String> supportedUserVerificationPolicies,
            List<String> supportedAuthenticatorAttachments
    ) {}

    public record PlaygroundVerificationResultDto(
            boolean success,
            String message,
            String credentialId,
            String attestationFormat,
            String aaguid,
            long signatureCounter,
            boolean userVerified,
            boolean backedUp,
            boolean backupEligible,
            boolean originValid,
            boolean challengeValid,
            boolean rpIdValid,
            String detailsJson
    ) {}
}
