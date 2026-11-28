package uz.umd.id.security.challenge;

import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

public record SignedChallengeToken(
        int keyVersion,
        int challengeVersion,
        byte ceremonyType,
        long expiryEpochSeconds,
        UUID challengeId,
        byte[] nonce,
        String tenantId,
        String projectId,
        String userId,
        String sessionId,
        String origin,
        String rpId,
        byte[] hmacSignature,
        String rawToken
) {
    public static final byte CEREMONY_FACE_AUTH = 0x01;
    public static final byte CEREMONY_FACE_ENROLL = 0x02;
    public static final byte CEREMONY_PAD = 0x03;

    public SignedChallengeToken {
        Objects.requireNonNull(challengeId, "challengeId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(origin, "origin must not be null");
        Objects.requireNonNull(rpId, "rpId must not be null");
        nonce = nonce != null ? nonce.clone() : new byte[32];
        hmacSignature = hmacSignature != null ? hmacSignature.clone() : new byte[32];
    }

    public byte[] getNonce() { return nonce.clone(); }
    public byte[] getHmacSignature() { return hmacSignature.clone(); }

    @Override
    public String toString() {
        return "SignedChallengeToken[id=" + challengeId + ", tenant=" + tenantId + ", project=" + projectId + ", ceremony=" + ceremonyType + "]";
    }
}
