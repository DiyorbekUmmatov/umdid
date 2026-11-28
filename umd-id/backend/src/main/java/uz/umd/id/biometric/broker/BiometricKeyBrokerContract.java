package uz.umd.id.biometric.broker;

import java.time.Instant;
import java.util.Arrays;
import java.util.UUID;

/**
 * Data contracts for Stage 4.4 SEC-01 Dual-Split DEK Key Broker,
 * Authoritative Generation Revocation, and WORM Tombstone Verification.
 */
public final class BiometricKeyBrokerContract {

    private BiometricKeyBrokerContract() {}

    public record DualSplitDekBundle(
            UUID shareGenerationId,
            byte[] effectiveDek,
            byte[] kmsWrappedShareA,
            String kmsKeyAlias,
            String custodyDigestSha256
    ) {
        public void zeroizeEffectiveDek() {
            if (effectiveDek != null) {
                Arrays.fill(effectiveDek, (byte) 0);
            }
        }
    }

    public record DekReleaseRequest(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID shareGenerationId,
            String sessionId,
            UUID challengeId,
            String ackNonce,
            Instant ackTimestamp,
            String region,
            byte[] kmsWrappedShareA
    ) {
    }

    public record WormTombstoneReceipt(
            UUID tombstoneId,
            long manifestSeq,
            UUID shareGenerationId,
            String entryHashSha256,
            String parentHashSha256,
            Instant revokedAtUtc,
            Instant retainUntilUtc
    ) {
    }
}
