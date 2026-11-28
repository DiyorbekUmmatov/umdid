package uz.umd.id.biometric.pad.stream;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Cryptographically signed Stage 4.3 Format V2 stream integrity evidence result.
 * Defensively clones signature bytes on construction and read.
 */
public record StreamVerificationResult(
        java.util.UUID streamEvidenceId,
        java.util.UUID ceremonyId,
        long fencingToken,
        String providerId,
        String providerVersion,
        StreamIntegrityStatus integrityStatus,
        int frameCount,
        double verifiedFrameRateFps,
        int exactDuplicateCount,
        long maxTimestampGapMs,
        long minTimestampDeltaMs,
        double perceptualFrozenRatio,
        List<String> detectedAnomalies,
        Instant serverReceiptTimestamp,
        String domainSeparator,
        int formatVersion,
        int keyVersion,
        byte[] provenanceSignature
) {
    public StreamVerificationResult {
        Objects.requireNonNull(streamEvidenceId, "streamEvidenceId must not be null");
        Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
        if (fencingToken <= 0L) {
            throw new IllegalArgumentException("fencingToken must be >= 1");
        }
        Objects.requireNonNull(providerId, "providerId must not be null");
        Objects.requireNonNull(providerVersion, "providerVersion must not be null");
        Objects.requireNonNull(integrityStatus, "integrityStatus must not be null");
        Objects.requireNonNull(serverReceiptTimestamp, "serverReceiptTimestamp must not be null");
        Objects.requireNonNull(domainSeparator, "domainSeparator must not be null");
        detectedAnomalies = detectedAnomalies != null ? List.copyOf(detectedAnomalies) : List.of();
        provenanceSignature = provenanceSignature != null ? provenanceSignature.clone() : new byte[0];
    }

    @Override
    public byte[] provenanceSignature() {
        return provenanceSignature.clone();
    }
}
