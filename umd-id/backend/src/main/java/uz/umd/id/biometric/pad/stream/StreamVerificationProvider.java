package uz.umd.id.biometric.pad.stream;

import java.time.Instant;
import java.util.UUID;

/**
 * SPI for Stage 4.3 stream continuity, deduplication, timestamp consistency,
 * and Format V2 cryptographic provenance signing.
 */
public interface StreamVerificationProvider {

    String providerId();

    String providerVersion();

    /**
     * Evaluates an incremental decoded stream sequence and emits signed Format V2 evidence
     * bound to an authoritative cluster fencing token.
     */
    IncrementalSession openSession(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReferenceHash,
            long fencingToken,
            Instant serverReceiptTimestamp
    );

    interface IncrementalSession {
        void observeFrame(
                int expectedOrdinal,
                int sequenceIndex,
                long clientTimestampMs,
                int width,
                int height,
                String sha256Hex,
                byte[] rgbData,
                byte[] previousLumaBuffer,
                int previousWidth,
                int previousHeight,
                double pairMeanDisplacementPx
        );

        StreamVerificationResult finalizeAndSign();
    }
}
