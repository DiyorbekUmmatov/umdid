package uz.umd.id.biometric.pad.stream;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamEvidenceSigningPayloadV2;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamVerificationSignature;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Track A stream continuity and byte-equality verification engine.
 * <p>
 * Computes SHA-256 compressed frame byte-equality duplicates (explicitly scoped as exact
 * byte equality, NOT perceptual hashing), Normalized Cross-Correlation (NCC) frozen-frame ratios,
 * client sequence/timestamp self-consistency checks, and Pattern B-Typed V2 signatures bound to
 * an authoritative PostgreSQL fencing token.
 */
@Component
public class DefaultStreamVerificationProvider implements StreamVerificationProvider {

    public static final String PROVIDER_ID = "uz.umd.pad.stream-verifier.v1";
    public static final String PROVIDER_VERSION = "1.0.0";
    public static final long MAX_INTER_FRAME_GAP_MS = 2_000L;
    private static final double FROZEN_NCC_THRESHOLD = 0.996d;
    private static final double FROZEN_MAE_THRESHOLD = 1.25d;

    private final PadProvenanceKeyRegistry keyRegistry;

    @Autowired
    public DefaultStreamVerificationProvider(PadProvenanceKeyRegistry keyRegistry) {
        this.keyRegistry = Objects.requireNonNull(keyRegistry, "keyRegistry must not be null");
    }

    @Override
    public String providerId() {
        return PROVIDER_ID;
    }

    @Override
    public String providerVersion() {
        return PROVIDER_VERSION;
    }

    @Override
    public IncrementalSession openSession(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReferenceHash,
            long fencingToken,
            Instant serverReceiptTimestamp) {
        return new SessionState(
                tenantId,
                projectId,
                userId,
                ceremonyId,
                sessionId,
                challengeReferenceHash,
                fencingToken,
                serverReceiptTimestamp
        );
    }

    /**
     * Computes pairwise center-ROI Normalized Cross-Correlation and Mean Absolute Error
     * between consecutive grayscale luma buffers without allocating image objects.
     */
    static boolean isPerceptuallyFrozenPair(
            byte[] prevLuma,
            int prevWidth,
            int prevHeight,
            byte[] currRgb,
            int currWidth,
            int currHeight) {
        if (prevLuma == null || prevWidth != currWidth || prevHeight != currHeight) {
            return false;
        }
        int x0 = currWidth / 8;
        int x1 = (currWidth * 7) / 8;
        int y0 = currHeight / 8;
        int y1 = (currHeight * 7) / 8;
        int step = 2;

        long count = 0;
        double sumPrev = 0.0d;
        double sumCurr = 0.0d;
        double sumAbsDiff = 0.0d;

        for (int y = y0; y < y1; y += step) {
            int lumaRow = y * currWidth;
            int rgbRow = lumaRow * 3;
            for (int x = x0; x < x1; x += step) {
                double p = prevLuma[lumaRow + x] & 0xFF;
                int off = rgbRow + x * 3;
                double c = 0.299d * (currRgb[off] & 0xFF)
                        + 0.587d * (currRgb[off + 1] & 0xFF)
                        + 0.114d * (currRgb[off + 2] & 0xFF);
                sumPrev += p;
                sumCurr += c;
                sumAbsDiff += Math.abs(p - c);
                count++;
            }
        }
        if (count == 0) {
            return false;
        }
        double mae = sumAbsDiff / count;
        if (mae > FROZEN_MAE_THRESHOLD) {
            return false;
        }

        double meanPrev = sumPrev / count;
        double meanCurr = sumCurr / count;
        double num = 0.0d;
        double varPrev = 0.0d;
        double varCurr = 0.0d;

        for (int y = y0; y < y1; y += step) {
            int lumaRow = y * currWidth;
            int rgbRow = lumaRow * 3;
            for (int x = x0; x < x1; x += step) {
                double dp = (prevLuma[lumaRow + x] & 0xFF) - meanPrev;
                int off = rgbRow + x * 3;
                double c = 0.299d * (currRgb[off] & 0xFF)
                        + 0.587d * (currRgb[off + 1] & 0xFF)
                        + 0.114d * (currRgb[off + 2] & 0xFF);
                double dc = c - meanCurr;
                num += dp * dc;
                varPrev += dp * dp;
                varCurr += dc * dc;
            }
        }

        double denom = Math.sqrt(varPrev * varCurr);
        if (denom < 1e-6d) {
            // Flat near-constant images with MAE <= threshold are visually frozen
            return true;
        }
        double ncc = num / denom;
        return ncc >= FROZEN_NCC_THRESHOLD;
    }

    private final class SessionState implements IncrementalSession {
        private final UUID tenantId;
        private final UUID projectId;
        private final UUID userId;
        private final UUID ceremonyId;
        private final String sessionId;
        private final String challengeReferenceHash;
        private final long fencingToken;
        private final Instant serverReceiptTimestamp;

        private final Set<String> seenFrameSha256 = new HashSet<>();
        private final List<String> anomalies = new ArrayList<>();

        private int frameCount = 0;
        private int exactDuplicateCount = 0;
        private int frozenPairCount = 0;
        private boolean hasTimestamp = false;
        private long firstTimestampMs = 0L;
        private long prevTimestampMs = 0L;
        private long maxGapMs = 0L;
        private long minDeltaMs = Long.MAX_VALUE;

        SessionState(
                UUID tenantId,
                UUID projectId,
                UUID userId,
                UUID ceremonyId,
                String sessionId,
                String challengeReferenceHash,
                long fencingToken,
                Instant serverReceiptTimestamp) {
            this.tenantId = Objects.requireNonNull(tenantId, "tenantId must not be null");
            this.projectId = Objects.requireNonNull(projectId, "projectId must not be null");
            this.userId = Objects.requireNonNull(userId, "userId must not be null");
            this.ceremonyId = Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
            this.sessionId = Objects.requireNonNull(sessionId, "sessionId must not be null");
            this.challengeReferenceHash = Objects.requireNonNull(challengeReferenceHash, "challengeReferenceHash must not be null");
            if (fencingToken <= 0L) {
                throw new IllegalArgumentException("fencingToken must be >= 1");
            }
            this.fencingToken = fencingToken;
            this.serverReceiptTimestamp = Objects.requireNonNull(serverReceiptTimestamp, "serverReceiptTimestamp must not be null");
        }

        @Override
        public void observeFrame(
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
                double pairMeanDisplacementPx) {
            frameCount++;
            if (sequenceIndex != expectedOrdinal) {
                addAnomaly("CLIENT_SEQUENCE_INDEX_MISMATCH");
            }
            if (!seenFrameSha256.add(sha256Hex)) {
                exactDuplicateCount++;
            }

            if (!hasTimestamp) {
                hasTimestamp = true;
                firstTimestampMs = clientTimestampMs;
                prevTimestampMs = clientTimestampMs;
            } else {
                long delta = clientTimestampMs - prevTimestampMs;
                if (delta <= 0L) {
                    addAnomaly("CLIENT_TIMESTAMP_NON_MONOTONIC");
                } else {
                    maxGapMs = Math.max(maxGapMs, delta);
                    minDeltaMs = Math.min(minDeltaMs, delta);
                    if (delta > MAX_INTER_FRAME_GAP_MS) {
                        addAnomaly("CLIENT_TIMESTAMP_GAP_EXCEEDED");
                    }
                }
                prevTimestampMs = clientTimestampMs;

                if (previousLumaBuffer != null
                        && isPerceptuallyFrozenPair(
                        previousLumaBuffer, previousWidth, previousHeight, rgbData, width, height)
                        && pairMeanDisplacementPx < 0.08d) {
                    frozenPairCount++;
                }
            }
        }

        private void addAnomaly(String code) {
            if (!anomalies.contains(code)) {
                anomalies.add(code);
            }
        }

        @Override
        public StreamVerificationResult finalizeAndSign() {
            int pairs = Math.max(0, frameCount - 1);
            double frozenRatio = pairs > 0 ? ((double) frozenPairCount / pairs) : 0.0d;
            long resolvedMinDelta = (pairs > 0 && minDeltaMs != Long.MAX_VALUE) ? minDeltaMs : 0L;

            double fps = 0.0d;
            if (pairs > 0 && prevTimestampMs > firstTimestampMs) {
                double spanSec = (prevTimestampMs - firstTimestampMs) / 1000.0d;
                if (spanSec > 0.0d) {
                    fps = pairs / spanSec;
                }
            }

            if (exactDuplicateCount > 1 || frozenRatio >= 0.85d) {
                addAnomaly("REPLAY_OR_FROZEN_STREAM_DETECTED");
            }

            StreamIntegrityStatus status;
            if (frameCount < StreamBurstContainerReader.MIN_FRAMES) {
                addAnomaly("STREAM_INSUFFICIENT_FRAMES");
                status = StreamIntegrityStatus.STREAM_QUALITY_DEGRADED;
            } else if (exactDuplicateCount > 1 || frozenRatio >= 0.85d || !anomalies.isEmpty()) {
                status = StreamIntegrityStatus.STREAM_INTEGRITY_UNVERIFIED;
            } else {
                status = StreamIntegrityStatus.STREAM_VERIFIED;
            }

            UUID streamEvidenceId = UUID.randomUUID();
            StreamEvidenceSigningPayloadV2 payload = new StreamEvidenceSigningPayloadV2(
                    streamEvidenceId,
                    tenantId,
                    projectId,
                    userId,
                    ceremonyId,
                    sessionId,
                    challengeReferenceHash,
                    PROVIDER_ID,
                    PROVIDER_VERSION,
                    status.ordinal(),
                    fps,
                    exactDuplicateCount,
                    maxGapMs,
                    resolvedMinDelta,
                    frozenRatio,
                    serverReceiptTimestamp,
                    fencingToken
            );

            StreamVerificationSignature sig = keyRegistry.signStreamVerificationV2(payload);
            return new StreamVerificationResult(
                    streamEvidenceId,
                    ceremonyId,
                    fencingToken,
                    PROVIDER_ID,
                    PROVIDER_VERSION,
                    status,
                    frameCount,
                    fps,
                    exactDuplicateCount,
                    maxGapMs,
                    resolvedMinDelta,
                    frozenRatio,
                    anomalies,
                    serverReceiptTimestamp,
                    PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_STREAM_V2,
                    PadProvenanceKeyRegistry.STREAM_FORMAT_VERSION_V2,
                    sig.keyVersion(),
                    sig.hmacSha256()
            );
        }
    }
}
