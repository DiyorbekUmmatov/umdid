package uz.umd.id.biometric.policy;

import uz.umd.id.util.CryptoUtils;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.UUID;

/**
 * Deterministic canonical serializer &amp; SHA-256 digest builder for Stage 4.5
 * detached Ed25519 biometric evaluation-gate attestations.
 */
public final class EvaluationGateAttestationCodec {

    public static final String DOMAIN_SEPARATOR = "UMD-ID-STAGE45-EVAL-GATE-V1";

    private EvaluationGateAttestationCodec() {}

    public static Instant normalizeTimestamp(Instant ts) {
        if (ts == null) {
            throw new IllegalArgumentException("Timestamp is required for Stage 4.5 evaluation gate attestation");
        }
        return ts.truncatedTo(ChronoUnit.SECONDS);
    }

    public static String normalizeMetric(double value) {
        if (!Double.isFinite(value)) {
            throw new IllegalArgumentException("Evaluation metric must be finite");
        }
        double clean = value == 0.0d ? 0.0d : value;
        return BigDecimal.valueOf(clean).stripTrailingZeros().toPlainString();
    }

    public static String buildCanonicalPayload(
            UUID projectId,
            String evaluationRunId,
            String datasetIdentity,
            String modelVersion,
            String calibrationVersion,
            String calibrationOrigin,
            String modelArtifactSha256,
            String reportSha256,
            int totalComparisons,
            int bonaFideCount,
            int attackCount,
            double apcer,
            double bpcer,
            double apcerCiUpper,
            boolean datasetDisjointVerified,
            Instant evaluatedAt,
            Instant expiresAt) {
        Instant normEval = normalizeTimestamp(evaluatedAt);
        Instant normExp = normalizeTimestamp(expiresAt);

        return new StringBuilder(512)
                .append(DOMAIN_SEPARATOR).append('\n')
                .append("projectId=").append(projectId).append('\n')
                .append("evaluationRunId=").append(clean(evaluationRunId)).append('\n')
                .append("datasetIdentity=").append(clean(datasetIdentity)).append('\n')
                .append("modelVersion=").append(clean(modelVersion)).append('\n')
                .append("calibrationVersion=").append(clean(calibrationVersion)).append('\n')
                .append("calibrationOrigin=").append(clean(calibrationOrigin)).append('\n')
                .append("modelArtifactSha256=").append(clean(modelArtifactSha256).toLowerCase(Locale.ROOT)).append('\n')
                .append("reportSha256=").append(clean(reportSha256).toLowerCase(Locale.ROOT)).append('\n')
                .append("totalComparisons=").append(totalComparisons).append('\n')
                .append("bonaFideCount=").append(bonaFideCount).append('\n')
                .append("attackCount=").append(attackCount).append('\n')
                .append("apcer=").append(normalizeMetric(apcer)).append('\n')
                .append("bpcer=").append(normalizeMetric(bpcer)).append('\n')
                .append("apcerCiUpper=").append(normalizeMetric(apcerCiUpper)).append('\n')
                .append("datasetDisjointVerified=").append(datasetDisjointVerified).append('\n')
                .append("evaluatedAt=").append(normEval).append('\n')
                .append("expiresAt=").append(normExp)
                .toString();
    }

    public static byte[] canonicalBytes(
            UUID projectId,
            String evaluationRunId,
            String datasetIdentity,
            String modelVersion,
            String calibrationVersion,
            String calibrationOrigin,
            String modelArtifactSha256,
            String reportSha256,
            int totalComparisons,
            int bonaFideCount,
            int attackCount,
            double apcer,
            double bpcer,
            double apcerCiUpper,
            boolean datasetDisjointVerified,
            Instant evaluatedAt,
            Instant expiresAt) {
        return buildCanonicalPayload(
                projectId, evaluationRunId, datasetIdentity, modelVersion, calibrationVersion,
                calibrationOrigin, modelArtifactSha256, reportSha256, totalComparisons,
                bonaFideCount, attackCount, apcer, bpcer, apcerCiUpper,
                datasetDisjointVerified, evaluatedAt, expiresAt
        ).getBytes(StandardCharsets.UTF_8);
    }

    public static String digestSha256Hex(byte[] canonicalBytes) {
        return CryptoUtils.sha256Hex(new String(canonicalBytes, StandardCharsets.UTF_8));
    }

    private static String clean(String v) {
        return v == null ? "" : v.trim();
    }
}
