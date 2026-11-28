package uz.umd.id.biometric.pad;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

public record PadAssessmentResult(
        UUID assessmentId,
        String providerId,
        String providerVersion,
        String algorithmVersion,
        String modelVersion,
        PadStatus status,
        Double rawScore,
        ScoreSemantics scoreSemantics,
        Double calibratedProbability,
        SignalAvailability signalAvailability,
        List<QualityLimitation> qualityLimitations,
        FailureReasonCategory failureCategory,
        Instant evaluationTimestamp,
        Map<String, String> evidenceMetadata,
        byte[] provenanceSignature
) {
    public PadAssessmentResult {
        Objects.requireNonNull(assessmentId, "assessmentId must not be null");
        Objects.requireNonNull(providerId, "providerId must not be null");
        Objects.requireNonNull(status, "status must not be null");
        Objects.requireNonNull(scoreSemantics, "scoreSemantics must not be null");
        Objects.requireNonNull(signalAvailability, "signalAvailability must not be null");
        Objects.requireNonNull(failureCategory, "failureCategory must not be null");
        Objects.requireNonNull(evaluationTimestamp, "evaluationTimestamp must not be null");
        qualityLimitations = qualityLimitations != null ? List.copyOf(qualityLimitations) : List.of();
        evidenceMetadata = evidenceMetadata != null ? Map.copyOf(evidenceMetadata) : Map.of();
    }

    public Double score() {
        return rawScore;
    }

    public byte[] provenanceToken() {
        return provenanceSignature != null ? provenanceSignature.clone() : null;
    }

    public int keyVersion() {
        if (evidenceMetadata != null && evidenceMetadata.containsKey("keyVersion")) {
            try {
                return Integer.parseInt(evidenceMetadata.get("keyVersion"));
            } catch (NumberFormatException ignored) {}
        }
        return 1;
    }

    public String calibrationVersion() {
        return evidenceMetadata != null ? evidenceMetadata.get("calibrationVersion") : null;
    }

    public String domainSeparator() {
        return evidenceMetadata != null ? evidenceMetadata.get("domainSeparator") : null;
    }

    public static PadAssessmentResult failure(
            String providerId,
            String providerVersion,
            String algorithmVersion,
            String modelVersion,
            PadStatus status,
            FailureReasonCategory failureCategory,
            String reason) {
        return new PadAssessmentResult(
                UUID.randomUUID(),
                providerId,
                providerVersion,
                algorithmVersion,
                modelVersion,
                status,
                0.0,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                null,
                SignalAvailability.INSUFFICIENT,
                List.of(new QualityLimitation("FAILURE", reason)),
                failureCategory,
                Instant.now(),
                Map.of("reason", reason),
                null
        );
    }
}
