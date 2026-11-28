package uz.umd.id.biometric.pad.stream;

import com.fasterxml.jackson.annotation.JsonInclude;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.QualityLimitation;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.SignalAvailability;

import java.time.Instant;
import java.util.List;

/**
 * Additive Stage 4.3 HTTP request &amp; response contracts matching Gate 0 API specification.
 * Strictly advisory: carries zero authentication session or JWT fields.
 */
public final class Stage43PadDtos {

    private Stage43PadDtos() {}

    public record StartStreamChallengeRequest(
            String sessionId,
            boolean consentGranted,
            String policyVersion,
            String mediaFormat
    ) {
    }

    public record StartStreamChallengeResponse(
            String challengeReference,
            java.util.UUID ceremonyId,
            String ceremonyType,
            long maxWindowMs,
            long maxCompressedPayloadBytes,
            int maxFrameWidth,
            int maxFrameHeight,
            int minFrameWidth,
            int minFrameHeight,
            int minFrames,
            int maxFrames,
            List<String> supportedMediaFormats
    ) {
    }

    public record StreamVerificationDto(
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
            String provenanceSignatureBase64
    ) {
    }

    public record PassiveAssessmentDto(
            java.util.UUID assessmentId,
            String providerId,
            String providerVersion,
            String algorithmVersion,
            PadStatus status,
            Double rawScore,
            ScoreSemantics scoreSemantics,
            Double calibratedProbability,
            SignalAvailability signalAvailability,
            List<QualityLimitation> qualityLimitations,
            String domainSeparator,
            int keyVersion,
            String provenanceSignatureBase64
    ) {
    }

    public record StreamEvaluateResponse(
            boolean allowFaceStandalone,
            boolean sessionIssued,
            boolean advisoryOnly,
            StreamVerificationDto streamVerification,
            PassiveAssessmentDto passiveAssessment,
            @JsonInclude(JsonInclude.Include.NON_NULL)
            PassiveAssessmentDto mlPassiveAssessment
    ) {
        public StreamEvaluateResponse(
                boolean allowFaceStandalone,
                boolean sessionIssued,
                boolean advisoryOnly,
                StreamVerificationDto streamVerification,
                PassiveAssessmentDto passiveAssessment) {
            this(allowFaceStandalone, sessionIssued, advisoryOnly, streamVerification, passiveAssessment, null);
        }
    }
}
