package uz.umd.id.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import uz.umd.id.biometric.pad.ActiveGesturePayload;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.stream.StreamIntegrityStatus;
import uz.umd.id.dto.AuthResponses.AuthResponse;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class FaceDtos {

    private FaceDtos() {}

    public record FaceEnrollmentStartRequest(
            String policyVersion,
            boolean consentGranted
    ) {}

    /** One camera frame of a guided capture: the challenge step it belongs to and a base64 JPEG. */
    public record FaceFrame(int step, String image) {}

    public record FaceEnrollmentStartResponse(
            String challenge,
            String livenessPrompt,
            long timeoutSeconds,
            String modelVersion,
            List<String> requiredGestures,
            @JsonInclude(JsonInclude.Include.NON_NULL) String poseChallengeId,
            @JsonInclude(JsonInclude.Include.NON_NULL) List<String> poseSteps
    ) {
        public FaceEnrollmentStartResponse(String challenge, String livenessPrompt, long timeoutSeconds, String modelVersion, List<String> requiredGestures) {
            this(challenge, livenessPrompt, timeoutSeconds, modelVersion, requiredGestures, null, null);
        }

        public FaceEnrollmentStartResponse(String challenge, String livenessPrompt, long timeoutSeconds, String modelVersion) {
            this(challenge, livenessPrompt, timeoutSeconds, modelVersion, List.of("BLINK", "TURN_LEFT"));
        }

        public String instructions() {
            return livenessPrompt;
        }
    }

    public record FaceEnrollmentCompleteRequest(
            String challenge,
            List<Double> templateVector,
            @Deprecated boolean livenessPassed,
            double qualityScore,
            String policyVersion,
            ActiveGesturePayload activeGesturePayload,
            String poseChallengeId,
            List<FaceFrame> frames
    ) {
        public FaceEnrollmentCompleteRequest(String challenge, List<Double> templateVector, boolean livenessPassed, double qualityScore, String policyVersion, ActiveGesturePayload activeGesturePayload) {
            this(challenge, templateVector, livenessPassed, qualityScore, policyVersion, activeGesturePayload, null, null);
        }

        public FaceEnrollmentCompleteRequest(String challenge, List<Double> templateVector, boolean livenessPassed, double qualityScore, String policyVersion) {
            this(challenge, templateVector, livenessPassed, qualityScore, policyVersion, null);
        }

        public boolean frameBased() {
            return frames != null && !frames.isEmpty();
        }

        public FaceEnrollmentCompleteRequest(String challenge, List<Double> templateVector, boolean livenessPassed, double qualityScore) {
            this(challenge, templateVector, livenessPassed, qualityScore, "v1.0", null);
        }
    }

    public record FaceVerificationStartRequest(
            String email
    ) {}

    public record FaceVerificationStartResponse(
            String challenge,
            String livenessPrompt,
            long timeoutSeconds,
            List<String> requiredGestures,
            @JsonInclude(JsonInclude.Include.NON_NULL) String poseChallengeId,
            @JsonInclude(JsonInclude.Include.NON_NULL) List<String> poseSteps
    ) {
        public FaceVerificationStartResponse(String challenge, String livenessPrompt, long timeoutSeconds, List<String> requiredGestures) {
            this(challenge, livenessPrompt, timeoutSeconds, requiredGestures, null, null);
        }

        public FaceVerificationStartResponse(String challenge, String livenessPrompt, long timeoutSeconds) {
            this(challenge, livenessPrompt, timeoutSeconds, List.of("BLINK", "TURN_LEFT"));
        }
    }

    public record FaceVerificationCompleteRequest(
            String challenge,
            String email,
            List<Double> templateVector,
            @Deprecated boolean livenessPassed,
            String deviceFingerprint,
            ActiveGesturePayload activeGesturePayload,
            String poseChallengeId,
            List<FaceFrame> frames
    ) {
        public FaceVerificationCompleteRequest(String challenge, String email, List<Double> templateVector, boolean livenessPassed, String deviceFingerprint, ActiveGesturePayload activeGesturePayload) {
            this(challenge, email, templateVector, livenessPassed, deviceFingerprint, activeGesturePayload, null, null);
        }

        public boolean frameBased() {
            return frames != null && !frames.isEmpty();
        }

        public FaceVerificationCompleteRequest(String challenge, String email, List<Double> templateVector, boolean livenessPassed, String deviceFingerprint) {
            this(challenge, email, templateVector, livenessPassed, deviceFingerprint, null);
        }

        public FaceVerificationCompleteRequest(String challenge, List<Double> templateVector, boolean livenessPassed) {
            this(challenge, null, templateVector, livenessPassed, null, null);
        }

        public FaceVerificationCompleteRequest(String challenge, List<Double> templateVector, boolean livenessPassed, ActiveGesturePayload activeGesturePayload) {
            this(challenge, null, templateVector, livenessPassed, null, activeGesturePayload);
        }
    }

    public record FaceStatusResponse(
            boolean enrolled,
            String modelVersion,
            String engineMode,
            Instant enrolledAt,
            double qualityScore,
            boolean livenessSupported,
            String activePolicyVersion,
            Instant sanitizedAt,
            double configuredThreshold,
            String confidencePolicy,
            boolean allowFaceStandalone
    ) {
        public FaceStatusResponse(
                boolean enrolled,
                String modelVersion,
                String engineMode,
                Instant enrolledAt,
                double qualityScore,
                boolean livenessSupported,
                String activePolicyVersion) {
            this(enrolled, modelVersion, engineMode, enrolledAt, qualityScore, livenessSupported, activePolicyVersion, null, 0.72, "STANDARD", false);
        }
    }

    public record FaceVerificationResultDto(
            boolean verified,
            double matchScore,
            double thresholdApplied,
            String confidenceLevel,
            String decisionOutcome,
            boolean livenessPassed,
            String message
    ) {}

    public record FacePlaygroundVerifyRequest(
            List<Double> templateVector,
            Double customThreshold,
            String confidencePolicy,
            boolean livenessPassed
    ) {}

    public record Stage44StreamEvidenceDto(
            UUID streamEvidenceId,
            UUID ceremonyId,
            String sessionId,
            String challengeReferenceHash,
            String providerId,
            String providerVersion,
            StreamIntegrityStatus integrityStatus,
            double verifiedFrameRateFps,
            int exactDuplicateCount,
            long maxTimestampGapMs,
            long minTimestampDeltaMs,
            double perceptualFrozenRatio,
            Instant serverReceiptTimestamp,
            long fencingToken,
            int formatVersion,
            String domainSeparator,
            int keyVersion,
            String provenanceSignatureBase64
    ) {}

    public record Stage44PassiveMlEvidenceDto(
            UUID assessmentId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            String providerId,
            String providerVersion,
            String algorithmVersion,
            String modelVersion,
            String calibrationVersion,
            PadStatus status,
            Double rawScore,
            ScoreSemantics scoreSemantics,
            Double calibratedProbability,
            Instant evaluationTimestamp,
            int keyVersion,
            String domainSeparator,
            String provenanceSignatureBase64
    ) {}

    public record FaceRiskEvaluateRequest(
            String challenge,
            String email,
            List<Double> templateVector,
            String transactionToken,
            String deviceFingerprint,
            ActiveGesturePayload activeGesturePayload,
            Stage44StreamEvidenceDto streamEvidence,
            Stage44PassiveMlEvidenceDto passiveMlEvidence,
            Double opticalFlowNormalizedScore,
            String ackNonce
    ) {}

    public record FaceRiskEvaluateResponse(
            String decisionOutcome,
            boolean stepUpRequired,
            boolean allowFaceStandalone,
            boolean sessionIssued,
            String stepUpTransactionToken,
            String authTransactionState,
            double matchScore,
            double jointPosteriorProbability,
            Double mahalanobisDistance,
            String reasonCode,
            String message,
            boolean missingSignalsObserved,
            boolean outOfDistribution,
            UUID consumedStreamEvidenceId,
            @JsonInclude(JsonInclude.Include.NON_NULL)
            AuthResponse authResponse
    ) {
        public FaceRiskEvaluateResponse(
                String decisionOutcome,
                boolean stepUpRequired,
                boolean allowFaceStandalone,
                boolean sessionIssued,
                String stepUpTransactionToken,
                String authTransactionState,
                double matchScore,
                double jointPosteriorProbability,
                Double mahalanobisDistance,
                String reasonCode,
                String message,
                boolean missingSignalsObserved,
                boolean outOfDistribution,
                UUID consumedStreamEvidenceId) {
            this(decisionOutcome, stepUpRequired, allowFaceStandalone, sessionIssued,
                    stepUpTransactionToken, authTransactionState, matchScore,
                    jointPosteriorProbability, mahalanobisDistance, reasonCode, message,
                    missingSignalsObserved, outOfDistribution, consumedStreamEvidenceId, null);
        }
    }

    public record FacePlaygroundRiskInspectRequest(
            List<Double> templateVector,
            Double customThreshold,
            String confidencePolicy,
            boolean livenessPassed,
            String simulationMode
    ) {}

    public record FacePlaygroundRiskInspectResponse(
            boolean verified,
            double matchScore,
            double thresholdApplied,
            String confidenceLevel,
            String decisionOutcome,
            boolean livenessPassed,
            String padStatus,
            Double calibratedPadProbability,
            Double opticalFlowScore,
            double jointPosteriorProbability,
            Double mahalanobisDistance,
            String reasonCode,
            boolean missingSignalsObserved,
            boolean outOfDistribution,
            boolean allowFaceStandalone,
            String calibrationOrigin,
            boolean standaloneGateVerified,
            boolean sessionIssued,
            boolean advisoryOnly,
            String message
    ) {}

    public record FaceGateReadinessResponse(
            boolean allowFaceStandalone,
            String faceAntiSpoofingMode,
            double padMinLivenessScore,
            int padActionCount,
            String faceConfidencePolicy,
            String calibrationOrigin,
            boolean trackBEnabled,
            boolean statisticalGateVerified,
            Integer statisticalGateComparisons,
            boolean runtimeStandaloneEligible,
            List<String> requiredGestures
    ) {}

    /** A sign-in without an email: the head-pose sequence to follow. */
    public record FaceIdentifyStartResponse(String poseChallengeId, List<String> poseSteps, int expiresIn) {}

    /** The camera frames of that sequence; the account is found from the face. */
    public record FaceIdentifyCompleteRequest(String poseChallengeId, List<FaceFrame> frames, String deviceFingerprint) {}
}
