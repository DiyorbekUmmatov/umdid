package uz.umd.id.biometric;

import java.util.Map;

public interface BiometricEngineAdapter {

    record VerificationResult(
            boolean matched,
            double matchScore,
            boolean livenessVerified,
            String failureReason,
            String confidenceLevel,
            String decisionOutcome
    ) {
        public VerificationResult(boolean matched, double matchScore, boolean livenessVerified, String failureReason) {
            this(matched, matchScore, livenessVerified, failureReason,
                    matched ? "HIGH" : "REJECTED",
                    matched ? "ACCEPTED" : "REJECTED_LOW_SCORE");
        }
    }

    record EnrollmentResult(
            boolean accepted,
            double qualityScore,
            String modelVersion,
            int dimensions,
            String rejectionReason
    ) {}

    record EngineStatus(
            String engineName,
            String mode,
            String modelVersion,
            int defaultDimensions,
            boolean livenessSupported,
            boolean operational,
            Map<String, Object> metadata
    ) {}

    VerificationResult verify(double[] capturedVector, double[] enrolledVector, boolean livenessPassed);

    default VerificationResult verify(double[] capturedVector, double[] enrolledVector, double threshold, String confidencePolicy, boolean livenessPassed) {
        return verify(capturedVector, enrolledVector, livenessPassed);
    }

    EnrollmentResult evaluateEnrollment(double[] templateVector, boolean livenessPassed, double reportedQuality);

    EngineStatus getStatus();
}
