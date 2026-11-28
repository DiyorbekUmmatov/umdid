package uz.umd.id.biometric.pipeline;

public record FaceVerificationResult(
        boolean verified,
        double rawMatchScore,
        double thresholdApplied,
        String confidenceLevel,
        String decisionOutcome,
        boolean livenessPassed,
        String failureReason
) {
    public static FaceVerificationResult accepted(double rawScore, double threshold, String confidence, boolean liveness) {
        return new FaceVerificationResult(true, rawScore, threshold, confidence, "ACCEPTED", liveness, null);
    }

    public static FaceVerificationResult rejected(double rawScore, double threshold, String confidence, String outcome, boolean liveness, String reason) {
        return new FaceVerificationResult(false, rawScore, threshold, confidence, outcome, liveness, reason);
    }
}
