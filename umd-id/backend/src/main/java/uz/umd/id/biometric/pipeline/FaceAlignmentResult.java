package uz.umd.id.biometric.pipeline;

public record FaceAlignmentResult(
        boolean aligned,
        FacialLandmarks landmarks,
        double rollDegrees,
        boolean normalized,
        String failureReason
) {
    public static FaceAlignmentResult success(FacialLandmarks landmarks, double rollDegrees) {
        return new FaceAlignmentResult(true, landmarks, rollDegrees, true, null);
    }

    public static FaceAlignmentResult failure(String reason) {
        return new FaceAlignmentResult(false, null, 0.0, false, reason);
    }
}
