package uz.umd.id.biometric.pipeline;

public record FaceDetectionResult(
        boolean detected,
        int faceCount,
        BoundingBox boundingBox,
        double frameQuality,
        String failureReason
) {
    public static FaceDetectionResult success(BoundingBox box, double frameQuality) {
        return new FaceDetectionResult(true, 1, box, frameQuality, null);
    }

    public static FaceDetectionResult failure(int faceCount, String reason) {
        return new FaceDetectionResult(false, faceCount, null, 0.0, reason);
    }
}
