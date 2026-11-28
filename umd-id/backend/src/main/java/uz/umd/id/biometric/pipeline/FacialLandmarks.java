package uz.umd.id.biometric.pipeline;

public record FacialLandmarks(
        double[] leftEye,
        double[] rightEye,
        double[] noseTip,
        double[] mouthLeft,
        double[] mouthRight
) {
    /**
     * Calculate 2D roll tilt angle in degrees between the left and right eyes.
     */
    public double calculateRollAngle() {
        if (leftEye == null || rightEye == null || leftEye.length < 2 || rightEye.length < 2) {
            return 0.0;
        }
        double deltaY = rightEye[1] - leftEye[1];
        double deltaX = rightEye[0] - leftEye[0];
        return Math.toDegrees(Math.atan2(deltaY, deltaX));
    }

    /**
     * Inter-ocular distance (IOD) in pixels.
     */
    public double interOcularDistance() {
        if (leftEye == null || rightEye == null || leftEye.length < 2 || rightEye.length < 2) {
            return 0.0;
        }
        double dx = rightEye[0] - leftEye[0];
        double dy = rightEye[1] - leftEye[1];
        return Math.sqrt(dx * dx + dy * dy);
    }
}
