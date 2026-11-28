package uz.umd.id.biometric.pipeline;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class FaceAligner {

    private static final Logger log = LoggerFactory.getLogger(FaceAligner.class);
    private static final double MAX_ROLL_TILT_DEGREES = 35.0;
    private static final double MIN_INTEROCULAR_DISTANCE = 15.0;

    /**
     * Normalizes facial orientation based on 5 primary facial landmarks (eyes, nose, mouth).
     */
    public FaceAlignmentResult align(BoundingBox boundingBox, FacialLandmarks landmarks) {
        if (boundingBox == null) {
            return FaceAlignmentResult.failure("Missing bounding box for facial alignment");
        }

        if (landmarks == null) {
            // Landmark estimation not provided: fallback with neutral 0-degree roll
            return FaceAlignmentResult.success(null, 0.0);
        }

        double rollAngle = landmarks.calculateRollAngle();
        if (Math.abs(rollAngle) > MAX_ROLL_TILT_DEGREES) {
            log.warn("Face alignment rejected: Excessive roll tilt angle: {} deg (limit: {} deg)",
                    String.format("%.1f", rollAngle), MAX_ROLL_TILT_DEGREES);
            return FaceAlignmentResult.failure("Head tilt is too severe (" + String.format("%.1f", rollAngle) + "°). Please hold head upright facing camera directly.");
        }

        double iod = landmarks.interOcularDistance();
        if (iod > 0 && iod < MIN_INTEROCULAR_DISTANCE) {
            return FaceAlignmentResult.failure("Inter-ocular distance too small (" + String.format("%.1f", iod) + "px). Face is too far from camera.");
        }

        log.debug("Face alignment verified: rollAngle={} deg, iod={} px", String.format("%.2f", rollAngle), String.format("%.1f", iod));
        return FaceAlignmentResult.success(landmarks, rollAngle);
    }
}
