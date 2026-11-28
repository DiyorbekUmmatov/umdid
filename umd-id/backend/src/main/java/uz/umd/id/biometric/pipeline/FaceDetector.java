package uz.umd.id.biometric.pipeline;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class FaceDetector {

    private static final Logger log = LoggerFactory.getLogger(FaceDetector.class);
    private static final int MIN_FACE_DIMENSION = 40; // minimum 40x40 px

    /**
     * Validates frame boundaries and ensures exactly one human face is present.
     */
    public FaceDetectionResult detect(int frameWidth, int frameHeight, List<BoundingBox> detectedFaces, double qualityScore) {
        if (frameWidth <= 0 || frameHeight <= 0) {
            return FaceDetectionResult.failure(0, "Invalid frame dimensions: width and height must be positive");
        }

        if (detectedFaces == null || detectedFaces.isEmpty()) {
            log.warn("Face detection failed: 0 faces detected in frame ({}x{})", frameWidth, frameHeight);
            return FaceDetectionResult.failure(0, "No face detected in capture frame. Please center face in camera.");
        }

        if (detectedFaces.size() > 1) {
            log.warn("Face detection rejected: Multiple faces ({}) present in frame", detectedFaces.size());
            return FaceDetectionResult.failure(detectedFaces.size(),
                    "Multiple faces detected in frame (" + detectedFaces.size() + "). Exactly one face must be present for 1:1 biometric processing.");
        }

        BoundingBox box = detectedFaces.get(0);
        if (!box.isValid(MIN_FACE_DIMENSION)) {
            return FaceDetectionResult.failure(1, "Face bounding box too small or low confidence (width=" + box.width() + ", height=" + box.height() + ")");
        }

        // Check if bounding box exceeds frame boundaries
        if (box.x() < 0 || box.y() < 0 || (box.x() + box.width()) > frameWidth || (box.y() + box.height()) > frameHeight) {
            return FaceDetectionResult.failure(1, "Face extends beyond capture frame boundary. Please back up slightly and center your face.");
        }

        double normalizedQuality = qualityScore > 0 ? Math.min(1.0, qualityScore) : 0.90;
        if (normalizedQuality < 0.50) {
            return FaceDetectionResult.failure(1, "Frame lighting or capture quality score too low (" + String.format("%.2f", normalizedQuality) + ")");
        }

        return FaceDetectionResult.success(box, normalizedQuality);
    }
}
