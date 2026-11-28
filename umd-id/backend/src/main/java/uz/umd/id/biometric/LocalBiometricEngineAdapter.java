package uz.umd.id.biometric;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import uz.umd.id.biometric.pipeline.FaceAligner;
import uz.umd.id.biometric.pipeline.FaceDetector;
import uz.umd.id.biometric.pipeline.FaceVerifier;
import uz.umd.id.biometric.pipeline.FeatureExtractionResult;
import uz.umd.id.biometric.pipeline.FeatureExtractor;

import java.util.Map;

@Component
public class LocalBiometricEngineAdapter implements BiometricEngineAdapter {

    private static final Logger log = LoggerFactory.getLogger(LocalBiometricEngineAdapter.class);

    private final double matchThreshold;
    private final String modelVersion;
    private final boolean livenessRequired;
    private final String engineMode;

    private final FaceDetector faceDetector;
    private final FaceAligner faceAligner;
    private final FeatureExtractor featureExtractor;
    private final FaceVerifier faceVerifier;

    public LocalBiometricEngineAdapter(
            double matchThreshold,
            String modelVersion,
            boolean livenessRequired,
            String engineMode) {
        this(matchThreshold, modelVersion, livenessRequired, engineMode,
                new FaceDetector(), new FaceAligner(), new FeatureExtractor(), new FaceVerifier());
    }

    @org.springframework.beans.factory.annotation.Autowired
    public LocalBiometricEngineAdapter(
            @Value("${app.biometric.match-threshold:0.72}") double matchThreshold,
            @Value("${app.biometric.model-version:v1.2-facenet-512}") String modelVersion,
            @Value("${app.biometric.liveness-required:true}") boolean livenessRequired,
            @Value("${app.biometric.mode:LOCAL_ENGINE}") String engineMode,
            FaceDetector faceDetector,
            FaceAligner faceAligner,
            FeatureExtractor featureExtractor,
            FaceVerifier faceVerifier) {
        this.matchThreshold = matchThreshold;
        this.modelVersion = modelVersion;
        this.livenessRequired = livenessRequired;
        this.engineMode = engineMode;
        this.faceDetector = faceDetector;
        this.faceAligner = faceAligner;
        this.featureExtractor = featureExtractor;
        this.faceVerifier = faceVerifier;
    }

    @Override
    public VerificationResult verify(double[] capturedVector, double[] enrolledVector, boolean livenessPassed) {
        return verify(capturedVector, enrolledVector, this.matchThreshold, "STANDARD", livenessPassed);
    }

    @Override
    public VerificationResult verify(
            double[] capturedVector,
            double[] enrolledVector,
            double threshold,
            String confidencePolicy,
            boolean livenessPassed) {

        if (capturedVector == null || enrolledVector == null) {
            return new VerificationResult(false, 0.0, false, "Missing biometric vector payload", "REJECTED", "REJECTED_PAYLOAD");
        }
        if (capturedVector.length != enrolledVector.length) {
            return new VerificationResult(false, 0.0, false,
                    "Vector dimension mismatch: captured=" + capturedVector.length + " vs enrolled=" + enrolledVector.length,
                    "REJECTED", "REJECTED_DIMENSION");
        }

        // Liveness check enforcement
        boolean effectiveLiveness = !livenessRequired || livenessPassed;
        if (livenessRequired && !livenessPassed) {
            log.warn("Biometric verification rejected: Liveness check not passed");
            return new VerificationResult(false, 0.0, false,
                    "Liveness challenge failed: Spoofing attempt detected or face moved out of frame",
                    "REJECTED", "REJECTED_LIVENESS");
        }

        // Feature vector sample variance validation & L2 normalization
        FeatureExtractionResult extraction = featureExtractor.extract(capturedVector, modelVersion);
        if (!extraction.success()) {
            return new VerificationResult(false, 0.0, false, extraction.failureReason(), "REJECTED", "REJECTED_VARIANCE");
        }

        // Delegate to 1:1 FaceVerifier
        var matchResult = faceVerifier.verify(
                extraction.featureVector(),
                enrolledVector,
                threshold > 0 ? threshold : this.matchThreshold,
                confidencePolicy,
                effectiveLiveness
        );

        return new VerificationResult(
                matchResult.verified(),
                matchResult.rawMatchScore(),
                matchResult.livenessPassed(),
                matchResult.failureReason(),
                matchResult.confidenceLevel(),
                matchResult.decisionOutcome()
        );
    }

    @Override
    public EnrollmentResult evaluateEnrollment(double[] templateVector, boolean livenessPassed, double reportedQuality) {
        if (templateVector == null || templateVector.length < 64) {
            return new EnrollmentResult(false, 0.0, modelVersion, 0, "Invalid face vector size. Must have at least 64 dimensions");
        }

        if (livenessRequired && !livenessPassed) {
            return new EnrollmentResult(false, 0.0, modelVersion, templateVector.length, "Active liveness verification must succeed before enrollment");
        }

        FeatureExtractionResult extraction = featureExtractor.extract(templateVector, modelVersion);
        if (!extraction.success()) {
            return new EnrollmentResult(false, 0.0, modelVersion, templateVector.length, extraction.failureReason());
        }

        double quality = reportedQuality > 0 ? Math.min(1.0, reportedQuality) : 0.95;
        if (quality < 0.60) {
            return new EnrollmentResult(false, quality, modelVersion, templateVector.length, "Image quality score too low. Ensure proper lighting and center face");
        }

        return new EnrollmentResult(true, quality, modelVersion, templateVector.length, null);
    }

    @Override
    public EngineStatus getStatus() {
        return new EngineStatus(
                "UMD ID Decoupled Biometric Pipeline (Local Vector Engine)",
                engineMode,
                modelVersion,
                128,
                true,
                true,
                Map.of(
                        "pipelineStages", "FaceDetection -> FaceAlignment -> L2FeatureExtraction -> CosineVerification",
                        "matchThresholdConfigured", matchThreshold,
                        "livenessEnforced", livenessRequired,
                        "antiSpoofingTier", "Phase 3 Scaffold (PAD certification required for standalone production)"
                )
        );
    }

    public FaceDetector getFaceDetector() { return faceDetector; }
    public FaceAligner getFaceAligner() { return faceAligner; }
    public FeatureExtractor getFeatureExtractor() { return featureExtractor; }
    public FaceVerifier getFaceVerifier() { return faceVerifier; }
}
