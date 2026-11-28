package uz.umd.id.biometric.pad.ml;

import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.ScoreSemantics;

import java.util.List;
import java.util.UUID;

/**
 * Strongly typed wire contracts between core Spring backend and the isolated
 * Stage 4.3 Track B inference sidecar.
 * <p>
 * Security invariant: strictly single-tenant ({@code tenantId}, {@code projectId}, {@code ceremonyId})
 * and excludes any untrusted caller bounding boxes or landmark arrays.
 */
public final class SidecarInferenceContract {

    private SidecarInferenceContract() {}

    public record SidecarInferenceRequest(
            UUID tenantId,
            UUID projectId,
            UUID ceremonyId,
            String expectedModelId,
            String expectedModelVersion,
            String expectedModelArtifactSha256,
            String expectedFaceDetectorVersion,
            String expectedFaceDetectorSha256,
            String expectedRuntimeVersion,
            String expectedPreprocessingVersion,
            String expectedCalibrationVersion,
            int frameWidth,
            int frameHeight,
            String pixelFormat,
            List<String> framesRgb24Base64,
            List<Long> frameTimestampsMs
    ) {
    }

    public record SidecarInferenceResponse(
            UUID tenantId,
            UUID projectId,
            UUID ceremonyId,
            String modelId,
            String modelVersion,
            String modelArtifactSha256,
            String faceDetectorVersion,
            String faceDetectorSha256,
            String runtimeVersion,
            String preprocessingVersion,
            String calibrationVersion,
            String modelLifecycleState,
            int detectedFaceCount,
            double rawLogit,
            ScoreSemantics scoreSemantics,
            Double calibratedProbability,
            PadStatus status,
            long inferenceDurationMs,
            List<String> detectedAttackCategories,
            List<String> qualityLimitations
    ) {
    }

    public record SidecarHealthResponse(
            boolean ready,
            String modelId,
            String modelVersion,
            String modelArtifactSha256,
            String faceDetectorSha256,
            String runtimeVersion,
            String preprocessingVersion,
            String calibrationVersion,
            String modelLifecycleState,
            boolean katSelfTestPassed,
            String message
    ) {
    }
}
