package uz.umd.id.biometric.pad.ml;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Configuration properties for Stage 4.3 Track B (ML-Based Passive PAD).
 * <p>
 * Disabled by default ({@code enabled = false}) until Gate 0-B model artifacts,
 * SHA-256 digests, calibration manifests, and an isolated air-gapped sidecar
 * endpoint are explicitly provisioned.
 */
@Component
@ConfigurationProperties(prefix = "stage43.pad.ml")
public class TrackBPadProperties {

    private boolean enabled = false;
    private String providerId = "uz.umd.pad.passive-ml-sidecar.v1";
    private String providerVersion = "1.0.0";
    private String algorithmVersion = "spatiotemporal-onnx-sidecar-v1";
    private String sidecarBaseUrl = "";
    private boolean airGappedOnly = true;
    private long connectTimeoutMs = 250L;
    private long sidecarRequestTimeoutMs = 900L;
    private long requestDeadlineFloorMs = 50L;
    private long hardMaxDeadlineMs = 1500L;
    private int maxBurstSampleFrames = 8;
    private int sidecarInputSize = 256;
    private boolean allowTrackADegradedFallback = false;
    private boolean requireServerFaceDetection = true;
    private double spoofScoreThreshold = 0.50d;

    private String modelId = "uz.umd.pad.model.unprovisioned";
    private String modelVersion = "0.0.0-unprovisioned";
    private String modelArtifactSha256 = "";
    private String faceDetectorVersion = "0.0.0-unprovisioned";
    private String faceDetectorSha256 = "";
    private String runtimeVersion = "onnxruntime-sidecar-v1";
    private String preprocessingVersion = "rgb24-centercrop-256x256-v1";
    private String calibrationVersion = "uncalibrated";
    private List<String> revokedModelVersions = new ArrayList<>();
    private List<String> revokedArtifactSha256s = new ArrayList<>();

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getProviderId() {
        return providerId;
    }

    public void setProviderId(String providerId) {
        this.providerId = providerId;
    }

    public String getProviderVersion() {
        return providerVersion;
    }

    public void setProviderVersion(String providerVersion) {
        this.providerVersion = providerVersion;
    }

    public String getAlgorithmVersion() {
        return algorithmVersion;
    }

    public void setAlgorithmVersion(String algorithmVersion) {
        this.algorithmVersion = algorithmVersion;
    }

    public String getSidecarBaseUrl() {
        return sidecarBaseUrl;
    }

    public void setSidecarBaseUrl(String sidecarBaseUrl) {
        this.sidecarBaseUrl = sidecarBaseUrl;
    }

    public boolean isAirGappedOnly() {
        return airGappedOnly;
    }

    public void setAirGappedOnly(boolean airGappedOnly) {
        this.airGappedOnly = airGappedOnly;
    }

    public long getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(long connectTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
    }

    public long getSidecarRequestTimeoutMs() {
        return sidecarRequestTimeoutMs;
    }

    public void setSidecarRequestTimeoutMs(long sidecarRequestTimeoutMs) {
        this.sidecarRequestTimeoutMs = sidecarRequestTimeoutMs;
    }

    public long getRequestDeadlineFloorMs() {
        return requestDeadlineFloorMs;
    }

    public void setRequestDeadlineFloorMs(long requestDeadlineFloorMs) {
        this.requestDeadlineFloorMs = requestDeadlineFloorMs;
    }

    public long getHardMaxDeadlineMs() {
        return hardMaxDeadlineMs;
    }

    public void setHardMaxDeadlineMs(long hardMaxDeadlineMs) {
        this.hardMaxDeadlineMs = hardMaxDeadlineMs;
    }

    public int getMaxBurstSampleFrames() {
        return maxBurstSampleFrames;
    }

    public void setMaxBurstSampleFrames(int maxBurstSampleFrames) {
        this.maxBurstSampleFrames = maxBurstSampleFrames;
    }

    public int getSidecarInputSize() {
        return sidecarInputSize;
    }

    public void setSidecarInputSize(int sidecarInputSize) {
        this.sidecarInputSize = sidecarInputSize;
    }

    public boolean isAllowTrackADegradedFallback() {
        return allowTrackADegradedFallback;
    }

    public void setAllowTrackADegradedFallback(boolean allowTrackADegradedFallback) {
        this.allowTrackADegradedFallback = allowTrackADegradedFallback;
    }

    public boolean isRequireServerFaceDetection() {
        return requireServerFaceDetection;
    }

    public void setRequireServerFaceDetection(boolean requireServerFaceDetection) {
        this.requireServerFaceDetection = requireServerFaceDetection;
    }

    public double getSpoofScoreThreshold() {
        return spoofScoreThreshold;
    }

    public void setSpoofScoreThreshold(double spoofScoreThreshold) {
        this.spoofScoreThreshold = spoofScoreThreshold;
    }

    public String getModelId() {
        return modelId;
    }

    public void setModelId(String modelId) {
        this.modelId = modelId;
    }

    public String getModelVersion() {
        return modelVersion;
    }

    public void setModelVersion(String modelVersion) {
        this.modelVersion = modelVersion;
    }

    public String getModelArtifactSha256() {
        return modelArtifactSha256;
    }

    public void setModelArtifactSha256(String modelArtifactSha256) {
        this.modelArtifactSha256 = modelArtifactSha256;
    }

    public String getFaceDetectorVersion() {
        return faceDetectorVersion;
    }

    public void setFaceDetectorVersion(String faceDetectorVersion) {
        this.faceDetectorVersion = faceDetectorVersion;
    }

    public String getFaceDetectorSha256() {
        return faceDetectorSha256;
    }

    public void setFaceDetectorSha256(String faceDetectorSha256) {
        this.faceDetectorSha256 = faceDetectorSha256;
    }

    public String getRuntimeVersion() {
        return runtimeVersion;
    }

    public void setRuntimeVersion(String runtimeVersion) {
        this.runtimeVersion = runtimeVersion;
    }

    public String getPreprocessingVersion() {
        return preprocessingVersion;
    }

    public void setPreprocessingVersion(String preprocessingVersion) {
        this.preprocessingVersion = preprocessingVersion;
    }

    public String getCalibrationVersion() {
        return calibrationVersion;
    }

    public void setCalibrationVersion(String calibrationVersion) {
        this.calibrationVersion = calibrationVersion;
    }

    public List<String> getRevokedModelVersions() {
        return revokedModelVersions;
    }

    public void setRevokedModelVersions(List<String> revokedModelVersions) {
        this.revokedModelVersions = revokedModelVersions != null ? new ArrayList<>(revokedModelVersions) : new ArrayList<>();
    }

    public List<String> getRevokedArtifactSha256s() {
        return revokedArtifactSha256s;
    }

    public void setRevokedArtifactSha256s(List<String> revokedArtifactSha256s) {
        this.revokedArtifactSha256s = revokedArtifactSha256s != null ? new ArrayList<>(revokedArtifactSha256s) : new ArrayList<>();
    }
}
