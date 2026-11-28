package uz.umd.id.biometric.pad.ml;

import org.springframework.stereotype.Component;
import uz.umd.id.biometric.pad.FailureReasonCategory;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarHealthResponse;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceResponse;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Authoritative runtime governance registry for Stage 4.3 Track B neural PAD
 * model artifacts, cryptographic SHA-256 pinning, revocation checks, and calibration
 * honesty verification.
 */
@Component
public class PadModelGovernanceRegistry {

    public static final String CODE_DEPRECATED_MODEL_VERSION = "DEPRECATED_MODEL_VERSION";
    public static final String CODE_ARTIFACT_SHA_MISMATCH = "MODEL_ARTIFACT_SHA256_MISMATCH";
    public static final String CODE_UNVERIFIED_CALIBRATION = "UNVERIFIED_CALIBRATION_VERSION";
    public static final String CODE_MISCONFIGURED_GOVERNANCE = "TRACK_B_MODEL_GOVERNANCE_MISCONFIGURED";
    public static final String CODE_TENANT_RESPONSE_MISMATCH = "SIDECAR_TENANT_CEREMONY_MISMATCH";
    public static final String CODE_MALFORMED_MODEL_OUTPUT = "MALFORMED_MODEL_OUTPUT";

    private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-f]{64}$");
    private static final Set<String> UNCALIBRATED_MARKERS = Set.of("", "uncalibrated", "track-a-uncalibrated-v1", "none", "null");

    private final TrackBPadProperties properties;
    private final Set<String> dynamicRevokedVersions = ConcurrentHashMap.newKeySet();
    private final Set<String> dynamicRevokedSha256s = ConcurrentHashMap.newKeySet();

    public PadModelGovernanceRegistry(TrackBPadProperties properties) {
        this.properties = Objects.requireNonNull(properties);
    }

    public void revokeModelVersion(String modelVersion) {
        if (modelVersion != null && !modelVersion.isBlank()) {
            dynamicRevokedVersions.add(modelVersion.trim());
        }
    }

    public void revokeArtifactSha256(String sha256Hex) {
        if (sha256Hex != null && !sha256Hex.isBlank()) {
            dynamicRevokedSha256s.add(sha256Hex.trim().toLowerCase(Locale.ROOT));
        }
    }

    public void clearDynamicRevocations() {
        dynamicRevokedVersions.clear();
        dynamicRevokedSha256s.clear();
    }

    public boolean isModelVersionRevoked(String modelVersion) {
        if (modelVersion == null || modelVersion.isBlank()) {
            return true;
        }
        String normalized = modelVersion.trim();
        return dynamicRevokedVersions.contains(normalized)
                || (properties.getRevokedModelVersions() != null && properties.getRevokedModelVersions().contains(normalized));
    }

    public boolean isArtifactSha256Revoked(String sha256Hex) {
        if (sha256Hex == null || sha256Hex.isBlank()) {
            return true;
        }
        String normalized = sha256Hex.trim().toLowerCase(Locale.ROOT);
        if (dynamicRevokedSha256s.contains(normalized)) {
            return true;
        }
        if (properties.getRevokedArtifactSha256s() == null) {
            return false;
        }
        for (String configured : properties.getRevokedArtifactSha256s()) {
            if (configured != null && constantTimeEqualsUtf8(configured.trim().toLowerCase(Locale.ROOT), normalized)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Validates that local Track B governance configuration is fully pinned and non-revoked before
     * contacting the isolated sidecar.
     */
    public void assertPinnedConfigurationValid() {
        if (isBlank(properties.getModelId())
                || isBlank(properties.getModelVersion())
                || isBlank(properties.getFaceDetectorVersion())
                || isBlank(properties.getRuntimeVersion())
                || isBlank(properties.getPreprocessingVersion())) {
            throw new ModelGovernanceException(
                    CODE_MISCONFIGURED_GOVERNANCE,
                    "Track B ML PAD metadata must specify non-blank modelId, modelVersion, faceDetectorVersion, runtimeVersion, and preprocessingVersion",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }

        if (!isValidSha256Hex(properties.getModelArtifactSha256())
                || !isValidSha256Hex(properties.getFaceDetectorSha256())) {
            throw new ModelGovernanceException(
                    CODE_MISCONFIGURED_GOVERNANCE,
                    "Track B requires pinned 64-char lowercase SHA-256 digests for both PAD ONNX and server face detector ONNX",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }

        if (isModelVersionRevoked(properties.getModelVersion())
                || isArtifactSha256Revoked(properties.getModelArtifactSha256())
                || isArtifactSha256Revoked(properties.getFaceDetectorSha256())) {
            throw new ModelGovernanceException(
                    CODE_DEPRECATED_MODEL_VERSION,
                    "Configured Track B modelVersion or artifact SHA-256 is marked REVOKED",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }
    }

    /**
     * Validates sidecar health payload against pinned governance metadata and startup KAT state.
     */
    public void verifyHealthAttestation(SidecarHealthResponse health) {
        assertPinnedConfigurationValid();
        if (health == null || !health.ready() || !health.katSelfTestPassed()) {
            throw new ModelGovernanceException(
                    CODE_MISCONFIGURED_GOVERNANCE,
                    "Isolated inference sidecar failed readiness or startup KAT self-test",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }
        assertCommonAttestationFields(
                health.modelId(),
                health.modelVersion(),
                health.modelArtifactSha256(),
                health.faceDetectorSha256(),
                health.runtimeVersion(),
                health.preprocessingVersion(),
                health.calibrationVersion(),
                health.modelLifecycleState()
        );
    }

    /**
     * Strictly verifies single-tenant sidecar inference response before signing provenance.
     */
    public void verifyInferenceAttestation(
            UUID expectedTenantId,
            UUID expectedProjectId,
            UUID expectedCeremonyId,
            SidecarInferenceResponse response) {
        assertPinnedConfigurationValid();

        if (response == null) {
            throw new ModelGovernanceException(
                    CODE_MALFORMED_MODEL_OUTPUT,
                    "Null inference response from sidecar",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }

        if (!Objects.equals(expectedTenantId, response.tenantId())
                || !Objects.equals(expectedProjectId, response.projectId())
                || !Objects.equals(expectedCeremonyId, response.ceremonyId())) {
            throw new ModelGovernanceException(
                    CODE_TENANT_RESPONSE_MISMATCH,
                    "Sidecar response tenant/project/ceremony binding mismatch",
                    FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION);
        }

        assertCommonAttestationFields(
                response.modelId(),
                response.modelVersion(),
                response.modelArtifactSha256(),
                response.faceDetectorSha256(),
                response.runtimeVersion(),
                response.preprocessingVersion(),
                response.calibrationVersion(),
                response.modelLifecycleState()
        );

        if (!Double.isFinite(response.rawLogit()) || response.scoreSemantics() == null || response.status() == null) {
            throw new ModelGovernanceException(
                    CODE_MALFORMED_MODEL_OUTPUT,
                    "Sidecar returned non-finite logit, null semantics, or null status",
                    FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION);
        }

        boolean calibrationPinned = isCalibratedVersion(properties.getCalibrationVersion());
        if (response.calibratedProbability() != null) {
            if (!calibrationPinned) {
                throw new ModelGovernanceException(
                        CODE_UNVERIFIED_CALIBRATION,
                        "Sidecar returned calibratedProbability despite uncalibrated Track B policy",
                        FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION);
            }
            double p = response.calibratedProbability();
            if (!Double.isFinite(p) || p < 0.0d || p > 1.0d) {
                throw new ModelGovernanceException(
                        CODE_MALFORMED_MODEL_OUTPUT,
                        "Calibrated probability out of finite [0.0, 1.0] bounds",
                        FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION);
            }
        } else if (calibrationPinned
                && (response.status() == PadStatus.BONA_FIDE || response.status() == PadStatus.ATTACK_DETECTED)) {
            throw new ModelGovernanceException(
                    CODE_UNVERIFIED_CALIBRATION,
                    "Pinned calibration version requires finite calibratedProbability on decisive PAD verdict",
                    FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION);
        }

        if (response.scoreSemantics() == ScoreSemantics.ARBITRARY_DISTANCE_METRIC && response.calibratedProbability() != null) {
            throw new ModelGovernanceException(
                    CODE_UNVERIFIED_CALIBRATION,
                    "Cannot attach calibratedProbability to ARBITRARY_DISTANCE_METRIC output",
                    FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION);
        }
    }

    private void assertCommonAttestationFields(
            String modelId,
            String modelVersion,
            String modelArtifactSha256,
            String faceDetectorSha256,
            String runtimeVersion,
            String preprocessingVersion,
            String calibrationVersion,
            String lifecycleState) {
        if ("REVOKED".equalsIgnoreCase(lifecycleState)
                || isModelVersionRevoked(modelVersion)
                || isArtifactSha256Revoked(modelArtifactSha256)
                || isArtifactSha256Revoked(faceDetectorSha256)) {
            throw new ModelGovernanceException(
                    CODE_DEPRECATED_MODEL_VERSION,
                    "Sidecar attested REVOKED modelVersion or revoked ONNX artifact digest",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }
        if (!"ACTIVE".equalsIgnoreCase(lifecycleState)) {
            throw new ModelGovernanceException(
                    CODE_DEPRECATED_MODEL_VERSION,
                    "Sidecar model lifecycle state must be ACTIVE, observed: " + lifecycleState,
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }

        if (!constantTimeEqualsUtf8(properties.getModelArtifactSha256(), normalizeHex(modelArtifactSha256))
                || !constantTimeEqualsUtf8(properties.getFaceDetectorSha256(), normalizeHex(faceDetectorSha256))) {
            throw new ModelGovernanceException(
                    CODE_ARTIFACT_SHA_MISMATCH,
                    "Sidecar ONNX artifact SHA-256 mismatch against pinned Track B manifest",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }

        if (!Objects.equals(properties.getModelId(), modelId)
                || !Objects.equals(properties.getModelVersion(), modelVersion)
                || !Objects.equals(properties.getRuntimeVersion(), runtimeVersion)
                || !Objects.equals(properties.getPreprocessingVersion(), preprocessingVersion)) {
            throw new ModelGovernanceException(
                    CODE_MISCONFIGURED_GOVERNANCE,
                    "Sidecar modelId/version/runtimeVersion/preprocessingVersion drifted from pinned configuration",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }

        if (isCalibratedVersion(properties.getCalibrationVersion())
                && !Objects.equals(properties.getCalibrationVersion(), calibrationVersion)) {
            throw new ModelGovernanceException(
                    CODE_UNVERIFIED_CALIBRATION,
                    "Sidecar calibrationVersion mismatch against pinned calibration manifest",
                    FailureReasonCategory.PROVIDER_UNAVAILABLE);
        }
    }

    public static boolean isCalibratedVersion(String calibrationVersion) {
        if (calibrationVersion == null) {
            return false;
        }
        String norm = calibrationVersion.trim().toLowerCase(Locale.ROOT);
        return !UNCALIBRATED_MARKERS.contains(norm);
    }

    public static boolean isValidSha256Hex(String value) {
        return value != null && SHA256_HEX.matcher(value.trim().toLowerCase(Locale.ROOT)).matches();
    }

    public static String computeFileSha256Hex(Path artifactPath) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            try (InputStream in = Files.newInputStream(artifactPath)) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    md.update(buf, 0, read);
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String normalizeHex(String raw) {
        return raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean constantTimeEqualsUtf8(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean isBlank(String val) {
        return val == null || val.isBlank();
    }
}
