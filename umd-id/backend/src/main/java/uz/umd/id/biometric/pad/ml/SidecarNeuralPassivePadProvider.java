package uz.umd.id.biometric.pad.ml;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import uz.umd.id.biometric.pad.EvaluationMode;
import uz.umd.id.biometric.pad.FailureReasonCategory;
import uz.umd.id.biometric.pad.MediaFormat;
import uz.umd.id.biometric.pad.PadAssessmentRequest;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.PadCapability;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadProvider;
import uz.umd.id.biometric.pad.PadProviderDescriptor;
import uz.umd.id.biometric.pad.PadProviderHealth;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.PresentationPayload;
import uz.umd.id.biometric.pad.QualityLimitation;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.SignalAvailability;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarHealthResponse;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceRequest;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceResponse;
import uz.umd.id.biometric.pad.stream.BoundedCountingInputStream;
import uz.umd.id.biometric.pad.stream.BufferLease;
import uz.umd.id.biometric.pad.stream.ProviderTimeoutException;
import uz.umd.id.biometric.pad.stream.ProviderUnavailableException;
import uz.umd.id.biometric.pad.stream.PureJavaSof0JpegDecoder;
import uz.umd.id.biometric.pad.stream.StreamBurstContainerReader;

import java.io.ByteArrayInputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Stage 4.3 Track B Neural Passive PAD {@link PadProvider}.
 * <p>
 * Executes strictly against an isolated air-gapped sidecar with SHA-256 artifact
 * pinning, revocation enforcement, server-side pixel face verification, and Stage 4.2
 * core-backend-only HMAC provenance signing. Never fabricates weights or probabilities
 * and NEVER holds authentication authority.
 */
@Component
public class SidecarNeuralPassivePadProvider implements PadProvider {

    private static final Logger log = LoggerFactory.getLogger(SidecarNeuralPassivePadProvider.class);

    public static final String PROVIDER_ID = "uz.umd.pad.passive-ml-sidecar.v1";

    private final TrackBPadProperties properties;
    private final PadModelGovernanceRegistry governanceRegistry;
    private final PassivePadSidecarClient sidecarClient;
    private final PadProvenanceKeyRegistry provenanceKeyRegistry;
    private final PureJavaSof0JpegDecoder jpegDecoder = new PureJavaSof0JpegDecoder();

    @Autowired
    public SidecarNeuralPassivePadProvider(
            TrackBPadProperties properties,
            PadModelGovernanceRegistry governanceRegistry,
            PassivePadSidecarClient sidecarClient,
            @Autowired(required = false) PadProvenanceKeyRegistry provenanceKeyRegistry) {
        this.properties = Objects.requireNonNull(properties);
        this.governanceRegistry = Objects.requireNonNull(governanceRegistry);
        this.sidecarClient = Objects.requireNonNull(sidecarClient);
        this.provenanceKeyRegistry = provenanceKeyRegistry != null
                ? provenanceKeyRegistry
                : new PadProvenanceKeyRegistry();
    }

    public boolean isEnabled() {
        return properties.isEnabled();
    }

    @Override
    public PadProviderDescriptor getDescriptor() {
        List<String> limitations = new ArrayList<>();
        limitations.add("Advisory Track B neural PAD evidence only; allow_face_standalone remains false");
        limitations.add("Requires isolated air-gapped inference sidecar, pinned ONNX SHA-256 digests, and server-side pixel face detector");
        if (!properties.isEnabled()) {
            limitations.add("INACTIVE: awaiting external ONNX model weights, SHA-256 pin, and calibration dataset manifest (Gate 0-B)");
        }
        return new PadProviderDescriptor(
                properties.getProviderId(),
                properties.getProviderVersion(),
                properties.getAlgorithmVersion(),
                properties.getModelVersion(),
                properties.getCalibrationVersion(),
                "trackb-sidecar-cfg-v1",
                Set.of(PadCapability.PASSIVE_TEXTURE_2D, PadCapability.PASSIVE_DEPTH_ESTIMATION),
                Set.of(MediaFormat.VIDEO_FRAME_STREAM_MJPEG, MediaFormat.IMAGE_JPEG),
                Set.of(EvaluationMode.SYNCHRONOUS_INLINE, EvaluationMode.ASYNCHRONOUS_BURST),
                limitations
        );
    }

    @Override
    public PadProviderHealth checkHealth() {
        String pid = properties.getProviderId();
        if (!properties.isEnabled()) {
            return new PadProviderHealth(
                    pid,
                    PadProviderHealth.HealthState.UNAVAILABLE,
                    0L,
                    0.0d,
                    Instant.now(),
                    "Track B ML sidecar disabled (awaiting external ONNX artifacts and Gate 0-B enablement)");
        }
        try {
            long t0 = System.nanoTime();
            governanceRegistry.assertPinnedConfigurationValid();
            SidecarHealthResponse health = sidecarClient.checkHealth(Math.min(500L, properties.getHardMaxDeadlineMs()));
            governanceRegistry.verifyHealthAttestation(health);
            long latencyMs = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L);
            return new PadProviderHealth(
                    pid,
                    PadProviderHealth.HealthState.READY,
                    latencyMs,
                    0.0d,
                    Instant.now(),
                    "Track B inference sidecar verified (SHA-256 + KAT OK)");
        } catch (ModelGovernanceException govEx) {
            log.warn("Track B ML sidecar governance health failure: {}", govEx.getReasonCode());
            return new PadProviderHealth(
                    pid,
                    PadProviderHealth.HealthState.MISCONFIGURED,
                    0L,
                    1.0d,
                    Instant.now(),
                    govEx.getReasonCode() + ": " + govEx.getMessage());
        } catch (RuntimeException ex) {
            return new PadProviderHealth(
                    pid,
                    PadProviderHealth.HealthState.UNAVAILABLE,
                    0L,
                    1.0d,
                    Instant.now(),
                    "Track B sidecar unavailable: " + ex.getMessage());
        }
    }

    /**
     * Direct Stage 4.1 SPI entrypoint for standalone ML PAD evaluation over JPEG or UMD-STREAM-BURST-V1.
     */
    @Override
    public PadAssessmentResult evaluate(PadAssessmentRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        if (!properties.isEnabled()) {
            return failureWithReason(
                    PadStatus.PROVIDER_ERROR,
                    FailureReasonCategory.PROVIDER_UNAVAILABLE,
                    "TRACK_B_DISABLED",
                    "Track B ML sidecar is disabled pending Gate 0-B model artifacts");
        }

        PresentationPayload payload = request.presentationPayload();
        if (payload == null || payload.isClosed() || payload.getBufferReadOnly().length == 0) {
            return failureWithReason(
                    PadStatus.INSUFFICIENT_QUALITY,
                    FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                    "EMPTY_PAYLOAD",
                    "Missing or closed sensory payload");
        }

        List<byte[]> sampledTiles = new ArrayList<>();
        List<Long> sampledTs = new ArrayList<>();
        int inputSize = properties.getSidecarInputSize();
        byte[] bytes = payload.getBufferReadOnly();

        try (BufferLease lease = new BufferLease(2)) {
            if (payload.getFormat() == MediaFormat.IMAGE_JPEG) {
                try (BufferLease.SlotHandle slot = lease.acquireSlot(500L)) {
                    PureJavaSof0JpegDecoder.JpegHeader hdr = jpegDecoder.decodeIntoSlot(
                            bytes, 0, bytes.length,
                            payload.getWidth() > 0 ? payload.getWidth() : -1,
                            payload.getHeight() > 0 ? payload.getHeight() : -1,
                            slot);
                    sampledTiles.add(ServerFrameCropPreprocessor.resizeLetterboxRgb24(
                            slot.rgbData(), hdr.width(), hdr.height(), inputSize));
                    sampledTs.add(0L);
                }
            } else if (payload.getFormat() == MediaFormat.VIDEO_FRAME_STREAM_MJPEG) {
                StreamBurstContainerReader reader = new StreamBurstContainerReader(jpegDecoder);
                int maxFrames = Math.max(1, properties.getMaxBurstSampleFrames());
                try (BoundedCountingInputStream bis = new BoundedCountingInputStream(
                        new ByteArrayInputStream(bytes), 8_388_608L, properties.getHardMaxDeadlineMs())) {
                    reader.readAndDecodeStream(bis, lease, properties.getHardMaxDeadlineMs(), handle -> {
                        try (handle) {
                            if (sampledTiles.size() < maxFrames) {
                                sampledTiles.add(ServerFrameCropPreprocessor.resizeLetterboxRgb24(
                                        handle.rgbData(), handle.width(), handle.height(), inputSize));
                                sampledTs.add(handle.clientTimestampMs());
                            }
                        }
                    });
                }
            } else {
                return failureWithReason(
                        PadStatus.INSUFFICIENT_QUALITY,
                        FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                        "UNSUPPORTED_MEDIA_FORMAT",
                        "Unsupported media format for Track B passive ML PAD: " + payload.getFormat());
            }

            if (sampledTiles.isEmpty()) {
                return failureWithReason(
                        PadStatus.INSUFFICIENT_QUALITY,
                        FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                        "NO_DECODED_FRAMES",
                        "Zero decoded frames available for Track B inference");
            }

            return evaluatePreparedTiles(
                    request.tenantId(),
                    request.projectId(),
                    request.userId(),
                    request.ceremonyId(),
                    request.sessionId(),
                    request.challengeReference(),
                    inputSize,
                    sampledTiles,
                    sampledTs,
                    properties.getHardMaxDeadlineMs()
            );
        } catch (ModelGovernanceException govEx) {
            return failureWithReason(
                    PadStatus.PROVIDER_ERROR,
                    govEx.getFailureCategory(),
                    govEx.getReasonCode(),
                    govEx.getMessage());
        } catch (ProviderTimeoutException pte) {
            return failureWithReason(
                    PadStatus.PROVIDER_ERROR,
                    FailureReasonCategory.TIMEOUT_EXCEEDED,
                    "PROVIDER_TIMEOUT",
                    pte.getMessage());
        } catch (ProviderUnavailableException pue) {
            return failureWithReason(
                    PadStatus.PROVIDER_ERROR,
                    FailureReasonCategory.PROVIDER_UNAVAILABLE,
                    "PROVIDER_UNAVAILABLE",
                    pue.getMessage());
        } catch (Exception ex) {
            return failureWithReason(
                    PadStatus.PROVIDER_ERROR,
                    FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION,
                    "SIDECAR_EVAL_ERROR",
                    ex.getMessage());
        } finally {
            zeroizeByteList(sampledTiles);
        }
    }

    /**
     * Pipeline entry point invoked from {@link uz.umd.id.biometric.pad.stream.PassivePadOrchestrator}
     * with pre-sampled compact {@code sidecarInputSize x sidecarInputSize} RGB24 buffers inside the
     * remaining 1,500 ms request budget. Throws governance, timeout, or unavailability exceptions so
     * orchestrator can apply fail-closed or strict non-substituting degraded telemetry policies.
     */
    public PadAssessmentResult evaluatePreparedTiles(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            int tileSize,
            List<byte[]> sampledRgbTiles,
            List<Long> timestampsMs,
            long remainingDeadlineMs) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
        if (!properties.isEnabled()) {
            throw new ProviderUnavailableException("Track B ML passive PAD is disabled");
        }
        if (sampledRgbTiles == null || sampledRgbTiles.isEmpty()) {
            throw new ModelGovernanceException(
                    "NO_SAMPLED_FRAMES",
                    "Zero pre-sampled RGB tiles available for sidecar inference",
                    FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT);
        }

        governanceRegistry.assertPinnedConfigurationValid();

        List<String> encodedFrames = new ArrayList<>(sampledRgbTiles.size());
        Base64.Encoder b64 = Base64.getEncoder();
        for (byte[] tile : sampledRgbTiles) {
            encodedFrames.add(b64.encodeToString(tile));
        }

        SidecarInferenceRequest wireReq = new SidecarInferenceRequest(
                tenantId,
                projectId,
                ceremonyId,
                properties.getModelId(),
                properties.getModelVersion(),
                properties.getModelArtifactSha256(),
                properties.getFaceDetectorVersion(),
                properties.getFaceDetectorSha256(),
                properties.getRuntimeVersion(),
                properties.getPreprocessingVersion(),
                properties.getCalibrationVersion(),
                tileSize,
                tileSize,
                "RGB24",
                encodedFrames,
                timestampsMs
        );

        SidecarInferenceResponse wireResp = sidecarClient.infer(wireReq, remainingDeadlineMs);
        governanceRegistry.verifyInferenceAttestation(tenantId, projectId, ceremonyId, wireResp);

        return toSignedAssessmentResult(
                tenantId,
                projectId,
                userId,
                ceremonyId,
                sessionId,
                challengeReference,
                wireResp,
                sampledRgbTiles.size());
    }

    private PadAssessmentResult toSignedAssessmentResult(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            SidecarInferenceResponse wireResp,
            int frameCount) {

        List<QualityLimitation> limitations = new ArrayList<>();
        if (wireResp.qualityLimitations() != null) {
            for (String msg : wireResp.qualityLimitations()) {
                limitations.add(new QualityLimitation("SIDECAR_QUALITY_NOTE", msg));
            }
        }

        // Enforce server-side pixel face detector single-face invariant
        PadStatus effectiveStatus = wireResp.status();
        FailureReasonCategory failureCategory = FailureReasonCategory.NONE;
        SignalAvailability availability = SignalAvailability.COMPLETE;
        Double calibratedProb = wireResp.calibratedProbability();

        if (properties.isRequireServerFaceDetection()) {
            if (wireResp.detectedFaceCount() == 0) {
                effectiveStatus = PadStatus.INSUFFICIENT_QUALITY;
                failureCategory = FailureReasonCategory.PARTIAL_FACE_OCCLUSION;
                availability = SignalAvailability.INSUFFICIENT;
                calibratedProb = null;
                limitations.add(new QualityLimitation("ZERO_FACES_DETECTED",
                        "Server-side face detector found 0 faces across submitted burst"));
            } else if (wireResp.detectedFaceCount() > 1) {
                effectiveStatus = PadStatus.INSUFFICIENT_QUALITY;
                failureCategory = FailureReasonCategory.MULTIPLE_FACES_PRESENT;
                availability = SignalAvailability.INSUFFICIENT;
                calibratedProb = null;
                limitations.add(new QualityLimitation("MULTIPLE_FACES_DETECTED",
                        "Server-side face detector found " + wireResp.detectedFaceCount() + " faces; single presenter required"));
            }
        }

        if (effectiveStatus == PadStatus.PROVIDER_ERROR) {
            failureCategory = FailureReasonCategory.PROVIDER_UNAVAILABLE;
            availability = SignalAvailability.MISSING;
            calibratedProb = null;
        } else if (effectiveStatus == PadStatus.INSUFFICIENT_QUALITY && failureCategory == FailureReasonCategory.NONE) {
            failureCategory = FailureReasonCategory.POOR_LIGHTING_CONDITION;
            availability = SignalAvailability.INSUFFICIENT;
            calibratedProb = null;
        }

        String resolvedCalVersion = PadModelGovernanceRegistry.isCalibratedVersion(wireResp.calibrationVersion())
                ? wireResp.calibrationVersion()
                : properties.getCalibrationVersion();

        UUID assessmentId = UUID.randomUUID();
        Instant now = Instant.now();
        int keyVersion = provenanceKeyRegistry.getActiveKeyVersion();

        byte[] signature = provenanceKeyRegistry.signAssessment(
                properties.getProviderId(),
                properties.getProviderVersion(),
                properties.getAlgorithmVersion(),
                wireResp.modelVersion(),
                resolvedCalVersion,
                tenantId,
                projectId,
                userId,
                ceremonyId,
                sessionId != null ? sessionId : "stage43-trackb-session",
                challengeReference != null ? challengeReference : "stage43-trackb-challenge",
                assessmentId,
                effectiveStatus,
                wireResp.rawLogit(),
                wireResp.scoreSemantics(),
                now,
                keyVersion
        );

        Map<String, String> metadata = new LinkedHashMap<>();
        metadata.put("keyVersion", String.valueOf(keyVersion));
        metadata.put("calibrationVersion", resolvedCalVersion);
        metadata.put("domainSeparator", PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2);
        metadata.put("formatVersion", "2");
        metadata.put("modelId", wireResp.modelId());
        metadata.put("modelArtifactSha256", wireResp.modelArtifactSha256());
        metadata.put("faceDetectorVersion", wireResp.faceDetectorVersion());
        metadata.put("faceDetectorSha256", wireResp.faceDetectorSha256());
        metadata.put("runtimeVersion", wireResp.runtimeVersion());
        metadata.put("preprocessingVersion", wireResp.preprocessingVersion());
        metadata.put("modelLifecycleState", wireResp.modelLifecycleState());
        metadata.put("detectedFaceCount", String.valueOf(wireResp.detectedFaceCount()));
        metadata.put("evaluatedFrames", String.valueOf(frameCount));
        metadata.put("inferenceDurationMs", String.valueOf(wireResp.inferenceDurationMs()));
        if (wireResp.detectedAttackCategories() != null && !wireResp.detectedAttackCategories().isEmpty()) {
            metadata.put("detectedAttackCategories", String.join(",", wireResp.detectedAttackCategories()));
        }

        return new PadAssessmentResult(
                assessmentId,
                properties.getProviderId(),
                properties.getProviderVersion(),
                properties.getAlgorithmVersion(),
                wireResp.modelVersion(),
                effectiveStatus,
                wireResp.rawLogit(),
                wireResp.scoreSemantics(),
                calibratedProb,
                availability,
                limitations,
                failureCategory,
                now,
                metadata,
                signature
        );
    }

    private PadAssessmentResult failureWithReason(
            PadStatus status,
            FailureReasonCategory category,
            String code,
            String reason) {
        return new PadAssessmentResult(
                UUID.randomUUID(),
                properties.getProviderId(),
                properties.getProviderVersion(),
                properties.getAlgorithmVersion(),
                properties.getModelVersion(),
                status,
                0.0d,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                null,
                SignalAvailability.MISSING,
                List.of(new QualityLimitation(code, reason)),
                category,
                Instant.now(),
                Map.of(
                        "reasonCode", code,
                        "reason", reason != null ? reason : "",
                        "calibrationVersion", properties.getCalibrationVersion()
                ),
                null
        );
    }

    private static void zeroizeByteList(List<byte[]> buffers) {
        if (buffers == null) {
            return;
        }
        for (byte[] buf : buffers) {
            if (buf != null) {
                Arrays.fill(buf, (byte) 0);
            }
        }
    }
}
