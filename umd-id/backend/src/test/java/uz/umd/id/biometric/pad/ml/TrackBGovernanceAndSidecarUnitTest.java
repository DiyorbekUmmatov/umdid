package uz.umd.id.biometric.pad.ml;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import uz.umd.id.biometric.pad.ConsentAssertion;
import uz.umd.id.biometric.pad.EvaluationMode;
import uz.umd.id.biometric.pad.FailureReasonCategory;
import uz.umd.id.biometric.pad.MediaFormat;
import uz.umd.id.biometric.pad.PadAssessmentRequest;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.PresentationPayload;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.SignalAvailability;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarHealthResponse;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceRequest;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceResponse;
import uz.umd.id.biometric.pad.stream.ProviderUnavailableException;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit & security contract verification for Stage 4.3 Track B:
 * model SHA-256 governance, revocation fail-closed, calibration honesty,
 * air-gap host checks, server RGB resizing, and Stage 4.2 provenance signing.
 */
class TrackBGovernanceAndSidecarUnitTest {

    private static final String PINNED_PAD_SHA = "a".repeat(64);
    private static final String PINNED_DET_SHA = "b".repeat(64);

    private TrackBPadProperties props;
    private PadModelGovernanceRegistry governance;
    private ObjectMapper mapper;

    @BeforeEach
    void setUp() {
        props = new TrackBPadProperties();
        props.setEnabled(true);
        props.setSidecarBaseUrl("http://127.0.0.1:8091");
        props.setModelId("uz.umd.pad.model.vit-patch-spatiotemporal");
        props.setModelVersion("2.1.0");
        props.setModelArtifactSha256(PINNED_PAD_SHA);
        props.setFaceDetectorVersion("1.0.0");
        props.setFaceDetectorSha256(PINNED_DET_SHA);
        props.setRuntimeVersion("onnxruntime-1.19.2");
        props.setPreprocessingVersion("rgb24-centercrop-256x256-v1");
        props.setCalibrationVersion("platt-calib-v1");

        governance = new PadModelGovernanceRegistry(props);
        mapper = new ObjectMapper().registerModule(new JavaTimeModule());
    }

    @Test
    void enforcesSha256ComputationPinningRevocationAndCalibrationHonesty(@TempDir Path tmpDir) throws Exception {
        Path sample = tmpDir.resolve("pad.onnx");
        Files.writeString(sample, "deterministic-onnx-test-bytes", StandardCharsets.UTF_8);
        String computed = PadModelGovernanceRegistry.computeFileSha256Hex(sample);
        assertTrue(PadModelGovernanceRegistry.isValidSha256Hex(computed));
        assertFalse(PadModelGovernanceRegistry.isValidSha256Hex("not-a-sha"));

        UUID tenantId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        UUID ceremonyId = UUID.randomUUID();

        // 1. Valid health and inference attestation
        governance.verifyHealthAttestation(new SidecarHealthResponse(
                true, props.getModelId(), props.getModelVersion(), PINNED_PAD_SHA, PINNED_DET_SHA,
                props.getRuntimeVersion(), props.getPreprocessingVersion(), props.getCalibrationVersion(),
                "ACTIVE", true, "OK"));

        SidecarInferenceResponse validResp = new SidecarInferenceResponse(
                tenantId, projectId, ceremonyId,
                props.getModelId(), props.getModelVersion(), PINNED_PAD_SHA,
                props.getFaceDetectorVersion(), PINNED_DET_SHA,
                props.getRuntimeVersion(), props.getPreprocessingVersion(), props.getCalibrationVersion(),
                "ACTIVE", 1, 2.35d, ScoreSemantics.HIGHER_IS_BONA_FIDE, 0.91d,
                PadStatus.BONA_FIDE, 42L, List.of(), List.of());
        assertDoesNotThrow(() -> governance.verifyInferenceAttestation(tenantId, projectId, ceremonyId, validResp));

        // 2. SHA-256 mismatch fails closed
        SidecarInferenceResponse badSha = new SidecarInferenceResponse(
                tenantId, projectId, ceremonyId,
                props.getModelId(), props.getModelVersion(), "c".repeat(64),
                props.getFaceDetectorVersion(), PINNED_DET_SHA,
                props.getRuntimeVersion(), props.getPreprocessingVersion(), props.getCalibrationVersion(),
                "ACTIVE", 1, 2.35d, ScoreSemantics.HIGHER_IS_BONA_FIDE, 0.91d,
                PadStatus.BONA_FIDE, 42L, List.of(), List.of());
        ModelGovernanceException shaEx = assertThrows(ModelGovernanceException.class,
                () -> governance.verifyInferenceAttestation(tenantId, projectId, ceremonyId, badSha));
        assertEquals(PadModelGovernanceRegistry.CODE_ARTIFACT_SHA_MISMATCH, shaEx.getReasonCode());

        // 3. Cross-tenant / swapped ceremony response fails closed
        ModelGovernanceException tenantEx = assertThrows(ModelGovernanceException.class,
                () -> governance.verifyInferenceAttestation(UUID.randomUUID(), projectId, ceremonyId, validResp));
        assertEquals(PadModelGovernanceRegistry.CODE_TENANT_RESPONSE_MISMATCH, tenantEx.getReasonCode());

        // 4. NaN logit fails closed
        SidecarInferenceResponse nanResp = new SidecarInferenceResponse(
                tenantId, projectId, ceremonyId,
                props.getModelId(), props.getModelVersion(), PINNED_PAD_SHA,
                props.getFaceDetectorVersion(), PINNED_DET_SHA,
                props.getRuntimeVersion(), props.getPreprocessingVersion(), props.getCalibrationVersion(),
                "ACTIVE", 1, Double.NaN, ScoreSemantics.HIGHER_IS_BONA_FIDE, 0.91d,
                PadStatus.BONA_FIDE, 42L, List.of(), List.of());
        assertThrows(ModelGovernanceException.class,
                () -> governance.verifyInferenceAttestation(tenantId, projectId, ceremonyId, nanResp));

        // 5. Uncalibrated policy rejects non-null calibratedProbability (prevents fake probabilities)
        props.setCalibrationVersion("uncalibrated");
        ModelGovernanceException uncalEx = assertThrows(ModelGovernanceException.class,
                () -> governance.verifyInferenceAttestation(tenantId, projectId, ceremonyId, validResp));
        assertEquals(PadModelGovernanceRegistry.CODE_UNVERIFIED_CALIBRATION, uncalEx.getReasonCode());

        // 6. Dynamic revocation fails closed with DEPRECATED_MODEL_VERSION
        props.setCalibrationVersion("platt-calib-v1");
        governance.revokeModelVersion("2.1.0");
        ModelGovernanceException revEx = assertThrows(ModelGovernanceException.class,
                () -> governance.verifyInferenceAttestation(tenantId, projectId, ceremonyId, validResp));
        assertEquals(PadModelGovernanceRegistry.CODE_DEPRECATED_MODEL_VERSION, revEx.getReasonCode());
    }

    @Test
    void enforcesAirGappedHostValidationAndNoExternalInternetEgress() {
        props.setSidecarBaseUrl("https://evil-public-cloud.example.com:8443");
        IsolatedHttpSidecarClient client = new IsolatedHttpSidecarClient(props, mapper);
        ProviderUnavailableException airGapEx = assertThrows(ProviderUnavailableException.class,
                () -> client.checkHealth(300L));
        assertTrue(airGapEx.getMessage().contains("Air-Gap") || airGapEx.getMessage().contains("host"));

        props.setSidecarBaseUrl("https://user:pass@127.0.0.1:8091");
        assertThrows(ProviderUnavailableException.class, () -> client.checkHealth(300L));
    }

    @Test
    void enforcesSingleFaceAndSignsProvenanceInsideBackendOnly() throws Exception {
        PadProvenanceKeyRegistry keyRegistry = new PadProvenanceKeyRegistry();
        UUID tenantId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID ceremonyId = UUID.randomUUID();

        // Build valid 256x256 baseline JPEG matching PureJavaSof0JpegDecoder bounds [240..1280]
        byte[] jpeg = TrackBTestBurstSupport.encodeBaselineJpeg(256, 256, 0.0d, 0.0d);

        // Multi-face stub client -> must downgrade to INSUFFICIENT_QUALITY / MULTIPLE_FACES_PRESENT with null P_cal
        PassivePadSidecarClient multiFaceClient = new PassivePadSidecarClient() {
            @Override
            public SidecarHealthResponse checkHealth(long timeoutMs) {
                return null;
            }

            @Override
            public SidecarInferenceResponse infer(SidecarInferenceRequest req, long deadlineMs) {
                assertEquals(256, req.frameWidth());
                assertEquals(256, req.frameHeight());
                assertEquals("RGB24", req.pixelFormat());
                assertEquals(1, req.framesRgb24Base64().size());
                return new SidecarInferenceResponse(
                        req.tenantId(), req.projectId(), req.ceremonyId(),
                        props.getModelId(), props.getModelVersion(), PINNED_PAD_SHA,
                        props.getFaceDetectorVersion(), PINNED_DET_SHA,
                        props.getRuntimeVersion(), props.getPreprocessingVersion(), props.getCalibrationVersion(),
                        "ACTIVE", 2, 1.8d, ScoreSemantics.HIGHER_IS_BONA_FIDE, 0.88d,
                        PadStatus.BONA_FIDE, 25L, List.of(), List.of());
            }
        };

        SidecarNeuralPassivePadProvider provider = new SidecarNeuralPassivePadProvider(
                props, governance, multiFaceClient, keyRegistry);

        try (PresentationPayload payload = new PresentationPayload(
                MediaFormat.IMAGE_JPEG, 256, 256, System.currentTimeMillis(), jpeg)) {
            PadAssessmentRequest request = new PadAssessmentRequest(
                    UUID.randomUUID(), tenantId, projectId, userId, ceremonyId,
                    "sess-trackb", Instant.now(), "challenge-trackb",
                    new ConsentAssertion(true, "v1.0", Instant.now()),
                    EvaluationMode.SYNCHRONOUS_INLINE, payload);

            PadAssessmentResult result = provider.evaluate(request);
            assertEquals(PadStatus.INSUFFICIENT_QUALITY, result.status());
            assertEquals(FailureReasonCategory.MULTIPLE_FACES_PRESENT, result.failureCategory());
            assertEquals(SignalAvailability.INSUFFICIENT, result.signalAvailability());
            assertNull(result.calibratedProbability());
            assertNotNull(result.provenanceSignature());
            assertTrue(keyRegistry.verifyProvenance(request, result));
        }

        // Verify ServerFrameCropPreprocessor rejects undersized buffers
        assertThrows(IllegalArgumentException.class,
                () -> ServerFrameCropPreprocessor.resizeLetterboxRgb24(new byte[10], 160, 160, 256));
    }
}
