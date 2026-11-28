package uz.umd.id.biometric.pad.ml;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarHealthResponse;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceRequest;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceResponse;
import uz.umd.id.biometric.pad.stream.PadStreamController;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.entity.EnabledModule;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end PostgreSQL 16.8 + Spring Security MockMvc + Loopback HTTP Inference Sidecar
 * integration test covering Stage 4.3 Track B synthesis, fail-closed SHA/revocation/timeout
 * governance, and controlled fallback strictly preserving Track A and allow_face_standalone=false.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TrackBSidecarAndOrchestratorIntegrationTest {

    private static final String PINNED_PAD_SHA = "1".repeat(64);
    private static final String PINNED_DET_SHA = "2".repeat(64);

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private TrackBPadProperties trackBProps;
    @Autowired private PadModelGovernanceRegistry governanceRegistry;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private EnabledModuleRepository enabledModuleRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JwtUtils jwtUtils;
    @Autowired private JdbcTemplate jdbcTemplate;

    private HttpServer loopbackSidecar;
    private Organization org;
    private Project project;
    private User user;
    private String jwt;
    private byte[] liveBurst;

    private final AtomicReference<SidecarMode> sidecarMode = new AtomicReference<>(SidecarMode.BONA_FIDE);

    private enum SidecarMode {
        BONA_FIDE,
        ATTACK_DETECTED,
        SHA_TAMPERED,
        REVOKED_MODEL,
        SLOW_TIMEOUT
    }

    @BeforeEach
    void setUp() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        org = organizationRepository.save(new Organization("TrackB Org " + tag, "tb-org-" + tag, "PRO"));
        project = projectRepository.save(new Project(org, "TrackB Proj", "tb-proj-" + tag, "DEVELOPMENT"));
        enabledModuleRepository.save(new EnabledModule(project, ModuleRegistryService.MODULE_PAD, "1.0.0", true));
        user = userRepository.save(new User(project, "tb-user-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        jwt = jwtUtils.generateAccessToken(user.getId(), user.getEmail());
        liveBurst = TrackBTestBurstSupport.buildNaturalLiveBurst(256, 256);

        loopbackSidecar = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        loopbackSidecar.createContext("/health", exchange -> {
            SidecarHealthResponse resp = new SidecarHealthResponse(
                    true,
                    "uz.umd.pad.model.vit-patch-spatiotemporal",
                    "2.1.0",
                    PINNED_PAD_SHA,
                    PINNED_DET_SHA,
                    "onnxruntime-1.19.2",
                    "rgb24-centercrop-256x256-v1",
                    "platt-calib-v1",
                    sidecarMode.get() == SidecarMode.REVOKED_MODEL ? "REVOKED" : "ACTIVE",
                    true,
                    "Loopback KAT OK"
            );
            byte[] out = objectMapper.writeValueAsBytes(resp);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        loopbackSidecar.createContext("/v1/pad/infer", exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            SidecarInferenceRequest req = objectMapper.readValue(body, SidecarInferenceRequest.class);
            SidecarMode mode = sidecarMode.get();

            if (mode == SidecarMode.SLOW_TIMEOUT) {
                try {
                    Thread.sleep(2_200L);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }

            String sha = mode == SidecarMode.SHA_TAMPERED ? "f".repeat(64) : PINNED_PAD_SHA;
            String lifecycle = mode == SidecarMode.REVOKED_MODEL ? "REVOKED" : "ACTIVE";
            PadStatus st = mode == SidecarMode.ATTACK_DETECTED ? PadStatus.ATTACK_DETECTED : PadStatus.BONA_FIDE;
            double logit = mode == SidecarMode.ATTACK_DETECTED ? -3.40d : 2.95d;
            double prob = mode == SidecarMode.ATTACK_DETECTED ? 0.032d : 0.950d;
            List<String> attacks = mode == SidecarMode.ATTACK_DETECTED ? List.of("PAI_2D_DISPLAY_OLED") : List.of();

            SidecarInferenceResponse resp = new SidecarInferenceResponse(
                    req.tenantId(), req.projectId(), req.ceremonyId(),
                    "uz.umd.pad.model.vit-patch-spatiotemporal",
                    "2.1.0",
                    sha,
                    "1.0.0",
                    PINNED_DET_SHA,
                    "onnxruntime-1.19.2",
                    "rgb24-centercrop-256x256-v1",
                    "platt-calib-v1",
                    lifecycle,
                    1,
                    logit,
                    ScoreSemantics.HIGHER_IS_BONA_FIDE,
                    prob,
                    st,
                    18L,
                    attacks,
                    List.of()
            );
            byte[] out = objectMapper.writeValueAsBytes(resp);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        loopbackSidecar.start();

        trackBProps.setEnabled(true);
        trackBProps.setSidecarBaseUrl("http://127.0.0.1:" + loopbackSidecar.getAddress().getPort());
        trackBProps.setAirGappedOnly(true);
        trackBProps.setAllowTrackADegradedFallback(false);
        trackBProps.setModelId("uz.umd.pad.model.vit-patch-spatiotemporal");
        trackBProps.setModelVersion("2.1.0");
        trackBProps.setModelArtifactSha256(PINNED_PAD_SHA);
        trackBProps.setFaceDetectorVersion("1.0.0");
        trackBProps.setFaceDetectorSha256(PINNED_DET_SHA);
        trackBProps.setRuntimeVersion("onnxruntime-1.19.2");
        trackBProps.setPreprocessingVersion("rgb24-centercrop-256x256-v1");
        trackBProps.setCalibrationVersion("platt-calib-v1");
        governanceRegistry.clearDynamicRevocations();
    }

    @AfterEach
    void tearDown() {
        trackBProps.setEnabled(false);
        trackBProps.setSidecarBaseUrl("");
        trackBProps.setAllowTrackADegradedFallback(false);
        trackBProps.setModelId("uz.umd.pad.model.unprovisioned");
        trackBProps.setModelVersion("0.0.0-unprovisioned");
        trackBProps.setModelArtifactSha256("");
        trackBProps.setFaceDetectorVersion("0.0.0-unprovisioned");
        trackBProps.setFaceDetectorSha256("");
        trackBProps.setCalibrationVersion("uncalibrated");
        governanceRegistry.clearDynamicRevocations();

        if (loopbackSidecar != null) {
            loopbackSidecar.stop(0);
        }

        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM auth_challenges WHERE tenant_id = ?", org.getId());
        userRepository.deleteById(user.getId());
        jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id = ?", project.getId());
        projectRepository.deleteById(project.getId());
        organizationRepository.deleteById(org.getId());
    }

    @Test
    void fullTrackBEvaluateLifecycleBonaFideAttackAndHealthReady() throws Exception {
        // 1. Both Track A DSP and Track B Neural Sidecar appear in descriptors and health=READY
        mockMvc.perform(get("/api/v1/pad/stream/descriptors")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[?(@.providerId=='uz.umd.pad.passive-dsp.v1')]").exists())
                .andExpect(jsonPath("$.data[?(@.providerId=='uz.umd.pad.passive-ml-sidecar.v1')]").exists());

        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.passiveProvider.state").value("READY"))
                .andExpect(jsonPath("$.data.neuralSidecarProvider.state").value("READY"));

        // 2. BONA_FIDE Track B + Track A evaluation -> signed provenance & P_cal returned, standalone disabled
        sidecarMode.set(SidecarMode.BONA_FIDE);
        evaluateAndAssert(200, data -> {
            assertFalse(data.path("allowFaceStandalone").asBoolean());
            assertFalse(data.path("sessionIssued").asBoolean());
            assertTrue(data.path("advisoryOnly").asBoolean());
            assertEquals("STREAM_VERIFIED", data.path("streamVerification").path("integrityStatus").asText());
            assertTrue(data.path("passiveAssessment").path("calibratedProbability").isNull());
            JsonNode ml = data.path("mlPassiveAssessment");
            assertFalse(ml.isMissingNode() || ml.isNull());
            assertEquals("BONA_FIDE", ml.path("status").asText());
            assertEquals(0.950d, ml.path("calibratedProbability").asDouble(), 1e-6);
            assertNotNull(ml.path("provenanceSignatureBase64").asText());
        });

        // 3. ATTACK_DETECTED by Track B -> reported cleanly as advisory ATTACK_DETECTED, no lockout on user
        sidecarMode.set(SidecarMode.ATTACK_DETECTED);
        evaluateAndAssert(200, data -> {
            JsonNode ml = data.path("mlPassiveAssessment");
            assertEquals("ATTACK_DETECTED", ml.path("status").asText());
            assertEquals(0.032d, ml.path("calibratedProbability").asDouble(), 1e-6);
        });
        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertEquals(0, reloaded.getFailedLoginAttempts());
    }

    @Test
    void governanceTamperingFailsClosedEvenWithFallbackWhileTimeoutFollowsPolicy() throws Exception {
        // 1. Even with degraded fallback enabled, SHA-256 tamper MUST fail closed (503) — never degrade to heuristics!
        trackBProps.setAllowTrackADegradedFallback(true);
        sidecarMode.set(SidecarMode.SHA_TAMPERED);
        evaluateRawStatus(503, PadModelGovernanceRegistry.CODE_ARTIFACT_SHA_MISMATCH);

        // 2. REVOKED model attestation MUST fail closed (503) regardless of fallback setting
        sidecarMode.set(SidecarMode.REVOKED_MODEL);
        evaluateRawStatus(503, PadModelGovernanceRegistry.CODE_DEPRECATED_MODEL_VERSION);

        // 3. Slow sidecar timeout with fallback=false -> 504 PROVIDER_TIMEOUT, lease released
        trackBProps.setAllowTrackADegradedFallback(false);
        sidecarMode.set(SidecarMode.SLOW_TIMEOUT);
        evaluateRawStatus(504, "PROVIDER_TIMEOUT");

        // 4. Slow sidecar with fallback=true -> degrades strictly to Track A DSP telemetry (calibratedProbability=null, PARTIAL)
        trackBProps.setAllowTrackADegradedFallback(true);
        evaluateAndAssert(200, data -> {
            assertTrue(data.path("mlPassiveAssessment").isMissingNode() || data.path("mlPassiveAssessment").isNull());
            JsonNode dsp = data.path("passiveAssessment");
            assertTrue(dsp.path("calibratedProbability").isNull());
            assertEquals("PARTIAL", dsp.path("signalAvailability").asText());
            assertTrue(dsp.path("qualityLimitations").toString().contains("ML_SIDECAR_DEGRADED_FALLBACK"));
        });

        Integer activeLeases = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_concurrency_leases WHERE tenant_id = ?", Integer.class, org.getId());
        assertEquals(0, activeLeases);
    }

    private void evaluateAndAssert(int expectedStatus, java.util.function.Consumer<JsonNode> assertions) throws Exception {
        String sessionId = "tb-sess-" + UUID.randomUUID();
        MvcResult start = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + sessionId + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode startData = objectMapper.readTree(start.getResponse().getContentAsString()).path("data");

        MvcResult evalRes = mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", startData.path("challengeReference").asText())
                        .header("X-UMD-Ceremony-Id", startData.path("ceremonyId").asText())
                        .header("X-UMD-Session-Id", sessionId)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(liveBurst))
                .andExpect(status().is(expectedStatus))
                .andReturn();

        JsonNode data = objectMapper.readTree(evalRes.getResponse().getContentAsString()).path("data");
        assertions.accept(data);
    }

    private void evaluateRawStatus(int expectedStatus, String expectedErrorCode) throws Exception {
        String sessionId = "tb-err-" + UUID.randomUUID();
        MvcResult start = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + sessionId + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode startData = objectMapper.readTree(start.getResponse().getContentAsString()).path("data");

        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", startData.path("challengeReference").asText())
                        .header("X-UMD-Ceremony-Id", startData.path("ceremonyId").asText())
                        .header("X-UMD-Session-Id", sessionId)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(liveBurst))
                .andExpect(status().is(expectedStatus))
                .andExpect(jsonPath("$.error").value(expectedErrorCode));
    }
}
