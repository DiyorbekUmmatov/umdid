package uz.umd.id.biometric.pad.ml;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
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

import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Live Java <-> Python FastAPI + ONNX Runtime + PostgreSQL 16.8 end-to-end integration test.
 * <p>
 * Note: Uses deterministic synthetic structural ONNX graphs in {@code @TempDir} exclusively
 * to verify live runtime transport, SHA-256 pinning, tensor formatting, ONNX inference execution,
 * calibration formatting, and HMAC provenance signing without bundled training weights.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TrackBLivePythonOnnxE2ETest {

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

    private Organization org;
    private Project project;
    private User user;
    private String jwt;
    private Process uvicornProcess;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        org = organizationRepository.save(new Organization("LiveOnnx Org " + tag, "lo-org-" + tag, "PRO"));
        project = projectRepository.save(new Project(org, "LiveOnnx Proj", "lo-proj-" + tag, "DEVELOPMENT"));
        enabledModuleRepository.save(new EnabledModule(project, ModuleRegistryService.MODULE_PAD, "1.0.0", true));
        user = userRepository.save(new User(project, "lo-user-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        jwt = jwtUtils.generateAccessToken(user.getId(), user.getEmail());
    }

    @AfterEach
    void tearDown() {
        if (uvicornProcess != null) {
            uvicornProcess.destroyForcibly();
            try {
                uvicornProcess.waitFor(5, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            uvicornProcess = null;
        }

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
    void executesLiveEndToEndJavaSpringToPythonOnnxRuntimeSidecar(@TempDir Path tempDir) throws Exception {
        Path pythonExe = Path.of("..", "biometric-engine", ".venv", "Scripts", "python.exe").toAbsolutePath().normalize();
        if (!Files.exists(pythonExe)) {
            pythonExe = Path.of("..", "biometric-engine", ".venv", "bin", "python").toAbsolutePath().normalize();
        }
        Assumptions.assumeTrue(Files.exists(pythonExe), "Python Track B .venv must be installed");

        Path adapterDir = Path.of("..", "biometric-engine", "adapter").toAbsolutePath().normalize();
        Path detOnnx = tempDir.resolve("face_detector.onnx");
        Path padOnnx = tempDir.resolve("pad_spatiotemporal.onnx");
        Path calManifest = tempDir.resolve("calibration_manifest.json");
        Files.writeString(calManifest,
                "{\"calibrationVersion\":\"platt-live-e2e-v1\",\"plattW\":1.5,\"plattB\":0.25}",
                StandardCharsets.UTF_8);

        // Generate structural ONNX test graphs in tempDir via Python helper
        Process genProc = new ProcessBuilder(
                pythonExe.toString(),
                "-c",
                "import sys; sys.path.insert(0, r'" + adapterDir + "'); "
                        + "import test_sidecar_and_eval as t; from pathlib import Path; "
                        + "print(t._build_structural_detector_onnx(Path(r'" + detOnnx + "'))); "
                        + "print(t._build_structural_pad_onnx(Path(r'" + padOnnx + "')))"
        ).redirectErrorStream(true).start();
        String genOut = new String(genProc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, genProc.waitFor(), "ONNX generation failed: " + genOut);

        String detSha = PadModelGovernanceRegistry.computeFileSha256Hex(detOnnx);
        String padSha = PadModelGovernanceRegistry.computeFileSha256Hex(padOnnx);

        int port;
        try (ServerSocket ss = new ServerSocket(0)) {
            port = ss.getLocalPort();
        }

        ProcessBuilder pb = new ProcessBuilder(
                pythonExe.toString(), "-m", "uvicorn", "sidecar_server:app",
                "--host", "127.0.0.1", "--port", String.valueOf(port), "--log-level", "warning");
        pb.directory(adapterDir.toFile());
        pb.redirectErrorStream(true);
        var env = pb.environment();
        env.put("PAD_MODEL_ONNX_PATH", padOnnx.toString());
        env.put("PAD_MODEL_SHA256", padSha);
        env.put("FACE_DETECTOR_ONNX_PATH", detOnnx.toString());
        env.put("FACE_DETECTOR_SHA256", detSha);
        env.put("PAD_MODEL_ID", "uz.umd.pad.model.live-structural-e2e");
        env.put("PAD_MODEL_VERSION", "1.0.0-e2e");
        env.put("FACE_DETECTOR_VERSION", "1.0.0-e2e");
        env.put("PREPROCESSING_VERSION", "rgb24-centercrop-256x256-v1");
        env.put("PAD_CALIBRATION_MANIFEST", calManifest.toString());
        env.put("MODEL_LIFECYCLE_STATE", "ACTIVE");

        uvicornProcess = pb.start();

        // Wait until FastAPI + ORT KAT startup passes
        HttpClient hc = HttpClient.newHttpClient();
        String detectedRuntimeVersion = null;
        long deadline = System.currentTimeMillis() + 20_000L;
        while (System.currentTimeMillis() < deadline) {
            try {
                HttpResponse<String> r = hc.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/health"))
                                .timeout(Duration.ofSeconds(1)).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() == 200) {
                    JsonNode node = objectMapper.readTree(r.body());
                    if (node.path("ready").asBoolean() && node.path("katSelfTestPassed").asBoolean()) {
                        detectedRuntimeVersion = node.path("runtimeVersion").asText();
                        break;
                    }
                }
            } catch (Exception ignored) {
                Thread.sleep(150L);
            }
        }
        assertNotNull(detectedRuntimeVersion, "Python ONNX sidecar failed to become healthy within 20s");

        trackBProps.setEnabled(true);
        trackBProps.setSidecarBaseUrl("http://127.0.0.1:" + port);
        trackBProps.setAirGappedOnly(true);
        trackBProps.setAllowTrackADegradedFallback(false);
        trackBProps.setModelId("uz.umd.pad.model.live-structural-e2e");
        trackBProps.setModelVersion("1.0.0-e2e");
        trackBProps.setModelArtifactSha256(padSha);
        trackBProps.setFaceDetectorVersion("1.0.0-e2e");
        trackBProps.setFaceDetectorSha256(detSha);
        trackBProps.setRuntimeVersion(detectedRuntimeVersion);
        trackBProps.setPreprocessingVersion("rgb24-centercrop-256x256-v1");
        trackBProps.setCalibrationVersion("platt-live-e2e-v1");

        // 1. Verify /health probes real Python ORT sidecar cleanly -> READY
        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.passiveProvider.state").value("READY"))
                .andExpect(jsonPath("$.data.neuralSidecarProvider.state").value("READY"));

        // 2. Full /challenge/start -> /evaluate hitting real Python onnxruntime session -> HMAC V2 + PostgreSQL 16.8
        String sessionId = "live-ort-" + UUID.randomUUID();
        MvcResult start = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + sessionId + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode startData = objectMapper.readTree(start.getResponse().getContentAsString()).path("data");

        byte[] liveBurst = TrackBTestBurstSupport.buildNaturalLiveBurst(256, 256);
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
                .andExpect(status().isOk())
                .andReturn();

        JsonNode data = objectMapper.readTree(evalRes.getResponse().getContentAsString()).path("data");
        assertFalse(data.path("allowFaceStandalone").asBoolean());
        assertFalse(data.path("sessionIssued").asBoolean());
        assertTrue(data.path("advisoryOnly").asBoolean());

        JsonNode ml = data.path("mlPassiveAssessment");
        assertFalse(ml.isMissingNode() || ml.isNull());
        assertTrue(ml.path("status").asText().equals("BONA_FIDE") || ml.path("status").asText().equals("ATTACK_DETECTED"));
        double pCal = ml.path("calibratedProbability").asDouble();
        assertTrue(Double.isFinite(pCal) && pCal >= 0.0 && pCal <= 1.0);
        assertFalse(ml.path("provenanceSignatureBase64").asText().isBlank());

        Integer leasesLeft = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_concurrency_leases WHERE tenant_id = ?", Integer.class, org.getId());
        assertEquals(0, leasesLeft);
    }
}
