package uz.umd.id.biometric.pad.stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Increment 6 end-to-end PostgreSQL + MockMvc integration test covering
 * {@link PadStreamController}, {@link Stage43PadChallengeAdapter}, and {@link Stage43PadExceptionHandler}.
 */
@SpringBootTest
@AutoConfigureMockMvc
class Stage43StreamControllerAndChallengeIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private EnabledModuleRepository enabledModuleRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JwtUtils jwtUtils;
    @Autowired private JdbcTemplate jdbcTemplate;

    private Organization orgA;
    private Organization orgB;
    private Project projectA;
    private Project projectNoPad;
    private Project projectB;
    private User userA;
    private User userNoPad;
    private String jwtA;
    private String jwtNoPad;
    private byte[] validLiveBurst;

    @BeforeEach
    void setUp() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        orgA = organizationRepository.save(new Organization("Stage43 Org A " + tag, "s43-org-a-" + tag, "PRO"));
        orgB = organizationRepository.save(new Organization("Stage43 Org B " + tag, "s43-org-b-" + tag, "PRO"));

        projectA = projectRepository.save(new Project(orgA, "Stage43 Project A", "s43-proj-a-" + tag, "DEVELOPMENT"));
        projectNoPad = projectRepository.save(new Project(orgA, "Stage43 Inactive", "s43-proj-nopad-" + tag, "DEVELOPMENT"));
        projectB = projectRepository.save(new Project(orgB, "Stage43 Project B", "s43-proj-b-" + tag, "DEVELOPMENT"));

        enabledModuleRepository.save(new EnabledModule(projectA, ModuleRegistryService.MODULE_PAD, "1.0.0", true));
        enabledModuleRepository.save(new EnabledModule(projectB, ModuleRegistryService.MODULE_PAD, "1.0.0", true));

        userA = userRepository.save(new User(projectA, "s43user-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        userNoPad = userRepository.save(new User(projectNoPad, "s43nopad-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        jwtA = jwtUtils.generateAccessToken(userA.getId(), userA.getEmail());
        jwtNoPad = jwtUtils.generateAccessToken(userNoPad.getId(), userNoPad.getEmail());

        validLiveBurst = buildNaturalLiveBurst(256, 256);
    }

    @AfterEach
    void tearDown() {
        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        jdbcTemplate.update("DELETE FROM auth_challenges WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        userRepository.deleteById(userA.getId());
        userRepository.deleteById(userNoPad.getId());
        jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id IN (?, ?)", projectA.getId(), projectB.getId());
        projectRepository.deleteById(projectA.getId());
        projectRepository.deleteById(projectNoPad.getId());
        projectRepository.deleteById(projectB.getId());
        organizationRepository.deleteById(orgA.getId());
        organizationRepository.deleteById(orgB.getId());
    }

    @Test
    void enforcesAuthStartChallengeEvaluateAdvisoryFlowReplayAndWindowExpiry() throws Exception {
        // Unauthenticated requests blocked automatically by frozen WebSecurityConfig
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden());

        String sessionId = "sess-" + UUID.randomUUID();
        // 1. Happy path: start CEREMONY_PAD challenge
        MvcResult startRes = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + sessionId + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\",\"mediaFormat\":\"VIDEO_FRAME_STREAM_MJPEG\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.ceremonyType").value("PAD_STREAM"))
                .andExpect(jsonPath("$.data.maxWindowMs").value(10000))
                .andExpect(jsonPath("$.data.maxCompressedPayloadBytes").value(8388608))
                .andReturn();

        JsonNode startData = objectMapper.readTree(startRes.getResponse().getContentAsString()).get("data");
        String challengeRef = startData.get("challengeReference").asText();
        String ceremonyId = startData.get("ceremonyId").asText();

        // 2. Evaluate valid streaming burst (strictly advisory, allowFaceStandalone=false, calibratedProbability=null)
        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", challengeRef)
                        .header("X-UMD-Ceremony-Id", ceremonyId)
                        .header("X-UMD-Session-Id", sessionId)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(validLiveBurst))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.allowFaceStandalone").value(false))
                .andExpect(jsonPath("$.data.sessionIssued").value(false))
                .andExpect(jsonPath("$.data.advisoryOnly").value(true))
                .andExpect(jsonPath("$.data.streamVerification.integrityStatus").value("STREAM_VERIFIED"))
                .andExpect(jsonPath("$.data.streamVerification.fencingToken").isNumber())
                .andExpect(jsonPath("$.data.streamVerification.formatVersion").value(2))
                .andExpect(jsonPath("$.data.passiveAssessment.status").value("BONA_FIDE"))
                .andExpect(jsonPath("$.data.passiveAssessment.calibratedProbability").doesNotExist());

        // 3. Replaying the exact same CEREMONY_PAD challenge fails closed with 401
        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", challengeRef)
                        .header("X-UMD-Ceremony-Id", ceremonyId)
                        .header("X-UMD-Session-Id", sessionId)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(validLiveBurst))
                .andExpect(status().isUnauthorized());

        // 4. Exceeding sub-second PostgreSQL 10,000 ms clock_timestamp() window even while wire TTL=11s is still live -> 401
        MvcResult expiryStart = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + sessionId + "-exp\",\"consentGranted\":true,\"policyVersion\":\"v1.0\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode expData = objectMapper.readTree(expiryStart.getResponse().getContentAsString()).get("data");
        UUID expCeremonyId = UUID.fromString(expData.get("ceremonyId").asText());
        jdbcTemplate.update(
                "UPDATE pad_stream_ceremonies SET expires_at_db = issued_at_db + INTERVAL '1 millisecond' WHERE challenge_id = ?",
                expCeremonyId);

        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", expData.get("challengeReference").asText())
                        .header("X-UMD-Ceremony-Id", expCeremonyId.toString())
                        .header("X-UMD-Session-Id", sessionId + "-exp")
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(validLiveBurst))
                .andExpect(status().isUnauthorized());

        // Verify auth_challenges stayed consumed via REQUIRES_NEW (replay protection resilient to failure)
        Integer usedCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_challenges WHERE id = ? AND used_at IS NOT NULL",
                Integer.class, expCeremonyId);
        assertEquals(1, usedCount);

        // Descriptors & health endpoints reflect SignalPassivePadProvider cleanly
        mockMvc.perform(get("/api/v1/pad/stream/descriptors")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[?(@.providerId=='uz.umd.pad.passive-dsp.v1')]").exists());

        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.passiveProvider.state").value("READY"));
    }

    @Test
    void enforcesMultipartProhibitionTenantIsolationModuleGateAnd8MiBLimitWithoutUserLockout() throws Exception {
        // Cross-project access within same tenant is rejected before module activation check (Finding 1)
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectNoPad.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        // Inactive UMD_PAD module for authorized project member -> 403 MODULE_NOT_ACTIVATED
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtNoPad)
                        .header("X-Project-ID", projectNoPad.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("MODULE_NOT_ACTIVATED"));

        // Issue challenge on Project A
        String sessionId = "sess-sec-" + UUID.randomUUID();
        MvcResult startRes = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + sessionId + "\",\"consentGranted\":true}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode startData = objectMapper.readTree(startRes.getResponse().getContentAsString()).get("data");
        String challengeRef = startData.get("challengeReference").asText();
        String ceremonyId = startData.get("ceremonyId").asText();

        // Cross-tenant challenge transplantation against Project B -> 403 Forbidden
        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectB.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", challengeRef)
                        .header("X-UMD-Ceremony-Id", ceremonyId)
                        .header("X-UMD-Session-Id", sessionId)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(validLiveBurst))
                .andExpect(status().isForbidden());

        // Multipart upload prohibited -> 400 Bad Request
        mockMvc.perform(multipart("/api/v1/pad/stream/evaluate")
                        .file("frames", validLiveBurst)
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString()))
                .andExpect(status().isBadRequest());

        // Payload > 8,388,608 bytes -> 413 PAYLOAD_TOO_LARGE
        byte[] oversized = new byte[8_388_609];
        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", challengeRef)
                        .header("X-UMD-Ceremony-Id", ceremonyId)
                        .header("X-UMD-Session-Id", sessionId)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(oversized))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.error").value("PAYLOAD_TOO_LARGE"));

        // Verify user's failed_login_attempts was NEVER incremented (Passkey lockout DoS impossible)
        User reloaded = userRepository.findById(userA.getId()).orElseThrow();
        assertEquals(0, reloaded.getFailedLoginAttempts());
        assertNull(reloaded.getLockedUntil());

        // Verify allow_face_standalone remains strictly FALSE across authentication_policies
        Integer standaloneEnabled = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM authentication_policies WHERE allow_face_standalone = TRUE",
                Integer.class);
        assertEquals(0, standaloneEnabled);
    }

    private static byte[] buildNaturalLiveBurst(int w, int h) throws IOException {
        List<byte[]> frames = List.of(
                encodeFace(w, h, 0.0d, 0.0d),
                encodeFace(w, h, 1.5d, 0.5d),
                encodeFace(w, h, 3.0d, 1.0d),
                encodeFace(w, h, 4.5d, 1.5d),
                encodeFace(w, h, 6.0d, 2.0d)
        );
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
        dos.writeInt(1);
        dos.writeInt(frames.size());
        for (int i = 0; i < frames.size(); i++) {
            dos.writeInt(i);
            dos.writeLong(1_000L + i * 66L);
            dos.writeInt(w);
            dos.writeInt(h);
            dos.writeInt(frames.get(i).length);
            dos.write(frames.get(i));
        }
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] encodeFace(int w, int h, double dx, double dy) {
        byte[] rgb = new byte[w * h * 3];
        double cx = w * 0.5d;
        double cy = h * 0.5d;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                double d = Math.hypot((x - cx) / (w * 0.18d), (y - cy) / (h * 0.25d));
                double sx = d <= 1.0d ? x - dx : x;
                double sy = d <= 1.0d ? y - dy : y;
                double tex = 26.0d * Math.sin(sx * 0.12d) * Math.cos(sy * 0.11d)
                        + 18.0d * Math.cos(sx * 0.07d + sy * 0.08d);
                int off = (y * w + x) * 3;
                rgb[off] = (byte) Math.max(0, Math.min(255, Math.round(196 + tex)));
                rgb[off + 1] = (byte) Math.max(0, Math.min(255, Math.round(146 + tex * 0.9d)));
                rgb[off + 2] = (byte) Math.max(0, Math.min(255, Math.round(118 + tex * 0.8d)));
            }
        }
        return PureJavaSof0JpegDecoderTest.TestBaselineJpegEncoder.encodeColorSof0(rgb, w, h, true, 0, 1);
    }
}
