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
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import uz.umd.id.biometric.pad.stream.Stage43PadDtos.StartStreamChallengeRequest;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.ApiKeyService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.TenantDtos.ApiKeyCreatedResponse;
import uz.umd.id.entity.EnabledModule;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.util.JwtUtils;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Targeted security remediation integration tests for Stage 4.3 Finding 1
 * ({@code PadStreamController.resolveAndAssertStrictTenant}) verified against PostgreSQL.
 */
@SpringBootTest
@AutoConfigureMockMvc
class Stage43ControllerAuthorizationIntegrationTest {

    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private PadStreamController padStreamController;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private EnabledModuleRepository enabledModuleRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private ApiKeyService apiKeyService;
    @Autowired private JwtUtils jwtUtils;
    @Autowired private JdbcTemplate jdbcTemplate;

    private Organization orgA;
    private Organization orgB;
    private Project projectA;
    private Project projectASibling;
    private Project projectB;
    private User userA;
    private User userB;
    private String jwtA;
    private String jwtB;
    private ApiKeyCreatedResponse apiKeyA;
    private ApiKeyCreatedResponse apiKeyB;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        orgA = organizationRepository.save(new Organization("AuthFix Org A " + tag, "af-org-a-" + tag, "PRO"));
        orgB = organizationRepository.save(new Organization("AuthFix Org B " + tag, "af-org-b-" + tag, "PRO"));

        projectA = projectRepository.save(new Project(orgA, "AuthFix Proj A", "af-proj-a-" + tag, "DEVELOPMENT"));
        projectASibling = projectRepository.save(new Project(orgA, "AuthFix Proj A2", "af-proj-a2-" + tag, "DEVELOPMENT"));
        projectB = projectRepository.save(new Project(orgB, "AuthFix Proj B", "af-proj-b-" + tag, "DEVELOPMENT"));

        enabledModuleRepository.save(new EnabledModule(projectA, ModuleRegistryService.MODULE_PAD, "1.0.0", true));
        enabledModuleRepository.save(new EnabledModule(projectASibling, ModuleRegistryService.MODULE_PAD, "1.0.0", true));
        enabledModuleRepository.save(new EnabledModule(projectB, ModuleRegistryService.MODULE_PAD, "1.0.0", true));

        userA = userRepository.save(new User(projectA, "af-a-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        userB = userRepository.save(new User(projectB, "af-b-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        jwtA = jwtUtils.generateAccessToken(userA.getId(), userA.getEmail());
        jwtB = jwtUtils.generateAccessToken(userB.getId(), userB.getEmail());

        apiKeyA = apiKeyService.createApiKey(projectA.getId(), "Key A " + tag);
        apiKeyB = apiKeyService.createApiKey(projectB.getId(), "Key B " + tag);
    }

    @AfterEach
    void tearDown() {
        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        jdbcTemplate.update("DELETE FROM auth_challenges WHERE tenant_id IN (?, ?)", orgA.getId(), orgB.getId());
        jdbcTemplate.update("DELETE FROM project_credentials WHERE project_id IN (?, ?, ?)",
                projectA.getId(), projectASibling.getId(), projectB.getId());
        userRepository.deleteById(userA.getId());
        userRepository.deleteById(userB.getId());
        jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id IN (?, ?, ?)",
                projectA.getId(), projectASibling.getId(), projectB.getId());
        projectRepository.deleteById(projectA.getId());
        projectRepository.deleteById(projectASibling.getId());
        projectRepository.deleteById(projectB.getId());
        organizationRepository.deleteById(orgA.getId());
        organizationRepository.deleteById(orgB.getId());
    }

    @Test
    void validJwtWithBelongingProjectUuidIdentifierAndApiKeyOverRealHttpIsAllowed() throws Exception {
        // 1. Belonging UUID X-Project-ID over HTTP MockMvc
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.ceremonyId").exists());

        // 2. Belonging slug identifier X-Project-ID over HTTP MockMvc
        mockMvc.perform(get("/api/v1/pad/stream/descriptors")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectA.getIdentifier()))
                .andExpect(status().isOk());

        // 3. Real HTTP MockMvc request with valid X-API-Key ONLY (no X-Project-ID) across all 4 stream endpoints
        // Exercises JwtAuthenticationFilter -> TenantSecurityFilter -> ProjectCredentialRepository (@EntityGraph) -> PadStreamController
        String apiKeySession = "sess-apikey-" + UUID.randomUUID();
        MvcResult startApiKeyRes = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + apiKeySession + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\",\"mediaFormat\":\"VIDEO_FRAME_STREAM_MJPEG\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.ceremonyId").exists())
                .andExpect(jsonPath("$.data.challengeReference").exists())
                .andReturn();

        JsonNode startData = objectMapper.readTree(startApiKeyRes.getResponse().getContentAsString()).path("data");
        String challengeRef = startData.path("challengeReference").asText();
        UUID ceremonyId = UUID.fromString(startData.path("ceremonyId").asText());

        // Verify PostgreSQL recorded exact tenant & project from the valid X-API-Key resolution
        UUID persistedTenant = jdbcTemplate.queryForObject(
                "SELECT tenant_id FROM pad_stream_ceremonies WHERE challenge_id = ?", UUID.class, ceremonyId);
        UUID persistedProject = jdbcTemplate.queryForObject(
                "SELECT project_id FROM pad_stream_ceremonies WHERE challenge_id = ?", UUID.class, ceremonyId);
        assertEquals(orgA.getId(), persistedTenant);
        assertEquals(projectA.getId(), persistedProject);

        // Full real HTTP MockMvc /evaluate authenticated strictly via valid X-API-Key (no X-Project-ID)
        byte[] burst = buildNaturalLiveBurst(256, 256);
        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", challengeRef)
                        .header("X-UMD-Ceremony-Id", ceremonyId.toString())
                        .header("X-UMD-Session-Id", apiKeySession)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content(burst))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.allowFaceStandalone").value(false))
                .andExpect(jsonPath("$.data.advisoryOnly").value(true))
                .andExpect(jsonPath("$.data.streamVerification.formatVersion").value(2))
                .andExpect(jsonPath("$.data.passiveAssessment.calibratedProbability").doesNotExist());

        mockMvc.perform(get("/api/v1/pad/stream/descriptors")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey()))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.passiveProvider.state").value("READY"));

        // 4. Valid X-API-Key + matching X-Project-ID over HTTP MockMvc
        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey())
                        .header("X-Project-ID", projectA.getId().toString()))
                .andExpect(status().isOk());

        // Lease must be cleanly released back to 0 after full X-API-Key evaluation
        Integer danglingLeases = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM pad_stream_concurrency_leases WHERE tenant_id = ?", Integer.class, orgA.getId());
        assertEquals(0, danglingLeases);
    }

    @Test
    void foreignTenantProjectIdIsRejectedAcrossAllEndpointsBeforeLeaseOrChallengeCreation() throws Exception {
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectB.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectB.getId().toString())
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content("probe".getBytes(StandardCharsets.UTF_8)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        mockMvc.perform(get("/api/v1/pad/stream/descriptors")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectB.getId().toString()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectB.getId().toString()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        assertZeroLeasesAndZeroCeremonies(orgA.getId(), orgB.getId());
    }

    @Test
    void sameTenantSiblingProjectAccessIsRejectedBeforeLeaseOrChallengeCreation() throws Exception {
        // Both projectA and projectASibling live under orgA and have UMD_PAD active,
        // but userA belongs strictly to projectA and must NOT cross into projectASibling.
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectASibling.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectASibling.getIdentifier())
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content("probe".getBytes(StandardCharsets.UTF_8)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        assertZeroLeasesAndZeroCeremonies(orgA.getId(), orgB.getId());
    }

    @Test
    void missingHeadersAndDefaultProjectFallbackAttemptAreRejectedWithoutDevBypass() throws Exception {
        // Missing both X-Project-ID and X-API-Key -> must NOT silently fall back to DEFAULT_PROJECT_ID
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwtA))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        // Explicit spoof of seeded default project UUID by userA -> must also fail
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", DEFAULT_PROJECT_ID.toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        assertZeroLeasesAndZeroCeremonies(orgA.getId(), orgB.getId());
    }

    @Test
    void spoofedUnknownProjectIdAndConflictingApiKeyOrProjectHeadersAreRejected() throws Exception {
        // Random unknown X-Project-ID UUID over HTTP MockMvc
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", UUID.randomUUID().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        // Real HTTP MockMvc: valid API key for Project A + conflicting X-Project-ID for sibling Project A2 -> 403
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey())
                        .header("X-Project-ID", projectASibling.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        // Real HTTP MockMvc: valid API key for Project A + conflicting X-Project-ID for foreign Project B -> 403
        mockMvc.perform(get("/api/v1/pad/stream/health")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey())
                        .header("X-Project-ID", projectB.getId().toString()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        // Real HTTP MockMvc: valid foreign API key (Project B) + userA's JWT -> 403 cross-tenant denial
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyB.rawSecretKey())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        // Real HTTP MockMvc: missing JWT authentication EVEN with valid X-API-Key + valid X-Project-ID is blocked
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("X-API-Key", apiKeyA.rawSecretKey())
                        .header("X-Project-ID", projectA.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isForbidden());

        // Missing SecurityUser principal at controller boundary fails closed with 401 UnauthorizedException
        SecurityContextHolder.clearContext();
        MockHttpServletRequest unauthReq = new MockHttpServletRequest("GET", "/api/v1/pad/stream/health");
        unauthReq.addHeader("X-API-Key", apiKeyA.rawSecretKey());
        assertThrows(UnauthorizedException.class, () -> padStreamController.getHealth(unauthReq));

        // TenantContext inconsistency between servlet filter and verified controller state fails closed
        SecurityUser secUserA = new SecurityUser(userA);
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(secUserA, null, secUserA.getAuthorities()));
        TenantContext.set(TenantContext.TenantInfo.of(orgB.getId(), projectB.getId(), userA.getId(), Set.of(), null));
        try {
            MockHttpServletRequest inconsistentReq = new MockHttpServletRequest("GET", "/api/v1/pad/stream/health");
            inconsistentReq.addHeader("X-Project-ID", projectA.getId().toString());
            assertThrows(TenantAccessDeniedException.class, () -> padStreamController.getHealth(inconsistentReq));
        } finally {
            SecurityContextHolder.clearContext();
            TenantContext.clear();
        }

        assertZeroLeasesAndZeroCeremonies(orgA.getId(), orgB.getId());
    }

    @Test
    void invalidBlankOrRevokedApiKeyFailsClosedAndNeverFallsBackToProjectHeader() throws Exception {
        // Invalid X-API-Key + belonging X-Project-ID must reject (cannot fall through TenantSecurityFilter)
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", "umdid_live_invalid_bogus_secret")
                        .header("X-Project-ID", projectA.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("UNAUTHORIZED"));

        // Blank X-API-Key + belonging X-Project-ID must reject
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", "   ")
                        .header("X-Project-ID", projectA.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("UNAUTHORIZED"));

        // Revoked X-API-Key + belonging X-Project-ID must reject
        apiKeyService.revokeApiKey(apiKeyA.id(), projectA.getId());
        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-API-Key", apiKeyA.rawSecretKey())
                        .header("X-Project-ID", projectA.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("UNAUTHORIZED"));

        assertZeroLeasesAndZeroCeremonies(orgA.getId(), orgB.getId());
    }

    @Test
    void crossTenantEvaluateAttemptAgainstVictimChallengeFailsBeforeChallengeConsumptionOrLeaseAllocation() throws Exception {
        // Victim userB validly initiates a challenge in Org B / Project B
        String victimSession = "victim-sess-" + UUID.randomUUID();
        MvcResult victimStart = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwtB)
                        .header("X-Project-ID", projectB.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + victimSession + "\",\"consentGranted\":true}"))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode data = objectMapper.readTree(victimStart.getResponse().getContentAsString()).path("data");
        String challengeRef = data.path("challengeReference").asText();
        String ceremonyId = data.path("ceremonyId").asText();

        // Attacker userA attempts /evaluate targeting victim's projectB with victim's challenge headers
        mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwtA)
                        .header("X-Project-ID", projectB.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .header("X-UMD-Challenge-Reference", challengeRef)
                        .header("X-UMD-Ceremony-Id", ceremonyId)
                        .header("X-UMD-Session-Id", victimSession)
                        .header("X-UMD-Consent-Granted", "true")
                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                        .content("stream-probe".getBytes(StandardCharsets.UTF_8)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("FORBIDDEN"));

        // Victim challenge/ceremony stays intact (unreceived/uncompleted, used_at IS NULL) and zero leases were allocated for either org
        Integer intactCeremonies = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM pad_stream_ceremonies WHERE challenge_id = ? AND received_at_db IS NULL AND completed_at_db IS NULL",
                Integer.class, UUID.fromString(ceremonyId));
        Integer intactChallenges = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM auth_challenges WHERE id = ? AND tenant_id = ? AND used_at IS NULL",
                Integer.class, UUID.fromString(ceremonyId), orgB.getId());
        Integer leases = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM pad_stream_concurrency_leases WHERE tenant_id IN (?, ?)",
                Integer.class, orgA.getId(), orgB.getId());

        assertEquals(1, intactCeremonies);
        assertEquals(1, intactChallenges);
        assertEquals(0, leases);
    }

    private void assertZeroLeasesAndZeroCeremonies(UUID firstOrgId, UUID secondOrgId) {
        Integer leases = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM pad_stream_concurrency_leases WHERE tenant_id IN (?, ?)",
                Integer.class, firstOrgId, secondOrgId);
        Integer ceremonies = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM pad_stream_ceremonies WHERE tenant_id IN (?, ?)",
                Integer.class, firstOrgId, secondOrgId);
        Integer challenges = jdbcTemplate.queryForObject(
                "SELECT count(*) FROM auth_challenges WHERE tenant_id IN (?, ?)",
                Integer.class, firstOrgId, secondOrgId);
        assertEquals(0, leases, "Unauthorized request must never allocate a distributed lease");
        assertEquals(0, ceremonies, "Unauthorized request must never create a PAD ceremony");
        assertEquals(0, challenges, "Unauthorized request must never create an auth challenge");
    }

    private static byte[] buildNaturalLiveBurst(int w, int h) throws IOException {
        List<byte[]> frames = List.of(
                encodeSyntheticFrame(w, h, 0.0d, 0.0d),
                encodeSyntheticFrame(w, h, 1.5d, 0.5d),
                encodeSyntheticFrame(w, h, 3.0d, 1.0d),
                encodeSyntheticFrame(w, h, 4.5d, 1.5d),
                encodeSyntheticFrame(w, h, 6.0d, 2.0d)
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

    private static byte[] encodeSyntheticFrame(int w, int h, double dx, double dy) {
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
