package uz.umd.id.security;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Phase 9 End-to-End Penetration, Cross-Tenant Boundary Leakage, and Zero-Knowledge Secret Audit Suite:
 * 1) Cross-tenant org/project/credential/origin/session/webhook isolation & IDOR resistance
 * 2) Intra-tenant RBAC privilege escalation rejection & PRODUCTION invariant enforcement
 * 3) Runtime Logback log capture + PostgreSQL + API zero-knowledge plaintext secret leakage audit
 */
@SpringBootTest
@AutoConfigureMockMvc
class Phase9PenetrationAndZeroKnowledgeAuditTest {

    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private JwtUtils jwtUtils;

    private final List<UUID> createdOrgIds = new ArrayList<>();
    private final List<UUID> createdUserIds = new ArrayList<>();
    private ListAppender<ILoggingEvent> logAppender;
    private Logger umdRootLogger;

    @BeforeEach
    void setUp() {
        umdRootLogger = (Logger) LoggerFactory.getLogger("uz.umd.id");
        logAppender = new ListAppender<>();
        logAppender.start();
        umdRootLogger.addAppender(logAppender);
    }

    private User createActiveUser(Project project, String email, String rawPassword) {
        User u = new User(project, email, null, passwordEncoder.encode(rawPassword));
        u.setEmailVerified(true);
        u.setStatus("ACTIVE");
        u = userRepository.save(u);
        createdUserIds.add(u.getId());
        return u;
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        if (umdRootLogger != null && logAppender != null) {
            umdRootLogger.detachAppender(logAppender);
            logAppender.stop();
        }
        for (UUID orgId : createdOrgIds) {
            jdbcTemplate.update("DELETE FROM webhook_deliveries WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM webhook_endpoints WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM recovery_attempts WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM recovery_ceremonies WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM recovery_codes WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM security_events WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM login_history WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM auth_sessions WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?))", orgId);
            jdbcTemplate.update("DELETE FROM auth_sessions WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM project_credentials WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM project_origins WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM authentication_policies WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM projects WHERE organization_id = ?", orgId);
            jdbcTemplate.update("DELETE FROM organization_members WHERE organization_id = ?", orgId);
            jdbcTemplate.update("DELETE FROM organizations WHERE id = ?", orgId);
        }
        for (UUID uid : createdUserIds) {
            jdbcTemplate.update("DELETE FROM recovery_attempts WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM recovery_ceremonies WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM recovery_codes WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM trusted_devices WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM security_events WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM login_history WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM auth_sessions WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM user_profiles WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM users WHERE id = ?", uid);
        }
    }

    @Test
    @DisplayName("Penetration suite: cross-tenant IDOR, header spoofing, privilege escalation, malformed probes & PRODUCTION gates rejected")
    void crossTenantPenetrationAndPrivilegeEscalationRejected() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Project defaultProj = projectRepository.findById(DEFAULT_PROJECT_ID).orElseThrow();

        User ownerA = createActiveUser(defaultProj, "p9-ownera-" + tag + "@umd.uz", "PenTestA!234");
        User auditorA = createActiveUser(defaultProj, "p9-auditora-" + tag + "@umd.uz", "PenTestAud!234");
        User ownerB = createActiveUser(defaultProj, "p9-ownerb-" + tag + "@umd.uz", "PenTestB!234");

        String jwtA = jwtUtils.generateAccessToken(ownerA.getId(), ownerA.getEmail());
        String jwtAudA = jwtUtils.generateAccessToken(auditorA.getId(), auditorA.getEmail());
        String jwtB = jwtUtils.generateAccessToken(ownerB.getId(), ownerB.getEmail());

        // Provision Tenant A (orgA + projA + auditorA + credA + originA + webhookA)
        MvcResult orgARes = mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("name", "Tenant A " + tag, "slug", "pen-a-" + tag, "billingTier", "ENTERPRISE"))))
                .andExpect(status().isOk()).andReturn();
        UUID orgA = UUID.fromString(objectMapper.readTree(orgARes.getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgA);

        mockMvc.perform(post("/api/v1/organizations/" + orgA + "/members/invite")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", auditorA.getEmail(), "role", "AUDITOR"))))
                .andExpect(status().isOk());

        MvcResult projARes = mockMvc.perform(post("/api/v1/projects")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("organizationId", orgA.toString(), "name", "Proj A", "identifier", "proj-a-" + tag, "environment", "DEVELOPMENT"))))
                .andExpect(status().isOk()).andReturn();
        UUID projA = UUID.fromString(objectMapper.readTree(projARes.getResponse().getContentAsString()).get("data").get("id").asText());

        UUID credA = UUID.fromString(objectMapper.readTree(mockMvc.perform(post("/api/v1/projects/" + projA + "/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"keyA\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

        UUID originA = UUID.fromString(objectMapper.readTree(mockMvc.perform(post("/api/v1/projects/" + projA + "/origins")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"originUrl\":\"https://tenant-a.umd.uz\",\"isWildcardAllowed\":false}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

        UUID webhookA = UUID.fromString(objectMapper.readTree(mockMvc.perform(post("/api/v1/developer/projects/" + projA + "/webhooks")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://hooks.tenant-a.umd.uz/cb\",\"events\":[\"auth.login.succeeded\"]}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

        // Provision Tenant B (orgB + projB)
        MvcResult orgBRes = mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("name", "Tenant B " + tag, "slug", "pen-b-" + tag, "billingTier", "PRO"))))
                .andExpect(status().isOk()).andReturn();
        UUID orgB = UUID.fromString(objectMapper.readTree(orgBRes.getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgB);

        UUID projB = UUID.fromString(objectMapper.readTree(mockMvc.perform(post("/api/v1/projects")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("organizationId", orgB.toString(), "name", "Proj B", "identifier", "proj-b-" + tag, "environment", "DEVELOPMENT"))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

        // Create active session in projA via login
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("identifier", ownerA.getEmail(), "password", "PenTestA!234", "deviceFingerprint", "pen_fp_" + tag))))
                .andExpect(status().isOk());

        // 1. Cross-tenant org & header-spoofed project access rejected (403)
        mockMvc.perform(get("/api/v1/organizations/" + orgA).header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/organizations/" + orgA + "/members").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/projects/" + projA).header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB).header("X-Project-ID", projA.toString())).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/projects/" + projA + "/credentials").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB).header("X-Project-ID", projA.toString())).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/projects/" + projA + "/analytics").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB).header("X-Project-ID", projA.toString())).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/developer/projects/" + projA + "/webhooks").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB).header("X-Project-ID", projA.toString())).andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/developer/sdk-snippets/" + projA).header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB).header("X-Project-ID", projA.toString())).andExpect(status().isForbidden());

        // 2. Cross-tenant IDOR resource manipulation (using projB URL with Tenant A resource UUIDs) blocked
        mockMvc.perform(delete("/api/v1/projects/" + projB + "/credentials/" + credA).header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/projects/" + projB + "/credentials/" + credA + "/rotate").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)).andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/v1/projects/" + projB + "/origins/" + originA).header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)).andExpect(status().isBadRequest());
        mockMvc.perform(delete("/api/v1/developer/projects/" + projB + "/webhooks/" + webhookA).header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/developer/projects/" + projB + "/webhooks/" + webhookA + "/rotate-secret").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtB)).andExpect(status().isForbidden());

        // Verify Tenant A resources remain intact!
        assertEquals(1, objectMapper.readTree(mockMvc.perform(get("/api/v1/projects/" + projA + "/credentials").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").size());
        assertEquals(1, objectMapper.readTree(mockMvc.perform(get("/api/v1/projects/" + projA + "/origins").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").size());
        assertEquals(1, objectMapper.readTree(mockMvc.perform(get("/api/v1/developer/projects/" + projA + "/webhooks").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").size());

        // 3. Intra-tenant privilege escalation: AUDITOR can read, CANNOT mutate or escalate roles
        mockMvc.perform(get("/api/v1/projects/" + projA + "/analytics").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtAudA)).andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/developer/projects/" + projA + "/webhooks").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtAudA)).andExpect(status().isOk());
        mockMvc.perform(patch("/api/v1/organizations/" + orgA + "/members/" + auditorA.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtAudA)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"OWNER\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/projects/" + projA + "/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtAudA)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"auditorKey\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/v1/projects/" + projA + "/policy")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtAudA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"policyMode\":\"STANDARD\",\"requireLiveness\":true,\"allowPasswordFallback\":true,\"lockoutThreshold\":5,\"sessionDurationMinutes\":60}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/developer/projects/" + projA + "/webhooks")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtAudA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://evil.umd.uz\",\"events\":[\"*\"]}"))
                .andExpect(status().isForbidden());

        // 4. PRODUCTION biometric & standalone activation invariants + allow_face_standalone = false
        mockMvc.perform(put("/api/v1/projects/" + projA)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Proj A Prod\",\"environment\":\"PRODUCTION\"}"))
                .andExpect(status().isOk());
        mockMvc.perform(put("/api/v1/projects/" + projA + "/modules")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"moduleName\":\"UMD_FACE\",\"active\":true}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(patch("/api/v1/projects/" + projA + "/policy")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"allowFaceStandalone\":true,\"enableTrackBMl\":false,\"faceConfidencePolicy\":\"STANDARD\"}"))
                .andExpect(status().is4xxClientError());

        Boolean anyStandalone = jdbcTemplate.queryForObject("SELECT bool_or(allow_face_standalone) FROM authentication_policies", Boolean.class);
        assertFalse(Boolean.TRUE.equals(anyStandalone), "allow_face_standalone MUST remain false across all projects");
    }

    @Test
    @DisplayName("Zero-Knowledge Secret Audit: plaintext passwords, API keys, webhook secrets, recovery codes, and JWTs never leak in logs, DB, or read APIs")
    void zeroKnowledgeSecretAuditAcrossLogsDatabaseAndApis() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        String sentinelPassword = "Zk9!AuditPassPhrase#" + tag;
        Project defaultProj = projectRepository.findById(DEFAULT_PROJECT_ID).orElseThrow();
        User auditUser = createActiveUser(defaultProj, "p9-zk-" + tag + "@umd.uz", sentinelPassword);
        String jwt = jwtUtils.generateAccessToken(auditUser.getId(), auditUser.getEmail());

        // Login to produce real session + tokens under log capture
        MvcResult loginRes = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", auditUser.getEmail(),
                                "password", sentinelPassword,
                                "deviceFingerprint", "zk_fp_" + tag))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode loginData = objectMapper.readTree(loginRes.getResponse().getContentAsString()).get("data");
        String accessToken = loginData.get("accessToken").asText();
        String refreshToken = loginData.get("refreshToken").asText();

        // Provision Org + Project
        UUID orgId = UUID.fromString(objectMapper.readTree(mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("name", "ZK Audit " + tag, "slug", "zk-" + tag, "billingTier", "ENTERPRISE"))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgId);

        UUID projId = UUID.fromString(objectMapper.readTree(mockMvc.perform(post("/api/v1/projects")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("organizationId", orgId.toString(), "name", "ZK App", "identifier", "zk-app-" + tag, "environment", "DEVELOPMENT"))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

        // Create API key & capture one-time secret
        String rawApiKey = objectMapper.readTree(mockMvc.perform(post("/api/v1/projects/" + projId + "/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"zk-key\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("rawSecretKey").asText();

        // Create Webhook & capture one-time signing secret
        String rawWebhookSecret = objectMapper.readTree(mockMvc.perform(post("/api/v1/developer/projects/" + projId + "/webhooks")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://zk-sink.example.uz/hook\",\"events\":[\"auth.login.succeeded\"]}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("signingSecret").asText();

        // Generate Recovery Backup Codes & capture plaintext codes
        JsonNode recoveryNode = objectMapper.readTree(mockMvc.perform(post("/api/v1/security/recovery/backup-codes/generate")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("codes");
        List<String> recoveryCodes = new ArrayList<>();
        for (JsonNode c : recoveryNode) {
            recoveryCodes.add(c.asText());
        }
        assertFalse(recoveryCodes.isEmpty());

        // A. RUNTIME LOG AUDIT: None of the plaintext secrets may appear in ANY captured log message
        List<String> sensitiveSentinels = new ArrayList<>(List.of(sentinelPassword, rawApiKey, rawWebhookSecret, accessToken, refreshToken));
        sensitiveSentinels.addAll(recoveryCodes);

        for (ILoggingEvent event : logAppender.list) {
            String msg = event.getFormattedMessage();
            if (msg == null) continue;
            for (String secret : sensitiveSentinels) {
                assertFalse(msg.contains(secret), "CRITICAL LOG LEAK detected for sensitive secret in log line: " + msg);
            }
        }

        // B. DATABASE STORAGE AUDIT: strictly hashed or AES-GCM encrypted at rest
        String dbPwdHash = jdbcTemplate.queryForObject("SELECT password_hash FROM users WHERE id = ?", String.class, auditUser.getId());
        assertNotEquals(sentinelPassword, dbPwdHash);
        assertTrue(dbPwdHash.startsWith("$2"), "Password must be BCrypt hashed in DB");

        String dbCredHash = jdbcTemplate.queryForObject("SELECT secret_key_hash FROM project_credentials WHERE project_id = ?", String.class, projId);
        assertNotEquals(rawApiKey, dbCredHash);
        assertEquals(64, dbCredHash.length());

        Map<String, Object> dbWebhook = jdbcTemplate.queryForMap("SELECT secret_hash, secret_ciphertext FROM webhook_endpoints WHERE project_id = ?", projId);
        assertNotEquals(rawWebhookSecret, dbWebhook.get("secret_hash"));
        byte[] cipherBytes = (byte[]) dbWebhook.get("secret_ciphertext");
        assertFalse(new String(cipherBytes, StandardCharsets.UTF_8).contains(rawWebhookSecret), "Webhook ciphertext must not store plaintext secret");
        assertFalse(Arrays.equals(cipherBytes, rawWebhookSecret.getBytes(StandardCharsets.UTF_8)));

        List<String> dbRecoveryHashes = jdbcTemplate.queryForList("SELECT code_hash FROM recovery_codes WHERE user_id = ?", String.class, auditUser.getId());
        assertEquals(recoveryCodes.size(), dbRecoveryHashes.size());
        for (String h : dbRecoveryHashes) {
            assertFalse(recoveryCodes.contains(h));
        }

        // C. READ API AUDIT: Subsequent GET calls NEVER reveal plaintext secrets
        List<String> apiReadPayloads = List.of(
                mockMvc.perform(get("/api/v1/users/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString(),
                mockMvc.perform(get("/api/v1/projects/" + projId + "/credentials").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString(),
                mockMvc.perform(get("/api/v1/developer/projects/" + projId + "/webhooks").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString(),
                mockMvc.perform(get("/api/v1/projects/" + projId + "/analytics").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString(),
                mockMvc.perform(get("/api/v1/security/events").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString(),
                mockMvc.perform(get("/api/v1/security/recovery/status").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)).andExpect(status().isOk()).andReturn().getResponse().getContentAsString()
        );
        for (String body : apiReadPayloads) {
            for (String secret : sensitiveSentinels) {
                assertFalse(body.contains(secret), "API read endpoint leaked plaintext secret!");
            }
            assertFalse(body.contains(dbPwdHash), "API read endpoint leaked BCrypt password hash!");
        }
    }
}
