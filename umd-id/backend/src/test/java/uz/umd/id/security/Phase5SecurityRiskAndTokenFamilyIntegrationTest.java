package uz.umd.id.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import uz.umd.id.auth.AuthService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.core.tenant.TenantSecurityFilter;
import uz.umd.id.dto.AuthResponses.AuthResponse;
import uz.umd.id.entity.*;
import uz.umd.id.repository.*;
import uz.umd.id.util.CryptoUtils;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-end PostgreSQL 16.8 integration tests for Phase 5 (UMD Security):
 * - Refresh token family rotation &amp; token reuse detection revoking entire session family across 401
 * - Session revocation &amp; logout-all cascading to refresh tokens + cross-user ownership guard
 * - Explainable Security Risk Engine + ADVANCED / HIGH_SECURITY MFA escalation persisted across 403
 * - Trusted Device approval, untrust, and revocation lifecycle
 */
@SpringBootTest
@AutoConfigureMockMvc
class Phase5SecurityRiskAndTokenFamilyIntegrationTest {

    private static final String TEST_PASS = "Phase5Strong!@#123";

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private AuthService authService;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private OrganizationMemberRepository memberRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AuthenticationPolicyRepository policyRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private TrustedDeviceRepository trustedDeviceRepository;
    @Autowired private JdbcTemplate jdbcTemplate;

    private Organization org;
    private Project project;
    private AuthenticationPolicy policy;
    private User primaryUser;
    private User otherUser;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        org = organizationRepository.save(new Organization("Phase5 Org " + tag, "p5-org-" + tag, "ENTERPRISE"));
        project = projectRepository.save(new Project(org, "Phase5 Proj " + tag, "p5-proj-" + tag, "PRODUCTION"));
        policy = policyRepository.save(new AuthenticationPolicy(project, "STANDARD", true, true));

        primaryUser = new User(project, "p5-user-" + tag + "@umd.uz", null, passwordEncoder.encode(TEST_PASS));
        primaryUser.setEmailVerified(true);
        primaryUser.setStatus("ACTIVE");
        primaryUser = userRepository.save(primaryUser);
        memberRepository.save(new OrganizationMember(org, primaryUser, TenantAuthorizationService.ROLE_OWNER));

        otherUser = new User(project, "p5-other-" + tag + "@umd.uz", null, passwordEncoder.encode(TEST_PASS));
        otherUser.setEmailVerified(true);
        otherUser.setStatus("ACTIVE");
        otherUser = userRepository.save(otherUser);
        memberRepository.save(new OrganizationMember(org, otherUser, TenantAuthorizationService.ROLE_DEVELOPER));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        if (project != null) {
            jdbcTemplate.update("DELETE FROM security_events WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM login_history WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id IN (?, ?)", primaryUser.getId(), otherUser.getId());
            jdbcTemplate.update("DELETE FROM auth_sessions WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM trusted_devices WHERE user_id IN (?, ?)", primaryUser.getId(), otherUser.getId());
            jdbcTemplate.update("DELETE FROM authentication_policies WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM organization_members WHERE organization_id = ?", org.getId());
            jdbcTemplate.update("DELETE FROM users WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM projects WHERE id = ?", project.getId());
        }
        if (org != null) {
            jdbcTemplate.update("DELETE FROM organizations WHERE id = ?", org.getId());
        }
    }

    @Test
    @DisplayName("Refresh token rotation and reuse attack revokes entire session family and persists CRITICAL audit")
    void tokenRotationAndReuseAttackRevokesEntireSessionFamilyAndPersistsCriticalAudit() throws Exception {
        Integer v12Count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM flyway_schema_history WHERE version = '12' AND success = TRUE", Integer.class);
        assertEquals(1, v12Count, "Flyway V12 must be applied cleanly");

        // 1. Login to issue session + root refresh token (rt1)
        JsonNode loginData = performPasswordLogin(
                primaryUser.getEmail(), TEST_PASS, "198.51.100.10", "Mozilla/5.0 Chrome/121.0", "fp-family-1", "Laptop A");
        String rt1 = loginData.get("refreshToken").asText();
        assertFalse(rt1.isBlank());

        // 2. Normal rotation: rt1 -> rt2 in the same token family
        MvcResult rotateRes = mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1)))
                        .with(req -> { req.setRemoteAddr("198.51.100.10"); return req; }))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode rotateJson = objectMapper.readTree(rotateRes.getResponse().getContentAsString()).get("data");
        String rt2 = rotateJson.get("refreshToken").asText();
        assertNotEquals(rt1, rt2);

        String rt1Hash = CryptoUtils.sha256Hex(rt1);
        String rt2Hash = CryptoUtils.sha256Hex(rt2);
        Map<String, Object> rt1Row = jdbcTemplate.queryForMap(
                "SELECT family_id, revoked_reason, replaced_by_hash FROM refresh_tokens WHERE token_hash = ?", rt1Hash);
        Map<String, Object> rt2Row = jdbcTemplate.queryForMap(
                "SELECT family_id, parent_token_hash, revoked_at FROM refresh_tokens WHERE token_hash = ?", rt2Hash);
        assertEquals(rt1Row.get("family_id"), rt2Row.get("family_id"));
        assertEquals("ROTATED", rt1Row.get("revoked_reason"));
        assertEquals(rt2Hash, rt1Row.get("replaced_by_hash"));
        assertEquals(rt1Hash, rt2Row.get("parent_token_hash"));
        assertNull(rt2Row.get("revoked_at"));

        // 3. Reuse Attack: attacker replays old rotated token rt1 -> 401
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1)))
                        .with(req -> { req.setRemoteAddr("203.0.113.99"); return req; }))
                .andExpect(status().isUnauthorized());

        // 4. Verify REQUIRES_NEW committed across 401: rt2 + parent session revoked + CRITICAL audit saved
        Integer activeFamilyTokens = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM refresh_tokens WHERE family_id = ?::uuid AND revoked_at IS NULL",
                Integer.class, rt1Row.get("family_id").toString());
        assertEquals(0, activeFamilyTokens, "Entire refresh token family including rt2 must be revoked");

        Map<String, Object> rt2After = jdbcTemplate.queryForMap(
                "SELECT revoked_reason FROM refresh_tokens WHERE token_hash = ?", rt2Hash);
        assertEquals("REFRESH_TOKEN_REUSE_DETECTED", rt2After.get("revoked_reason"));

        Integer activeSessions = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked_at IS NULL",
                Integer.class, primaryUser.getId());
        assertEquals(0, activeSessions, "Compromised session must be revoked");

        Integer criticalAlerts = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM security_events WHERE user_id = ? AND event_type = 'REFRESH_TOKEN_REUSE_DETECTED' AND severity = 'CRITICAL'",
                Integer.class, primaryUser.getId());
        assertEquals(1, criticalAlerts, "CRITICAL reuse alert must persist across 401");

        // 5. Legitimate client attempting rt2 after attack is also denied (401)
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt2))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Session revocation and logout-all invalidate bound refresh tokens and enforce ownership")
    void sessionRevocationLogoutAllAndCrossUserOwnershipIsolation() throws Exception {
        JsonNode login1 = performPasswordLogin(
                primaryUser.getEmail(), TEST_PASS, "198.51.100.10", "Mozilla/5.0 Chrome/121.0", "fp-sess-1", "Session One");
        JsonNode login2 = performPasswordLogin(
                primaryUser.getEmail(), TEST_PASS, "198.51.100.10", "Mozilla/5.0 Chrome/121.0", "fp-sess-2", "Session Two");
        JsonNode otherLogin = performPasswordLogin(
                otherUser.getEmail(), TEST_PASS, "198.51.100.11", "Mozilla/5.0 Chrome/121.0", "fp-other-1", "Other Device");

        String jwt1 = login1.get("accessToken").asText();
        String rt1 = login1.get("refreshToken").asText();
        String rt2 = login2.get("refreshToken").asText();
        String otherJwt = otherLogin.get("accessToken").asText();

        // Fetch sessions for primaryUser
        MvcResult sessionsRes = mockMvc.perform(get("/api/v1/security/sessions")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt1))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode sessionList = objectMapper.readTree(sessionsRes.getResponse().getContentAsString()).get("data");
        assertEquals(2, sessionList.size());

        // Identify session1 matching rt1
        UUID session1Id = jdbcTemplate.queryForObject(
                "SELECT session_id FROM refresh_tokens WHERE token_hash = ?",
                UUID.class, CryptoUtils.sha256Hex(rt1));

        // Cross-user revocation must be blocked
        mockMvc.perform(delete("/api/v1/security/sessions/" + session1Id)
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + otherJwt))
                .andExpect(status().isUnauthorized());

        // Owner revokes session 1 -> rt1 cannot refresh, rt2 still refreshes
        mockMvc.perform(delete("/api/v1/security/sessions/" + session1Id)
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt1))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt1))))
                .andExpect(status().isUnauthorized());

        MvcResult rt2Rotate = mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt2))))
                .andExpect(status().isOk())
                .andReturn();
        String rt2Rotated = objectMapper.readTree(rt2Rotate.getResponse().getContentAsString()).get("data").get("refreshToken").asText();

        // Global logout revokes all remaining sessions & refresh tokens
        mockMvc.perform(post("/api/v1/security/logout-all")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt1))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt2Rotated))))
                .andExpect(status().isUnauthorized());

        Integer logoutAllEventCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM security_events WHERE user_id = ? AND event_type = 'ALL_SESSIONS_REVOKED'",
                Integer.class, primaryUser.getId());
        assertEquals(1, logoutAllEventCount);
    }

    @Test
    @DisplayName("Explainable Risk Engine escalates suspicious logins under ADVANCED/HIGH_SECURITY and manages device trust lifecycle")
    void explainableRiskEngineEscalatesSuspiciousAuthAndManagesDevices() throws Exception {
        // 1. Clean baseline sign-in establishes trusted device + IP baseline
        JsonNode baseline = performPasswordLogin(
                primaryUser.getEmail(), TEST_PASS, "198.51.100.10",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0", "trusted-win-01", "Workstation");
        String userJwt = baseline.get("accessToken").asText();

        TrustedDevice trusted = trustedDeviceRepository.findByUserIdAndDeviceFingerprint(primaryUser.getId(), "trusted-win-01").orElseThrow();
        assertTrue(trusted.isTrusted());
        assertEquals("TRUSTED", trusted.getTrustLevel());
        assertEquals("Windows", trusted.getOperatingSystem());
        assertEquals("Chrome", trusted.getBrowser());

        // 2. Simulate 2 wrong password attempts from suspicious IP (persisted via noRollbackFor/REQUIRES_NEW)
        for (int i = 0; i < 2; i++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "identifier", primaryUser.getEmail(),
                                    "password", "WrongPass999!",
                                    "deviceFingerprint", "rogue-linux-99",
                                    "deviceName", "Unknown Linux")))
                            .header(HttpHeaders.USER_AGENT, "Mozilla/5.0 (X11; Linux x86_64) Firefox/122.0")
                            .with(req -> { req.setRemoteAddr("203.0.113.77"); return req; }))
                    .andExpect(status().isUnauthorized());
        }

        // 3. Upgrade tenant policy to ADVANCED and test suspicious sign-in with valid password
        policy.setPolicyMode("ADVANCED");
        policy.setAllowPasswordFallback(true);
        policyRepository.save(policy);

        mockMvc.perform(post("/api/v1/auth/login")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", primaryUser.getEmail(),
                                "password", TEST_PASS,
                                "deviceFingerprint", "rogue-linux-99",
                                "deviceName", "Unknown Linux")))
                        .header(HttpHeaders.USER_AGENT, "Mozilla/5.0 (X11; Linux x86_64) Firefox/122.0")
                        .with(req -> { req.setRemoteAddr("203.0.113.77"); return req; }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("STEP_UP_MFA_REQUIRED"))
                .andExpect(jsonPath("$.validationErrors.requiredFactor").value("PASSKEY"));

        Integer escalatedRows = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM login_history WHERE user_id = ? AND escalated = TRUE AND risk_score >= 50",
                Integer.class, primaryUser.getId());
        assertEquals(1, escalatedRows, "Escalated login attempt must be recorded with high risk score");

        Integer escalationEvents = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM security_events WHERE user_id = ? AND event_type = 'MFA_STEP_UP_ESCALATED' AND severity = 'HIGH'",
                Integer.class, primaryUser.getId());
        assertEquals(1, escalationEvents, "MFA escalation event must persist across 403");

        // 4. Verified Passkey authentication succeeds cleanly even after password escalation
        AuthResponse passkeyAuth = authService.loginWithVerifiedUser(
                primaryUser, "PASSKEY", "Workstation Passkey", "trusted-win-01",
                "198.51.100.10", "Mozilla/5.0 (Windows NT 10.0) Chrome/121.0");
        assertNotNull(passkeyAuth.accessToken());

        // 5. Switch policy to HIGH_SECURITY without password fallback -> blocks password login
        policy.setPolicyMode("HIGH_SECURITY");
        policy.setAllowPasswordFallback(false);
        policyRepository.save(policy);

        mockMvc.perform(post("/api/v1/auth/login")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", primaryUser.getEmail(),
                                "password", TEST_PASS,
                                "deviceFingerprint", "trusted-win-01")))
                        .with(req -> { req.setRemoteAddr("198.51.100.10"); return req; }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("PASSWORD_LOGIN_DISABLED"));

        // 6. Test Security Dashboard APIs: risk-assessment, overview, device untrust/trust/revoke, activity
        mockMvc.perform(get("/api/v1/security/risk-assessment")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userJwt)
                        .param("deviceFingerprint", "rogue-linux-99")
                        .with(req -> { req.setRemoteAddr("203.0.113.77"); return req; }))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.policyMode").value("HIGH_SECURITY"))
                .andExpect(jsonPath("$.data.factors").isArray())
                .andExpect(jsonPath("$.data.recentFailedLogins24h").value(4));

        mockMvc.perform(post("/api/v1/security/devices/" + trusted.getId() + "/untrust")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.isTrusted").value(false))
                .andExpect(jsonPath("$.data.trustLevel").value("UNTRUSTED"));

        mockMvc.perform(post("/api/v1/security/devices/" + trusted.getId() + "/trust")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.isTrusted").value(true))
                .andExpect(jsonPath("$.data.trustLevel").value("TRUSTED"));

        mockMvc.perform(delete("/api/v1/security/devices/" + trusted.getId())
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userJwt))
                .andExpect(status().isOk());

        TrustedDevice revokedAfter = trustedDeviceRepository.findById(trusted.getId()).orElseThrow();
        assertFalse(revokedAfter.isTrusted());
        assertEquals("REVOKED", revokedAfter.getTrustLevel());
        assertNotNull(revokedAfter.getRevokedAt());

        mockMvc.perform(get("/api/v1/security/login-history")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data").isArray());

        mockMvc.perform(get("/api/v1/security/events")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data").isArray());
    }

    private JsonNode performPasswordLogin(
            String email, String password, String ip, String ua, String fp, String deviceName) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", email,
                                "password", password,
                                "deviceFingerprint", fp,
                                "deviceName", deviceName)))
                        .header(HttpHeaders.USER_AGENT, ua)
                        .with(req -> { req.setRemoteAddr(ip); return req; }))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("data");
    }
}
