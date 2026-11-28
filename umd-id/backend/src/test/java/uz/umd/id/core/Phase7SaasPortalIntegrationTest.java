package uz.umd.id.core;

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
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.core.tenant.TenantSecurityFilter;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-end PostgreSQL 16.8 integration tests for Phase 7 (UMD SaaS Organization &amp; Project Portal):
 * - Organization listing, creation, RBAC email invitations, role updates &amp; cross-tenant isolation
 * - Project provisioning, API credential create/rotate/revoke, Origin allowlist add/delete
 * - Real-time module dependency cascade (UMD_FACE <-> UMD_PAD) and PRODUCTION guard
 * - Project-wide usage analytics, active session list, and admin session revocation
 */
@SpringBootTest
@AutoConfigureMockMvc
class Phase7SaasPortalIntegrationTest {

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

    private User ownerUser;
    private User teammateUser;
    private User outsiderUser;
    private String ownerJwt;
    private String outsiderJwt;

    @BeforeEach
    void setUp() {
        Project defaultProject = projectRepository.findById(DEFAULT_PROJECT_ID).orElseThrow();
        String tag = UUID.randomUUID().toString().substring(0, 8);

        ownerUser = createUser(defaultProject, "p7-owner-" + tag + "@umd.uz");
        teammateUser = createUser(defaultProject, "p7-dev-" + tag + "@umd.uz");
        outsiderUser = createUser(defaultProject, "p7-outsider-" + tag + "@umd.uz");

        ownerJwt = jwtUtils.generateAccessToken(ownerUser.getId(), ownerUser.getEmail());
        outsiderJwt = jwtUtils.generateAccessToken(outsiderUser.getId(), outsiderUser.getEmail());
    }

    private User createUser(Project project, String email) {
        User u = new User(project, email, null, passwordEncoder.encode("Phase7Pass!@#123"));
        u.setEmailVerified(true);
        u.setStatus("ACTIVE");
        u = userRepository.save(u);
        createdUserIds.add(u.getId());
        return u;
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        for (UUID orgId : createdOrgIds) {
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
            jdbcTemplate.update("DELETE FROM security_events WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM login_history WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM trusted_devices WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM auth_sessions WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM users WHERE id = ?", uid);
        }
    }

    @Test
    @DisplayName("Organization creation, listing, RBAC email invite, role update, and cross-org isolation")
    void organizationLifecycleTeamInviteRoleUpdateAndIsolation() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        MvcResult createOrgRes = mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Acme Identity " + tag,
                                "slug", "acme-" + tag,
                                "billingTier", "ENTERPRISE"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.name").value("Acme Identity " + tag))
                .andReturn();

        UUID orgId = UUID.fromString(objectMapper.readTree(createOrgRes.getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgId);

        // List organizations for owner
        mockMvc.perform(get("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].id").value(orgId.toString()))
                .andExpect(jsonPath("$.data[0].myRole").value("OWNER"))
                .andExpect(jsonPath("$.data[0].memberCount").value(1));

        // Invite teammate by email as DEVELOPER
        mockMvc.perform(post("/api/v1/organizations/" + orgId + "/members/invite")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", teammateUser.getEmail(),
                                "role", "DEVELOPER"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.email").value(teammateUser.getEmail()))
                .andExpect(jsonPath("$.data.role").value("DEVELOPER"));

        // Update role via PATCH to SECURITY_MANAGER
        mockMvc.perform(patch("/api/v1/organizations/" + orgId + "/members/" + teammateUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("role", "SECURITY_MANAGER"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.role").value("SECURITY_MANAGER"));

        // Verify GET /api/v1/organizations/{id}/members succeeds with open-in-view=false and returns member emails/roles
        MvcResult membersListRes = mockMvc.perform(get("/api/v1/organizations/" + orgId + "/members")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(2))
                .andReturn();
        JsonNode membersJson = objectMapper.readTree(membersListRes.getResponse().getContentAsString()).get("data");
        boolean foundTeammateUpdatedRole = false;
        for (JsonNode mNode : membersJson) {
            if (teammateUser.getEmail().equals(mNode.get("email").asText())) {
                assertEquals("SECURITY_MANAGER", mNode.get("role").asText());
                foundTeammateUpdatedRole = true;
            }
        }
        assertTrue(foundTeammateUpdatedRole, "Listed members should include invited teammate email and updated role");

        // Outsider forbidden from accessing org members
        mockMvc.perform(get("/api/v1/organizations/" + orgId + "/members")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + outsiderJwt))
                .andExpect(status().isForbidden());

        // Cannot remove OWNER
        mockMvc.perform(delete("/api/v1/organizations/" + orgId + "/members/" + ownerUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isBadRequest());

        // Remove teammate cleanly
        mockMvc.perform(delete("/api/v1/organizations/" + orgId + "/members/" + teammateUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("Full SaaS Project management: API keys, origins, policy, module dependency cascade & analytics")
    void projectPortalApiKeysOriginsPoliciesModulesAndAnalytics() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        MvcResult orgRes = mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Portal Corp " + tag,
                                "slug", "portal-" + tag,
                                "billingTier", "PRO"))))
                .andExpect(status().isOk())
                .andReturn();
        UUID orgId = UUID.fromString(objectMapper.readTree(orgRes.getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgId);

        // 1. Create Project in DEVELOPMENT
        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "organizationId", orgId.toString(),
                                "name", "Main SaaS App",
                                "identifier", "main-saas-" + tag,
                                "environment", "DEVELOPMENT"))))
                .andExpect(status().isOk())
                .andReturn();
        UUID projId = UUID.fromString(objectMapper.readTree(projRes.getResponse().getContentAsString()).get("data").get("id").asText());

        // 2. API Key Create -> Rotate -> Revoke
        MvcResult keyRes = mockMvc.perform(post("/api/v1/projects/" + projId + "/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("name", "Backend Secret"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.rawSecretKey").isNotEmpty())
                .andReturn();
        UUID credId = UUID.fromString(objectMapper.readTree(keyRes.getResponse().getContentAsString()).get("data").get("id").asText());

        MvcResult rotateRes = mockMvc.perform(post("/api/v1/projects/" + projId + "/credentials/" + credId + "/rotate")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.rawSecretKey").isNotEmpty())
                .andReturn();
        UUID rotatedCredId = UUID.fromString(objectMapper.readTree(rotateRes.getResponse().getContentAsString()).get("data").get("id").asText());
        assertNotEquals(credId, rotatedCredId);

        mockMvc.perform(delete("/api/v1/projects/" + projId + "/credentials/" + rotatedCredId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk());

        // 3. Origins Add + List + Delete
        MvcResult originRes = mockMvc.perform(post("/api/v1/projects/" + projId + "/origins")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "originUrl", "https://portal.umd.uz",
                                "isWildcardAllowed", false))))
                .andExpect(status().isOk())
                .andReturn();
        UUID originId = UUID.fromString(objectMapper.readTree(originRes.getResponse().getContentAsString()).get("data").get("id").asText());

        mockMvc.perform(delete("/api/v1/projects/" + projId + "/origins/" + originId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk());

        // 4. Real-time Module Dependency Status & Cascade (UMD_PAD <-> UMD_FACE)
        // Turning off UMD_PAD automatically turns off UMD_FACE
        mockMvc.perform(put("/api/v1/projects/" + projId + "/modules")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "moduleName", "UMD_PAD",
                                "active", false))))
                .andExpect(status().isOk());

        MvcResult modsAfterDisable = mockMvc.perform(get("/api/v1/projects/" + projId + "/modules")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode modList = objectMapper.readTree(modsAfterDisable.getResponse().getContentAsString()).get("data");
        boolean faceActiveAfterPadOff = true;
        for (JsonNode m : modList) {
            if ("UMD_FACE".equals(m.get("moduleName").asText())) {
                faceActiveAfterPadOff = m.get("active").asBoolean();
                assertEquals("UMD_PAD", m.get("dependsOn").get(0).asText());
            }
        }
        assertFalse(faceActiveAfterPadOff, "Disabling UMD_PAD must automatically disable dependent UMD_FACE");

        // Enabling UMD_FACE auto-enables UMD_PAD
        mockMvc.perform(put("/api/v1/projects/" + projId + "/modules")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "moduleName", "UMD_FACE",
                                "active", true))))
                .andExpect(status().isOk());

        // 5. Switch project to PRODUCTION -> biometrics blocked when toggled in PRODUCTION
        mockMvc.perform(put("/api/v1/projects/" + projId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Main SaaS Prod",
                                "environment", "PRODUCTION",
                                "status", "ACTIVE"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.environment").value("PRODUCTION"));

        mockMvc.perform(put("/api/v1/projects/" + projId + "/modules")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "moduleName", "UMD_FACE",
                                "active", true))))
                .andExpect(status().isBadRequest());

        // 6. Policy Selector update (HIGH_SECURITY)
        mockMvc.perform(put("/api/v1/projects/" + projId + "/policy")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "policyMode", "HIGH_SECURITY",
                                "requireLiveness", true,
                                "allowPasswordFallback", false,
                                "lockoutThreshold", 3,
                                "sessionDurationMinutes", 120))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.policyMode").value("HIGH_SECURITY"));

        // 7. Create a project user & session, verify Analytics & Admin Session Revocation
        Project createdProj = projectRepository.findById(projId).orElseThrow();
        User projUser = createUser(createdProj, "p7-enduser-" + tag + "@umd.uz");
        jdbcTemplate.update("UPDATE authentication_policies SET policy_mode='STANDARD', allow_password_fallback=TRUE WHERE project_id=?", projId);

        mockMvc.perform(post("/api/v1/auth/login")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, projId.toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", projUser.getEmail(),
                                "password", "Phase7Pass!@#123",
                                "deviceFingerprint", "p7-fp-1",
                                "deviceName", "Portal EndUser Browser"))))
                .andExpect(status().isOk());

        MvcResult analyticsRes = mockMvc.perform(get("/api/v1/projects/" + projId + "/analytics")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalUsers").value(1))
                .andExpect(jsonPath("$.data.activeSessionsCount").value(1))
                .andExpect(jsonPath("$.data.logins24h").value(1))
                .andExpect(jsonPath("$.data.successfulLogins24h").value(1))
                .andReturn();

        UUID sessionId = UUID.fromString(
                objectMapper.readTree(analyticsRes.getResponse().getContentAsString())
                        .get("data").get("activeSessions").get(0).get("id").asText());

        mockMvc.perform(delete("/api/v1/projects/" + projId + "/sessions/" + sessionId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/projects/" + projId + "/analytics")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.activeSessionsCount").value(0));
    }
}
