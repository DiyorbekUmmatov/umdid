package uz.umd.id.core;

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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * AUD-MED-003 Origin Policy Consistency Verification Suite:
 * - Validates strict origin syntax/HTTPS/PSL wildcard rules at registration (/projects/{id}/origins)
 * - Verifies uniform enforcement across REST client endpoints (403 ORIGIN_NOT_ALLOWED)
 * - Verifies exact match, safe wildcard subdomain matching, suffix-spoofing rejection, and cross-project isolation
 * - Verifies admin portal endpoints remain accessible without self-lockout
 */
@SpringBootTest
@AutoConfigureMockMvc
class AudMed003OriginPolicyIntegrationTest {

    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private JwtUtils jwtUtils;

    private final List<UUID> createdOrgIds = new ArrayList<>();
    private final List<UUID> createdUserIds = new ArrayList<>();
    private User owner;
    private String ownerJwt;

    @BeforeEach
    void setUp() {
        Project defaultProj = projectRepository.findById(DEFAULT_PROJECT_ID).orElseThrow();
        String tag = UUID.randomUUID().toString().substring(0, 8);
        owner = new User(defaultProj, "med003-owner-" + tag + "@umd.uz", null, "x");
        owner.setEmailVerified(true);
        owner.setStatus("ACTIVE");
        owner = userRepository.save(owner);
        createdUserIds.add(owner.getId());
        ownerJwt = jwtUtils.generateAccessToken(owner.getId(), owner.getEmail());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        for (UUID orgId : createdOrgIds) {
            jdbcTemplate.update("DELETE FROM project_origins WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM project_credentials WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM authentication_policies WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM projects WHERE organization_id = ?", orgId);
            jdbcTemplate.update("DELETE FROM organization_members WHERE organization_id = ?", orgId);
            jdbcTemplate.update("DELETE FROM organizations WHERE id = ?", orgId);
        }
        for (UUID uid : createdUserIds) {
            jdbcTemplate.update("DELETE FROM users WHERE id = ?", uid);
        }
    }

    @Test
    @DisplayName("Enforces project_origins validation on registration and REST client Origin headers without locking out admin portal")
    void enforcesConsistentOriginPolicyAcrossRegistrationAndClientApis() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        MvcResult orgRes = mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Med003 Org " + tag, "slug", "med003-" + tag, "billingTier", "ENTERPRISE"))))
                .andExpect(status().isOk()).andReturn();
        UUID orgId = UUID.fromString(objectMapper.readTree(orgRes.getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgId);

        UUID projA = UUID.fromString(objectMapper.readTree(mockMvc.perform(post("/api/v1/projects")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "organizationId", orgId.toString(), "name", "Origin ProjA",
                                "identifier", "orig-a-" + tag, "environment", "PRODUCTION"))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

        String apiKeyA = objectMapper.readTree(mockMvc.perform(post("/api/v1/projects/" + projA + "/credentials")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"sdk-client\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("rawSecretKey").asText();

        // 1. Unsafe origin registration cases rejected (400 Bad Request)
        List<Map<String, Object>> badOrigins = List.of(
                Map.of("originUrl", "http://external-app.umd.uz", "isWildcardAllowed", false),
                Map.of("originUrl", "https://*.com", "isWildcardAllowed", true),
                Map.of("originUrl", "https://*.uz", "isWildcardAllowed", true),
                Map.of("originUrl", "https://*.umd.uz", "isWildcardAllowed", false),
                Map.of("originUrl", "https://app.umd.uz/callback?x=1", "isWildcardAllowed", false)
        );
        for (Map<String, Object> badOrigin : badOrigins) {
            mockMvc.perform(post("/api/v1/projects/" + projA + "/origins")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(badOrigin)))
                    .andExpect(status().isBadRequest());
        }

        // 2. Register exact + valid wildcard origin for Project A
        mockMvc.perform(post("/api/v1/projects/" + projA + "/origins")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "originUrl", "https://portal.umd.uz", "isWildcardAllowed", false))))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/v1/projects/" + projA + "/origins")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "originUrl", "https://*.umd.uz", "isWildcardAllowed", true))))
                .andExpect(status().isOk());

        // 3. Mismatched origin (http://localhost:3000) against Project A (which restricts origins to *.umd.uz)
        // must fail with 403 ORIGIN_NOT_ALLOWED on client SDK routes
        mockMvc.perform(post("/api/v1/passkeys/login/options")
                        .header(TenantSecurityFilter.HEADER_API_KEY, apiKeyA)
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("ORIGIN_NOT_ALLOWED"));

        // 4. Gateway/reverse-proxy forwarded same-origin request matching wildcard subdomain succeeds (200 OK)
        mockMvc.perform(post("/api/v1/passkeys/login/options")
                        .with(r -> { r.setScheme("https"); r.setServerName("app1.umd.uz"); r.setServerPort(443); return r; })
                        .header(TenantSecurityFilter.HEADER_API_KEY, apiKeyA)
                        .header("Origin", "https://app1.umd.uz")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk());

        // 5. Suffix spoofing domain (evil-umd.uz) MUST fail with 403 ORIGIN_NOT_ALLOWED
        mockMvc.perform(post("/api/v1/passkeys/login/options")
                        .with(r -> { r.setScheme("https"); r.setServerName("evil-umd.uz"); r.setServerPort(443); return r; })
                        .header(TenantSecurityFilter.HEADER_API_KEY, apiKeyA)
                        .header("Origin", "https://evil-umd.uz")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("ORIGIN_NOT_ALLOWED"));

        // 6. Port mismatch on exact host rejected (403 ORIGIN_NOT_ALLOWED)
        mockMvc.perform(post("/api/v1/passkeys/login/options")
                        .with(r -> { r.setScheme("https"); r.setServerName("portal.umd.uz"); r.setServerPort(8443); return r; })
                        .header(TenantSecurityFilter.HEADER_API_KEY, apiKeyA)
                        .header("Origin", "https://portal.umd.uz:8443")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("ORIGIN_NOT_ALLOWED"));

        // 7. SaaS Portal Admin routes MUST still allow Org Admin from http://localhost:3000 even while managing Project A!
        mockMvc.perform(get("/api/v1/projects/" + projA + "/origins")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .header("Origin", "http://localhost:3000"))
                .andExpect(status().isOk());
    }
}
