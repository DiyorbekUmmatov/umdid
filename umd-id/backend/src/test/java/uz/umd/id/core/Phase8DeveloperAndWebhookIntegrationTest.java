package uz.umd.id.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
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
import uz.umd.id.core.developer.WebhookSigningService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Phase 8 End-to-End PostgreSQL + Real Localhost Webhook HTTP Delivery Tests:
 * - Webhook registration (encrypted secret at rest, masked on list GET), update, rotation, delete
 * - Live HMAC-SHA256 X-UMD-Signature computation & real HTTP delivery verification
 * - Interactive HMAC signature verifier, SSRF validation, RBAC/cross-tenant isolation, SDK snippets & OpenAPI spec
 */
@SpringBootTest(properties = {
        "app.webhooks.allow-test-loopback=true"
})
@AutoConfigureMockMvc
class Phase8DeveloperAndWebhookIntegrationTest {

    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private JwtUtils jwtUtils;
    @Autowired private WebhookSigningService signingService;

    private final List<UUID> createdOrgIds = new ArrayList<>();
    private final List<UUID> createdUserIds = new ArrayList<>();

    private User ownerUser;
    private User auditorUser;
    private User outsiderUser;
    private String ownerJwt;
    private String auditorJwt;
    private String outsiderJwt;

    @BeforeEach
    void setUp() {
        Project defaultProject = projectRepository.findById(DEFAULT_PROJECT_ID).orElseThrow();
        String tag = UUID.randomUUID().toString().substring(0, 8);

        ownerUser = createUser(defaultProject, "p8-owner-" + tag + "@umd.uz");
        auditorUser = createUser(defaultProject, "p8-auditor-" + tag + "@umd.uz");
        outsiderUser = createUser(defaultProject, "p8-outsider-" + tag + "@umd.uz");

        ownerJwt = jwtUtils.generateAccessToken(ownerUser.getId(), ownerUser.getEmail());
        auditorJwt = jwtUtils.generateAccessToken(auditorUser.getId(), auditorUser.getEmail());
        outsiderJwt = jwtUtils.generateAccessToken(outsiderUser.getId(), outsiderUser.getEmail());
    }

    private User createUser(Project project, String email) {
        User u = new User(project, email, null, passwordEncoder.encode("Phase8Pass!@#123"));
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
            jdbcTemplate.update("DELETE FROM webhook_deliveries WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM webhook_endpoints WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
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
            jdbcTemplate.update("DELETE FROM trusted_devices WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM security_events WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM login_history WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM auth_sessions WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM users WHERE id = ?", uid);
        }
    }

    @Test
    @DisplayName("Signed HMAC-SHA256 webhook registration, live HTTP dispatch, rotation, RBAC, SDK snippets & OpenAPI")
    void fullPhase8DeveloperAndWebhookLifecycle() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);

        // 1. Provision org + project + AUDITOR member
        MvcResult orgRes = mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "DevPortal Org " + tag,
                                "slug", "devportal-" + tag,
                                "billingTier", "ENTERPRISE"))))
                .andExpect(status().isOk())
                .andReturn();
        UUID orgId = UUID.fromString(objectMapper.readTree(orgRes.getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgId);

        mockMvc.perform(post("/api/v1/organizations/" + orgId + "/members/invite")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", auditorUser.getEmail(), "role", "AUDITOR"))))
                .andExpect(status().isOk());

        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "organizationId", orgId.toString(),
                                "name", "SDK Demo App " + tag,
                                "identifier", "sdk-demo-" + tag,
                                "environment", "DEVELOPMENT"))))
                .andExpect(status().isOk())
                .andReturn();
        UUID projectId = UUID.fromString(objectMapper.readTree(projRes.getResponse().getContentAsString()).get("data").get("id").asText());

        // 2. Start real local HTTP webhook receiver on ephemeral loopback port
        List<CapturedWebhook> captured = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/webhook-sink", exchange -> {
            byte[] rawBytes = exchange.getRequestBody().readAllBytes();
            String body = new String(rawBytes, StandardCharsets.UTF_8);
            String sig = exchange.getRequestHeaders().getFirst("X-UMD-Signature");
            String evt = exchange.getRequestHeaders().getFirst("X-UMD-Event");
            captured.add(new CapturedWebhook(evt, sig, body));

            byte[] resp = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(resp);
            }
        });
        server.start();

        try {
            String sinkUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/webhook-sink";

            // SSRF URL rejected
            mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "url", "http://169.254.169.254/latest/meta-data",
                                    "events", List.of("developer.webhook.test")))))
                    .andExpect(status().isBadRequest());

            // 3. Register webhook endpoint
            MvcResult createWhRes = mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "url", sinkUrl,
                                    "description", "Phase 8 Test Receiver",
                                    "events", List.of("developer.webhook.test", "auth.login.succeeded")))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.signingSecret").isNotEmpty())
                    .andReturn();

            JsonNode createdData = objectMapper.readTree(createWhRes.getResponse().getContentAsString()).get("data");
            UUID webhookId = UUID.fromString(createdData.get("id").asText());
            String initialSecret = createdData.get("signingSecret").asText();
            assertTrue(initialSecret.startsWith("whsec_"));

            // List GET must NOT leak plaintext signingSecret
            MvcResult listWhRes = mockMvc.perform(get("/api/v1/developer/projects/" + projectId + "/webhooks")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + auditorJwt))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.length()").value(1))
                    .andReturn();
            assertFalse(listWhRes.getResponse().getContentAsString().contains(initialSecret));

            // RBAC: AUDITOR cannot mutate webhooks, outsider receives 403
            mockMvc.perform(delete("/api/v1/developer/projects/" + projectId + "/webhooks/" + webhookId)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + auditorJwt))
                    .andExpect(status().isForbidden());
            mockMvc.perform(get("/api/v1/developer/projects/" + projectId + "/webhooks")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + outsiderJwt))
                    .andExpect(status().isForbidden());

            // 4. Dispatch real test webhook ping over HTTP and verify HMAC signature
            MvcResult pingRes = mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks/test")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "webhookId", webhookId.toString(),
                                    "eventType", "developer.webhook.test"))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].status").value("DELIVERED"))
                    .andExpect(jsonPath("$.data[0].httpStatus").value(200))
                    .andReturn();

            assertEquals(1, captured.size());
            CapturedWebhook firstHook = captured.get(0);
            assertEquals("developer.webhook.test", firstHook.eventType());
            assertTrue(signingService.verifySignature(initialSecret, firstHook.body(), firstHook.signatureHeader(), 300).valid());

            // Verify endpoint agrees on valid & invalid payloads
            mockMvc.perform(post("/api/v1/developer/webhooks/verify-signature")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "payload", firstHook.body(),
                                    "signatureHeader", firstHook.signatureHeader(),
                                    "secret", initialSecret))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.valid").value(true));

            mockMvc.perform(post("/api/v1/developer/webhooks/verify-signature")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "payload", firstHook.body() + " ",
                                    "signatureHeader", firstHook.signatureHeader(),
                                    "secret", initialSecret))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.valid").value(false));

            // 5. Rotate secret -> new pings verified with newSecret only
            MvcResult rotRes = mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks/" + webhookId + "/rotate-secret")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                    .andExpect(status().isOk())
                    .andReturn();
            String rotatedSecret = objectMapper.readTree(rotRes.getResponse().getContentAsString()).get("data").get("signingSecret").asText();
            assertNotEquals(initialSecret, rotatedSecret);

            mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks/test")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("webhookId", webhookId.toString()))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].status").value("DELIVERED"));

            assertEquals(2, captured.size());
            CapturedWebhook secondHook = captured.get(1);
            assertFalse(signingService.verifySignature(initialSecret, secondHook.body(), secondHook.signatureHeader(), 300).valid());
            assertTrue(signingService.verifySignature(rotatedSecret, secondHook.body(), secondHook.signatureHeader(), 300).valid());

            // 6. Verify delivery audit logs persisted
            mockMvc.perform(get("/api/v1/developer/projects/" + projectId + "/webhooks/deliveries")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.length()").value(2));

            // 7. Verify SDK quickstart snippets (<10 lines) & OpenAPI JSON spec availability
            MvcResult snipRes = mockMvc.perform(get("/api/v1/developer/sdk-snippets/" + projectId)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.packageName").value("@umd-id/sdk"))
                    .andReturn();
            String quickstart = objectMapper.readTree(snipRes.getResponse().getContentAsString())
                    .get("data").get("typescriptQuickstart").asText();
            assertTrue(quickstart.split("\n").length <= 10, "SDK quickstart must be <= 10 lines");
            assertTrue(quickstart.contains("loginWithPasskey"));
            assertTrue(quickstart.contains("loginWithFace"));

            mockMvc.perform(get("/v3/api-docs"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.paths['/api/v1/developer/projects/{id}/webhooks']").exists());
        } finally {
            server.stop(0);
        }
    }

    private record CapturedWebhook(String eventType, String signatureHeader, String body) {}
}
