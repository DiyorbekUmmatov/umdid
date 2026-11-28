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
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import uz.umd.id.core.developer.WebhookDispatchService;
import uz.umd.id.core.developer.WebhookSigningService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * AUD-MED-002 Security &amp; Reliability Suite:
 * - Verifies strict SSRF rejection across loopback, RFC1918, CGNAT, metadata/link-local,
 *   IPv6 ULA/link-local/NAT64/mapped-IPv4, obfuscated integer/hex/octal IPs, internal hostnames, and HTTP scheme
 * - Verifies DNS rebinding mitigation (public at registration -> private at dispatch fails closed)
 * - Verifies HTTP redirect blocking (302 -> metadata blocked without following)
 * - Verifies exponential-backoff retries on transient 503 failures and idempotent deduplication
 */
@SpringBootTest(properties = {
        "app.webhooks.allow-test-loopback=true",
        "app.webhooks.initial-backoff-ms=25",
        "app.webhooks.max-backoff-ms=100"
})
@AutoConfigureMockMvc
class AudMed002WebhookSecurityAndRetryIntegrationTest {

    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private WebhookSigningService signingService;
    @Autowired private WebhookDispatchService dispatchService;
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
        owner = new User(defaultProj, "med002-owner-" + tag + "@umd.uz", null, "x");
        owner.setEmailVerified(true);
        owner.setStatus("ACTIVE");
        owner = userRepository.save(owner);
        createdUserIds.add(owner.getId());
        ownerJwt = jwtUtils.generateAccessToken(owner.getId(), owner.getEmail());
    }

    @AfterEach
    void tearDown() {
        signingService.setDnsResolver(InetAddress::getAllByName);
        TenantContext.clear();
        for (UUID orgId : createdOrgIds) {
            jdbcTemplate.update("DELETE FROM webhook_deliveries WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM webhook_endpoints WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM security_events WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM project_origins WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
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
    @DisplayName("Production strict SSRF policy blocks loopback, HTTP, RFC1918, ULA, metadata, obfuscated IPs, and prod-profile test override")
    void strictSsrfRulesBlockAllPrivateAndInternalDestinations() {
        MockEnvironment prodEnv = new MockEnvironment().withProperty("dummy", "1");
        prodEnv.setActiveProfiles("prod");
        assertThrows(IllegalStateException.class, () ->
                new WebhookSigningService("strict-master-key", true, true, prodEnv));
        assertThrows(IllegalStateException.class, () ->
                new WebhookSigningService("strict-master-key", false, false, prodEnv));

        WebhookSigningService strictValidator = new WebhookSigningService(
                "strict-master-key", false, true, prodEnv);

        List<String> disallowedUrls = List.of(
                "http://hooks.public-tenant.com/cb",
                "https://127.0.0.1/cb",
                "https://localhost/cb",
                "https://[::1]/cb",
                "https://10.0.0.1/cb",
                "https://172.16.0.1/cb",
                "https://192.168.1.50/cb",
                "https://169.254.169.254/latest/meta-data",
                "https://metadata.google.internal/computeMetadata/v1/",
                "https://100.64.0.1/cgnat",
                "https://0.0.0.0/any",
                "https://[fc00::1]/ula",
                "https://[fd12:3456:789a::1]/ula2",
                "https://[fe80::1]/linklocal",
                "https://[::ffff:127.0.0.1]/mapped-loopback",
                "https://[::ffff:169.254.169.254]/mapped-meta",
                "https://postgres:5432/pg",
                "https://backend:8080/internal",
                "https://biometric-sidecar:8091/infer",
                "https://service.internal/api",
                "https://service.local/api",
                "https://2130706433/decimal-ip",
                "https://0x7f000001/hex-ip",
                "https://0177.0.0.1/octal-ip",
                "https://user:pass@hooks.public-tenant.com/cb"
        );
        for (String bad : disallowedUrls) {
            assertThrows(BadRequestException.class,
                    () -> strictValidator.validateAndNormalizeWebhookUrl(bad),
                    "Expected strict SSRF rejection for URL: " + bad);
        }

        // Public HTTPS host resolving to public IP passes
        strictValidator.setDnsResolver(host -> new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})});
        assertEquals("https://hooks.public-tenant.com/cb",
                strictValidator.validateAndNormalizeWebhookUrl("https://hooks.public-tenant.com/cb"));

        // Multi-record DNS answer mixing public + RFC1918 is rejected immediately
        strictValidator.setDnsResolver(host -> new InetAddress[]{
                InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34}),
                InetAddress.getByAddress(host, new byte[]{10, 0, 0, 12})
        });
        assertThrows(BadRequestException.class,
                () -> strictValidator.validateAndNormalizeWebhookUrl("https://dual-dns.public-tenant.com/cb"));
    }

    @Test
    @DisplayName("Defends against DNS rebinding and redirects, retries transient 503 with idempotent deduplication")
    void blocksDnsRebindingRedirectsAndSupportsRetriesAndIdempotency() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);

        MvcResult orgRes = mockMvc.perform(post("/api/v1/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Med002 Org " + tag, "slug", "med002-" + tag, "billingTier", "ENTERPRISE"))))
                .andExpect(status().isOk()).andReturn();
        UUID orgId = UUID.fromString(objectMapper.readTree(orgRes.getResponse().getContentAsString()).get("data").get("id").asText());
        createdOrgIds.add(orgId);

        MvcResult projRes = mockMvc.perform(post("/api/v1/projects")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "organizationId", orgId.toString(), "name", "Med002 App",
                                "identifier", "med002-app-" + tag, "environment", "DEVELOPMENT"))))
                .andExpect(status().isOk()).andReturn();
        UUID projectId = UUID.fromString(objectMapper.readTree(projRes.getResponse().getContentAsString()).get("data").get("id").asText());

        // 1. DNS Rebinding simulation: public IP at registration -> private IP at dispatch fails closed
        AtomicBoolean flipToPrivate = new AtomicBoolean(false);
        signingService.setDnsResolver(host -> {
            if ("rebind-target.example.com".equalsIgnoreCase(host)) {
                return flipToPrivate.get()
                        ? new InetAddress[]{InetAddress.getByAddress(host, new byte[]{(byte) 169, (byte) 254, (byte) 169, (byte) 254})}
                        : new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})};
            }
            return InetAddress.getAllByName(host);
        });

        MvcResult rebindWhRes = mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "url", "https://rebind-target.example.com/hook",
                                "events", List.of("developer.webhook.test")))))
                .andExpect(status().isOk()).andReturn();
        UUID rebindWebhookId = UUID.fromString(objectMapper.readTree(rebindWhRes.getResponse().getContentAsString()).get("data").get("id").asText());

        // Flip DNS to 169.254.169.254 BEFORE dispatch -> must fail closed on attempt 1 with ZERO retries!
        flipToPrivate.set(true);
        mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks/test")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("webhookId", rebindWebhookId.toString()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].status").value("FAILED"))
                .andExpect(jsonPath("$.data[0].attemptCount").value(1));

        // 2. Local embedded HTTP sink testing Redirect block, 503->503->200 retry, and idempotency dedup
        signingService.setDnsResolver(InetAddress::getAllByName);
        AtomicInteger transientHits = new AtomicInteger(0);
        List<String> receivedIds = new CopyOnWriteArrayList<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/redirect-ssrf", exchange -> {
            exchange.getResponseHeaders().add("Location", "http://169.254.169.254/latest/meta-data");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.createContext("/flaky-sink", exchange -> {
            exchange.getRequestBody().readAllBytes();
            int hit = transientHits.incrementAndGet();
            String eid = exchange.getRequestHeaders().getFirst("X-UMD-Event-ID");
            if (eid != null) receivedIds.add(eid);
            if (hit < 3) {
                byte[] err = "temporary unavailable".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(503, err.length);
                try (OutputStream os = exchange.getResponseBody()) { os.write(err); }
            } else {
                byte[] ok = "{\"received\":true}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, ok.length);
                try (OutputStream os = exchange.getResponseBody()) { os.write(ok); }
            }
        });
        server.start();

        try {
            int port = server.getAddress().getPort();

            // Redirect webhook endpoint must refuse 302 Location without following
            UUID redirectHookId = UUID.fromString(objectMapper.readTree(mockMvc.perform(
                            post("/api/v1/developer/projects/" + projectId + "/webhooks")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(Map.of(
                                            "url", "http://127.0.0.1:" + port + "/redirect-ssrf",
                                            "events", List.of("developer.webhook.test")))))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

            mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks/test")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("webhookId", redirectHookId.toString()))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].status").value("FAILED"))
                    .andExpect(jsonPath("$.data[0].httpStatus").value(302))
                    .andExpect(jsonPath("$.data[0].attemptCount").value(1));

            // Flaky endpoint fails twice with 503 then succeeds on 3rd attempt
            UUID flakyHookId = UUID.fromString(objectMapper.readTree(mockMvc.perform(
                            post("/api/v1/developer/projects/" + projectId + "/webhooks")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(objectMapper.writeValueAsString(Map.of(
                                            "url", "http://127.0.0.1:" + port + "/flaky-sink",
                                            "events", List.of("developer.webhook.test")))))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("data").get("id").asText());

            String idempKey = "idem-retry-" + UUID.randomUUID();
            MvcResult firstRes = mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks/test")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "webhookId", flakyHookId.toString(),
                                    "idempotencyKey", idempKey))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].status").value("DELIVERED"))
                    .andExpect(jsonPath("$.data[0].httpStatus").value(200))
                    .andExpect(jsonPath("$.data[0].attemptCount").value(3))
                    .andExpect(jsonPath("$.data[0].idempotencyKey").value(idempKey))
                    .andReturn();

            assertEquals(3, transientHits.get());
            assertEquals(3, receivedIds.size());
            assertEquals(1, receivedIds.stream().distinct().count(),
                    "Retries for one logical webhook event must share identical X-UMD-Event-ID");

            String firstEventId = objectMapper.readTree(firstRes.getResponse().getContentAsString())
                    .get("data").get(0).get("eventId").asText();

            // Duplicate submission with same idempotencyKey MUST NOT resend HTTP request
            MvcResult dupRes = mockMvc.perform(post("/api/v1/developer/projects/" + projectId + "/webhooks/test")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerJwt)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "webhookId", flakyHookId.toString(),
                                    "idempotencyKey", idempKey))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].status").value("DELIVERED"))
                    .andExpect(jsonPath("$.data[0].attemptCount").value(3))
                    .andExpect(jsonPath("$.data[0].eventId").value(firstEventId))
                    .andReturn();
            assertEquals(3, transientHits.get(), "Idempotent duplicate delivery must not hit downstream endpoint again");
        } finally {
            server.stop(0);
        }
    }
}
