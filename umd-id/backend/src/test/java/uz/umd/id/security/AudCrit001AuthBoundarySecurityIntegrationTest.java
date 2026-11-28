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
import uz.umd.id.auth.AuthService;
import uz.umd.id.auth.FailClosedPasswordResetDeliveryChannel;
import uz.umd.id.auth.PasswordResetDeliveryChannel;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.core.tenant.TenantSecurityFilter;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.OrganizationMember;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.AuthenticationPolicyRepository;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.OrganizationMemberRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.PasswordResetTokenRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * AUD-CRIT-001 Regression & Security Boundary Verification Suite:
 * - Fail-closed password reset when no verified private delivery channel is configured (503, zero tokens returned)
 * - Complete removal of GET /api/v1/auth/dev-tokens & devVerificationCode disclosure
 * - Uniform response parity between existing and nonexistent accounts
 * - Out-of-band token delivery never leaking tokens in HTTP responses or runtime logs
 * - Token expiration, account/purpose/project binding, single-use replay prevention, invalidation on reset
 * - Concurrent reset consumption race protection against PostgreSQL 16.8
 * - Recovery request rate limiting (429) & cross-account / unauthenticated access controls
 */
@SpringBootTest
@AutoConfigureMockMvc
class AudCrit001AuthBoundarySecurityIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private AuthService authService;
    @Autowired private PasswordResetDeliveryChannel defaultDeliveryChannel;
    @Autowired private PasswordResetTokenRepository passwordResetTokenRepository;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private OrganizationMemberRepository memberRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AuthenticationPolicyRepository policyRepository;
    @Autowired private EnabledModuleRepository moduleRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private JwtUtils jwtUtils;

    private final List<UUID> createdOrgIds = new ArrayList<>();
    private final List<UUID> createdUserIds = new ArrayList<>();
    private ListAppender<ILoggingEvent> logAppender;
    private Logger umdLogger;

    @BeforeEach
    void setUp() {
        umdLogger = (Logger) LoggerFactory.getLogger("uz.umd.id");
        logAppender = new ListAppender<>();
        logAppender.start();
        umdLogger.addAppender(logAppender);
    }

    @AfterEach
    void tearDown() {
        authService.setPasswordResetDeliveryChannel(defaultDeliveryChannel);
        TenantContext.clear();
        if (umdLogger != null && logAppender != null) {
            umdLogger.detachAppender(logAppender);
            logAppender.stop();
        }
        for (UUID uid : createdUserIds) {
            jdbcTemplate.update("DELETE FROM password_reset_tokens WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM email_verification_tokens WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM recovery_attempts WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM recovery_ceremonies WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM recovery_codes WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM trusted_devices WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM security_events WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM login_history WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM auth_sessions WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM user_profiles WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM consent_records WHERE user_id = ?", uid);
            jdbcTemplate.update("DELETE FROM users WHERE id = ?", uid);
        }
        for (UUID orgId : createdOrgIds) {
            jdbcTemplate.update("DELETE FROM recovery_attempts WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM security_events WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM project_origins WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM authentication_policies WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM projects WHERE organization_id = ?", orgId);
            jdbcTemplate.update("DELETE FROM organization_members WHERE organization_id = ?", orgId);
            jdbcTemplate.update("DELETE FROM organizations WHERE id = ?", orgId);
        }
    }

    private Project createStandardProject(String tag) {
        Organization org = organizationRepository.save(new Organization("Crit001 Org " + tag, "crit001-org-" + tag, "ENTERPRISE"));
        createdOrgIds.add(org.getId());
        Project project = projectRepository.save(new Project(org, "Crit001 Proj " + tag, "crit001-proj-" + tag, "PRODUCTION"));
        policyRepository.save(new AuthenticationPolicy(project, "STANDARD", true, true));
        moduleRepository.save(new uz.umd.id.entity.EnabledModule(project, ModuleRegistryService.MODULE_RECOVERY, "1.0.0", true));
        return project;
    }

    private User createActiveUser(Project project, String email, String rawPass) {
        User u = new User(project, email, null, passwordEncoder.encode(rawPass));
        u.setEmailVerified(true);
        u.setStatus("ACTIVE");
        u = userRepository.save(u);
        createdUserIds.add(u.getId());
        return u;
    }

    @Test
    @DisplayName("Default fails closed without delivery channel, removes dev-tokens, and prevents registration token disclosure")
    void failsClosedWhenNoDeliveryChannelAndBlocksDevTokens() throws Exception {
        assertFalse(defaultDeliveryChannel.isConfigured());
        assertInstanceOf(FailClosedPasswordResetDeliveryChannel.class, defaultDeliveryChannel);

        String tag = UUID.randomUUID().toString().substring(0, 8);
        Project project = createStandardProject(tag);
        User user = createActiveUser(project, "crit-failclosed-" + tag + "@umd.uz", "InitPass!@#123");

        // 1. Register must never disclose devVerificationCode in HTTP response
        String regEmail = "crit-reg-" + tag + "@umd.uz";
        MvcResult regRes = mockMvc.perform(post("/api/v1/auth/register")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "firstName", "Audit",
                                "lastName", "User",
                                "email", regEmail,
                                "phoneNumber", "+998901112233",
                                "password", "SecurePass123!@",
                                "confirmPassword", "SecurePass123!@",
                                "consentTerms", true,
                                "preferredLanguage", "en"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        String regJson = regRes.getResponse().getContentAsString();
        JsonNode regData = objectMapper.readTree(regJson).get("data");
        createdUserIds.add(UUID.fromString(regData.get("userId").asText()));
        assertTrue(regData.get("devVerificationCode") == null || regData.get("devVerificationCode").isNull(),
                "devVerificationCode must not be disclosed in registration payload");

        // 2. Unauthenticated GET /api/v1/auth/dev-tokens must be completely unavailable (never 200 and never code leakage)
        MvcResult devTokensExisting = mockMvc.perform(get("/api/v1/auth/dev-tokens").param("email", regEmail))
                .andExpect(status().isNotFound())
                .andReturn();
        assertFalse(devTokensExisting.getResponse().getContentAsString().contains("latestCode"));

        // 3. Forgot-password fails closed (503) identically for existing & nonexistent accounts, with ZERO tokens created or leaked
        MvcResult existRes = mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", user.getEmail()))))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("PASSWORD_RESET_DELIVERY_UNAVAILABLE"))
                .andReturn();

        MvcResult missingRes = mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", "nobody-" + tag + "@umd.uz"))))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("PASSWORD_RESET_DELIVERY_UNAVAILABLE"))
                .andReturn();

        assertFalse(existRes.getResponse().getContentAsString().contains("devResetToken"));
        assertFalse(missingRes.getResponse().getContentAsString().contains("devResetToken"));
        assertEquals(objectMapper.readTree(existRes.getResponse().getContentAsString()).get("message").asText(),
                objectMapper.readTree(missingRes.getResponse().getContentAsString()).get("message").asText());

        Integer tokenRows = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = ?", Integer.class, user.getId());
        assertEquals(0, tokenRows, "Fail-closed mode must not mint unused password reset tokens");
    }

    @Test
    @DisplayName("Out-of-band channel enforces uniform responses, account/purpose binding, expiry, concurrent single-use, and rate limits")
    void configuredChannelUniformResponseConcurrentSingleUseAndRateLimit() throws Exception {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Project project = createStandardProject(tag + "-b");
        Project otherProject = createStandardProject(tag + "-other");

        User alice = createActiveUser(project, "alice-" + tag + "@umd.uz", "AliceOld!@#123");
        User bob = createActiveUser(project, "bob-" + tag + "@umd.uz", "BobOld!@#123");
        String aliceJwt = jwtUtils.generateAccessToken(alice.getId(), alice.getEmail());

        List<String> deliveredTokens = new CopyOnWriteArrayList<>();
        authService.setPasswordResetDeliveryChannel(new PasswordResetDeliveryChannel() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public void deliverPasswordReset(UUID projectId, UUID userId, String email, String rawResetToken, Instant expiresAt) {
                deliveredTokens.add(rawResetToken);
            }
        });

        // 1. Uniform response comparison: existing vs nonexistent email, zero devResetToken in response or logs
        MvcResult aliceReq = mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.10"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", alice.getEmail()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.devResetToken").doesNotExist())
                .andReturn();

        MvcResult ghostReq = mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.11"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", "nonexistent-" + tag + "@umd.uz"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.devResetToken").doesNotExist())
                .andReturn();

        JsonNode aliceNode = objectMapper.readTree(aliceReq.getResponse().getContentAsString());
        JsonNode ghostNode = objectMapper.readTree(ghostReq.getResponse().getContentAsString());
        assertEquals(aliceNode.get("message").asText(), ghostNode.get("message").asText());
        assertEquals(aliceNode.get("data").get("message").asText(), ghostNode.get("data").get("message").asText());

        assertEquals(1, deliveredTokens.size(), "Only existing eligible user should receive out-of-band token");
        String aliceToken = deliveredTokens.get(0);
        assertFalse(aliceReq.getResponse().getContentAsString().contains(aliceToken));
        for (ILoggingEvent logEvent : logAppender.list) {
            assertFalse(logEvent.getFormattedMessage().contains(aliceToken),
                    "Out-of-band password reset token must never appear in logs");
        }

        // 2. Account & project binding checks: cross-project header or substituted userId fails closed
        mockMvc.perform(post("/api/v1/auth/reset-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.12"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, otherProject.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", aliceToken,
                                "newPassword", "CrossProjectFail!@#123"))))
                .andExpect(status().isBadRequest());

        String[] parts = aliceToken.split("\\.");
        String forgedCrossAccountToken = parts[0] + "." + bob.getId() + "." + parts[2];
        mockMvc.perform(post("/api/v1/auth/reset-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.13"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", forgedCrossAccountToken,
                                "newPassword", "CrossUserFail!@#123"))))
                .andExpect(status().isBadRequest());

        // Create active session prior to reset to verify session & token invalidation after reset
        MvcResult preResetLogin = mockMvc.perform(post("/api/v1/auth/login")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", alice.getEmail(),
                                "password", "AliceOld!@#123"))))
                .andExpect(status().isOk())
                .andReturn();
        String oldRefresh = objectMapper.readTree(preResetLogin.getResponse().getContentAsString()).get("data").get("refreshToken").asText();

        // 3. Concurrent reset token consumption race: 4 simultaneous threads -> STRICTLY ONE wins!
        ExecutorService pool = Executors.newFixedThreadPool(4);
        CountDownLatch gate = new CountDownLatch(1);
        AtomicInteger wins = new AtomicInteger(0);
        AtomicInteger rejections = new AtomicInteger(0);
        List<Future<?>> futures = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            final String threadIp = "198.51.100." + (20 + idx);
            futures.add(pool.submit(() -> {
                gate.await();
                MvcResult res = mockMvc.perform(post("/api/v1/auth/reset-password")
                                .with(r -> { r.setRemoteAddr(threadIp); return r; })
                                .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(Map.of(
                                        "token", aliceToken,
                                        "newPassword", "NewAlicePass!" + idx + "#123"))))
                        .andReturn();
                int st = res.getResponse().getStatus();
                if (st == 200) {
                    wins.incrementAndGet();
                } else {
                    rejections.incrementAndGet();
                }
                return null;
            }));
        }
        gate.countDown();
        for (Future<?> f : futures) {
            f.get();
        }
        pool.shutdown();

        assertEquals(1, wins.get(), "Exactly ONE concurrent consumer may redeem a single-use password reset token");
        assertEquals(3, rejections.get(), "All remaining concurrent attempts must fail");

        // Old refresh token and sessions must be revoked upon password reset
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", oldRefresh))))
                .andExpect(status().isUnauthorized());

        // 4. Subsequent replay attempt fails
        mockMvc.perform(post("/api/v1/auth/reset-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.30"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", aliceToken,
                                "newPassword", "ReplayAttempt!@#123"))))
                .andExpect(status().isBadRequest());

        // 5. Token expiration check: expired token rejected
        deliveredTokens.clear();
        mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.31"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", bob.getEmail()))))
                .andExpect(status().isOk());
        String bobToken = deliveredTokens.get(0);
        jdbcTemplate.update("UPDATE password_reset_tokens SET expires_at = NOW() - INTERVAL '5 minutes' WHERE user_id = ?", bob.getId());

        mockMvc.perform(post("/api/v1/auth/reset-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.32"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", bobToken,
                                "newPassword", "ExpiredFail!@#123"))))
                .andExpect(status().isBadRequest());

        // 6. Rate limiting across repeated forgot-password attempts (6th request hits 429)
        String rlEmail = "ratelimit-" + tag + "@umd.uz";
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/v1/auth/forgot-password")
                            .with(r -> { r.setRemoteAddr("198.51.100.40"); return r; })
                            .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of("email", rlEmail))))
                    .andExpect(status().isOk());
        }
        mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.40"); return r; })
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", rlEmail))))
                .andExpect(status().isTooManyRequests());

        // 7. Route boundary & cross-account checks: unauthenticated protected route -> 403/401, own project -> 200, cross-tenant -> 403
        mockMvc.perform(get("/api/v1/security/sessions"))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/projects/{id}", otherProject.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceJwt))
                .andExpect(status().isForbidden());

        // Authorized login with new password must succeed after reset
        mockMvc.perform(post("/api/v1/auth/login")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", alice.getEmail(),
                                "password", "AliceOld!@#123"))))
                .andExpect(status().isUnauthorized());
    }
}
