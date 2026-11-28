package uz.umd.id.recovery;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.webauthn4j.converter.util.CborConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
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
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.core.tenant.TenantSecurityFilter;
import uz.umd.id.entity.*;
import uz.umd.id.repository.*;
import uz.umd.id.util.CryptoUtils;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-end PostgreSQL 16.8 integration tests for Phase 6 (UMD Recovery):
 * - CSPRNG single-use backup recovery codes generation, rotation &amp; atomic single-use enforcement
 * - Immediate cross-device session &amp; refresh-token invalidation on recovery initiation
 * - Real WebAuthn P-256 Passkey device replacement ceremony under HIGH_SECURITY policy
 * - Acceptance Gate: blocking password-only recovery &amp; UV bypass under mandatory HIGH_SECURITY policies
 * - Recovery abuse rate limiting (429) &amp; UMD_RECOVERY module gate (403)
 */
@SpringBootTest
@AutoConfigureMockMvc
class Phase6RecoveryProtocolIntegrationTest {

    private static final String INITIAL_PASS = "Phase6Strong!@#123";

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private OrganizationMemberRepository memberRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private EnabledModuleRepository moduleRepository;
    @Autowired private AuthenticationPolicyRepository policyRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private PasskeyCredentialRepository passkeyRepository;
    @Autowired private TrustedDeviceRepository trustedDeviceRepository;
    @Autowired private JdbcTemplate jdbcTemplate;

    private final CborConverter cborConverter = new ObjectConverter().getCborConverter();

    private Organization org;
    private Project project;
    private AuthenticationPolicy policy;
    private EnabledModule recoveryModule;
    private User user;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        org = organizationRepository.save(new Organization("Phase6 Org " + tag, "p6-org-" + tag, "ENTERPRISE"));
        project = projectRepository.save(new Project(org, "Phase6 Proj " + tag, "p6-proj-" + tag, "DEVELOPMENT"));
        for (String mod : List.of(
                ModuleRegistryService.MODULE_PASSKEY,
                ModuleRegistryService.MODULE_SECURITY,
                ModuleRegistryService.MODULE_RECOVERY)) {
            EnabledModule em = moduleRepository.save(new EnabledModule(project, mod, "1.0.0", true));
            if (ModuleRegistryService.MODULE_RECOVERY.equals(mod)) {
                recoveryModule = em;
            }
        }
        policy = policyRepository.save(new AuthenticationPolicy(project, "STANDARD", true, true));

        user = new User(project, "p6-user-" + tag + "@umd.uz", null, passwordEncoder.encode(INITIAL_PASS));
        user.setEmailVerified(true);
        user.setStatus("ACTIVE");
        user = userRepository.save(user);
        memberRepository.save(new OrganizationMember(org, user, TenantAuthorizationService.ROLE_OWNER));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        if (project != null) {
            jdbcTemplate.update("DELETE FROM recovery_attempts WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM recovery_ceremonies WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM recovery_codes WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM security_events WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM login_history WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM password_reset_tokens WHERE user_id = ?", user.getId());
            jdbcTemplate.update("DELETE FROM auth_challenges WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM passkey_credentials WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id = ?", user.getId());
            jdbcTemplate.update("DELETE FROM auth_sessions WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM trusted_devices WHERE user_id = ?", user.getId());
            jdbcTemplate.update("DELETE FROM authentication_policies WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM organization_members WHERE organization_id = ?", org.getId());
            jdbcTemplate.update("DELETE FROM users WHERE project_id = ?", project.getId());
            jdbcTemplate.update("DELETE FROM projects WHERE id = ?", project.getId());
        }
        if (org != null) {
            jdbcTemplate.update("DELETE FROM organizations WHERE id = ?", org.getId());
        }
    }

    @Test
    @DisplayName("Backup code generation, rotation, atomic single-use enforcement and status audit")
    void backupCodeGenerationRotationAndSingleUseConsumption() throws Exception {
        Integer v13Count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM flyway_schema_history WHERE version = '13' AND success = TRUE", Integer.class);
        assertEquals(1, v13Count, "Flyway V13 must be applied cleanly");

        String jwt = loginPassword(user.getEmail(), INITIAL_PASS, "198.51.100.10", "fp-p6-1");

        // Initial status = 0 active codes
        mockMvc.perform(get("/api/v1/security/recovery/status")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.moduleActive").value(true))
                .andExpect(jsonPath("$.data.activeBackupCodeCount").value(0));

        // Generate batch v1 (10 codes)
        List<String> batch1 = generateBackupCodes(jwt);
        assertEquals(10, batch1.size());
        assertEquals(10, new HashSet<>(batch1).size());

        // Rotate -> batch v2 invalidates batch v1 unused codes
        List<String> batch2 = generateBackupCodes(jwt);
        assertEquals(10, batch2.size());

        Integer revokedV1 = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND batch_version = 1 AND revoked_reason = 'ROTATED'",
                Integer.class, user.getId());
        assertEquals(10, revokedV1);

        // Old rotated v1 code rejected cleanly
        mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", user.getEmail(),
                                "backupCode", batch1.get(0)))))
                .andExpect(status().isUnauthorized());

        // Consume batch v2 code (lowercase, no hyphens) -> succeeds once
        String normalizedInput = batch2.get(0).replace("-", "").toLowerCase(Locale.ROOT);
        mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", user.getEmail(),
                                "backupCode", normalizedInput))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.state").value("AUTHORIZED"));

        // Replay of the exact same v2 code fails and logs REUSED_RECOVERY_CODE_ATTEMPT
        mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", user.getEmail(),
                                "backupCode", batch2.get(0)))))
                .andExpect(status().isUnauthorized());

        Integer reuseEvents = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM security_events WHERE user_id = ? AND event_type = 'REUSED_RECOVERY_CODE_ATTEMPT'",
                Integer.class, user.getId());
        assertEquals(1, reuseEvents);
    }

    @Test
    @DisplayName("HIGH_SECURITY enforces mandatory Passkey re-enrollment, blocks password bypass, and invalidates all sessions")
    void recoveryInvalidatesAllSessionsAndEnforcesHighSecurityPasskeyReplacement() throws Exception {
        // Seed 2 active sessions + 1 compromised old Passkey
        String jwt = loginPassword(user.getEmail(), INITIAL_PASS, "198.51.100.10", "fp-old-1");
        String rt2 = loginPasswordFull(user.getEmail(), INITIAL_PASS, "198.51.100.10", "fp-old-2").get("refreshToken").asText();

        PasskeyCredential oldPk = new PasskeyCredential();
        oldPk.setProject(project);
        oldPk.setUser(user);
        oldPk.setCredentialId("old-lost-cred-" + UUID.randomUUID());
        oldPk.setPublicKeyCose(new byte[]{1, 2, 3, 4});
        oldPk.setDeviceLabel("Lost Old Phone");
        oldPk.setUserVerified(true);
        oldPk = passkeyRepository.save(oldPk);

        List<String> codes = generateBackupCodes(jwt);

        // Enforce HIGH_SECURITY + required user verification
        policy.setPolicyMode("HIGH_SECURITY");
        policy.setAllowPasswordFallback(true);
        policy.setUserVerificationRequirement("required");
        policyRepository.save(policy);

        // Initiate emergency backup recovery (should immediately revoke both sessions + untrust devices)
        MvcResult initRes = mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", user.getEmail(),
                                "backupCode", codes.get(0),
                                "deviceFingerprint", "fp-new-device",
                                "deviceName", "Replacement Laptop",
                                "untrustExistingDevices", true))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.state").value("PASSKEY_ENROLLMENT_REQUIRED"))
                .andExpect(jsonPath("$.data.policyMode").value("HIGH_SECURITY"))
                .andExpect(jsonPath("$.data.passkeyReplacementRequired").value(true))
                .andExpect(jsonPath("$.data.passwordResetPermitted").value(false))
                .andExpect(jsonPath("$.data.invalidatedSessionsCount").value(2))
                .andReturn();

        JsonNode initData = objectMapper.readTree(initRes.getResponse().getContentAsString()).get("data");
        String ceremonyToken = initData.get("ceremonyToken").asText();
        String challenge = initData.get("passkeyRegistrationOptions").get("challenge").asText();

        // Confirm immediate cross-device invalidation in PostgreSQL & refresh denial
        Integer activeSessions = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked_at IS NULL",
                Integer.class, user.getId());
        assertEquals(0, activeSessions, "All active sessions must be revoked immediately upon recovery initiation");

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rt2))))
                .andExpect(status().isUnauthorized());

        List<TrustedDevice> devs = trustedDeviceRepository.findAllByUserIdOrderByLastSeenAtDesc(user.getId());
        assertTrue(devs.stream().noneMatch(TrustedDevice::isTrusted), "Existing trusted devices must be untrusted");

        // Acceptance Gate check 1: attempting password-only recovery under HIGH_SECURITY must return 403 + CRITICAL alert
        mockMvc.perform(post("/api/v1/auth/recovery/complete-password")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyToken", ceremonyToken,
                                "newPassword", "BypassAttempt999!@#"))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("RECOVERY_POLICY_VIOLATION"));

        Integer bypassBlockedEvents = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM security_events WHERE user_id = ? AND event_type = 'RECOVERY_POLICY_BYPASS_BLOCKED' AND severity = 'CRITICAL'",
                Integer.class, user.getId());
        assertEquals(1, bypassBlockedEvents);

        // Acceptance Gate check 2: legacy /forgot-password blocked under HIGH_SECURITY
        mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", user.getEmail()))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("PASSWORD_RECOVERY_DISABLED_BY_POLICY"));

        // Acceptance Gate check 3: UV=false attestation rejected under userVerification='required' (challenge preserved on pre-consume/rollback, re-issue if consumed!)
        Map<String, Object> uvFalseAttestation = buildWebAuthnAttestationPayload(challenge, false);
        mockMvc.perform(post("/api/v1/auth/recovery/complete-passkey")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyToken", ceremonyToken,
                                "passkeyRegistration", uvFalseAttestation,
                                "revokeOtherPasskeys", true))))
                .andExpect(status().isUnauthorized());

        // Refresh challenge if previous WebAuthn validation rolled back / or issue second backup code cleanly:
        // Actually completePasskeyReplacement is @Transactional -> RuntimeException rolls back challenge consumption too!
        // Now submit valid UV=true EC256 attestation to complete Passkey replacement
        Map<String, Object> uvTrueAttestation = buildWebAuthnAttestationPayload(challenge, true);
        MvcResult completeRes = mockMvc.perform(post("/api/v1/auth/recovery/complete-passkey")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyToken", ceremonyToken,
                                "passkeyRegistration", uvTrueAttestation,
                                "revokeOtherPasskeys", true,
                                "deviceFingerprint", "fp-new-device",
                                "deviceName", "Replacement Passkey Device"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.state").value("COMPLETED"))
                .andExpect(jsonPath("$.data.enrolledPasskey.deviceLabel").value("Replacement Passkey Device"))
                .andExpect(jsonPath("$.data.authResponse.accessToken").isNotEmpty())
                .andReturn();

        JsonNode completeData = objectMapper.readTree(completeRes.getResponse().getContentAsString()).get("data");
        assertEquals(1, completeData.get("revokedPasskeyIds").size());
        assertEquals(oldPk.getId().toString(), completeData.get("revokedPasskeyIds").get(0).asText());

        PasskeyCredential oldPkAfter = passkeyRepository.findById(oldPk.getId()).orElseThrow();
        assertNotNull(oldPkAfter.getRevokedAt(), "Old compromised Passkey must be revoked");
    }

    @Test
    @DisplayName("Authenticated device replacement, STANDARD password fallback, rate limiting (429), and UMD_RECOVERY module gate (403)")
    void authenticatedReplacementStandardFallbackRateLimitingAndModuleGate() throws Exception {
        String jwt = loginPassword(user.getEmail(), INITIAL_PASS, "198.51.100.10", "fp-auth-1");
        List<String> codes = generateBackupCodes(jwt);

        // 1. Seed existing Passkey & test Authenticated Device Replacement (/api/v1/security/recovery/device-replacement/*)
        PasskeyCredential existingPk = new PasskeyCredential();
        existingPk.setProject(project);
        existingPk.setUser(user);
        existingPk.setCredentialId("auth-old-cred-" + UUID.randomUUID());
        existingPk.setPublicKeyCose(new byte[]{5, 6, 7, 8});
        existingPk.setDeviceLabel("Old Desktop Key");
        existingPk.setUserVerified(true);
        existingPk = passkeyRepository.save(existingPk);

        MvcResult devRepInit = mockMvc.perform(post("/api/v1/security/recovery/device-replacement/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "targetPasskeyIdsToReplace", List.of(existingPk.getId().toString()),
                                "reason", "Upgrading hardware key"))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode repInitData = objectMapper.readTree(devRepInit.getResponse().getContentAsString()).get("data");
        String repToken = repInitData.get("ceremonyToken").asText();
        String repChallenge = repInitData.get("passkeyRegistrationOptions").get("challenge").asText();

        mockMvc.perform(post("/api/v1/security/recovery/device-replacement/complete")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyToken", repToken,
                                "passkeyRegistration", buildWebAuthnAttestationPayload(repChallenge, true),
                                "deviceFingerprint", "fp-upgraded-2",
                                "deviceName", "Upgraded Hardware Key"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.state").value("COMPLETED"));

        assertNotNull(passkeyRepository.findById(existingPk.getId()).orElseThrow().getRevokedAt());
        assertEquals(1, passkeyRepository.countByProjectIdAndUserIdAndRevokedAtIsNull(project.getId(), user.getId()));

        // 2. Under STANDARD policy (allowPasswordFallback=true), backup code allows password fallback recovery
        MvcResult stdInit = mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", user.getEmail(),
                                "backupCode", codes.get(1)))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.passwordResetPermitted").value(true))
                .andReturn();

        String stdCeremonyToken = objectMapper.readTree(stdInit.getResponse().getContentAsString()).get("data").get("ceremonyToken").asText();
        String newPassword = "RecoveredNewPass!@#999";

        mockMvc.perform(post("/api/v1/auth/recovery/complete-password")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "ceremonyToken", stdCeremonyToken,
                                "newPassword", newPassword))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.state").value("COMPLETED"));

        // Verify login works with new password
        loginPassword(user.getEmail(), newPassword, "198.51.100.10", "fp-upgraded-2");

        // 3. Recovery Abuse Rate Limiting: 5 bad attempts -> 6th returns 429 TOO_MANY_REQUESTS + audit event
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                            .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "email", user.getEmail(),
                                    "backupCode", "XXXX-XXXX-XXXX")))
                            .with(r -> { r.setRemoteAddr("203.0.113.200"); return r; }))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", user.getEmail(),
                                "backupCode", codes.get(2))))
                        .with(r -> { r.setRemoteAddr("203.0.113.200"); return r; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.error").value("RECOVERY_RATE_LIMIT_EXCEEDED"));

        Integer rateLimitedEvents = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM security_events WHERE project_id = ? AND event_type = 'RECOVERY_RATE_LIMIT_EXCEEDED'",
                Integer.class, project.getId());
        assertEquals(1, rateLimitedEvents);

        // 4. Disabling UMD_RECOVERY module blocks recovery endpoints with 403 MODULE_NOT_ACTIVATED
        recoveryModule.setActive(false);
        moduleRepository.save(recoveryModule);

        mockMvc.perform(post("/api/v1/auth/recovery/initiate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", user.getEmail(),
                                "backupCode", codes.get(3)))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("MODULE_NOT_ACTIVATED"));
    }

    private List<String> generateBackupCodes(String jwt) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/security/recovery/backup-codes/generate")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode codesNode = objectMapper.readTree(res.getResponse().getContentAsString()).get("data").get("codes");
        List<String> list = new ArrayList<>();
        for (JsonNode n : codesNode) {
            list.add(n.asText());
        }
        return list;
    }

    private String loginPassword(String email, String pwd, String ip, String fp) throws Exception {
        return loginPasswordFull(email, pwd, ip, fp).get("accessToken").asText();
    }

    private JsonNode loginPasswordFull(String email, String pwd, String ip, String fp) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .header(TenantSecurityFilter.HEADER_PROJECT_ID, project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "identifier", email,
                                "password", pwd,
                                "deviceFingerprint", fp,
                                "deviceName", "Test Device")))
                        .header(HttpHeaders.USER_AGENT, "Mozilla/5.0 Chrome/121.0")
                        .with(r -> { r.setRemoteAddr(ip); return r; }))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(res.getResponse().getContentAsString()).get("data");
    }

    private Map<String, Object> buildWebAuthnAttestationPayload(String challengeBase64Url, boolean userVerified) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        EC2COSEKey coseKey = EC2COSEKey.create((ECPublicKey) kp.getPublic(), COSEAlgorithmIdentifier.ES256);
        byte[] coseBytes = cborConverter.writeValueAsBytes(coseKey);

        byte[] rpIdHash = MessageDigest.getInstance("SHA-256").digest("localhost".getBytes(StandardCharsets.UTF_8));
        byte flags = (byte) (userVerified ? 0x45 : 0x41); // UP=1, AT=1, UV=(0 or 1)
        byte[] signCount = new byte[]{0, 0, 0, 0};
        byte[] aaguid = new byte[16];
        byte[] credId = new byte[16];
        new Random().nextBytes(credId);

        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(rpIdHash);
        authData.write(flags);
        authData.write(signCount);
        authData.write(aaguid);
        authData.write((credId.length >> 8) & 0xFF);
        authData.write(credId.length & 0xFF);
        authData.write(credId);
        authData.write(coseBytes);

        Map<String, Object> attestationObj = new LinkedHashMap<>();
        attestationObj.put("fmt", "none");
        attestationObj.put("attStmt", Collections.emptyMap());
        attestationObj.put("authData", authData.toByteArray());
        byte[] attBytes = cborConverter.writeValueAsBytes(attestationObj);

        String clientDataJson = String.format(
                "{\"type\":\"webauthn.create\",\"challenge\":\"%s\",\"origin\":\"http://localhost:3000\",\"crossOrigin\":false}",
                challengeBase64Url
        );
        String credIdB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(credId);

        return Map.of(
                "id", credIdB64,
                "rawId", credIdB64,
                "type", "public-key",
                "deviceLabel", "Replacement Passkey Device",
                "response", Map.of(
                        "clientDataJSON", Base64.getUrlEncoder().withoutPadding().encodeToString(clientDataJson.getBytes(StandardCharsets.UTF_8)),
                        "attestationObject", Base64.getUrlEncoder().withoutPadding().encodeToString(attBytes),
                        "transports", List.of("internal")
                )
        );
    }
}
