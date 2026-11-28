package uz.umd.id.biometric;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import uz.umd.id.biometric.fusion.BiometricRiskFusionEngine;
import uz.umd.id.biometric.fusion.RiskFusionContract.JointFusionModelParameters;
import uz.umd.id.biometric.pad.ml.TrackBPadProperties;
import uz.umd.id.biometric.policy.EvaluationAuthorityKeyRegistry;
import uz.umd.id.biometric.policy.EvaluationGateAttestationCodec;
import uz.umd.id.biometric.policy.StandaloneFaceActivationGuardService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.dto.TenantDtos.BiometricPolicyUpdateRequest;
import uz.umd.id.dto.TenantDtos.EvaluationGateRegistrationRequest;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.OrganizationMember;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.AuthenticationPolicyRepository;
import uz.umd.id.repository.OrganizationMemberRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * AUD-HIGH-001 Regression & Security Boundary Verification Suite:
 * Validates detached Ed25519 cryptographic evaluation-gate trust boundary:
 * - Fail-closed when trusted verification key registry is empty/unpinned
 * - Rejects self-signed or untrusted keypairs even from authenticated OWNER/ADMIN
 * - Rejects metric/model/dataset/timestamp/project tampering
 * - Rejects expired windows and duplicate evaluation-run / payload-digest replays
 * - Enforces key rotation & key revocation retroactively against already persisted gates
 * - Detects raw DB tampering and preserves allow_face_standalone = false by default
 */
@SpringBootTest
@AutoConfigureMockMvc
class AudHigh001EvaluationGateSecurityIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private EvaluationAuthorityKeyRegistry keyRegistry;
    @Autowired private StandaloneFaceActivationGuardService activationGuardService;
    @Autowired private TrackBPadProperties trackBPadProperties;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private OrganizationMemberRepository memberRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private AuthenticationPolicyRepository policyRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private JwtUtils jwtUtils;

    private static final String MODEL_SHA = "b1c2d3e4f5061728394a5b6c7d8e9f0123456789abcdef0123456789abcdef01";
    private static final String REPORT_SHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private final List<String> registeredKeyIds = new ArrayList<>();
    private final List<UUID> createdOrgIds = new ArrayList<>();
    private final List<UUID> createdUserIds = new ArrayList<>();

    private Project projectA;
    private Project projectB;
    private User ownerUser;
    private String ownerJwt;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        Organization org = organizationRepository.save(new Organization("High001 Org " + tag, "h001-org-" + tag, "ENTERPRISE"));
        createdOrgIds.add(org.getId());
        projectA = projectRepository.save(new Project(org, "High001 ProjA " + tag, "h001-a-" + tag, "PRODUCTION"));
        projectB = projectRepository.save(new Project(org, "High001 ProjB " + tag, "h001-b-" + tag, "PRODUCTION"));
        policyRepository.save(new AuthenticationPolicy(projectA, "STANDARD", true, true));
        policyRepository.save(new AuthenticationPolicy(projectB, "STANDARD", true, true));

        ownerUser = new User(projectA, "h001-owner-" + tag + "@umd.uz", null, "x");
        ownerUser.setEmailVerified(true);
        ownerUser.setStatus("ACTIVE");
        ownerUser = userRepository.save(ownerUser);
        createdUserIds.add(ownerUser.getId());
        memberRepository.save(new OrganizationMember(org, ownerUser, TenantAuthorizationService.ROLE_OWNER));
        ownerJwt = jwtUtils.generateAccessToken(ownerUser.getId(), ownerUser.getEmail());
    }

    @AfterEach
    void tearDown() {
        trackBPadProperties.setEnabled(false);
        trackBPadProperties.setModelArtifactSha256("");
        for (String keyId : registeredKeyIds) {
            keyRegistry.unregisterKey(keyId);
        }
        for (UUID orgId : createdOrgIds) {
            jdbcTemplate.update("DELETE FROM security_events WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
            jdbcTemplate.update("DELETE FROM biometric_activation_gates WHERE project_id IN (SELECT id FROM projects WHERE organization_id = ?)", orgId);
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
    @DisplayName("Detached Ed25519 evaluation gate blocks self-attested/tampered/replayed/wrong-project/revoked payloads and preserves standalone=false")
    void enforcesDetachedSignatureTamperReplayExpiryRotationAndRevocation() throws Exception {
        KeyPair kpV1 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair kpV2 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair rougeSelfSignedKp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();

        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String run1 = "run-" + UUID.randomUUID();
        String keyIdV1 = "auth-v1-" + UUID.randomUUID();
        String keyIdV2 = "auth-v2-" + UUID.randomUUID();
        registeredKeyIds.add(keyIdV1);
        registeredKeyIds.add(keyIdV2);

        // 1. Default fail-closed state (zero pinned verification keys) rejects even syntactically valid signed payload
        EvaluationGateRegistrationRequest unconfiguredReq = buildSignedReq(
                projectA.getId(), run1, "corpus-disjoint-v1", "pad-v2.1.0", "platt-v1",
                "EMPIRICAL_HELD_OUT_S_CALIB_V1", MODEL_SHA, REPORT_SHA,
                35000, 20000, 15000, 0.008d, 0.014d, 0.012d, true, now, 90, keyIdV1, kpV1);
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(unconfiguredReq)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("EVALUATION_AUTHORITY_UNCONFIGURED"));

        // Pin trusted authority key v1 in isolated test registry
        keyRegistry.registerTrustedPublicKey(keyIdV1, kpV1.getPublic());

        // 2. Self-signed / unpinned keypair rejected (EVALUATION_KEY_UNTRUSTED)
        EvaluationGateRegistrationRequest selfSigned = buildSignedReq(
                projectA.getId(), "run-rogue-" + UUID.randomUUID(), "corpus-disjoint-v1", "pad-v2.1.0", "platt-v1",
                "EMPIRICAL_HELD_OUT_S_CALIB_V1", MODEL_SHA, REPORT_SHA,
                35000, 20000, 15000, 0.008d, 0.014d, 0.012d, true, now, 90, "admin-self-signed-key", rougeSelfSignedKp);
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(selfSigned)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("EVALUATION_KEY_UNTRUSTED"));

        // 3. Signature using wrong private key for trusted keyId rejected
        EvaluationGateRegistrationRequest wrongPrivateKey = buildSignedReq(
                projectA.getId(), "run-wrongpk-" + UUID.randomUUID(), "corpus-disjoint-v1", "pad-v2.1.0", "platt-v1",
                "EMPIRICAL_HELD_OUT_S_CALIB_V1", MODEL_SHA, REPORT_SHA,
                35000, 20000, 15000, 0.008d, 0.014d, 0.012d, true, now, 90, keyIdV1, rougeSelfSignedKp);
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(wrongPrivateKey)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("EVALUATION_GATE_SIGNATURE_INVALID"));

        // 4. Metric tampering after signing rejected (e.g. changing apcer from 0.008 to 0.005)
        EvaluationGateRegistrationRequest tamperedMetric = new EvaluationGateRegistrationRequest(
                unconfiguredReq.evaluationRunId(), unconfiguredReq.datasetIdentity(),
                unconfiguredReq.modelVersion(), unconfiguredReq.calibrationVersion(), unconfiguredReq.calibrationOrigin(),
                unconfiguredReq.modelArtifactSha256(), unconfiguredReq.reportSha256(),
                unconfiguredReq.totalComparisons(), unconfiguredReq.bonaFideCount(), unconfiguredReq.attackCount(),
                0.005d, unconfiguredReq.bpcer(), unconfiguredReq.apcerCiUpper(),
                unconfiguredReq.datasetDisjointVerified(), unconfiguredReq.evaluatedAt(), unconfiguredReq.validDays(),
                unconfiguredReq.authorityKeyId(), unconfiguredReq.attestationSignatureBase64());
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(tamperedMetric)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("EVALUATION_GATE_SIGNATURE_INVALID"));

        // 5. Cross-project scope reuse rejected (evidence signed for projectA cannot be registered on projectB)
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectB.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(unconfiguredReq)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("EVALUATION_GATE_SIGNATURE_INVALID"));

        // 6. Expired evaluation attestation rejected
        Instant expiredAt = now.minus(120, ChronoUnit.DAYS);
        EvaluationGateRegistrationRequest expiredReq = buildSignedReq(
                projectA.getId(), "run-expired-" + UUID.randomUUID(), "corpus-disjoint-v1", "pad-v2.1.0", "platt-v1",
                "EMPIRICAL_HELD_OUT_S_CALIB_V1", MODEL_SHA, REPORT_SHA,
                35000, 20000, 15000, 0.008d, 0.014d, 0.012d, true, expiredAt, 90, keyIdV1, kpV1);
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(expiredReq)))
                .andExpect(status().isBadRequest());

        // 7. Genuine signed attestation with >= 30,000 comparisons succeeds
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(unconfiguredReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.evaluationRunId").value(run1))
                .andExpect(jsonPath("$.data.authorityKeyId").value(keyIdV1))
                .andExpect(jsonPath("$.data.totalComparisons").value(35000));

        // 8. Replay of the same signed run rejected with 409 CONFLICT
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(unconfiguredReq)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("EVALUATION_GATE_REPLAY_DETECTED"));

        // Verify allow_face_standalone in DB remains STRICTLY FALSE
        Boolean standaloneFlag = jdbcTemplate.queryForObject(
                "SELECT allow_face_standalone FROM authentication_policies WHERE project_id = ?",
                Boolean.class, projectA.getId());
        assertEquals(Boolean.FALSE, standaloneFlag);

        // 9. Key rotation & revocation:
        // Rotate in keyV2 while keyV1 is revoked -> persisted gate signed by keyV1 immediately invalidates fail-closed!
        keyRegistry.registerTrustedPublicKey(keyIdV2, kpV2.getPublic());
        assertTrue(activationGuardService.findValidActiveGate(projectA.getId()).isPresent());

        keyRegistry.revokeKey(keyIdV1);
        assertFalse(keyRegistry.isKeyActive(keyIdV1));
        assertTrue(activationGuardService.findValidActiveGate(projectA.getId()).isEmpty(),
                "Revoking authority key must immediately invalidate previously persisted evaluation gates");

        // Any new registration signed with revoked keyV1 is rejected
        EvaluationGateRegistrationRequest revokedSubmit = buildSignedReq(
                projectA.getId(), "run-after-revoke-" + UUID.randomUUID(), "corpus-disjoint-v1", "pad-v2.1.0", "platt-v1",
                "EMPIRICAL_HELD_OUT_S_CALIB_V1", MODEL_SHA, REPORT_SHA,
                35000, 20000, 15000, 0.008d, 0.014d, 0.012d, true, now, 90, keyIdV1, kpV1);
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(revokedSubmit)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("EVALUATION_KEY_REVOKED"));

        // Rotated keyV2 succeeds and validates gate integrity + DB tampering detection
        EvaluationGateRegistrationRequest rotatedSubmit = buildSignedReq(
                projectA.getId(), "run-rotated-v2-" + UUID.randomUUID(), "corpus-disjoint-v2", "pad-v2.1.0", "platt-v2",
                "EMPIRICAL_HELD_OUT_S_CALIB_V1", MODEL_SHA, REPORT_SHA,
                36000, 21000, 15000, 0.007d, 0.012d, 0.011d, true, now, 90, keyIdV2, kpV2);
        mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", projectA.getId())
                        .header("Authorization", "Bearer " + ownerJwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(rotatedSubmit)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.authorityKeyId").value(keyIdV2));

        assertTrue(activationGuardService.findValidActiveGate(projectA.getId()).isPresent());

        // 10. Simulate raw SQL DB tampering on metric -> persisted gate verification detects tampering & fails closed!
        jdbcTemplate.update("UPDATE biometric_activation_gates SET total_comparisons = 999999 WHERE project_id = ? AND active = TRUE",
                projectA.getId());
        assertTrue(activationGuardService.findValidActiveGate(projectA.getId()).isEmpty(),
                "Raw SQL tampering of persisted evaluation gate metrics must fail closed");

        trackBPadProperties.setEnabled(true);
        trackBPadProperties.setModelArtifactSha256(MODEL_SHA);
        BiometricRiskFusionEngine empiricalFusion = new BiometricRiskFusionEngine(
                new JointFusionModelParameters(
                        "joint-platt-mahalanobis-v1",
                        "EMPIRICAL_HELD_OUT_S_CALIB_V1",
                        JointFusionModelParameters.designDefault().mu(),
                        JointFusionModelParameters.designDefault().invCov(),
                        JointFusionModelParameters.designDefault().linearWeights(),
                        JointFusionModelParameters.designDefault().interactionMatrix(),
                        JointFusionModelParameters.designDefault().bias()
                ));
        assertThrows(Exception.class, () -> activationGuardService.updateBiometricPolicy(
                projectA.getId(), ownerUser.getId(),
                new BiometricPolicyUpdateRequest(
                        "HIGH_SECURITY", true, true, 5, 60, 0.82d, "HIGH_ASSURANCE",
                        true, "HYBRID", 0.85d, 2, true, "stage45-risk-disclaimer-v1",
                        StandaloneFaceActivationGuardService.REQUIRED_DISCLAIMER_ACK),
                empiricalFusion, trackBPadProperties, "127.0.0.1", "Test"));
    }

    private static EvaluationGateRegistrationRequest buildSignedReq(
            UUID projectId,
            String runId,
            String datasetId,
            String modelVer,
            String calVer,
            String calOrigin,
            String modelSha,
            String reportSha,
            int total,
            int bonaFide,
            int attack,
            double apcer,
            double bpcer,
            double apcerCiUpper,
            boolean disjoint,
            Instant evaluatedAt,
            int validDays,
            String keyId,
            KeyPair kp) throws Exception {
        Instant normEval = EvaluationGateAttestationCodec.normalizeTimestamp(evaluatedAt);
        Instant expiresAt = normEval.plus(validDays, ChronoUnit.DAYS);
        byte[] canonical = EvaluationGateAttestationCodec.canonicalBytes(
                projectId, runId, datasetId, modelVer, calVer, calOrigin, modelSha, reportSha,
                total, bonaFide, attack, apcer, bpcer, apcerCiUpper, disjoint, normEval, expiresAt);
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(kp.getPrivate());
        s.update(canonical);
        return new EvaluationGateRegistrationRequest(
                runId, datasetId, modelVer, calVer, calOrigin, modelSha, reportSha,
                total, bonaFide, attack, apcer, bpcer, apcerCiUpper, disjoint, normEval, validDays,
                keyId, Base64.getEncoder().encodeToString(s.sign()));
    }
}
