package uz.umd.id.biometric;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import uz.umd.id.auth.AuthService;
import uz.umd.id.biometric.broker.BiometricKeyBrokerService;
import uz.umd.id.biometric.fusion.BiometricRiskFusionEngine;
import uz.umd.id.biometric.fusion.RiskFusionContract.JointFusionModelParameters;
import uz.umd.id.biometric.fusion.Stage44FaceRiskExceptionHandler;
import uz.umd.id.biometric.pad.*;
import uz.umd.id.biometric.pad.ml.TrackBPadProperties;
import uz.umd.id.biometric.pad.stream.PadStreamController;
import uz.umd.id.biometric.pad.stream.Stage43PadChallengeAdapter;
import uz.umd.id.biometric.pad.stream.StreamIntegrityStatus;
import uz.umd.id.biometric.pad.stream.StreamProvenanceService;
import uz.umd.id.biometric.policy.EvaluationAuthorityKeyRegistry;
import uz.umd.id.biometric.policy.EvaluationGateAttestationCodec;
import uz.umd.id.biometric.policy.StandaloneActivationGateException;
import uz.umd.id.biometric.policy.StandaloneFaceActivationGuardService;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.statemachine.AuthTransactionService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.FaceDtos.*;
import uz.umd.id.dto.TenantDtos.BiometricPolicyUpdateRequest;
import uz.umd.id.dto.TenantDtos.EvaluationGateRegistrationRequest;
import uz.umd.id.entity.*;
import uz.umd.id.exception.GlobalExceptionHandler;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.security.challenge.ChallengeConsumptionService;
import uz.umd.id.security.challenge.ChallengeValidationService;
import uz.umd.id.util.JwtUtils;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end PostgreSQL 16.8 integration tests for Stage 4.5:
 * Standalone Face Activation Guard, RBAC &amp; CRITICAL audit logging,
 * ISO/IEC 30107-3 >= 30,000 comparison evaluation gates, DB-tampering
 * protection,
 * standalone high-assurance session issuance vs spoof blocking, and Risk
 * Playground APIs.
 */
@SpringBootTest
@AutoConfigureMockMvc
class Stage45StandaloneActivationIntegrationTest {

        @Autowired
        private MockMvc mockMvc;
        @Autowired
        private ObjectMapper objectMapper;
        @Autowired
        private FaceBiometricService faceService;
        @Autowired
        private StandaloneFaceActivationGuardService activationGuardService;
        @Autowired
        private BiometricActivationGateRepository gateRepository;
        @Autowired
        private TrackBPadProperties trackBPadProperties;
        @Autowired
        private PadProvenanceKeyRegistry padProvenanceKeyRegistry;
        @Autowired
        private EvaluationAuthorityKeyRegistry evaluationAuthorityKeyRegistry;
        @Autowired
        private AuthTransactionService authTransactionService;
        @Autowired
        private OrganizationRepository organizationRepository;
        @Autowired
        private OrganizationMemberRepository memberRepository;
        @Autowired
        private ProjectRepository projectRepository;
        @Autowired
        private EnabledModuleRepository moduleRepository;
        @Autowired
        private AuthenticationPolicyRepository policyRepository;
        @Autowired
        private UserRepository userRepository;
        @Autowired
        private JdbcTemplate jdbcTemplate;
        @Autowired
        private JwtUtils jwtUtils;
        @Autowired
        private ApplicationContext appContext;

        private Organization org;
        private Project project;
        private User adminUser;
        private User devUser;
        private String adminJwt;
        private String devJwt;
        private KeyPair testEvalAuthorityKeyPair;
        private String testEvalAuthorityKeyId;

        private static final SecureRandom RNG = new SecureRandom();
        private static final String TEST_MODEL_SHA256 = "a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef";
        private static final String TEST_REPORT_SHA256 = "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321";

        @BeforeEach
        void setUp() throws Exception {
                String tag = UUID.randomUUID().toString().substring(0, 8);
                org = organizationRepository
                                .save(new Organization("Stage45 Org " + tag, "s45-org-" + tag, "ENTERPRISE"));
                project = projectRepository
                                .save(new Project(org, "Stage45 Proj " + tag, "s45-proj-" + tag, "PRODUCTION"));

                for (String mod : List.of(ModuleRegistryService.MODULE_FACE, ModuleRegistryService.MODULE_PAD,
                                ModuleRegistryService.MODULE_PASSKEY)) {
                        moduleRepository.save(new EnabledModule(project, mod, "1.0.0", true));
                }
                AuthenticationPolicy policy = new AuthenticationPolicy(project, "STANDARD", true, true);
                policyRepository.save(policy);

                adminUser = new User();
                adminUser.setEmail("s45-admin-" + tag + "@umd.uz");
                adminUser.setPasswordHash("x");
                adminUser.setEmailVerified(true);
                adminUser.setStatus("ACTIVE");
                adminUser.setProject(project);
                adminUser = userRepository.save(adminUser);
                memberRepository.save(new OrganizationMember(org, adminUser, TenantAuthorizationService.ROLE_OWNER));

                devUser = new User();
                devUser.setEmail("s45-dev-" + tag + "@umd.uz");
                devUser.setPasswordHash("x");
                devUser.setEmailVerified(true);
                devUser.setStatus("ACTIVE");
                devUser.setProject(project);
                devUser = userRepository.save(devUser);
                memberRepository.save(new OrganizationMember(org, devUser, TenantAuthorizationService.ROLE_DEVELOPER));

                adminJwt = jwtUtils.generateAccessToken(adminUser.getId(), adminUser.getEmail());
                devJwt = jwtUtils.generateAccessToken(devUser.getId(), devUser.getEmail());

                testEvalAuthorityKeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                testEvalAuthorityKeyId = "s45-test-authority-" + tag;
                evaluationAuthorityKeyRegistry.registerTrustedPublicKey(testEvalAuthorityKeyId,
                                testEvalAuthorityKeyPair.getPublic());

                restoreAdminContext();
        }

        private void restoreAdminContext() {
                TenantContext.set(TenantContext.TenantInfo.of(
                                org.getId(), project.getId(), adminUser.getId(),
                                java.util.Set.of(TenantAuthorizationService.ROLE_OWNER),
                                project.getIdentifier()));
                SecurityContextHolder.getContext().setAuthentication(
                                new UsernamePasswordAuthenticationToken(new SecurityUser(adminUser), null, List.of()));
        }

        @AfterEach
        void tearDown() {
                // Restore TrackBPadProperties singleton & clean up test rows cleanly
                trackBPadProperties.setEnabled(false);
                trackBPadProperties.setModelArtifactSha256("");
                if (testEvalAuthorityKeyId != null) {
                        evaluationAuthorityKeyRegistry.unregisterKey(testEvalAuthorityKeyId);
                }
                TenantContext.clear();
                SecurityContextHolder.clearContext();
                if (project != null) {
                        jdbcTemplate.update("DELETE FROM face_verification_logs WHERE project_id = ?", project.getId());
                        jdbcTemplate.update("DELETE FROM face_profiles WHERE project_id = ?", project.getId());
                        jdbcTemplate.update("DELETE FROM consent_records WHERE project_id = ?", project.getId());
                        jdbcTemplate.update("DELETE FROM security_events WHERE project_id = ?", project.getId());
                        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = ?",
                                        org.getId());
                        jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id = ?", org.getId());
                        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id = ?", org.getId());
                        jdbcTemplate.update("DELETE FROM auth_challenges WHERE tenant_id = ?", org.getId());
                        jdbcTemplate.update("DELETE FROM auth_transactions WHERE project_id = ?", project.getId());
                        jdbcTemplate.update("DELETE FROM biometric_replica_ack_dedup WHERE tenant_id = ?", org.getId());
                        jdbcTemplate.update("DELETE FROM biometric_key_custody_store WHERE tenant_id = ?", org.getId());
                        jdbcTemplate.update("DELETE FROM refresh_tokens WHERE user_id IN (?, ?)", adminUser.getId(),
                                        devUser.getId());
                        jdbcTemplate.update("DELETE FROM auth_sessions WHERE user_id IN (?, ?)", adminUser.getId(),
                                        devUser.getId());
                        jdbcTemplate.update("DELETE FROM login_history WHERE user_id IN (?, ?)", adminUser.getId(),
                                        devUser.getId());
                        jdbcTemplate.update("DELETE FROM trusted_devices WHERE user_id IN (?, ?)", adminUser.getId(),
                                        devUser.getId());
                        jdbcTemplate.update("DELETE FROM biometric_activation_gates WHERE project_id = ?",
                                        project.getId());
                        jdbcTemplate.update("DELETE FROM authentication_policies WHERE project_id = ?",
                                        project.getId());
                        jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id = ?", project.getId());
                        jdbcTemplate.update("DELETE FROM organization_members WHERE organization_id = ?", org.getId());
                        jdbcTemplate.update("DELETE FROM users WHERE id IN (?, ?)", adminUser.getId(), devUser.getId());
                        jdbcTemplate.update("DELETE FROM projects WHERE id = ?", project.getId());
                }
                if (org != null) {
                        jdbcTemplate.update("DELETE FROM organizations WHERE id = ?", org.getId());
                }
        }

        @Test
        void policyGuardBlocksUnqualifiedActivationNonAdminAndDbTamperingWhilePreservingDefaultFalse()
                        throws Exception {
                // 1. Default baseline guarantees allow_face_standalone = false everywhere
                Integer v11Applied = jdbcTemplate.queryForObject(
                                "SELECT COUNT(*) FROM flyway_schema_history WHERE version = '11' AND success = TRUE",
                                Integer.class);
                assertEquals(1, v11Applied);

                // 2. Non-admin developer cannot modify policy (403 Forbidden)
                BiometricPolicyUpdateRequest enableReq = new BiometricPolicyUpdateRequest(
                                "HIGH_SECURITY", true, true, 5, 60, 0.82d, "HIGH_ASSURANCE",
                                true, "HYBRID", 0.85d, 2, true, "stage45-risk-disclaimer-v1",
                                StandaloneFaceActivationGuardService.REQUIRED_DISCLAIMER_ACK);

                mockMvc.perform(patch("/api/v1/organizations/{orgId}/projects/{projId}/policies",
                                org.getId(), project.getId())
                                .header("Authorization", "Bearer " + devJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(enableReq)))
                                .andExpect(status().isForbidden());

                // 3. Cross-tenant organization mismatch rejected fail-closed (403 Forbidden)
                mockMvc.perform(patch("/api/v1/organizations/{orgId}/projects/{projId}/policies",
                                UUID.randomUUID(), project.getId())
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(enableReq)))
                                .andExpect(status().isForbidden());

                // 4. Admin attempting to activate WITHOUT empirical calibration / Track B / 30k
                // gate -> 409 Conflict!
                mockMvc.perform(patch("/api/v1/organizations/{orgId}/projects/{projId}/policies",
                                org.getId(), project.getId())
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(enableReq)))
                                .andExpect(status().isConflict())
                                .andExpect(jsonPath("$.error").value("STANDALONE_ACTIVATION_GATE_UNMET"));

                // Verify allow_face_standalone stayed FALSE and blocked audit persisted in
                // REQUIRES_NEW!
                AuthenticationPolicy unchanged = policyRepository.findByProjectId(project.getId()).orElseThrow();
                assertFalse(unchanged.isAllowFaceStandalone());
                Integer blockedAuditCount = jdbcTemplate.queryForObject(
                                "SELECT COUNT(*) FROM security_events WHERE project_id = ? AND event_type = 'STANDALONE_BIOMETRICS_ACTIVATION_BLOCKED' AND severity = 'HIGH'",
                                Integer.class, project.getId());
                assertEquals(1, blockedAuditCount);

                // 5. Sub-30k evaluation gate registration rejected (ISO/IEC 19795/30107-3
                // minimum)
                EvaluationGateRegistrationRequest tooSmallGate = signGateRequest(
                                project.getId(), "run-too-small-" + UUID.randomUUID(), "s45-disjoint-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", "EMPIRICAL_HELD_OUT_S_CALIB_V1",
                                TEST_MODEL_SHA256, TEST_REPORT_SHA256, 25000, 15000, 10000,
                                0.009d, 0.015d, 0.014d, true, Instant.now(), 90);
                mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", project.getId())
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(tooSmallGate)))
                                .andExpect(status().isBadRequest());

                // 6. Simulate direct SQL DB tampering setting allow_face_standalone=TRUE
                // without valid gate/Track B
                jdbcTemplate.update(
                                "UPDATE authentication_policies SET allow_face_standalone = TRUE, standalone_risk_disclaimer_accepted = TRUE WHERE project_id = ?",
                                project.getId());
                restoreAdminContext();
                List<Double> vector = sampleVector();
                var startEnroll = faceService.startEnrollment(adminUser.getId(),
                                new FaceEnrollmentStartRequest("v1.0", true));
                faceService.completeEnrollment(adminUser.getId(), new FaceEnrollmentCompleteRequest(
                                startEnroll.challenge(), vector, false, 0.95d, "v1.0",
                                buildValidGesture(startEnroll.requiredGestures())));
                FaceVerificationStartResponse verifyStart = startFaceVerificationOverHttp(adminUser.getEmail());
                restoreAdminContext();

                // Legacy /complete endpoint rejects because empirical Track B / 30k gate are
                // NOT satisfied!
                assertThrows(UnauthorizedException.class, () -> faceService.verifyFaceAndAuthenticate(
                                new FaceVerificationCompleteRequest(verifyStart.challenge(), adminUser.getEmail(),
                                                vector, false, "fp",
                                                buildValidGesture(verifyStart.requiredGestures())),
                                "127.0.0.1", "Test"));
        }

        @Test
        void gatedEmpiricalActivationCriticalAuditStandaloneLoginAndAttackRejectionPlusPlaygroundInspect()
                        throws Exception {
                // 1. Register valid 35,000-comparison ISO/IEC 30107-3 evaluation gate via REST
                // endpoint
                EvaluationGateRegistrationRequest validGate = signGateRequest(
                                project.getId(), "run-valid-35k-" + UUID.randomUUID(), "s45-disjoint-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", "EMPIRICAL_HELD_OUT_S_CALIB_V1",
                                TEST_MODEL_SHA256, TEST_REPORT_SHA256, 35000, 20000, 15000,
                                0.008d, 0.015d, 0.012d, true, Instant.now(), 90);
                mockMvc.perform(post("/api/v1/projects/{id}/policy/evaluation-gate", project.getId())
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(validGate)))
                                .andExpect(status().isOk())
                                .andExpect(jsonPath("$.data.totalComparisons").value(35000));

                // 2. Enable test-scoped Track B runtime config + empirical
                // JointFusionModelParameters
                trackBPadProperties.setEnabled(true);
                trackBPadProperties.setModelArtifactSha256(TEST_MODEL_SHA256);
                BiometricRiskFusionEngine empiricalFusion = new BiometricRiskFusionEngine(
                                new JointFusionModelParameters(
                                                "joint-platt-mahalanobis-v1",
                                                "EMPIRICAL_HELD_OUT_S_CALIB_V1",
                                                JointFusionModelParameters.designDefault().mu(),
                                                JointFusionModelParameters.designDefault().invCov(),
                                                JointFusionModelParameters.designDefault().linearWeights(),
                                                JointFusionModelParameters.designDefault().interactionMatrix(),
                                                JointFusionModelParameters.designDefault().bias()));

                AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElseThrow();
                // Verify disclaimer missing STILL blocks via
                // StandaloneFaceActivationGuardService
                BiometricPolicyUpdateRequest missingDisclaimerReq = new BiometricPolicyUpdateRequest(
                                "HIGH_SECURITY", true, true, 5, 60, 0.82d, "HIGH_ASSURANCE",
                                true, "HYBRID", 0.85d, 2, false, "stage45-risk-disclaimer-v1", "WRONG_ACK");
                assertThrows(StandaloneActivationGateException.class,
                                () -> activationGuardService.updateBiometricPolicy(
                                                project.getId(), adminUser.getId(), missingDisclaimerReq,
                                                empiricalFusion, trackBPadProperties, "127.0.0.1", "Test"));

                // Verify valid disclaimer + empirical gate enables standalone and writes
                // CRITICAL audit
                BiometricPolicyUpdateRequest validActivationReq = new BiometricPolicyUpdateRequest(
                                "HIGH_SECURITY", true, true, 5, 60, 0.82d, "HIGH_ASSURANCE",
                                true, "HYBRID", 0.85d, 2, true, "stage45-risk-disclaimer-v1",
                                StandaloneFaceActivationGuardService.REQUIRED_DISCLAIMER_ACK);
                var updatedPolicy = activationGuardService.updateBiometricPolicy(
                                project.getId(), adminUser.getId(), validActivationReq,
                                empiricalFusion, trackBPadProperties, "127.0.0.1", "Test");
                assertTrue(updatedPolicy.allowFaceStandalone());
                assertTrue(updatedPolicy.evaluationGateVerified());

                Integer criticalCount = jdbcTemplate.queryForObject(
                                "SELECT COUNT(*) FROM security_events WHERE project_id = ? AND event_type = 'STANDALONE_BIOMETRICS_ENABLED' AND severity = 'CRITICAL'",
                                Integer.class, project.getId());
                assertEquals(1, criticalCount);

                // 3. Enroll profile & inspect Developer Playground endpoints cleanly (zero
                // session issued in playground!)
                restoreAdminContext();
                List<Double> vector = sampleVector();
                var startEnroll = faceService.startEnrollment(adminUser.getId(),
                                new FaceEnrollmentStartRequest("v1.0", true));
                faceService.completeEnrollment(adminUser.getId(), new FaceEnrollmentCompleteRequest(
                                startEnroll.challenge(), vector, false, 0.95d, "v1.0",
                                buildValidGesture(startEnroll.requiredGestures())));

                mockMvc.perform(get("/api/v1/face/playground/gate-status")
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString()))
                                .andExpect(status().isOk())
                                .andExpect(jsonPath("$.data.allowFaceStandalone").value(true))
                                .andExpect(jsonPath("$.data.statisticalGateVerified").value(true));

                FacePlaygroundRiskInspectRequest oodInspect = new FacePlaygroundRiskInspectRequest(
                                vector, 0.72d, "HIGH_ASSURANCE", true, "OOD_SPOOF");
                mockMvc.perform(post("/api/v1/face/playground/risk-inspect")
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(oodInspect)))
                                .andExpect(status().isOk())
                                .andExpect(jsonPath("$.data.decisionOutcome").value("REJECTED"))
                                .andExpect(jsonPath("$.data.sessionIssued").value(false))
                                .andExpect(jsonPath("$.data.advisoryOnly").value(true));

                // 4. Verify risk-evaluate over HTTP still fails closed against DEFAULT
                // uncalibrated fusion bean
                // (proving live controller does NOT grant standalone session while live Spring
                // fusion bean is DESIGN_TARGET_UNVERIFIED_CORPUS!)
                String streamSess = "s45-stream-" + UUID.randomUUID();
                MvcResult streamStart = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .header("Origin", "http://localhost:3000")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"sessionId\":\"" + streamSess
                                                + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\"}"))
                                .andExpect(status().isOk())
                                .andReturn();
                JsonNode startData = objectMapper.readTree(streamStart.getResponse().getContentAsString()).path("data");

                // Temporarily evaluate Track A stream burst before enabling Track B sidecar
                // property
                trackBPadProperties.setEnabled(false);
                MvcResult streamEval;
                try {
                        streamEval = mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                                        .header("Authorization", "Bearer " + adminJwt)
                                        .header("X-Project-ID", project.getId().toString())
                                        .header("Origin", "http://localhost:3000")
                                        .header("X-UMD-Challenge-Reference",
                                                        startData.path("challengeReference").asText())
                                        .header("X-UMD-Ceremony-Id", startData.path("ceremonyId").asText())
                                        .header("X-UMD-Session-Id", streamSess)
                                        .header("X-UMD-Consent-Granted", "true")
                                        .header("X-UMD-Consent-Policy-Version", "v1.0")
                                        .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                                        .content(buildLiveBurst()))
                                        .andExpect(status().isOk())
                                        .andReturn();
                } finally {
                        trackBPadProperties.setEnabled(true);
                }
                JsonNode sv = objectMapper.readTree(streamEval.getResponse().getContentAsString()).path("data")
                                .path("streamVerification");
                Stage44StreamEvidenceDto streamDto = new Stage44StreamEvidenceDto(
                                UUID.fromString(sv.path("streamEvidenceId").asText()),
                                UUID.fromString(sv.path("ceremonyId").asText()),
                                streamSess,
                                Stage43PadChallengeAdapter.sha256Hex(startData.path("challengeReference").asText()),
                                sv.path("providerId").asText(),
                                sv.path("providerVersion").asText(),
                                StreamIntegrityStatus.valueOf(sv.path("integrityStatus").asText()),
                                sv.path("verifiedFrameRateFps").asDouble(),
                                sv.path("exactDuplicateCount").asInt(),
                                sv.path("maxTimestampGapMs").asLong(),
                                sv.path("minTimestampDeltaMs").asLong(),
                                sv.path("perceptualFrozenRatio").asDouble(),
                                Instant.parse(sv.path("serverReceiptTimestamp").asText()),
                                sv.path("fencingToken").asLong(),
                                sv.path("formatVersion").asInt(),
                                sv.path("domainSeparator").asText(),
                                sv.path("keyVersion").asInt(),
                                sv.path("provenanceSignatureBase64").asText());

                AuthTransaction txn = authTransactionService.createTransaction(project.getId(), adminUser.getId(),
                                "HIGH_SECURITY", 300);
                FaceVerificationStartResponse verifyStart = startFaceVerificationOverHttp(adminUser.getEmail());

                UUID mlAssessmentId = UUID.randomUUID();
                UUID mlCeremonyId = UUID.randomUUID();
                String mlChallengeRef = "ml-s45-" + UUID.randomUUID();
                Instant mlTs = Instant.now();
                int keyVer = padProvenanceKeyRegistry.getActiveKeyVersion();
                byte[] mlSig = padProvenanceKeyRegistry.signAssessment(
                                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", org.getId(), project.getId(), adminUser.getId(),
                                mlCeremonyId, "sess-ml-45", mlChallengeRef, mlAssessmentId,
                                PadStatus.BONA_FIDE, 3.1d, ScoreSemantics.HIGHER_IS_BONA_FIDE, mlTs, keyVer);
                Stage44PassiveMlEvidenceDto mlDto = new Stage44PassiveMlEvidenceDto(
                                mlAssessmentId, mlCeremonyId, "sess-ml-45", mlChallengeRef,
                                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", PadStatus.BONA_FIDE, 3.1d,
                                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                                0.96d, mlTs, keyVer, PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2,
                                Base64.getEncoder().encodeToString(mlSig));

                FaceRiskEvaluateRequest riskReq = new FaceRiskEvaluateRequest(
                                verifyStart.challenge(), adminUser.getEmail(), vector, txn.getTransactionToken(),
                                "fp-45", buildValidGesture(verifyStart.requiredGestures()), streamDto, mlDto, 0.88d,
                                randomHex256());

                mockMvc.perform(post("/api/v1/face/verification/risk-evaluate")
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(riskReq)))
                                .andExpect(status().isOk())
                                .andExpect(header().doesNotExist("Set-Cookie"))
                                .andExpect(jsonPath("$.data.decisionOutcome").value("STEP_UP_REQUIRED"))
                                .andExpect(jsonPath("$.data.reasonCode").value("STANDALONE_PREREQUISITES_UNVERIFIED"))
                                .andExpect(jsonPath("$.data.sessionIssued").value(false));

                // 5. Rollback via PATCH sets allowFaceStandalone=false cleanly and logs
                // STANDALONE_BIOMETRICS_DISABLED
                BiometricPolicyUpdateRequest rollbackReq = new BiometricPolicyUpdateRequest(
                                "HIGH_SECURITY", true, true, 5, 60, 0.82d, "HIGH_ASSURANCE",
                                false, "HYBRID", 0.85d, 2, null, null, null);
                mockMvc.perform(patch("/api/v1/organizations/{orgId}/projects/{projId}/policies",
                                org.getId(), project.getId())
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(rollbackReq)))
                                .andExpect(status().isOk())
                                .andExpect(jsonPath("$.data.allowFaceStandalone").value(false));

                Integer disabledCount = jdbcTemplate.queryForObject(
                                "SELECT COUNT(*) FROM security_events WHERE project_id = ? AND event_type = 'STANDALONE_BIOMETRICS_DISABLED'",
                                Integer.class, project.getId());
                assertEquals(1, disabledCount);
        }

        @Test
        void authenticatedStandaloneRiskFusionPathIssuesSessionUnderVerifiedEmpiricalService() throws Exception {
                // 1. Acquire genuine Stage 4.3 stream evidence BEFORE toggling Track B enabled
                List<Double> vector = sampleVector();
                var startEnroll = faceService.startEnrollment(adminUser.getId(),
                                new FaceEnrollmentStartRequest("v1.0", true));
                faceService.completeEnrollment(adminUser.getId(), new FaceEnrollmentCompleteRequest(
                                startEnroll.challenge(), vector, false, 0.95d, "v1.0",
                                buildValidGesture(startEnroll.requiredGestures())));

                String streamSess = "s45-ok-stream-" + UUID.randomUUID();
                MvcResult streamStart = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .header("Origin", "http://localhost:3000")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"sessionId\":\"" + streamSess
                                                + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\"}"))
                                .andExpect(status().isOk())
                                .andReturn();
                JsonNode startData = objectMapper.readTree(streamStart.getResponse().getContentAsString()).path("data");
                MvcResult streamEval = mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                                .header("Authorization", "Bearer " + adminJwt)
                                .header("X-Project-ID", project.getId().toString())
                                .header("Origin", "http://localhost:3000")
                                .header("X-UMD-Challenge-Reference", startData.path("challengeReference").asText())
                                .header("X-UMD-Ceremony-Id", startData.path("ceremonyId").asText())
                                .header("X-UMD-Session-Id", streamSess)
                                .header("X-UMD-Consent-Granted", "true")
                                .header("X-UMD-Consent-Policy-Version", "v1.0")
                                .contentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1)
                                .content(buildLiveBurst()))
                                .andExpect(status().isOk())
                                .andReturn();
                JsonNode sv = objectMapper.readTree(streamEval.getResponse().getContentAsString()).path("data")
                                .path("streamVerification");
                Stage44StreamEvidenceDto streamDto = new Stage44StreamEvidenceDto(
                                UUID.fromString(sv.path("streamEvidenceId").asText()),
                                UUID.fromString(sv.path("ceremonyId").asText()),
                                streamSess,
                                Stage43PadChallengeAdapter.sha256Hex(startData.path("challengeReference").asText()),
                                sv.path("providerId").asText(),
                                sv.path("providerVersion").asText(),
                                StreamIntegrityStatus.valueOf(sv.path("integrityStatus").asText()),
                                sv.path("verifiedFrameRateFps").asDouble(),
                                sv.path("exactDuplicateCount").asInt(),
                                sv.path("maxTimestampGapMs").asLong(),
                                sv.path("minTimestampDeltaMs").asLong(),
                                sv.path("perceptualFrozenRatio").asDouble(),
                                Instant.parse(sv.path("serverReceiptTimestamp").asText()),
                                sv.path("fencingToken").asLong(),
                                sv.path("formatVersion").asInt(),
                                sv.path("domainSeparator").asText(),
                                sv.path("keyVersion").asInt(),
                                sv.path("provenanceSignatureBase64").asText());

                // 2. Register gate + wire empirical fusion + enable policy cleanly
                activationGuardService.registerEvaluationGate(project.getId(), adminUser.getId(),
                                signGateRequest(
                                                project.getId(), "run-valid-32k-" + UUID.randomUUID(),
                                                "s45-disjoint-v1",
                                                "pad-v2.1.0", "platt-s-calib-v1", "EMPIRICAL_HELD_OUT_S_CALIB_V1",
                                                TEST_MODEL_SHA256, TEST_REPORT_SHA256, 32000, 18000, 14000,
                                                0.005d, 0.012d, 0.010d, true, Instant.now(), 90));
                trackBPadProperties.setEnabled(true);
                trackBPadProperties.setModelArtifactSha256(TEST_MODEL_SHA256);

                BiometricRiskFusionEngine empiricalFusion = new BiometricRiskFusionEngine(
                                new JointFusionModelParameters(
                                                "joint-platt-mahalanobis-v1",
                                                "EMPIRICAL_HELD_OUT_S_CALIB_V1",
                                                JointFusionModelParameters.designDefault().mu(),
                                                JointFusionModelParameters.designDefault().invCov(),
                                                JointFusionModelParameters.designDefault().linearWeights(),
                                                JointFusionModelParameters.designDefault().interactionMatrix(),
                                                JointFusionModelParameters.designDefault().bias()));

                activationGuardService.updateBiometricPolicy(
                                project.getId(), adminUser.getId(),
                                new BiometricPolicyUpdateRequest(
                                                "HIGH_SECURITY", true, true, 5, 60, 0.82d, "HIGH_ASSURANCE",
                                                true, "HYBRID", 0.85d, 2, true, "stage45-risk-disclaimer-v1",
                                                StandaloneFaceActivationGuardService.REQUIRED_DISCLAIMER_ACK),
                                empiricalFusion, trackBPadProperties, "127.0.0.1", "Test");

                // Verify isRuntimeStandaloneEligible is TRUE ONLY with matching gate +
                // empirical fusion + Track B + policy
                AuthenticationPolicy activePolicy = policyRepository.findByProjectId(project.getId()).orElseThrow();
                assertTrue(activationGuardService.isRuntimeStandaloneEligible(
                                project.getId(), activePolicy, empiricalFusion, trackBPadProperties));

                // Verify uncalibrated fusion fails eligibility check immediately even with
                // active gate & DB flag
                BiometricRiskFusionEngine uncalibratedFusion = new BiometricRiskFusionEngine();
                assertFalse(activationGuardService.isRuntimeStandaloneEligible(
                                project.getId(), activePolicy, uncalibratedFusion, trackBPadProperties));

                // 3. Verify HTTP FaceController standalone login with verified empirical fusion
                // grants session < 3.5s
                FaceBiometricService empiricalFaceService = new FaceBiometricService(
                                appContext.getBean(BiometricEngineAdapter.class),
                                appContext.getBean(FaceProfileRepository.class),
                                appContext.getBean(FaceVerificationLogRepository.class),
                                appContext.getBean(AuthChallengeRepository.class),
                                appContext.getBean(ConsentRecordRepository.class),
                                userRepository,
                                appContext.getBean(SecurityEventRepository.class),
                                projectRepository,
                                policyRepository,
                                appContext.getBean(BiometricKeyProvider.class),
                                appContext.getBean(ModuleRegistryService.class),
                                "v1.2-facenet-512",
                                appContext.getBean(ChallengeValidationService.class),
                                appContext.getBean(PadProviderRegistry.class),
                                appContext.getBean(ActiveGesturePadProvider.class),
                                appContext.getBean(ChallengeConsumptionService.class),
                                appContext.getBean(StreamProvenanceService.class),
                                empiricalFusion,
                                appContext.getBean(BiometricKeyBrokerService.class),
                                authTransactionService,
                                padProvenanceKeyRegistry,
                                activationGuardService,
                                trackBPadProperties);
                MockMvc standaloneMvc = MockMvcBuilders.standaloneSetup(
                                new FaceController(empiricalFaceService, appContext.getBean(FaceIdentificationService.class), appContext.getBean(AuthService.class)))
                                .setControllerAdvice(new Stage44FaceRiskExceptionHandler(),
                                                new GlobalExceptionHandler())
                                .setMessageConverters(new MappingJackson2HttpMessageConverter(objectMapper))
                                .build();

                FaceVerificationStartResponse verifyStart = startFaceVerificationOverHttp(adminUser.getEmail());
                UUID mlId = UUID.randomUUID();
                UUID mlCeremony = UUID.randomUUID();
                String mlRef = "ml-ok-" + UUID.randomUUID();
                Instant mlTs = Instant.now();
                int keyVer = padProvenanceKeyRegistry.getActiveKeyVersion();
                byte[] mlSig = padProvenanceKeyRegistry.signAssessment(
                                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", org.getId(), project.getId(), adminUser.getId(),
                                mlCeremony, "sess-ml-ok", mlRef, mlId,
                                PadStatus.BONA_FIDE, 3.1d, ScoreSemantics.HIGHER_IS_BONA_FIDE, mlTs, keyVer);
                Stage44PassiveMlEvidenceDto mlDto = new Stage44PassiveMlEvidenceDto(
                                mlId, mlCeremony, "sess-ml-ok", mlRef,
                                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", PadStatus.BONA_FIDE, 3.1d,
                                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                                0.96d, mlTs, keyVer, PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2,
                                Base64.getEncoder().encodeToString(mlSig));

                FaceRiskEvaluateRequest okReq = new FaceRiskEvaluateRequest(
                                verifyStart.challenge(), adminUser.getEmail(), vector, null, "fp-ok",
                                buildValidGesture(verifyStart.requiredGestures()), streamDto, mlDto, 0.88d,
                                randomHex256());

                restoreAdminContext();
                long startNs = System.nanoTime();
                standaloneMvc.perform(post("/api/v1/face/verification/risk-evaluate")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(okReq)))
                                .andExpect(status().isOk())
                                .andExpect(header().exists("Set-Cookie"))
                                .andExpect(jsonPath("$.data.decisionOutcome").value("AUTHORIZED_HIGH_ASSURANCE"))
                                .andExpect(jsonPath("$.data.allowFaceStandalone").value(true))
                                .andExpect(jsonPath("$.data.sessionIssued").value(true))
                                .andExpect(jsonPath("$.data.authResponse.accessToken").isNotEmpty());
                long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
                assertTrue(elapsedMs < 3_500L, "Standalone authentication exceeded 3.5s SLA: " + elapsedMs + "ms");

                // 4. Spoof attack against active standalone policy STILL fails closed with ZERO
                // session issued!
                FaceVerificationStartResponse spoofStart = startFaceVerificationOverHttp(adminUser.getEmail());
                UUID spoofId = UUID.randomUUID();
                UUID spoofCeremony = UUID.randomUUID();
                String spoofRef = "ml-spoof-" + UUID.randomUUID();
                byte[] spoofSig = padProvenanceKeyRegistry.signAssessment(
                                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", org.getId(), project.getId(), adminUser.getId(),
                                spoofCeremony, "sess-spoof", spoofRef, spoofId,
                                PadStatus.ATTACK_DETECTED, -2.5d, ScoreSemantics.HIGHER_IS_BONA_FIDE, mlTs, keyVer);
                Stage44PassiveMlEvidenceDto spoofMlDto = new Stage44PassiveMlEvidenceDto(
                                spoofId, spoofCeremony, "sess-spoof", spoofRef,
                                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                                "pad-v2.1.0", "platt-s-calib-v1", PadStatus.ATTACK_DETECTED, -2.5d,
                                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                                0.05d, mlTs, keyVer, PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2,
                                Base64.getEncoder().encodeToString(spoofSig));

                FaceRiskEvaluateRequest spoofReq = new FaceRiskEvaluateRequest(
                                spoofStart.challenge(), adminUser.getEmail(), vector, null, "fp-spoof",
                                buildValidGesture(spoofStart.requiredGestures()), null, spoofMlDto, null,
                                randomHex256());

                restoreAdminContext();
                standaloneMvc.perform(post("/api/v1/face/verification/risk-evaluate")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(spoofReq)))
                                .andExpect(status().isOk())
                                .andExpect(header().doesNotExist("Set-Cookie"))
                                .andExpect(jsonPath("$.data.decisionOutcome").value("REJECTED"))
                                .andExpect(jsonPath("$.data.sessionIssued").value(false))
                                .andExpect(jsonPath("$.data.authResponse").doesNotExist());
        }

        private FaceVerificationStartResponse startFaceVerificationOverHttp(String email) throws Exception {
                MvcResult res = mockMvc.perform(post("/api/v1/face/verification/start")
                                .header("X-Project-ID", project.getId().toString())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(new FaceVerificationStartRequest(email))))
                                .andExpect(status().isOk())
                                .andReturn();
                JsonNode data = objectMapper.readTree(res.getResponse().getContentAsString()).path("data");
                return objectMapper.treeToValue(data, FaceVerificationStartResponse.class);
        }

        private static List<Double> sampleVector() {
                List<Double> vector = new ArrayList<>();
                for (int i = 0; i < 128; i++) {
                        vector.add(Math.sin(i * 0.08d));
                }
                return vector;
        }

        private static ActiveGesturePayload buildValidGesture(List<String> expectedNames) {
                List<ActiveGestureAction> actions = new ArrayList<>();
                long t = 400L;
                for (String name : expectedNames) {
                        actions.add(new ActiveGestureAction(
                                        ActiveGesturePrompt.valueOf(name),
                                        t,
                                        0.92d,
                                        java.util.Map.of("magnitude", 1.0d)));
                        t += 450L;
                }
                return new ActiveGesturePayload(actions, t, "stage45-test-sig");
        }

        private EvaluationGateRegistrationRequest signGateRequest(
                        UUID targetProjectId,
                        String evaluationRunId,
                        String datasetIdentity,
                        String modelVersion,
                        String calibrationVersion,
                        String calibrationOrigin,
                        String modelArtifactSha256,
                        String reportSha256,
                        int totalComparisons,
                        int bonaFideCount,
                        int attackCount,
                        double apcer,
                        double bpcer,
                        double apcerCiUpper,
                        boolean datasetDisjointVerified,
                        Instant evaluatedAt,
                        int validDays) throws Exception {
                Instant normEval = EvaluationGateAttestationCodec.normalizeTimestamp(evaluatedAt);
                Instant expiresAt = normEval.plus(validDays, ChronoUnit.DAYS);
                byte[] canonical = EvaluationGateAttestationCodec.canonicalBytes(
                                targetProjectId, evaluationRunId, datasetIdentity, modelVersion, calibrationVersion,
                                calibrationOrigin, modelArtifactSha256, reportSha256, totalComparisons,
                                bonaFideCount, attackCount, apcer, bpcer, apcerCiUpper,
                                datasetDisjointVerified, normEval, expiresAt);
                Signature signer = Signature.getInstance("Ed25519");
                signer.initSign(testEvalAuthorityKeyPair.getPrivate());
                signer.update(canonical);
                String sigB64 = Base64.getEncoder().encodeToString(signer.sign());
                return new EvaluationGateRegistrationRequest(
                                evaluationRunId, datasetIdentity, modelVersion, calibrationVersion, calibrationOrigin,
                                modelArtifactSha256, reportSha256, totalComparisons, bonaFideCount, attackCount,
                                apcer, bpcer, apcerCiUpper, datasetDisjointVerified, normEval, validDays,
                                testEvalAuthorityKeyId, sigB64);
        }

        private static String randomHex256() {
                byte[] b = new byte[32];
                RNG.nextBytes(b);
                return HexFormat.of().formatHex(b);
        }

        private static byte[] buildLiveBurst() throws Exception {
                List<byte[]> frames = new ArrayList<>();
                for (int i = 0; i < 5; i++) {
                        BufferedImage img = new BufferedImage(256, 256, BufferedImage.TYPE_INT_RGB);
                        double dx = i * 1.5d;
                        double dy = i * 0.5d;
                        for (int y = 0; y < 256; y++) {
                                for (int x = 0; x < 256; x++) {
                                        double d = Math.hypot((x - 128.0) / 46.0, (y - 128.0) / 64.0);
                                        double sx = d <= 1.0d ? x - dx : x;
                                        double sy = d <= 1.0d ? y - dy : y;
                                        double tex = 26.0d * Math.sin(sx * 0.12d) * Math.cos(sy * 0.11d)
                                                        + 18.0d * Math.cos(sx * 0.07d + sy * 0.08d);
                                        int r = Math.max(0, Math.min(255, (int) Math.round(196 + tex)));
                                        int g = Math.max(0, Math.min(255, (int) Math.round(146 + tex * 0.9d)));
                                        int b = Math.max(0, Math.min(255, (int) Math.round(118 + tex * 0.8d)));
                                        img.setRGB(x, y, (r << 16) | (g << 8) | b);
                                }
                        }
                        ByteArrayOutputStream jpeg = new ByteArrayOutputStream();
                        ImageWriter w = ImageIO.getImageWritersByFormatName("jpeg").next();
                        try (MemoryCacheImageOutputStream ios = new MemoryCacheImageOutputStream(jpeg)) {
                                w.setOutput(ios);
                                ImageWriteParam p = w.getDefaultWriteParam();
                                p.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
                                p.setCompressionQuality(0.92f);
                                w.write(null, new IIOImage(img, null, null), p);
                        } finally {
                                w.dispose();
                        }
                        frames.add(jpeg.toByteArray());
                }
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                DataOutputStream dos = new DataOutputStream(baos);
                dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
                dos.writeInt(1);
                dos.writeInt(frames.size());
                for (int i = 0; i < frames.size(); i++) {
                        dos.writeInt(i);
                        dos.writeLong(1_000L + i * 66L);
                        dos.writeInt(256);
                        dos.writeInt(256);
                        dos.writeInt(frames.get(i).length);
                        dos.write(frames.get(i));
                }
                dos.flush();
                return baos.toByteArray();
        }
}
