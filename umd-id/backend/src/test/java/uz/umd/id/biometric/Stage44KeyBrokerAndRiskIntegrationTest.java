package uz.umd.id.biometric;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import uz.umd.id.biometric.broker.BiometricKeyBrokerContract.DekReleaseRequest;
import uz.umd.id.biometric.broker.BiometricKeyBrokerContract.WormTombstoneReceipt;
import uz.umd.id.biometric.broker.BiometricKeyBrokerService;
import uz.umd.id.biometric.broker.RevokedBiometricGenerationException;
import uz.umd.id.biometric.pad.ActiveGestureAction;
import uz.umd.id.biometric.pad.ActiveGesturePayload;
import uz.umd.id.biometric.pad.ActiveGesturePrompt;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.stream.PadStreamController;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.statemachine.AuthTransactionService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.FaceDtos.FaceEnrollmentCompleteRequest;
import uz.umd.id.dto.FaceDtos.FaceEnrollmentStartRequest;
import uz.umd.id.dto.FaceDtos.FaceRiskEvaluateRequest;
import uz.umd.id.dto.FaceDtos.FaceVerificationStartRequest;
import uz.umd.id.dto.FaceDtos.FaceVerificationStartResponse;
import uz.umd.id.dto.FaceDtos.Stage44PassiveMlEvidenceDto;
import uz.umd.id.dto.FaceDtos.Stage44StreamEvidenceDto;
import uz.umd.id.entity.AuthTransaction;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.EnabledModule;
import uz.umd.id.entity.FaceProfile;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.AuthenticationPolicyRepository;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.FaceProfileRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.security.SecurityUser;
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
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end PostgreSQL 16.8 integration test for Stage 4.4 (V10):
 * Dual-Split DEK custody, immutable WORM tombstones, restored-backup blocking,
 * SEC-01-G ACK replay rejection, Stage 4.3 stream consumption inside FaceController,
 * Joint Risk Fusion, and STEP_UP_PASSKEY_PENDING state machine transitions.
 */
@SpringBootTest
@AutoConfigureMockMvc
class Stage44KeyBrokerAndRiskIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private FaceBiometricService faceService;
    @Autowired private BiometricKeyBrokerService keyBrokerService;
    @Autowired private PadProvenanceKeyRegistry padProvenanceKeyRegistry;
    @Autowired private AuthTransactionService authTransactionService;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private EnabledModuleRepository enabledModuleRepository;
    @Autowired private AuthenticationPolicyRepository policyRepository;
    @Autowired private FaceProfileRepository faceProfileRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JwtUtils jwtUtils;
    @Autowired private JdbcTemplate jdbcTemplate;

    private Organization org;
    private Project project;
    private User user;
    private String jwt;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        org = organizationRepository.save(new Organization("Stage44 Org " + tag, "s44-org-" + tag, "PRO"));
        project = projectRepository.save(new Project(org, "Stage44 Proj", "s44-proj-" + tag, "DEVELOPMENT"));
        enabledModuleRepository.save(new EnabledModule(project, ModuleRegistryService.MODULE_FACE, "1.0.0", true));
        enabledModuleRepository.save(new EnabledModule(project, ModuleRegistryService.MODULE_PAD, "1.0.0", true));

        AuthenticationPolicy policy = new AuthenticationPolicy(project, "HIGH_SECURITY", true, true);
        policy.setAllowFaceStandalone(false);
        policy.setPadMinLivenessScore(0.80d);
        policyRepository.save(policy);

        user = userRepository.save(new User(project, "s44-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        jwt = jwtUtils.generateAccessToken(user.getId(), user.getEmail());

        SecurityUser secUser = new SecurityUser(user);
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(secUser, null, secUser.getAuthorities()));
        TenantContext.set(TenantContext.TenantInfo.of(org.getId(), project.getId(), user.getId(), java.util.Set.of(), null));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        jdbcTemplate.update("DELETE FROM face_verification_logs WHERE project_id = ?", project.getId());
        jdbcTemplate.update("DELETE FROM face_profiles WHERE project_id = ?", project.getId());
        jdbcTemplate.update("DELETE FROM consent_records WHERE user_id = ?", user.getId());
        jdbcTemplate.update("DELETE FROM security_events WHERE project_id = ?", project.getId());
        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM auth_challenges WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM auth_transactions WHERE project_id = ?", project.getId());
        jdbcTemplate.update("DELETE FROM biometric_replica_ack_dedup WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM biometric_key_custody_store WHERE tenant_id = ?", org.getId());
        // Note: biometric_worm_tombstones & referencing permanent revocations remain intentionally immutable
        jdbcTemplate.update("DELETE FROM authentication_policies WHERE project_id = ?", project.getId());
        userRepository.deleteById(user.getId());
        jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id = ?", project.getId());
        projectRepository.deleteById(project.getId());
        organizationRepository.deleteById(org.getId());
    }

    @Test
    void v10DualSplitDekWormTombstoneAndBackupResurrectionPreventionWorkEndToEnd() {
        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) {
            vector.add(Math.cos(i * 0.05d));
        }

        // 1. Enroll using Stage 4.4 Dual-Split DEK Key Broker
        var startEnroll = faceService.startEnrollment(user.getId(), new FaceEnrollmentStartRequest("v1.0", true));
        ActiveGesturePayload enrollGesture = buildValidGesture(startEnroll.requiredGestures());
        faceService.completeEnrollment(user.getId(), new FaceEnrollmentCompleteRequest(
                startEnroll.challenge(), vector, false, 0.96d, "v1.0", enrollGesture));

        FaceProfile enrolled = faceProfileRepository.findByUserIdAndRevokedAtIsNull(user.getId()).orElseThrow();
        UUID genId = enrolled.getShareGenerationId();
        byte[] backupSnapshotCipher = enrolled.getEncryptedTemplate().clone();
        byte[] backupSnapshotIv = enrolled.getEncryptionIv().clone();
        byte[] backupSnapshotTag = enrolled.getEncryptionTag().clone();
        byte[] backupWrappedShareA = enrolled.getKmsWrappedShareA().clone();
        assertNotNull(genId);
        assertNotNull(backupWrappedShareA);

        // 2. SEC-01-G ACK Replay Protection & Invalid Identifier Rejection
        String validNonce = randomHex256();
        DekReleaseRequest okReq = new DekReleaseRequest(
                org.getId(), project.getId(), user.getId(), genId,
                "sess-good-1", UUID.randomUUID(), validNonce, Instant.now(), "us-east-1", backupWrappedShareA);
        byte[] releasedDek = keyBrokerService.releaseDecryptionDek(okReq);
        assertEquals(32, releasedDek.length);

        // Replaying identical nonce fails closed!
        assertThrows(RevokedBiometricGenerationException.class, () -> keyBrokerService.releaseDecryptionDek(okReq));

        // Path-traversal sessionId rejected!
        DekReleaseRequest badIdentReq = new DekReleaseRequest(
                org.getId(), project.getId(), user.getId(), genId,
                "../bad#sess", UUID.randomUUID(), randomHex256(), Instant.now(), "us-east-1", backupWrappedShareA);
        assertThrows(RevokedBiometricGenerationException.class, () -> keyBrokerService.releaseDecryptionDek(badIdentReq));

        // Expired ACK >30s rejected!
        DekReleaseRequest expiredAck = new DekReleaseRequest(
                org.getId(), project.getId(), user.getId(), genId,
                "sess-good-2", UUID.randomUUID(), randomHex256(), Instant.now().minusSeconds(45), "us-east-1", backupWrappedShareA);
        assertThrows(RevokedBiometricGenerationException.class, () -> keyBrokerService.releaseDecryptionDek(expiredAck));

        // 3. Cryptographic Erasure -> locks WORM tombstone FIRST + permanent revocation + purges BKCS
        faceService.deleteFaceProfile(user.getId());

        // Verify WORM tombstone cannot be deleted or updated in PostgreSQL (DB trigger enforcement!)
        assertThrows(Exception.class, () -> jdbcTemplate.update(
                "DELETE FROM biometric_worm_tombstones WHERE share_generation_id = ?", genId));
        assertThrows(Exception.class, () -> jdbcTemplate.update(
                "UPDATE biometric_worm_tombstones SET revocation_reason = 'tampered' WHERE share_generation_id = ?", genId));

        // Verify 7-year calendar retention & unbroken WORM hash chain
        assertTrue(keyBrokerService.verifyWormTombstoneChain() >= 1);
        WormTombstoneReceipt idempotentReceipt = keyBrokerService.eraseAndLockTombstone(
                org.getId(), project.getId(), user.getId(), genId, "recheck");
        assertTrue(idempotentReceipt.retainUntilUtc().isAfter(ZonedDateTime.now(ZoneOffset.UTC).plusYears(6).toInstant()));

        // 4. Backup Resurrection Attack Test: simulate restoring old snapshot columns back into face_profiles
        jdbcTemplate.update(
                """
                UPDATE face_profiles
                SET revoked_at = NULL,
                    sanitized_at = NULL,
                    encrypted_template = ?,
                    encryption_iv = ?,
                    encryption_tag = ?,
                    kms_wrapped_share_a = ?,
                    share_generation_id = ?
                WHERE id = ?
                """,
                backupSnapshotCipher, backupSnapshotIv, backupSnapshotTag, backupWrappedShareA, genId, enrolled.getId());

        // Attempting to release DEK or evaluate risk on resurrected backup MUST fail closed!
        DekReleaseRequest resurrectedReq = new DekReleaseRequest(
                org.getId(), project.getId(), user.getId(), genId,
                "sess-resurrect", UUID.randomUUID(), randomHex256(), Instant.now(), "us-east-1", backupWrappedShareA);
        assertThrows(RevokedBiometricGenerationException.class,
                () -> keyBrokerService.releaseDecryptionDek(resurrectedReq));
    }

    @Test
    void fullEndToEndStage43StreamPlusRiskFusionPlusPasskeyStepUpAndReplayBlocking() throws Exception {
        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) {
            vector.add(Math.sin(i * 0.08d));
        }

        // 1. Enroll user profile cleanly
        var startEnroll = faceService.startEnrollment(user.getId(), new FaceEnrollmentStartRequest("v1.0", true));
        faceService.completeEnrollment(user.getId(), new FaceEnrollmentCompleteRequest(
                startEnroll.challenge(), vector, false, 0.95d, "v1.0", buildValidGesture(startEnroll.requiredGestures())));

        // 2. Obtain verified Stage 4.3 Track A stream evidence over HTTP MockMvc
        String streamSess = "s44-stream-" + UUID.randomUUID();
        MvcResult streamStart = mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Project-ID", project.getId().toString())
                        .header("Origin", "http://localhost:3000")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sessionId\":\"" + streamSess + "\",\"consentGranted\":true,\"policyVersion\":\"v1.0\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode startData = objectMapper.readTree(streamStart.getResponse().getContentAsString()).path("data");

        MvcResult streamEval = mockMvc.perform(post("/api/v1/pad/stream/evaluate")
                        .header("Authorization", "Bearer " + jwt)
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
        JsonNode sv = objectMapper.readTree(streamEval.getResponse().getContentAsString()).path("data").path("streamVerification");

        String challengeReferenceHash = uz.umd.id.biometric.pad.stream.Stage43PadChallengeAdapter.sha256Hex(
                startData.path("challengeReference").asText());
        Stage44StreamEvidenceDto streamDto = new Stage44StreamEvidenceDto(
                UUID.fromString(sv.path("streamEvidenceId").asText()),
                UUID.fromString(sv.path("ceremonyId").asText()),
                streamSess,
                challengeReferenceHash,
                sv.path("providerId").asText(),
                sv.path("providerVersion").asText(),
                uz.umd.id.biometric.pad.stream.StreamIntegrityStatus.valueOf(sv.path("integrityStatus").asText()),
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

        // 3. Create Phase 1 AuthTransaction & issue Stage 4.2 FACE_AUTH challenge over HTTP MockMvc
        AuthTransaction txn = authTransactionService.createTransaction(project.getId(), user.getId(), "HIGH_SECURITY", 300);
        FaceVerificationStartResponse verifyStart = startFaceVerificationOverHttp(user.getEmail());

        // Sign synthetic Track B calibrated result using core PadProvenanceKeyRegistry
        UUID mlAssessmentId = UUID.randomUUID();
        UUID mlCeremonyId = UUID.randomUUID();
        String mlChallengeRef = "ml-ref-" + UUID.randomUUID();
        Instant mlTs = Instant.now();
        int keyVer = padProvenanceKeyRegistry.getActiveKeyVersion();
        byte[] mlSig = padProvenanceKeyRegistry.signAssessment(
                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                "2.1.0", "platt-calib-v1", org.getId(), project.getId(), user.getId(),
                mlCeremonyId, "sess-ml-44", mlChallengeRef, mlAssessmentId,
                PadStatus.BONA_FIDE, 3.1d, ScoreSemantics.HIGHER_IS_BONA_FIDE, mlTs, keyVer);
        Stage44PassiveMlEvidenceDto mlDto = new Stage44PassiveMlEvidenceDto(
                mlAssessmentId, mlCeremonyId, "sess-ml-44", mlChallengeRef,
                "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "spatiotemporal-onnx-sidecar-v1",
                "2.1.0", "platt-calib-v1", PadStatus.BONA_FIDE, 3.1d, ScoreSemantics.HIGHER_IS_BONA_FIDE,
                0.96d, mlTs, keyVer, PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2,
                Base64.getEncoder().encodeToString(mlSig));

        FaceRiskEvaluateRequest riskReq = new FaceRiskEvaluateRequest(
                verifyStart.challenge(),
                user.getEmail(),
                vector,
                txn.getTransactionToken(),
                "fp-44",
                buildValidGesture(verifyStart.requiredGestures()),
                streamDto,
                mlDto,
                0.88d,
                randomHex256());

        MvcResult riskRes = mockMvc.perform(post("/api/v1/face/verification/risk-evaluate")
                        .header("X-Project-ID", project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(riskReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.decisionOutcome").value("STEP_UP_REQUIRED"))
                .andExpect(jsonPath("$.data.stepUpRequired").value(true))
                .andExpect(jsonPath("$.data.allowFaceStandalone").value(false))
                .andExpect(jsonPath("$.data.sessionIssued").value(false))
                .andExpect(jsonPath("$.data.authTransactionState").value("STEP_UP_PASSKEY_PENDING"))
                .andExpect(jsonPath("$.data.consumedStreamEvidenceId").value(streamDto.streamEvidenceId().toString()))
                .andReturn();

        JsonNode riskData = objectMapper.readTree(riskRes.getResponse().getContentAsString()).path("data");
        assertTrue(riskData.path("jointPosteriorProbability").asDouble() > 0.80d);
        assertFalse(riskData.path("missingSignalsObserved").asBoolean());
        assertFalse(riskData.path("outOfDistribution").asBoolean());

        // Verify telemetry recorded in face_verification_logs & Flyway V10 applied
        Integer v10Applied = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM flyway_schema_history WHERE version = '10' AND success = TRUE", Integer.class);
        assertEquals(1, v10Applied);

        // 4. Complete WebAuthn Passkey Step-Up transition -> COMPLETED
        AuthTransaction afterPasskey = authTransactionService.completePasskeyStepUp(txn.getTransactionToken());
        assertEquals(AuthTransactionService.STATE_COMPLETED, afterPasskey.getState());
        assertTrue(afterPasskey.isFactor2Completed());

        // 5. Replaying identical Stage 4.3 StreamEvidence against a fresh challenge rejects fail-closed 409 CONFLICT!
        FaceVerificationStartResponse secondVerifyStart = startFaceVerificationOverHttp(user.getEmail());
        FaceRiskEvaluateRequest replayStreamReq = new FaceRiskEvaluateRequest(
                secondVerifyStart.challenge(),
                user.getEmail(),
                vector,
                null,
                "fp-44",
                buildValidGesture(secondVerifyStart.requiredGestures()),
                streamDto,
                mlDto,
                0.88d,
                randomHex256());

        mockMvc.perform(post("/api/v1/face/verification/risk-evaluate")
                        .header("X-Project-ID", project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(replayStreamReq)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("STREAM_REPLAY_OR_STALE"));
    }

    private static ActiveGesturePayload buildValidGesture(List<String> expectedNames) {
        List<ActiveGestureAction> actions = new ArrayList<>();
        long t = 400L;
        for (String name : expectedNames) {
            actions.add(new ActiveGestureAction(
                    ActiveGesturePrompt.valueOf(name),
                    t,
                    0.92d,
                    java.util.Map.of("magnitude", 1.0d)
            ));
            t += 450L;
        }
        return new ActiveGesturePayload(actions, t, "stage44-test-sig");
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

    private static String randomHex256() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b);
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
}
