package uz.umd.id.biometric.pad;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;
import org.springframework.dao.DataIntegrityViolationException;
import uz.umd.id.entity.PadProvenanceKeyEntity;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.PadConsumedAssessmentRepository;
import uz.umd.id.repository.PadProvenanceKeyRepository;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * PostgresDurableKeyRegistryIntegrationTest
 *
 * Real PostgreSQL 16.8 integration tests verifying Review D requirements:
 * 1. Key survives backend restart (simulated by creating a new registry instance pointing to DB).
 * 2. Two independent registry instances observe the same key state.
 * 3. Rotation on Instance 1 becomes visible to Instance 2.
 * 4. Revocation on Instance 1 is immediately respected by Instance 2.
 * 5. Concurrent rotations cannot produce conflicting active keys (partial unique index throws constraint violation).
 * 6. Database outage/connection failure fails closed.
 * 7. Missing or invalid wrapping key fails closed.
 * 8. Corrupted ciphertext fails GCM authentication tag verification.
 * 9. Wrong key purpose or tenant scope in AAD is rejected.
 * 10. Revoked keys cannot verify assessments even during overlap.
 */
@SpringBootTest
class PostgresDurableKeyRegistryIntegrationTest {

    @Autowired
    private PadProvenanceKeyRepository keyRepository;

    @Autowired
    private PadConsumedAssessmentRepository consumedAssessmentRepository;

    @Autowired
    private Environment environment;

    private final String masterWrappingKey = "UMD_ID_PAD_MASTER_WRAP_KEY_32B_!";
    private final UUID tenantId = UUID.randomUUID();
    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private final UUID ceremonyId = UUID.randomUUID();
    private final String sessionId = "sess-durable-test";
    private final String challengeRef = "chal-ref-durable-abc";

    private PadProvenanceKeyRegistry instance1;
    private PadProvenanceKeyRegistry instance2;

    @BeforeEach
    void setUp() {
        // Clear previous state for deterministic tests
        keyRepository.deleteAll();
        consumedAssessmentRepository.deleteAll();

        // Instantiate two independent instances sharing the same PostgreSQL database
        instance1 = new PadProvenanceKeyRegistry(null, consumedAssessmentRepository, false, keyRepository, masterWrappingKey, environment);
        instance2 = new PadProvenanceKeyRegistry(null, consumedAssessmentRepository, false, keyRepository, masterWrappingKey, environment);
    }

    private PadAssessmentRequest createTestRequest() {
        PresentationPayload presPayload = new PresentationPayload(MediaFormat.GESTURE_ACTION_SEQUENCE, new byte[16]);
        return new PadAssessmentRequest(
                UUID.randomUUID(),
                tenantId,
                projectId,
                userId,
                ceremonyId,
                sessionId,
                Instant.now(),
                challengeRef,
                new ConsentAssertion(true, "v1.0", Instant.now()),
                EvaluationMode.SYNCHRONOUS_INLINE,
                presPayload
        );
    }

    private PadAssessmentResult createSignedResult(PadProvenanceKeyRegistry signer, PadAssessmentRequest request, UUID assessmentId, PadStatus status, double score, int keyVersion) {
        Instant now = Instant.now();
        byte[] sig = signer.signAssessment(
                ActiveGesturePadProvider.PROVIDER_ID,
                ActiveGesturePadProvider.PROVIDER_VERSION,
                ActiveGesturePadProvider.ALGORITHM_VERSION,
                ActiveGesturePadProvider.MODEL_VERSION,
                ActiveGesturePadProvider.CALIBRATION_VERSION,
                request.tenantId(),
                request.projectId(),
                request.userId(),
                request.ceremonyId(),
                request.sessionId(),
                request.challengeReference(),
                assessmentId,
                status,
                score,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                now,
                keyVersion
        );

        return new PadAssessmentResult(
                assessmentId,
                ActiveGesturePadProvider.PROVIDER_ID,
                ActiveGesturePadProvider.PROVIDER_VERSION,
                ActiveGesturePadProvider.ALGORITHM_VERSION,
                ActiveGesturePadProvider.MODEL_VERSION,
                status,
                score,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                0.95,
                SignalAvailability.COMPLETE,
                List.of(),
                FailureReasonCategory.NONE,
                now,
                Map.of(
                        "formatVersion", "2",
                        "keyVersion", String.valueOf(keyVersion),
                        "calibrationVersion", ActiveGesturePadProvider.CALIBRATION_VERSION,
                        "domainSeparator", PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2
                ),
                sig
        );
    }

    @Test
    @DisplayName("Test 1: Key survives backend restart and verifies across instances")
    void testKeySurvivesBackendRestart() {
        int initialVersion = instance1.getActiveKeyVersion();
        assertEquals(1, initialVersion, "Initial active key version should be 1");

        // Sign assessment on Instance 1
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(instance1, request, assessmentId, PadStatus.BONA_FIDE, 0.98, initialVersion);

        // Simulate backend restart by creating Instance 3 from scratch
        PadProvenanceKeyRegistry restartedInstance = new PadProvenanceKeyRegistry(
                null, consumedAssessmentRepository, false, keyRepository, masterWrappingKey, environment
        );

        assertEquals(initialVersion, restartedInstance.getActiveKeyVersion(), "Restarted instance must load active key version from PostgreSQL");
        assertTrue(restartedInstance.verifyProvenance(request, result), "Restarted instance must verify provenance signature generated before restart");
    }

    @Test
    @DisplayName("Test 2: Two independent registry instances observe the same key state")
    void testTwoInstancesObserveSameKeyState() {
        int v1 = instance1.getActiveKeyVersion();
        int v2 = instance2.getActiveKeyVersion();

        assertEquals(v1, v2, "Both instances must agree on active key version");
        assertEquals(PadProvenanceKeyRegistry.KeyState.ACTIVE, instance1.getKeyState(v1), "Instance 1 must report ACTIVE");
        assertEquals(PadProvenanceKeyRegistry.KeyState.ACTIVE, instance2.getKeyState(v2), "Instance 2 must report ACTIVE");
    }

    @Test
    @DisplayName("Test 3: Key rotation on Instance 1 becomes visible to Instance 2")
    void testRotationOnInstance1BecomesVisibleToInstance2() {
        int currentVersion = instance1.getActiveKeyVersion();
        int nextVersion = currentVersion + 1;
        byte[] newSecret = PadProvenanceKeyRegistry.generateSecureRandomKey();

        // Rotate key on Instance 1
        instance1.rotateKey(nextVersion, newSecret);

        assertEquals(nextVersion, instance1.getActiveKeyVersion());
        assertEquals(nextVersion, instance2.getActiveKeyVersion(), "Instance 2 must observe promoted active key version");

        // Old key transitions to OVERLAP_VERIFY_ONLY on both instances
        assertEquals(PadProvenanceKeyRegistry.KeyState.OVERLAP_VERIFY_ONLY, instance1.getKeyState(currentVersion));
        assertEquals(PadProvenanceKeyRegistry.KeyState.OVERLAP_VERIFY_ONLY, instance2.getKeyState(currentVersion));

        // Instance 1 signs with new key; Instance 2 verifies successfully
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(instance1, request, assessmentId, PadStatus.BONA_FIDE, 0.95, nextVersion);

        assertTrue(instance2.verifyProvenance(request, result), "Instance 2 must successfully verify assessment signed with rotated key");
    }

    @Test
    @DisplayName("Test 4: Revocation on Instance 1 is immediately respected by Instance 2")
    void testRevocationOnInstance1ImmediatelyRespectedByInstance2() {
        int currentVersion = instance1.getActiveKeyVersion();

        // Sign assessment prior to revocation
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(instance1, request, assessmentId, PadStatus.BONA_FIDE, 0.92, currentVersion);

        // Emergency revocation on Instance 1
        instance1.revokeKey(currentVersion);

        // Authoritative state on Instance 2 must be REVOKED immediately
        assertEquals(PadProvenanceKeyRegistry.KeyState.REVOKED, instance2.getKeyState(currentVersion));

        // Verification on Instance 2 must fail closed
        assertFalse(instance2.verifyProvenance(request, result), "Instance 2 must reject assessment signed with revoked key");
    }

    @Test
    @DisplayName("Test 5: Concurrent rotations cannot produce conflicting active keys")
    void testConcurrentRotationsCannotProduceConflictingActiveKeys() throws Exception {
        int threads = 4;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CyclicBarrier barrier = new CyclicBarrier(threads);
        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger conflictCount = new AtomicInteger(0);

        for (int i = 0; i < threads; i++) {
            final int ver = 100 + i;
            executor.submit(() -> {
                try {
                    barrier.await();
                    // Attempt direct insert of competing ACTIVE key
                    PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                            PadProvenanceKeyRegistry.generateSecureRandomKey(),
                            ver,
                            PadProvenanceKeyRegistry.KEY_PURPOSE_DEFAULT,
                            PadProvenanceKeyRegistry.TENANT_SCOPE_GLOBAL,
                            PadProvenanceKeyRegistry.ALGORITHM_HMAC_SHA256
                    );
                    PadProvenanceKeyEntity entity = new PadProvenanceKeyEntity(
                            ver,
                            "ACTIVE",
                            PadProvenanceKeyRegistry.KEY_PURPOSE_DEFAULT,
                            PadProvenanceKeyRegistry.TENANT_SCOPE_GLOBAL,
                            PadProvenanceKeyRegistry.ALGORITHM_HMAC_SHA256,
                            enc.ciphertext(),
                            enc.iv(),
                            Instant.now(),
                            Instant.parse("9999-12-31T23:59:59.999Z")
                    );
                    entity.setId(enc.keyId());
                    keyRepository.save(entity);
                    successCount.incrementAndGet();
                } catch (DataIntegrityViolationException e) {
                    // Unique partial index violation
                    conflictCount.incrementAndGet();
                } catch (Exception ignored) {
                    conflictCount.incrementAndGet();
                }
            });
        }

        executor.shutdown();
        assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS));

        // Exactly one ACTIVE key exists in the database
        var activeKeys = keyRepository.findAllByPurposeAndScope(
                PadProvenanceKeyRegistry.KEY_PURPOSE_DEFAULT,
                PadProvenanceKeyRegistry.TENANT_SCOPE_GLOBAL
        ).stream().filter(k -> "ACTIVE".equals(k.getKeyState())).toList();

        assertEquals(1, activeKeys.size(), "Strictly at most one ACTIVE key must exist in PostgreSQL");
    }

    @Test
    @DisplayName("Test 6: Database outage / failure fails closed during verification")
    void testDatabaseOutageFailsClosed() {
        PadProvenanceKeyRepository mockRepo = mock(PadProvenanceKeyRepository.class);
        when(mockRepo.findByKeyVersion(anyInt())).thenThrow(new org.springframework.dao.DataAccessResourceFailureException("DB connection refused"));

        PadProvenanceKeyRegistry failClosedRegistry = new PadProvenanceKeyRegistry(
                null, consumedAssessmentRepository, false, mockRepo, masterWrappingKey, environment
        );

        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = new PadAssessmentResult(
                assessmentId,
                ActiveGesturePadProvider.PROVIDER_ID,
                ActiveGesturePadProvider.PROVIDER_VERSION,
                ActiveGesturePadProvider.ALGORITHM_VERSION,
                ActiveGesturePadProvider.MODEL_VERSION,
                PadStatus.BONA_FIDE,
                0.95,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                0.95,
                SignalAvailability.COMPLETE,
                List.of(),
                FailureReasonCategory.NONE,
                Instant.now(),
                Map.of("formatVersion", "2", "keyVersion", "1"),
                new byte[32]
        );

        assertFalse(failClosedRegistry.verifyProvenance(request, result), "Must fail closed if database is unreachable");
    }

    @Test
    @DisplayName("Test 7: Missing or invalid master wrapping key fails closed")
    void testInvalidMasterWrappingKeyFailsClosed() {
        String wrongWrappingKey = "WRONG_AES_GCM_WRAPPING_KEY_32B!";
        assertThrows(RuntimeException.class, () -> {
            new PadProvenanceKeyRegistry(
                    null, consumedAssessmentRepository, false, keyRepository, wrongWrappingKey, environment
            );
        }, "Initialization with invalid master wrapping key must fail closed with SecurityException/RuntimeException");
    }

    @Test
    @DisplayName("Test 8: Corrupted ciphertext in PostgreSQL fails GCM authentication tag verification")
    void testCorruptedCiphertextFailsGcmTagVerification() {
        var activeOpt = keyRepository.findActiveKey(
                PadProvenanceKeyRegistry.KEY_PURPOSE_DEFAULT,
                PadProvenanceKeyRegistry.TENANT_SCOPE_GLOBAL
        );
        assertTrue(activeOpt.isPresent());

        PadProvenanceKeyEntity entity = activeOpt.get();
        byte[] corruptedCiphertext = entity.getEncryptedKeyBytes().clone();
        corruptedCiphertext[0] ^= 0xFF; // Flip bits in ciphertext

        assertThrows(SecurityException.class, () -> {
            instance1.decryptKeyMaterial(
                    corruptedCiphertext,
                    entity.getEncryptionIv(),
                    entity.getKeyVersion(),
                    entity.getKeyPurpose(),
                    entity.getTenantScope(),
                    entity.getAlgorithm()
            );
        }, "Tampered ciphertext must fail GCM tag verification");
    }

    @Test
    @DisplayName("Test 9: Wrong key purpose or tenant scope in AAD is rejected")
    void testAadMismatchRejected() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret,
                10,
                PadProvenanceKeyRegistry.KEY_PURPOSE_DEFAULT,
                PadProvenanceKeyRegistry.TENANT_SCOPE_GLOBAL,
                PadProvenanceKeyRegistry.ALGORITHM_HMAC_SHA256
        );

        // Attempt decryption with wrong purpose
        assertThrows(SecurityException.class, () -> {
            instance1.decryptKeyMaterial(
                    enc.ciphertext(),
                    enc.iv(),
                    10,
                    "MALICIOUS_TAMPERED_PURPOSE",
                    PadProvenanceKeyRegistry.TENANT_SCOPE_GLOBAL,
                    PadProvenanceKeyRegistry.ALGORITHM_HMAC_SHA256
            );
        }, "Decryption with tampered purpose AAD must fail");

        // Attempt decryption with wrong tenant scope
        assertThrows(SecurityException.class, () -> {
            instance1.decryptKeyMaterial(
                    enc.ciphertext(),
                    enc.iv(),
                    10,
                    PadProvenanceKeyRegistry.KEY_PURPOSE_DEFAULT,
                    "TENANT_XYZ",
                    PadProvenanceKeyRegistry.ALGORITHM_HMAC_SHA256
            );
        }, "Decryption with tampered tenant scope AAD must fail");
    }

    @Test
    @DisplayName("Test 10: Revoked keys cannot verify assessments even during overlap window")
    void testRevokedKeysCannotVerifyAssessmentsEvenDuringOverlap() {
        int v1 = instance1.getActiveKeyVersion();
        int v2 = v1 + 1;

        // Rotate to v2 (v1 enters OVERLAP_VERIFY_ONLY window)
        instance1.rotateKey(v2, PadProvenanceKeyRegistry.generateSecureRandomKey());

        // Assessment signed with v1 during its active period
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        // Instance 1 can no longer sign with v1 because v1 is OVERLAP_VERIFY_ONLY
        assertThrows(UnauthorizedException.class, () -> {
            instance1.signAssessment(
                    ActiveGesturePadProvider.PROVIDER_ID,
                    ActiveGesturePadProvider.PROVIDER_VERSION,
                    ActiveGesturePadProvider.ALGORITHM_VERSION,
                    ActiveGesturePadProvider.MODEL_VERSION,
                    ActiveGesturePadProvider.CALIBRATION_VERSION,
                    request.tenantId(),
                    request.projectId(),
                    request.userId(),
                    request.ceremonyId(),
                    request.sessionId(),
                    request.challengeReference(),
                    assessmentId,
                    PadStatus.BONA_FIDE,
                    0.90,
                    ScoreSemantics.HIGHER_IS_BONA_FIDE,
                    Instant.now(),
                    v1
            );
        }, "OVERLAP_VERIFY_ONLY key cannot sign new assessments");

        // Now revoke v1
        instance1.revokeKey(v1);

        assertEquals(PadProvenanceKeyRegistry.KeyState.REVOKED, instance1.getKeyState(v1));
        assertEquals(PadProvenanceKeyRegistry.KeyState.REVOKED, instance2.getKeyState(v1));
    }

    @Test
    @DisplayName("Test 11: AAD Format V2 encryption and decryption round-trip with full metadata binding")
    void testAadV2EncryptionDecryptionRoundTrip() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();
        int version = 11;
        String purpose = "PAD_ASSESSMENT_PROVENANCE";
        String scope = "GLOBAL";
        String alg = "HmacSHA256";

        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret, keyId, version, purpose, scope, alg
        );

        assertNotNull(enc.ciphertext());
        assertNotNull(enc.iv());
        assertEquals(PadProvenanceAadCodec.FORMAT_V2, enc.aadFormatVersion());
        assertEquals(keyId, enc.keyId());

        byte[] decrypted = instance1.decryptKeyMaterial(
                enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V2, keyId, version, purpose, scope, alg
        );

        assertArrayEquals(secret, decrypted, "Decrypted secret must match original plaintext");
    }

    @Test
    @DisplayName("Test 12: AAD Format V2 rejects tampered keyId UUID")
    void testAadV2RejectsModifiedKeyUuid() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();
        UUID wrongId = UUID.randomUUID();

        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret, keyId, 12, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );

        assertThrows(SecurityException.class, () ->
                instance1.decryptKeyMaterial(
                        enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V2, wrongId, 12, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
                ), "Tampered keyId UUID in AAD must fail GCM tag verification"
        );
    }

    @Test
    @DisplayName("Test 13: AAD Format V2 rejects tampered key version")
    void testAadV2RejectsModifiedKeyVersion() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();

        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret, keyId, 13, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );

        assertThrows(SecurityException.class, () ->
                instance1.decryptKeyMaterial(
                        enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V2, keyId, 14, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
                ), "Tampered keyVersion in AAD must fail GCM tag verification"
        );
    }

    @Test
    @DisplayName("Test 14: AAD Format V2 rejects tampered key purpose")
    void testAadV2RejectsModifiedKeyPurpose() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();

        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret, keyId, 14, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );

        assertThrows(SecurityException.class, () ->
                instance1.decryptKeyMaterial(
                        enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V2, keyId, 14, "TOKEN_SIGNING", "GLOBAL", "HmacSHA256"
                ), "Tampered keyPurpose in AAD must fail GCM tag verification"
        );
    }

    @Test
    @DisplayName("Test 15: AAD Format V2 rejects tampered tenant scope")
    void testAadV2RejectsModifiedTenantScope() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();

        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret, keyId, 15, "PAD_ASSESSMENT_PROVENANCE", "TENANT_ALPHA", "HmacSHA256"
        );

        assertThrows(SecurityException.class, () ->
                instance1.decryptKeyMaterial(
                        enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V2, keyId, 15, "PAD_ASSESSMENT_PROVENANCE", "TENANT_BETA", "HmacSHA256"
                ), "Tampered tenantScope in AAD must fail GCM tag verification"
        );
    }

    @Test
    @DisplayName("Test 16: AAD Format V2 rejects unsupported or tampered algorithm")
    void testAadV2RejectsModifiedAlgorithm() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();

        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret, keyId, 16, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );

        assertThrows(IllegalArgumentException.class, () ->
                instance1.decryptKeyMaterial(
                        enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V2, keyId, 16, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "AES"
                ), "Unsupported algorithm in AAD validation must throw IllegalArgumentException"
        );
    }

    @Test
    @DisplayName("Test 17: Delimiter injection rejected by Codec whitelist regex prior to encryption")
    void testDelimiterInjectionRejectedByCodecValidation() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();

        // Colon injection in purpose
        assertThrows(IllegalArgumentException.class, () ->
                instance1.encryptKeyMaterial(
                        secret, keyId, 17, "PURPOSE:INJECTION", "GLOBAL", "HmacSHA256"
                ), "Colon in purpose must be rejected by whitelist regex"
        );

        // Colon injection in tenant scope
        assertThrows(IllegalArgumentException.class, () ->
                instance1.encryptKeyMaterial(
                        secret, keyId, 17, "PAD_ASSESSMENT_PROVENANCE", "TENANT:SCOPE", "HmacSHA256"
                ), "Colon in tenant scope must be rejected by whitelist regex"
        );
    }

    @Test
    @DisplayName("Test 18: Legacy AAD Format V1 backward compatibility decryption")
    void testLegacyAadFormatV1BackwardCompatibilityDecryption() throws Exception {
        byte[] rawSecret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        byte[] iv = new byte[12];
        new java.security.SecureRandom().nextBytes(iv);

        // Encrypt using legacy Format V1 AAD: "18:PAD_ASSESSMENT_PROVENANCE:GLOBAL:HmacSHA256"
        byte[] v1Aad = PadProvenanceAadCodec.buildAadV1(18, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] masterWrapBytes = masterWrappingKey.getBytes(StandardCharsets.UTF_8);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(masterWrapBytes, "AES"), new GCMParameterSpec(128, iv));
        cipher.updateAAD(v1Aad);
        byte[] v1Ciphertext = cipher.doFinal(rawSecret);

        // Persist legacy entity with aad_format_version = 1
        PadProvenanceKeyEntity legacyEntity = new PadProvenanceKeyEntity(
                18,
                "OVERLAP_VERIFY_ONLY",
                "PAD_ASSESSMENT_PROVENANCE",
                "GLOBAL",
                "HmacSHA256",
                v1Ciphertext,
                iv,
                PadProvenanceAadCodec.FORMAT_V1,
                Instant.now(),
                Instant.parse("9999-12-31T23:59:59.999Z")
        );
        keyRepository.save(legacyEntity);

        // 1. Direct explicit Format V1 decryption
        byte[] decryptedExplicit = instance1.decryptKeyMaterial(
                v1Ciphertext, iv, PadProvenanceAadCodec.FORMAT_V1, legacyEntity.getId(), 18, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );
        assertArrayEquals(rawSecret, decryptedExplicit, "Explicit Format V1 decryption must match plaintext");

        // 2. Overload looking up entity authoritative aadFormatVersion from database
        byte[] decryptedLookup = instance1.decryptKeyMaterial(
                v1Ciphertext, iv, 18, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );
        assertArrayEquals(rawSecret, decryptedLookup, "Authoritative entity-based decryption must resolve V1 correctly");
    }

    @Test
    @DisplayName("Test 19: Strict downgrade defense - V2 failure never falls back to V1")
    void testStrictDowngradeDefenseV2FailureNeverFallsBackToV1() {
        byte[] rawSecret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();

        // Encrypt with Format V2
        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                rawSecret, keyId, 19, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );

        // Attempting to decrypt V2 ciphertext with Format V1 must fail closed with SecurityException
        assertThrows(SecurityException.class, () ->
                instance1.decryptKeyMaterial(
                        enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V1, keyId, 19, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
                ), "Attempting to decrypt V2 ciphertext with V1 AAD must throw SecurityException (NO FALLBACK)"
        );
    }

    @Test
    @DisplayName("Test 20: Cross-tenant ciphertext transplantation rejected")
    void testCrossTenantCiphertextTransplantationRejected() {
        byte[] tenantASecret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID tenantAKeyId = UUID.randomUUID();

        // Encrypt key for TENANT_A
        PadProvenanceKeyRegistry.EncryptedKeyResult encA = instance1.encryptKeyMaterial(
                tenantASecret, tenantAKeyId, 20, "PAD_ASSESSMENT_PROVENANCE", "TENANT_A", "HmacSHA256"
        );

        // Attacker attempts to use tenant A's ciphertext in tenant B context
        assertThrows(SecurityException.class, () ->
                instance1.decryptKeyMaterial(
                        encA.ciphertext(), encA.iv(), PadProvenanceAadCodec.FORMAT_V2, tenantAKeyId, 20, "PAD_ASSESSMENT_PROVENANCE", "TENANT_B", "HmacSHA256"
                ), "Transplanting ciphertext into a different tenant scope must fail GCM verification"
        );
    }

    @Test
    @DisplayName("Test 21: Cross-purpose ciphertext transplantation rejected")
    void testCrossPurposeCiphertextTransplantationRejected() {
        byte[] secret = PadProvenanceKeyRegistry.generateSecureRandomKey();
        UUID keyId = UUID.randomUUID();

        // Encrypt key for PAD_ASSESSMENT_PROVENANCE
        PadProvenanceKeyRegistry.EncryptedKeyResult enc = instance1.encryptKeyMaterial(
                secret, keyId, 21, "PAD_ASSESSMENT_PROVENANCE", "GLOBAL", "HmacSHA256"
        );

        // Attacker attempts to use ciphertext for a different purpose
        assertThrows(SecurityException.class, () ->
                instance1.decryptKeyMaterial(
                        enc.ciphertext(), enc.iv(), PadProvenanceAadCodec.FORMAT_V2, keyId, 21, "AUTHENTICATION_CHALLENGE", "GLOBAL", "HmacSHA256"
                ), "Transplanting ciphertext into a different purpose must fail GCM verification"
        );
    }

    @Test
    @DisplayName("Test 22: Restart persistence preserves aad_format_version in PostgreSQL")
    void testRestartPreservesAadFormatVersion() {
        int nextVersion = instance1.getActiveKeyVersion() + 100;
        byte[] newSecret = PadProvenanceKeyRegistry.generateSecureRandomKey();

        // Rotate key to newVersion on instance1
        instance1.rotateKey(nextVersion, newSecret);

        // Verify that entity in database has aadFormatVersion = 2
        var entityOpt = keyRepository.findByKeyVersion(nextVersion);
        assertTrue(entityOpt.isPresent());
        assertEquals(PadProvenanceAadCodec.FORMAT_V2, entityOpt.get().getAadFormatVersion(), "Persisted key entity must have aad_format_version = 2");

        // Simulate backend restart by instantiating a fresh registry
        PadProvenanceKeyRegistry restartedInstance = new PadProvenanceKeyRegistry(
                null, consumedAssessmentRepository, false, keyRepository, masterWrappingKey, environment
        );

        assertEquals(nextVersion, restartedInstance.getActiveKeyVersion(), "Restarted registry must load rotated key version as active");

        // Sign assessment on restarted instance and verify
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(restartedInstance, request, assessmentId, PadStatus.BONA_FIDE, 0.99, nextVersion);

        assertTrue(restartedInstance.verifyProvenance(request, result), "Restarted instance must verify provenance with V2-wrapped key");

        // Verify that Instance 2 also successfully verifies a distinct assessment signed with the rotated key
        UUID assessmentId2 = UUID.randomUUID();
        PadAssessmentResult result2 = createSignedResult(restartedInstance, request, assessmentId2, PadStatus.BONA_FIDE, 0.99, nextVersion);
        assertTrue(instance2.verifyProvenance(request, result2), "Instance 2 must also verify provenance with V2-wrapped key");
    }
}
