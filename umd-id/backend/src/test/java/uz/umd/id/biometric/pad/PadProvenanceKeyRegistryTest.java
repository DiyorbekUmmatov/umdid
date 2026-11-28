package uz.umd.id.biometric.pad;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.exception.UnauthorizedException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;

class PadProvenanceKeyRegistryTest {

    private PadProvenanceKeyRegistry registry;
    private final UUID tenantId = UUID.randomUUID();
    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private final UUID ceremonyId = UUID.randomUUID();
    private final String sessionId = "sess-provenance-test";
    private final String challengeRef = "challenge-ref-sec02-abc";

    @BeforeEach
    void setUp() {
        registry = new PadProvenanceKeyRegistry();
    }

    private PadAssessmentRequest createTestRequest() {
        PresentationPayload presPayload = new PresentationPayload(MediaFormat.GESTURE_ACTION_SEQUENCE, new byte[10]);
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

    private PadAssessmentResult createSignedResult(PadAssessmentRequest request, UUID assessmentId, PadStatus status, double score, int keyVersion) {
        Instant now = Instant.now();
        byte[] sig = registry.signAssessment(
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
    @DisplayName("Provenance: Valid canonical assessment passes constant-time verification")
    void testValidAssessmentVerifiesSuccessfully() {
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(request, assessmentId, PadStatus.BONA_FIDE, 0.95, 1);

        assertTrue(registry.verifyProvenance(request, result), "Valid assessment result must verify successfully");
    }

    @Test
    @DisplayName("Tamper Resistance: Tampering with score causes provenance verification failure")
    void testTamperedScoreRejected() {
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult genuineResult = createSignedResult(request, assessmentId, PadStatus.BONA_FIDE, 0.80, 1);

        // Tamper with score: change from 0.80 to 0.99 but keep original signature
        PadAssessmentResult tamperedResult = new PadAssessmentResult(
                genuineResult.assessmentId(),
                genuineResult.providerId(),
                genuineResult.providerVersion(),
                genuineResult.algorithmVersion(),
                genuineResult.modelVersion(),
                genuineResult.status(),
                0.99, // Tampered score!
                genuineResult.scoreSemantics(),
                genuineResult.calibratedProbability(),
                genuineResult.signalAvailability(),
                genuineResult.qualityLimitations(),
                genuineResult.failureCategory(),
                genuineResult.evaluationTimestamp(),
                genuineResult.evidenceMetadata(),
                genuineResult.provenanceSignature()
        );

        assertFalse(registry.verifyProvenance(request, tamperedResult), "Tampered score must be rejected");
    }

    @Test
    @DisplayName("Tamper Resistance: Tampering with status (ATTACK_DETECTED -> BONA_FIDE) rejected")
    void testTamperedStatusRejected() {
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult genuineAttack = createSignedResult(request, assessmentId, PadStatus.ATTACK_DETECTED, 0.10, 1);

        // Attacker alters status to BONA_FIDE
        PadAssessmentResult forgedResult = new PadAssessmentResult(
                genuineAttack.assessmentId(),
                genuineAttack.providerId(),
                genuineAttack.providerVersion(),
                genuineAttack.algorithmVersion(),
                genuineAttack.modelVersion(),
                PadStatus.BONA_FIDE, // Tampered status!
                genuineAttack.rawScore(),
                genuineAttack.scoreSemantics(),
                genuineAttack.calibratedProbability(),
                genuineAttack.signalAvailability(),
                genuineAttack.qualityLimitations(),
                genuineAttack.failureCategory(),
                genuineAttack.evaluationTimestamp(),
                genuineAttack.evidenceMetadata(),
                genuineAttack.provenanceSignature()
        );

        assertFalse(registry.verifyProvenance(request, forgedResult), "Tampered status must be rejected");
    }

    @Test
    @DisplayName("Context Binding: Cross-request transplantation (different challenge) rejected")
    void testCrossChallengeTransplantationRejected() {
        PadAssessmentRequest request1 = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result1 = createSignedResult(request1, assessmentId, PadStatus.BONA_FIDE, 0.90, 1);

        // Present result1 against a different request with different challenge reference
        PresentationPayload presPayload2 = new PresentationPayload(MediaFormat.GESTURE_ACTION_SEQUENCE, new byte[10]);
        PadAssessmentRequest request2 = new PadAssessmentRequest(
                UUID.randomUUID(),
                tenantId,
                projectId,
                userId,
                ceremonyId,
                sessionId,
                Instant.now(),
                "different-challenge-reference",
                new ConsentAssertion(true, "v1.0", Instant.now()),
                EvaluationMode.SYNCHRONOUS_INLINE,
                presPayload2
        );

        assertFalse(registry.verifyProvenance(request2, result1), "Assessment cannot be transplanted to another challenge");
    }

    @Test
    @DisplayName("Replay Protection: Replaying the same assessment ID is strictly rejected")
    void testReplayAssessmentRejected() {
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(request, assessmentId, PadStatus.BONA_FIDE, 0.90, 1);

        // First verification succeeds
        assertTrue(registry.verifyProvenance(request, result), "First verification must succeed");

        // Second verification with identical assessment ID must fail due to replay detection
        assertFalse(registry.verifyProvenance(request, result), "Replayed assessment ID must be rejected");
    }

    @Test
    @DisplayName("Key Rotation: Promotes Key 2 to ACTIVE and transitions Key 1 to OVERLAP_VERIFY_ONLY")
    void testKeyRotationLifecycle() {
        PadAssessmentRequest request = createTestRequest();
        UUID id1 = UUID.randomUUID();
        PadAssessmentResult result1 = createSignedResult(request, id1, PadStatus.BONA_FIDE, 0.88, 1);

        // Rotate to key 2
        registry.rotateKey(2, "new-pad-key-secret-256-bit-rotation".getBytes(StandardCharsets.UTF_8));
        assertEquals(2, registry.getActiveKeyVersion());

        // Key 2 can sign and verify
        UUID id2 = UUID.randomUUID();
        PadAssessmentResult result2 = createSignedResult(request, id2, PadStatus.BONA_FIDE, 0.92, 2);
        assertTrue(registry.verifyProvenance(request, result2), "Key 2 must sign and verify successfully");

        // Key 1 can NO LONGER sign fresh assessments
        assertThrows(UnauthorizedException.class, () -> registry.signAssessment(
                "p", "v", "a", "m", "c", tenantId, projectId, userId, ceremonyId, sessionId,
                challengeRef, UUID.randomUUID(), PadStatus.BONA_FIDE, 0.90, ScoreSemantics.HIGHER_IS_BONA_FIDE,
                Instant.now(), 1
        ));

        // Key 1 CAN verify during 15-minute overlap window
        assertTrue(registry.verifyProvenance(request, result1), "Key 1 must remain verifiable in overlap window");
    }

    @Test
    @DisplayName("Emergency Revocation: Immediately terminates both signing and verification")
    void testEmergencyRevocation() {
        PadAssessmentRequest request = createTestRequest();
        UUID id1 = UUID.randomUUID();
        PadAssessmentResult result1 = createSignedResult(request, id1, PadStatus.BONA_FIDE, 0.85, 1);

        // Revoke key 1
        registry.revokeKey(1);
        assertEquals(PadProvenanceKeyRegistry.KeyState.REVOKED, registry.getKeyState(1));

        // Signing with revoked key must throw UnauthorizedException
        assertThrows(UnauthorizedException.class, () -> registry.signAssessment(
                "p", "v", "a", "m", "c", tenantId, projectId, userId, ceremonyId, sessionId,
                challengeRef, UUID.randomUUID(), PadStatus.BONA_FIDE, 0.90, ScoreSemantics.HIGHER_IS_BONA_FIDE,
                Instant.now(), 1
        ));

        // Verification with revoked key must immediately fail
        assertFalse(registry.verifyProvenance(request, result1), "Revoked key must fail verification immediately");
    }

    @Test
    @DisplayName("Cryptographic Domain Separation: Challenge HMAC key cannot forge PAD provenance token")
    void testDomainSeparationPreventsCrossDomainForging() throws Exception {
        String sharedSecret = "SHARED-SECRET-TEST-BETWEEN-SERVICES";
        PadProvenanceKeyRegistry padRegistryWithSecret = new PadProvenanceKeyRegistry(sharedSecret);

        // Compute HMAC using raw secret directly without domain prefix
        Mac rawMac = Mac.getInstance("HmacSHA256");
        rawMac.init(new SecretKeySpec(sharedSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));

        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        Instant now = Instant.now();

        String canonical = padRegistryWithSecret.buildCanonicalPayload(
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
                0.95,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                now,
                1
        );

        byte[] rawHmac = rawMac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));

        PadAssessmentResult forged = new PadAssessmentResult(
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
                now,
                Map.of("keyVersion", "1"),
                rawHmac
        );

        assertFalse(padRegistryWithSecret.verifyProvenance(request, forged),
                "HMAC without domain-separated key derivation must fail verification");
    }

    @Test
    @DisplayName("Format V2: Length-prefixed binary framing prevents delimiter injection attacks")
    void testDelimiterInjectionSafeWithBinaryFraming() {
        // Create request with pipe character in sessionId designed to break naive delimiter parsing
        PresentationPayload presPayload = new PresentationPayload(MediaFormat.GESTURE_ACTION_SEQUENCE, new byte[10]);
        PadAssessmentRequest requestWithPipe = new PadAssessmentRequest(
                UUID.randomUUID(), tenantId, projectId, userId, ceremonyId,
                "sess|injected|field|attack", Instant.now(), "chal|ref|pipe",
                new ConsentAssertion(true, "v1.0", Instant.now()), EvaluationMode.SYNCHRONOUS_INLINE, presPayload
        );

        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(requestWithPipe, assessmentId, PadStatus.BONA_FIDE, 0.95, 1);

        // Verification must succeed despite delimiter characters because length-prefixed framing is used
        assertTrue(registry.verifyProvenance(requestWithPipe, result),
                "Length-prefixed binary framing must safely verify without delimiter confusion");
    }

    @Test
    @DisplayName("Distributed Replay: PostgreSQL atomic INSERT ON CONFLICT DO NOTHING detects cluster-wide replay")
    void testDistributedReplayPreventionWithDatabaseRepository() {
        uz.umd.id.repository.PadConsumedAssessmentRepository mockRepo = org.mockito.Mockito.mock(uz.umd.id.repository.PadConsumedAssessmentRepository.class);
        PadProvenanceKeyRegistry distributedRegistry = new PadProvenanceKeyRegistry("TEST-SECRET-32B", mockRepo);

        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        Instant now = Instant.now();

        byte[] sig = distributedRegistry.signAssessment(
                ActiveGesturePadProvider.PROVIDER_ID, ActiveGesturePadProvider.PROVIDER_VERSION,
                ActiveGesturePadProvider.ALGORITHM_VERSION, ActiveGesturePadProvider.MODEL_VERSION,
                ActiveGesturePadProvider.CALIBRATION_VERSION, request.tenantId(), request.projectId(),
                request.userId(), request.ceremonyId(), request.sessionId(), request.challengeReference(),
                assessmentId, PadStatus.BONA_FIDE, 0.90, ScoreSemantics.HIGHER_IS_BONA_FIDE, now, 1
        );

        PadAssessmentResult result = new PadAssessmentResult(
                assessmentId, ActiveGesturePadProvider.PROVIDER_ID, ActiveGesturePadProvider.PROVIDER_VERSION,
                ActiveGesturePadProvider.ALGORITHM_VERSION, ActiveGesturePadProvider.MODEL_VERSION,
                PadStatus.BONA_FIDE, 0.90, ScoreSemantics.HIGHER_IS_BONA_FIDE, 0.95, SignalAvailability.COMPLETE,
                List.of(), FailureReasonCategory.NONE, now, Map.of(
                        "formatVersion", "2",
                        "keyVersion", "1",
                        "calibrationVersion", ActiveGesturePadProvider.CALIBRATION_VERSION,
                        "domainSeparator", PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2
                ), sig
        );

        // First attempt: Database returns 1 (row inserted) -> passes!
        org.mockito.Mockito.when(mockRepo.insertIfUnconsumed(eq(assessmentId), anyString(), any(), any(), any()))
                .thenReturn(1);
        assertTrue(distributedRegistry.verifyProvenance(request, result), "First verification must pass and insert to DB");

        // Second attempt on a new registry instance simulating another cluster node:
        // Database returns 0 (ON CONFLICT DO NOTHING -> 0 rows inserted) -> fails replay check!
        PadProvenanceKeyRegistry anotherNodeRegistry = new PadProvenanceKeyRegistry("TEST-SECRET-32B", mockRepo);
        org.mockito.Mockito.when(mockRepo.insertIfUnconsumed(eq(assessmentId), anyString(), any(), any(), any()))
                .thenReturn(0);
        assertFalse(anotherNodeRegistry.verifyProvenance(request, result),
                "Second verification on another cluster node must be rejected by PostgreSQL atomic constraint");
    }

    @Test
    @DisplayName("Downgrade Defense: Format V1 is rejected by default, controlled via allowFormatV1 and time window")
    void testFallbackVerificationForFormatV1PipeDelimited() throws Exception {
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        Instant now = Instant.now();

        // Compute HMAC using legacy pipe-delimited format string with DOMAIN_SEPARATOR_V1
        String canonicalPipe = registry.buildCanonicalPayload(
                ActiveGesturePadProvider.PROVIDER_ID, ActiveGesturePadProvider.PROVIDER_VERSION,
                ActiveGesturePadProvider.ALGORITHM_VERSION, ActiveGesturePadProvider.MODEL_VERSION,
                ActiveGesturePadProvider.CALIBRATION_VERSION, request.tenantId(), request.projectId(),
                request.userId(), request.ceremonyId(), request.sessionId(), request.challengeReference(),
                assessmentId, PadStatus.BONA_FIDE, 0.91, ScoreSemantics.HIGHER_IS_BONA_FIDE, now, 1
        );

        // Sign with key version 1 using private reflection/direct HMAC
        java.lang.reflect.Method computeHmac = PadProvenanceKeyRegistry.class.getDeclaredMethod("computeHmac", byte[].class, byte[].class);
        computeHmac.setAccessible(true);
        java.lang.reflect.Method deriveKey = PadProvenanceKeyRegistry.class.getDeclaredMethod("derive256BitKey", byte[].class);
        deriveKey.setAccessible(true);
        byte[] keyBytes = (byte[]) deriveKey.invoke(registry, "UMD-ID-PAD-DEFAULT-PROVENANCE-SECRET-32B".getBytes(StandardCharsets.UTF_8));
        byte[] pipeSig = (byte[]) computeHmac.invoke(registry, keyBytes, canonicalPipe.getBytes(StandardCharsets.UTF_8));

        PadAssessmentResult legacyResult = new PadAssessmentResult(
                assessmentId, ActiveGesturePadProvider.PROVIDER_ID, ActiveGesturePadProvider.PROVIDER_VERSION,
                ActiveGesturePadProvider.ALGORITHM_VERSION, ActiveGesturePadProvider.MODEL_VERSION,
                PadStatus.BONA_FIDE, 0.91, ScoreSemantics.HIGHER_IS_BONA_FIDE, 0.95, SignalAvailability.COMPLETE,
                List.of(), FailureReasonCategory.NONE, now, Map.of(
                        "formatVersion", "1",
                        "keyVersion", "1",
                        "calibrationVersion", ActiveGesturePadProvider.CALIBRATION_VERSION,
                        "domainSeparator", PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V1
                ), pipeSig
        );

        // 1. By default, Format V1 is rejected (Downgrade protection)
        assertFalse(registry.verifyProvenance(request, legacyResult),
                "Format V1 MUST be rejected by default when allowFormatV1 is false (Downgrade protection)");

        // 2. When explicitly enabled, Format V1 verifies cleanly
        registry.setAllowFormatV1(true);
        assertTrue(registry.verifyProvenance(request, legacyResult),
                "Format V1 must verify cleanly when explicitly enabled within valid window");

        // 3. When sunset window has expired, Format V1 MUST be rejected
        registry.setFormatV1SunsetTimestamp(Instant.now().minusSeconds(10));
        assertFalse(registry.verifyProvenance(request, legacyResult),
                "Format V1 MUST be rejected when formatV1SunsetTimestamp is in the past");
    }

    @Test
    @DisplayName("Downgrade Defense: Invalid/tampered Format V2 MUST NOT fall back to Format V1")
    void testFormatV2TamperedSignatureDoesNotFallbackToV1() {
        PadAssessmentRequest request = createTestRequest();
        UUID assessmentId = UUID.randomUUID();
        PadAssessmentResult result = createSignedResult(request, assessmentId, PadStatus.BONA_FIDE, 0.92, 1);

        // Tamper signature
        byte[] tamperedSig = result.provenanceSignature().clone();
        tamperedSig[0] ^= 0xFF;

        PadAssessmentResult tamperedResult = new PadAssessmentResult(
                result.assessmentId(), result.providerId(), result.providerVersion(),
                result.algorithmVersion(), result.modelVersion(), result.status(),
                result.rawScore(), result.scoreSemantics(), result.calibratedProbability(),
                result.signalAvailability(), result.qualityLimitations(), result.failureCategory(),
                result.evaluationTimestamp(), result.evidenceMetadata(), tamperedSig
        );

        registry.setAllowFormatV1(true); // Even if V1 is allowed, V2 must never fall back to V1
        assertFalse(registry.verifyProvenance(request, tamperedResult),
                "Tampered Format V2 token MUST fail closed and NEVER fall back to Format V1");
    }

    @Test
    @DisplayName("Review D: CSPRNG key generation helper produces 32-byte high-entropy key material")
    void testCsprngKeyGeneration() {
        byte[] key1 = PadProvenanceKeyRegistry.generateSecureRandomKey();
        byte[] key2 = PadProvenanceKeyRegistry.generateSecureRandomKey();

        assertEquals(32, key1.length, "Generated key must be exactly 32 bytes (256 bits)");
        assertEquals(32, key2.length, "Generated key must be exactly 32 bytes (256 bits)");
        assertFalse(java.util.Arrays.equals(key1, key2), "Consecutive CSPRNG keys must not be equal");
    }
}
