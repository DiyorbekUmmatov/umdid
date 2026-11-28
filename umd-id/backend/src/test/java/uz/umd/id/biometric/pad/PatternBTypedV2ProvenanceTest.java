package uz.umd.id.biometric.pad;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamEvidenceSigningPayloadV2;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamVerificationSignature;
import uz.umd.id.exception.UnauthorizedException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies Gate 0 DEC-G0-02 Pattern B-Typed V2 (20-token UMD-ID-STREAM-VERIFICATION-V2):
 * - Reproduces exact 308-byte OpenJDK 21 Known-Answer Test (KAT) canonical vector & HMAC.
 * - Enforces deep immutability of StreamEvidenceSigningPayloadV2 and StreamVerificationSignature.
 * - Rejects non-positive fencingToken, bad inputs, single-field substitutions, and revoked keys.
 */
class PatternBTypedV2ProvenanceTest {

    private static StreamEvidenceSigningPayloadV2 katClaims(double frozenRatio) {
        return new StreamEvidenceSigningPayloadV2(
                UUID.fromString("11111111-2222-3333-4444-555555555555"),
                UUID.fromString("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                UUID.fromString("12345678-90ab-cdef-1234-567890abcdef"),
                UUID.fromString("fedcba98-7654-3210-fedc-ba9876543210"),
                UUID.fromString("99999999-8888-7777-6666-444444444444"),
                "sess-stage43-0001",
                "a".repeat(64),
                "uz.umd.pad.stream-verifier.v1",
                "1.0.0",
                0,
                15.0,
                0,
                120L,
                62L,
                frozenRatio,
                Instant.ofEpochMilli(1764096000123L),
                101L
        );
    }

    @Test
    @DisplayName("Format V2 KAT: Exact 308-byte canonical payload, SHA-256, derived subkey, and HMAC match OpenJDK 21 reference")
    void testFormatV2CanonicalKatAndHmac() throws Exception {
        byte[] encoded = PadProvenanceKeyRegistry.encodeCanonicalStreamPayloadV2(katClaims(-0.0), 1);
        assertEquals(308, encoded.length);

        String actualSha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(encoded));
        assertEquals("280a5f24fbaee223014de5a479e300bc85f8765941ee7cf7132ab8f47f1840f9", actualSha256);

        byte[] katEntrySecret = new byte[32];
        for (int i = 0; i < 32; i++) {
            katEntrySecret[i] = (byte) i;
        }
        Mac subkeyMac = Mac.getInstance("HmacSHA256");
        subkeyMac.init(new SecretKeySpec(katEntrySecret, "HmacSHA256"));
        byte[] subkey = subkeyMac.doFinal(PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_STREAM_V2.getBytes(StandardCharsets.US_ASCII));
        assertEquals("0caa4cb00c12b40aa31f59c1fc44b8e38931029bbb2f534f05dae8cfa91db8e5", HexFormat.of().formatHex(subkey));

        Mac sigMac = Mac.getInstance("HmacSHA256");
        sigMac.init(new SecretKeySpec(subkey, "HmacSHA256"));
        byte[] sig = sigMac.doFinal(encoded);
        assertEquals("0464d9521f64871b80fa2465e0766a72671bed6cf045ffd9fcfcad86036b1661", HexFormat.of().formatHex(sig));
    }

    @Test
    @DisplayName("Pattern B-Typed V2: Sign, verify, defensive clone immutability, and single-field substitution rejection")
    void testSignVerifyImmutabilityAndTamperRejection() {
        PadProvenanceKeyRegistry registry = new PadProvenanceKeyRegistry("unit-test-stream-v2-secret-key-01");
        StreamEvidenceSigningPayloadV2 base = katClaims(-0.0);

        // -0.0 normalization produces bitwise identical Double representation +0.0
        assertEquals(0L, Double.doubleToRawLongBits(base.perceptualFrozenRatio()));

        StreamVerificationSignature sigObj = registry.signStreamVerificationV2(base);
        assertEquals(1, sigObj.keyVersion());
        byte[] copy = sigObj.hmacSha256();
        assertEquals(32, copy.length);

        assertTrue(registry.verifyStreamVerificationSignatureV2(base, copy, sigObj.keyVersion()));

        // Defensive clone protection: mutating caller copy MUST NOT mutate record's internal state
        copy[0] ^= (byte) 0xFF;
        byte[] secondRead = sigObj.hmacSha256();
        assertTrue(registry.verifyStreamVerificationSignatureV2(base, secondRead, sigObj.keyVersion()));
        assertFalse(registry.verifyStreamVerificationSignatureV2(base, copy, sigObj.keyVersion()));

        // Mutate fencingToken -> MUST fail verification
        StreamEvidenceSigningPayloadV2 fenceMutated = new StreamEvidenceSigningPayloadV2(
                base.streamEvidenceId(), base.tenantId(), base.projectId(), base.userId(), base.ceremonyId(),
                base.sessionId(), base.challengeReferenceHash(), base.providerId(), base.providerVersion(),
                base.integrityStatusOrdinal(), base.verifiedFrameRateFps(), base.exactDuplicateCount(),
                base.maxTimestampGapMs(), base.minTimestampDeltaMs(), base.perceptualFrozenRatio(),
                base.serverReceiptTimestamp(), 102L
        );
        assertFalse(registry.verifyStreamVerificationSignatureV2(fenceMutated, secondRead, 1));

        // Cross-tenant & cross-project substitutions MUST fail verification
        StreamEvidenceSigningPayloadV2 tenantMutated = new StreamEvidenceSigningPayloadV2(
                base.streamEvidenceId(), UUID.randomUUID(), base.projectId(), base.userId(), base.ceremonyId(),
                base.sessionId(), base.challengeReferenceHash(), base.providerId(), base.providerVersion(),
                base.integrityStatusOrdinal(), base.verifiedFrameRateFps(), base.exactDuplicateCount(),
                base.maxTimestampGapMs(), base.minTimestampDeltaMs(), base.perceptualFrozenRatio(),
                base.serverReceiptTimestamp(), base.fencingToken()
        );
        assertFalse(registry.verifyStreamVerificationSignatureV2(tenantMutated, secondRead, 1));

        StreamEvidenceSigningPayloadV2 projectMutated = new StreamEvidenceSigningPayloadV2(
                base.streamEvidenceId(), base.tenantId(), UUID.randomUUID(), base.userId(), base.ceremonyId(),
                base.sessionId(), base.challengeReferenceHash(), base.providerId(), base.providerVersion(),
                base.integrityStatusOrdinal(), base.verifiedFrameRateFps(), base.exactDuplicateCount(),
                base.maxTimestampGapMs(), base.minTimestampDeltaMs(), base.perceptualFrozenRatio(),
                base.serverReceiptTimestamp(), base.fencingToken()
        );
        assertFalse(registry.verifyStreamVerificationSignatureV2(projectMutated, secondRead, 1));
    }

    @Test
    @DisplayName("Pattern B-Typed V2: Validation boundaries & key revocation fail closed")
    void testBoundsValidationAndRevocation() {
        UUID id = UUID.randomUUID();
        assertThrows(IllegalArgumentException.class, () -> new StreamEvidenceSigningPayloadV2(
                id, id, id, id, id, "s", "a".repeat(64), "p", "1", 0, 15.0, 0, 10, 5, 0.0, Instant.now(), 0L));
        assertThrows(IllegalArgumentException.class, () -> new StreamEvidenceSigningPayloadV2(
                id, id, id, id, id, "s", "a".repeat(64), "p", "1", 0, 15.0, 0, 10, 5, 0.0, Instant.now(), -5L));
        assertThrows(IllegalArgumentException.class, () -> new StreamEvidenceSigningPayloadV2(
                id, id, id, id, id, "s", "bad-hash", "p", "1", 0, 15.0, 0, 10, 5, 0.0, Instant.now(), 1L));
        assertThrows(IllegalArgumentException.class, () -> new StreamEvidenceSigningPayloadV2(
                id, id, id, id, id, "s", "a".repeat(64), "p", "1", 0, Double.NaN, 0, 10, 5, 0.0, Instant.now(), 1L));

        PadProvenanceKeyRegistry registry = new PadProvenanceKeyRegistry("unit-test-revoke-secret-key-0001");
        StreamEvidenceSigningPayloadV2 claims = katClaims(0.0);
        StreamVerificationSignature sig = registry.signStreamVerificationV2(claims);
        assertTrue(registry.verifyStreamVerificationSignatureV2(claims, sig.hmacSha256(), 1));

        registry.revokeKey(1);
        assertFalse(registry.verifyStreamVerificationSignatureV2(claims, sig.hmacSha256(), 1));
        assertThrows(UnauthorizedException.class, () -> registry.signStreamVerificationV2(claims));
    }
}
