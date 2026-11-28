package uz.umd.id.biometric.pad;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * PadProvenanceAadCodecTest
 *
 * Unit tests for AES-256-GCM Additional Authenticated Data (AAD) Canonical Codec.
 * Validates:
 * 1. Format V1 delimiter-based encoding for backward compatibility.
 * 2. Format V2 length-prefixed big-endian binary encoding with domain separation.
 * 3. Exact field serialization and 16-byte UUID raw byte embedding.
 * 4. Deterministic encoding reproducibility.
 * 5. Strict regex whitelist and metadata validation (colons, spaces, control characters forbidden).
 * 6. Bounds checking (version > 0, length limits, supported algorithms).
 */
class PadProvenanceAadCodecTest {

    private final UUID sampleKeyId = UUID.fromString("12345678-1234-1234-1234-123456789abc");
    private final int sampleVersion = 1;
    private final String samplePurpose = "PAD_ASSESSMENT_PROVENANCE";
    private final String sampleScope = "GLOBAL";
    private final String sampleAlg = "HmacSHA256";

    @Test
    @DisplayName("Format V1 generates exact delimiter-based byte array")
    void testBuildAadV1Success() {
        byte[] aadV1 = PadProvenanceAadCodec.buildAadV1(sampleVersion, samplePurpose, sampleScope, sampleAlg);
        assertNotNull(aadV1);
        String decoded = new String(aadV1, StandardCharsets.UTF_8);
        assertEquals("1:PAD_ASSESSMENT_PROVENANCE:GLOBAL:HmacSHA256", decoded);
    }

    @Test
    @DisplayName("Format V2 generates length-prefixed binary framing with domain separator")
    void testBuildAadV2Success() {
        byte[] aadV2 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, sampleScope, sampleAlg);
        assertNotNull(aadV2);

        ByteBuffer buf = ByteBuffer.wrap(aadV2).order(ByteOrder.BIG_ENDIAN);

        // Domain separator length and string
        int domainLen = buf.getInt();
        assertEquals(PadProvenanceAadCodec.DOMAIN_SEPARATOR_V2.length(), domainLen);
        byte[] domainBytes = new byte[domainLen];
        buf.get(domainBytes);
        assertEquals(PadProvenanceAadCodec.DOMAIN_SEPARATOR_V2, new String(domainBytes, StandardCharsets.UTF_8));

        // Format version
        int formatVer = buf.getInt();
        assertEquals(PadProvenanceAadCodec.FORMAT_V2, formatVer);

        // UUID msb and lsb
        long msb = buf.getLong();
        long lsb = buf.getLong();
        assertEquals(sampleKeyId.getMostSignificantBits(), msb);
        assertEquals(sampleKeyId.getLeastSignificantBits(), lsb);

        // Key version
        int keyVer = buf.getInt();
        assertEquals(sampleVersion, keyVer);

        // Purpose
        int purposeLen = buf.getInt();
        byte[] purposeBytes = new byte[purposeLen];
        buf.get(purposeBytes);
        assertEquals(samplePurpose, new String(purposeBytes, StandardCharsets.UTF_8));

        // Tenant scope
        int scopeLen = buf.getInt();
        byte[] scopeBytes = new byte[scopeLen];
        buf.get(scopeBytes);
        assertEquals(sampleScope, new String(scopeBytes, StandardCharsets.UTF_8));

        // Algorithm
        int algLen = buf.getInt();
        byte[] algBytes = new byte[algLen];
        buf.get(algBytes);
        assertEquals(sampleAlg, new String(algBytes, StandardCharsets.UTF_8));

        // Buffer fully consumed
        assertFalse(buf.hasRemaining());
    }

    @Test
    @DisplayName("Format V2 encoding is deterministic")
    void testBuildAadV2Deterministic() {
        byte[] aad1 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, sampleScope, sampleAlg);
        byte[] aad2 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, sampleScope, sampleAlg);
        assertArrayEquals(aad1, aad2, "Identical parameters must yield identical AAD byte sequence");
    }

    @Test
    @DisplayName("Format V2 distinguishes differing keyId UUIDs")
    void testAadV2DifferentUuid() {
        UUID otherId = UUID.randomUUID();
        byte[] aad1 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, sampleScope, sampleAlg);
        byte[] aad2 = PadProvenanceAadCodec.buildAadV2(otherId, sampleVersion, samplePurpose, sampleScope, sampleAlg);
        assertFalse(java.util.Arrays.equals(aad1, aad2));
    }

    @Test
    @DisplayName("Format V2 distinguishes differing key versions")
    void testAadV2DifferentVersion() {
        byte[] aad1 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, 1, samplePurpose, sampleScope, sampleAlg);
        byte[] aad2 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, 2, samplePurpose, sampleScope, sampleAlg);
        assertFalse(java.util.Arrays.equals(aad1, aad2));
    }

    @Test
    @DisplayName("Format V2 distinguishes differing key purposes")
    void testAadV2DifferentPurpose() {
        byte[] aad1 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, "PURPOSE_A", sampleScope, sampleAlg);
        byte[] aad2 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, "PURPOSE_B", sampleScope, sampleAlg);
        assertFalse(java.util.Arrays.equals(aad1, aad2));
    }

    @Test
    @DisplayName("Format V2 distinguishes differing tenant scopes")
    void testAadV2DifferentScope() {
        byte[] aad1 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, "TENANT_1", sampleAlg);
        byte[] aad2 = PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, "TENANT_2", sampleAlg);
        assertFalse(java.util.Arrays.equals(aad1, aad2));
    }

    @Test
    @DisplayName("Format V2 rejects null keyId UUID")
    void testAadV2NullKeyIdThrows() {
        assertThrows(NullPointerException.class, () ->
                PadProvenanceAadCodec.buildAadV2(null, sampleVersion, samplePurpose, sampleScope, sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects negative or zero key version")
    void testValidateNegativeOrZeroKeyVersion() {
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, 0, samplePurpose, sampleScope, sampleAlg));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, -1, samplePurpose, sampleScope, sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects null or blank key purpose")
    void testValidateNullOrBlankPurpose() {
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, null, sampleScope, sampleAlg));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, "   ", sampleScope, sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects purpose exceeding 64 characters")
    void testValidatePurposeOversized() {
        String longPurpose = "A".repeat(65);
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, longPurpose, sampleScope, sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects colons and special characters in key purpose (delimiter collision prevention)")
    void testValidatePurposeColonsAndInvalidChars() {
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, "PURPOSE:WITH:COLONS", sampleScope, sampleAlg));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, "PURPOSE WITH SPACES", sampleScope, sampleAlg));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, "PURPOSE|WITH|PIPES", sampleScope, sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects null or blank tenant scope")
    void testValidateNullOrBlankTenantScope() {
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, null, sampleAlg));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, "", sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects tenant scope exceeding 64 characters")
    void testValidateTenantScopeOversized() {
        String longScope = "S".repeat(65);
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, longScope, sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects colons and special characters in tenant scope")
    void testValidateTenantScopeColonsAndInvalidChars() {
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, "TENANT:SCOPE", sampleAlg));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, "TENANT/SCOPE", sampleAlg));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, "TENANT;SCOPE", sampleAlg));
    }

    @Test
    @DisplayName("Metadata validation rejects null or unsupported algorithm")
    void testValidateAlgorithmUnsupported() {
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, sampleScope, null));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, sampleScope, "AES"));
        assertThrows(IllegalArgumentException.class, () ->
                PadProvenanceAadCodec.buildAadV2(sampleKeyId, sampleVersion, samplePurpose, sampleScope, "HmacSHA512"));
    }
}
