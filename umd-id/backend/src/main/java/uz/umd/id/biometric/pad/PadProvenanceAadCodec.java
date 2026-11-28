package uz.umd.id.biometric.pad;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * PadProvenanceAadCodec
 *
 * Immutable canonical encoder and validator for AES-256-GCM Additional Authenticated Data (AAD)
 * in the PAD Provenance Key Registry.
 *
 * Formats:
 * - Format V1 (Legacy): "keyVersion:keyPurpose:tenantScope:algorithm"
 * - Format V2 (Canonical): Length-prefixed binary framing with domain separation and UUID binding.
 */
public final class PadProvenanceAadCodec {

    public static final int FORMAT_V1 = 1;
    public static final int FORMAT_V2 = 2;

    public static final String DOMAIN_SEPARATOR_V2 = "UMD-ID-KEY-AAD-V2";
    public static final String ALGORITHM_HMAC_SHA256 = "HmacSHA256";

    // Strict regex patterns for ASCII security identifiers (forbids delimiters, whitespace, control chars)
    private static final Pattern PURPOSE_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
    private static final Pattern TENANT_SCOPE_PATTERN = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");

    public static final int MAX_KEY_PURPOSE_LEN = 64;
    public static final int MAX_TENANT_SCOPE_LEN = 64;
    public static final int MAX_ALGORITHM_LEN = 32;

    private PadProvenanceAadCodec() {}

    /**
     * Builds legacy Format V1 delimiter-based AAD.
     * Used exclusively for decrypting existing V1 records.
     */
    public static byte[] buildAadV1(int keyVersion, String keyPurpose, String tenantScope, String algorithm) {
        validateMetadataCommon(keyVersion, keyPurpose, tenantScope, algorithm);
        String v1 = keyVersion + ":" + keyPurpose + ":" + tenantScope + ":" + algorithm;
        return v1.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Builds canonical Format V2 length-prefixed binary AAD.
     *
     * Binary Layout (Big-Endian):
     * [0..3]   Domain Separator Length: int (17)
     * [4..20]  Domain Separator UTF-8: "UMD-ID-KEY-AAD-V2" (17 bytes)
     * [21..24] AAD Format Version: int (2)
     * [25..32] Key UUID MSB: long (8 bytes)
     * [33..40] Key UUID LSB: long (8 bytes)
     * [41..44] Key Version: int (4 bytes)
     * [45..48] Key Purpose Length: int (len_p)
     * [49..49+len_p-1] Key Purpose UTF-8 bytes
     * [offset..offset+3] Tenant Scope Length: int (len_s)
     * [...] Tenant Scope UTF-8 bytes
     * [offset..offset+3] Algorithm Length: int (len_a)
     * [...] Algorithm UTF-8 bytes
     */
    public static byte[] buildAadV2(UUID keyId, int keyVersion, String keyPurpose, String tenantScope, String algorithm) {
        Objects.requireNonNull(keyId, "keyId must not be null for AAD Format V2");
        validateMetadataCommon(keyVersion, keyPurpose, tenantScope, algorithm);

        byte[] domainBytes = DOMAIN_SEPARATOR_V2.getBytes(StandardCharsets.UTF_8);
        byte[] purposeBytes = keyPurpose.getBytes(StandardCharsets.UTF_8);
        byte[] scopeBytes = tenantScope.getBytes(StandardCharsets.UTF_8);
        byte[] algBytes = algorithm.getBytes(StandardCharsets.UTF_8);

        int totalLen = 4 + domainBytes.length
                + 4 // format version
                + 16 // UUID (msb + lsb)
                + 4 // keyVersion
                + 4 + purposeBytes.length
                + 4 + scopeBytes.length
                + 4 + algBytes.length;

        ByteBuffer buffer = ByteBuffer.allocate(totalLen);
        buffer.order(ByteOrder.BIG_ENDIAN);

        buffer.putInt(domainBytes.length);
        buffer.put(domainBytes);
        buffer.putInt(FORMAT_V2);
        buffer.putLong(keyId.getMostSignificantBits());
        buffer.putLong(keyId.getLeastSignificantBits());
        buffer.putInt(keyVersion);
        buffer.putInt(purposeBytes.length);
        buffer.put(purposeBytes);
        buffer.putInt(scopeBytes.length);
        buffer.put(scopeBytes);
        buffer.putInt(algBytes.length);
        buffer.put(algBytes);

        return buffer.array();
    }

    /**
     * Strict pre-construction metadata validation. Fails closed on any violation.
     */
    public static void validateMetadataCommon(int keyVersion, String keyPurpose, String tenantScope, String algorithm) {
        if (keyVersion <= 0) {
            throw new IllegalArgumentException("keyVersion must be positive (> 0), got: " + keyVersion);
        }
        if (keyPurpose == null || keyPurpose.isBlank()) {
            throw new IllegalArgumentException("keyPurpose must not be null or blank");
        }
        if (keyPurpose.length() > MAX_KEY_PURPOSE_LEN) {
            throw new IllegalArgumentException("keyPurpose exceeds maximum length of " + MAX_KEY_PURPOSE_LEN);
        }
        if (!PURPOSE_PATTERN.matcher(keyPurpose).matches()) {
            throw new IllegalArgumentException("keyPurpose contains invalid characters (must match [A-Za-z0-9_-]+): " + keyPurpose);
        }

        if (tenantScope == null || tenantScope.isBlank()) {
            throw new IllegalArgumentException("tenantScope must not be null or blank");
        }
        if (tenantScope.length() > MAX_TENANT_SCOPE_LEN) {
            throw new IllegalArgumentException("tenantScope exceeds maximum length of " + MAX_TENANT_SCOPE_LEN);
        }
        if (!TENANT_SCOPE_PATTERN.matcher(tenantScope).matches()) {
            throw new IllegalArgumentException("tenantScope contains invalid characters (must match [A-Za-z0-9_.-]+): " + tenantScope);
        }

        if (algorithm == null || algorithm.isBlank()) {
            throw new IllegalArgumentException("algorithm must not be null or blank");
        }
        if (!ALGORITHM_HMAC_SHA256.equals(algorithm)) {
            throw new IllegalArgumentException("Unsupported algorithm: " + algorithm + "; expected: " + ALGORITHM_HMAC_SHA256);
        }
    }
}
