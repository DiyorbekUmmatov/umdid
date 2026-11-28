package uz.umd.id.biometric.pad.stream;

/**
 * Frozen Stage 4.3 stream verification integrity states aligned with V9 schema chk_sce_integrity_status.
 * WARNING: Enum constant order is canonically serialized by ordinal() [0..3] in
 * StreamEvidenceSigningPayloadV2 HMAC signatures; never reorder existing constants.
 */
public enum StreamIntegrityStatus {
    STREAM_VERIFIED,
    STREAM_INTEGRITY_UNVERIFIED,
    STREAM_QUALITY_DEGRADED,
    STREAM_EXPIRED
}
