package uz.umd.id.biometric.pad;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.PadProvenanceKeyEntity;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.PadConsumedAssessmentRepository;
import uz.umd.id.repository.PadProvenanceKeyRepository;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * PadProvenanceKeyRegistry
 *
 * Implements Stage 4.2 Review D: Durable Multi-Instance PAD Provenance Key Registry.
 *
 * Core Guarantees:
 * 1. Cryptographic Domain Separation:
 *    - Domain separator: "UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2".
 *    - Key derivation incorporates domain prefix and key version into SHA-256.
 * 2. Envelope Encryption with Master Wrapping Key:
 *    - AES-256-GCM (12-byte IV, 128-bit authentication tag) wrapping.
 *    - Authenticated Associated Data (AAD) bound to keyVersion, keyPurpose, tenantScope, and algorithm.
 *    - Plaintext key material is never persisted in PostgreSQL or logs.
 *    - Strict fail-closed validation: production profile enforces explicit, non-default wrapping key.
 * 3. Durable PostgreSQL Multi-Instance Synchronization:
 *    - Authoritative states: ACTIVE, OVERLAP_VERIFY_ONLY, RETIRED, REVOKED.
 *    - Exactly one ACTIVE key per (keyPurpose, tenantScope) enforced by partial unique database index.
 *    - Concurrency-safe atomic rotations and immediate multi-node revocations.
 * 4. Canonical Signed Assessment & Constant-Time Verification:
 *    - Length-prefixed binary framing (Format V2) binding 17 canonical fields.
 *    - MessageDigest.isEqual constant-time verification.
 * 5. Multi-Layer Replay Protection:
 *    - In-memory atomic replay rejection.
 *    - Authoritative PostgreSQL replay persistence via pad_consumed_assessments.
 */
@Service
public class PadProvenanceKeyRegistry {

    private static final Logger log = LoggerFactory.getLogger(PadProvenanceKeyRegistry.class);

    public static final String DOMAIN_SEPARATOR_V1 = "UMD-ID-PAD-ASSESSMENT-PROVENANCE-V1";
    public static final String DOMAIN_SEPARATOR_V2 = "UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2";
    public static final String DOMAIN_SEPARATOR = DOMAIN_SEPARATOR_V2;
    public static final String DOMAIN_SEPARATOR_STREAM_V2 = "UMD-ID-STREAM-VERIFICATION-V2";
    public static final int STREAM_FORMAT_VERSION_V2 = 2;
    private static final byte[] STREAM_V2_DOMAIN_BYTES = DOMAIN_SEPARATOR_STREAM_V2.getBytes(StandardCharsets.US_ASCII);
    private static final int STREAM_INTEGRITY_STATUS_MAX_ORDINAL = 3;
    private static final Pattern STREAM_CHAL_HASH_HEX = Pattern.compile("^[0-9a-f]{64}$");

    public static final String KEY_PURPOSE_DEFAULT = "PAD_ASSESSMENT_PROVENANCE";
    public static final String TENANT_SCOPE_GLOBAL = "GLOBAL";
    public static final String ALGORITHM_HMAC_SHA256 = "HmacSHA256";

    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final long DEFAULT_OVERLAP_WINDOW_SECONDS = 900L; // 15 minutes
    private static final Instant FAR_FUTURE_EXPIRY = Instant.parse("9999-12-31T23:59:59.999Z");

    private static final String DEFAULT_DEV_MASTER_WRAPPING_KEY = "UMD_ID_PAD_MASTER_WRAP_KEY_32B_!";

    public enum KeyState {
        ACTIVE,
        OVERLAP_VERIFY_ONLY,
        RETIRED,
        REVOKED
    }

    public record KeyEntry(
            int version,
            byte[] secretBytes,
            KeyState state,
            Instant activatedAt,
            Instant verificationExpiresAt
    ) {}

    private final Map<Integer, KeyEntry> keyStore = new ConcurrentHashMap<>();
    private final Set<Integer> revokedKeys = ConcurrentHashMap.newKeySet();
    private final Set<UUID> consumedAssessmentIds = ConcurrentHashMap.newKeySet();

    private final PadProvenanceKeyRepository keyRepository;
    private final PadConsumedAssessmentRepository consumedAssessmentRepository;
    private final byte[] masterWrappingKey;
    private final String configuredKey;
    private volatile boolean allowFormatV1 = false;
    private volatile Instant formatV1SunsetTimestamp = null;
    private volatile int activeKeyVersion = 1;

    public PadProvenanceKeyRegistry() {
        this(null, null, false, null, null, null);
    }

    public PadProvenanceKeyRegistry(String defaultKey) {
        this(defaultKey, null, false, null, null, null);
    }

    public PadProvenanceKeyRegistry(String defaultKey, PadConsumedAssessmentRepository consumedAssessmentRepository) {
        this(defaultKey, consumedAssessmentRepository, false, null, null, null);
    }

    public PadProvenanceKeyRegistry(String defaultKey, PadConsumedAssessmentRepository consumedAssessmentRepository, boolean allowFormatV1) {
        this(defaultKey, consumedAssessmentRepository, allowFormatV1, null, null, null);
    }

    @Autowired
    public PadProvenanceKeyRegistry(
            @Value("${app.security.pad.provenance-key:}") String configuredKey,
            @Autowired(required = false) PadConsumedAssessmentRepository consumedAssessmentRepository,
            @Value("${app.security.pad.allow-format-v1:false}") boolean allowFormatV1,
            @Autowired(required = false) PadProvenanceKeyRepository keyRepository,
            @Value("${app.security.pad.master-wrapping-key:}") String masterWrappingKeyConfig,
            @Autowired(required = false) Environment environment) {

        this.configuredKey = configuredKey;
        this.consumedAssessmentRepository = consumedAssessmentRepository;
        this.allowFormatV1 = allowFormatV1;
        this.keyRepository = keyRepository;
        this.masterWrappingKey = resolveMasterWrappingKey(masterWrappingKeyConfig, environment);

        if (this.keyRepository != null) {
            initDurableKeyStore();
        } else {
            initInMemoryKeyStore();
        }
    }

    /**
     * Resolves and validates the 256-bit AES master wrapping key.
     * Enforces strict fail-closed requirements in production environments.
     */
    private byte[] resolveMasterWrappingKey(String configKey, Environment environment) {
        boolean isProd = environment != null && environment.acceptsProfiles(Profiles.of("prod", "production"));

        if (configKey == null || configKey.isBlank()) {
            if (isProd) {
                throw new IllegalStateException("CRITICAL: app.security.pad.master-wrapping-key must be explicitly configured in production");
            }
            log.warn("No master wrapping key configured. Using deterministic fallback for development/test.");
            return derive256BitKey(DEFAULT_DEV_MASTER_WRAPPING_KEY.getBytes(StandardCharsets.UTF_8));
        }

        if (isProd && DEFAULT_DEV_MASTER_WRAPPING_KEY.equals(configKey)) {
            throw new IllegalStateException("CRITICAL: Default development master wrapping key cannot be used in production profile");
        }

        // Support Hex (64 chars), Base64 (44 chars), 32-byte UTF-8, or derived key
        String trimmed = configKey.trim();
        if (trimmed.length() == 64 && trimmed.matches("^[0-9a-fA-F]+$")) {
            return HexFormat.of().parseHex(trimmed);
        }
        try {
            byte[] base64Decoded = java.util.Base64.getDecoder().decode(trimmed);
            if (base64Decoded.length == 32) {
                return base64Decoded;
            }
        } catch (IllegalArgumentException ignored) {
            // Not valid base64
        }

        byte[] rawBytes = trimmed.getBytes(StandardCharsets.UTF_8);
        if (rawBytes.length == 32) {
            return rawBytes;
        }

        // Derive 256-bit key using SHA-256
        return derive256BitKey(rawBytes);
    }

    /**
     * Initializes PostgreSQL-backed durable key store.
     * Loads authoritative active key or bootstraps version 1 under envelope encryption.
     */
    private synchronized void initDurableKeyStore() {
        try {
            var activeOpt = keyRepository.findActiveKey(KEY_PURPOSE_DEFAULT, TENANT_SCOPE_GLOBAL);
            if (activeOpt.isPresent()) {
                PadProvenanceKeyEntity entity = activeOpt.get();
                byte[] rawSecret = decryptKeyMaterial(
                        entity.getEncryptedKeyBytes(),
                        entity.getEncryptionIv(),
                        entity.getAadFormatVersion(),
                        entity.getId(),
                        entity.getKeyVersion(),
                        entity.getKeyPurpose(),
                        entity.getTenantScope(),
                        entity.getAlgorithm()
                );
                byte[] derived = derive256BitKey(rawSecret);
                KeyEntry entry = new KeyEntry(
                        entity.getKeyVersion(),
                        derived,
                        KeyState.ACTIVE,
                        entity.getActivatedAt(),
                        entity.getVerificationExpiresAt()
                );
                keyStore.put(entity.getKeyVersion(), entry);
                this.activeKeyVersion = entity.getKeyVersion();
                log.info("Loaded durable active PAD provenance key version {} from PostgreSQL (AAD format {})", activeKeyVersion, entity.getAadFormatVersion());
            } else {
                // Bootstrap version 1
                byte[] rawKey;
                if (configuredKey != null && !configuredKey.isBlank()) {
                    rawKey = configuredKey.getBytes(StandardCharsets.UTF_8);
                } else {
                    rawKey = generateSecureRandomKey();
                }

                UUID keyId = UUID.randomUUID();
                EncryptedKeyResult encrypted = encryptKeyMaterial(
                        rawKey,
                        keyId,
                        1,
                        KEY_PURPOSE_DEFAULT,
                        TENANT_SCOPE_GLOBAL,
                        ALGORITHM_HMAC_SHA256
                );

                PadProvenanceKeyEntity entity = new PadProvenanceKeyEntity(
                        1,
                        KeyState.ACTIVE.name(),
                        KEY_PURPOSE_DEFAULT,
                        TENANT_SCOPE_GLOBAL,
                        ALGORITHM_HMAC_SHA256,
                        encrypted.ciphertext(),
                        encrypted.iv(),
                        PadProvenanceAadCodec.FORMAT_V2,
                        Instant.now(),
                        FAR_FUTURE_EXPIRY
                );
                entity.setId(keyId);

                try {
                    keyRepository.save(entity);
                    byte[] derived = derive256BitKey(rawKey);
                    KeyEntry entry = new KeyEntry(1, derived, KeyState.ACTIVE, entity.getActivatedAt(), entity.getVerificationExpiresAt());
                    keyStore.put(1, entry);
                    this.activeKeyVersion = 1;
                    log.info("Initialized durable PAD provenance key version 1 in PostgreSQL (AES-256-GCM encrypted, AAD format V2)");
                } catch (Exception e) {
                    // Race condition: another instance saved key version 1 concurrently. Reload from DB.
                    log.warn("Concurrent initialization conflict detected; loading active key from database: {}", e.getMessage());
                    var reloadedOpt = keyRepository.findActiveKey(KEY_PURPOSE_DEFAULT, TENANT_SCOPE_GLOBAL);
                    if (reloadedOpt.isPresent()) {
                        PadProvenanceKeyEntity reloaded = reloadedOpt.get();
                        byte[] decrypted = decryptKeyMaterial(
                                reloaded.getEncryptedKeyBytes(),
                                reloaded.getEncryptionIv(),
                                reloaded.getAadFormatVersion(),
                                reloaded.getId(),
                                reloaded.getKeyVersion(),
                                reloaded.getKeyPurpose(),
                                reloaded.getTenantScope(),
                                reloaded.getAlgorithm()
                        );
                        byte[] derived = derive256BitKey(decrypted);
                        keyStore.put(reloaded.getKeyVersion(), new KeyEntry(
                                reloaded.getKeyVersion(),
                                derived,
                                KeyState.ACTIVE,
                                reloaded.getActivatedAt(),
                                reloaded.getVerificationExpiresAt()
                        ));
                        this.activeKeyVersion = reloaded.getKeyVersion();
                    } else {
                        throw new IllegalStateException("Failed to bootstrap durable PAD provenance key in PostgreSQL", e);
                    }
                }
            }
        } catch (Exception e) {
            log.error("CRITICAL: Failed to initialize durable PAD provenance key registry from PostgreSQL: {}", e.getMessage());
            throw new RuntimeException("Durable PAD provenance key initialization failed", e);
        }
    }

    /**
     * Fallback in-memory initialization for unit tests without database.
     */
    private void initInMemoryKeyStore() {
        String key = (configuredKey != null && !configuredKey.isBlank()) ? configuredKey : "UMD-ID-PAD-DEFAULT-PROVENANCE-SECRET-32B";
        byte[] keyBytes = derive256BitKey(key.getBytes(StandardCharsets.UTF_8));
        KeyEntry initialEntry = new KeyEntry(1, keyBytes, KeyState.ACTIVE, Instant.now(), FAR_FUTURE_EXPIRY);
        keyStore.put(1, initialEntry);
        log.info("Initialized PadProvenanceKeyRegistry in in-memory mode with active keyVersion 1");
    }

    public record EncryptedKeyResult(byte[] ciphertext, byte[] iv, int aadFormatVersion, UUID keyId) {
        public EncryptedKeyResult(byte[] ciphertext, byte[] iv) {
            this(ciphertext, iv, PadProvenanceAadCodec.FORMAT_V2, null);
        }
    }

    /**
     * Envelope-encrypts raw key material with AES-256-GCM using Canonical AAD Format V2.
     * Binds domain separator, keyId UUID, keyVersion, keyPurpose, tenantScope, and algorithm.
     */
    public EncryptedKeyResult encryptKeyMaterial(byte[] rawSecret, UUID keyId, int keyVersion, String keyPurpose, String tenantScope, String algorithm) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            new SecureRandom().nextBytes(iv);

            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            SecretKeySpec keySpec = new SecretKeySpec(masterWrappingKey, "AES");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);

            byte[] aad = PadProvenanceAadCodec.buildAadV2(keyId, keyVersion, keyPurpose, tenantScope, algorithm);
            cipher.updateAAD(aad);

            byte[] ciphertext = cipher.doFinal(rawSecret);
            return new EncryptedKeyResult(ciphertext, iv, PadProvenanceAadCodec.FORMAT_V2, keyId);
        } catch (GeneralSecurityException e) {
            throw new SecurityException("Failed to envelope-encrypt PAD provenance key material", e);
        }
    }

    /**
     * Backward-compatible 5-parameter overload for encryptKeyMaterial.
     * Binds deterministic UUID for standalone/test calls where no database entity exists.
     */
    public EncryptedKeyResult encryptKeyMaterial(byte[] rawSecret, int keyVersion, String keyPurpose, String tenantScope, String algorithm) {
        UUID defaultId = UUID.nameUUIDFromBytes(("UMD-ID-PROVENANCE-KEY:" + keyVersion).getBytes(StandardCharsets.UTF_8));
        return encryptKeyMaterial(rawSecret, defaultId, keyVersion, keyPurpose, tenantScope, algorithm);
    }

    /**
     * Envelope-decrypts key material with AES-256-GCM verifying authenticated associated data (AAD).
     * Enforces explicit AAD format versioning:
     * - Format V2: length-prefixed binary framing with UUID binding.
     * - Format V1 (Legacy): colon-delimited string (used exclusively for legacy records).
     * Fails closed with SecurityException on tampering or tag mismatch. Never falls back to V1 after V2 failure.
     */
    public byte[] decryptKeyMaterial(
            byte[] ciphertext,
            byte[] iv,
            int aadFormatVersion,
            UUID keyId,
            int keyVersion,
            String keyPurpose,
            String tenantScope,
            String algorithm) {
        try {
            byte[] aadBytes;
            if (aadFormatVersion == PadProvenanceAadCodec.FORMAT_V2) {
                aadBytes = PadProvenanceAadCodec.buildAadV2(keyId, keyVersion, keyPurpose, tenantScope, algorithm);
            } else if (aadFormatVersion == PadProvenanceAadCodec.FORMAT_V1) {
                aadBytes = PadProvenanceAadCodec.buildAadV1(keyVersion, keyPurpose, tenantScope, algorithm);
            } else {
                throw new SecurityException("Unsupported AAD format version: " + aadFormatVersion);
            }

            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            SecretKeySpec keySpec = new SecretKeySpec(masterWrappingKey, "AES");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
            cipher.updateAAD(aadBytes);

            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new SecurityException("Failed to decrypt PAD provenance key material: GCM verification failed (tampered ciphertext, invalid IV, or AAD mismatch)", e);
        }
    }

    /**
     * Backward-compatible 6-parameter overload for decryptKeyMaterial.
     * Resolves entity's authoritative aadFormatVersion and keyId from database when available.
     */
    public byte[] decryptKeyMaterial(byte[] ciphertext, byte[] iv, int keyVersion, String keyPurpose, String tenantScope, String algorithm) {
        if (keyRepository != null) {
            var entityOpt = keyRepository.findByKeyVersion(keyVersion);
            if (entityOpt.isPresent()) {
                var entity = entityOpt.get();
                return decryptKeyMaterial(ciphertext, iv, entity.getAadFormatVersion(), entity.getId(), keyVersion, keyPurpose, tenantScope, algorithm);
            }
        }
        UUID defaultId = UUID.nameUUIDFromBytes(("UMD-ID-PROVENANCE-KEY:" + keyVersion).getBytes(StandardCharsets.UTF_8));
        return decryptKeyMaterial(ciphertext, iv, PadProvenanceAadCodec.FORMAT_V2, defaultId, keyVersion, keyPurpose, tenantScope, algorithm);
    }

    public boolean isAllowFormatV1() {
        return allowFormatV1;
    }

    public void setAllowFormatV1(boolean allowFormatV1) {
        this.allowFormatV1 = allowFormatV1;
    }

    public Instant getFormatV1SunsetTimestamp() {
        return formatV1SunsetTimestamp;
    }

    public void setFormatV1SunsetTimestamp(Instant formatV1SunsetTimestamp) {
        this.formatV1SunsetTimestamp = formatV1SunsetTimestamp;
    }

    public static byte[] generateSecureRandomKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    public int getActiveKeyVersion() {
        if (keyRepository != null) {
            try {
                var activeOpt = keyRepository.findActiveKey(KEY_PURPOSE_DEFAULT, TENANT_SCOPE_GLOBAL);
                if (activeOpt.isPresent()) {
                    int dbActive = activeOpt.get().getKeyVersion();
                    this.activeKeyVersion = dbActive;
                    return dbActive;
                }
            } catch (Exception e) {
                log.error("Failed to query active key version from PostgreSQL: {}", e.getMessage());
            }
        }
        return activeKeyVersion;
    }

    /**
     * Resolves authoritative key state across distributed instances.
     * Queries PostgreSQL when database repository is available.
     */
    public KeyState getKeyState(int version) {
        if (revokedKeys.contains(version)) {
            return KeyState.REVOKED;
        }

        if (keyRepository != null) {
            try {
                var entityOpt = keyRepository.findByKeyVersion(version);
                if (entityOpt.isEmpty()) {
                    return null;
                }
                PadProvenanceKeyEntity entity = entityOpt.get();
                String stateStr = entity.getKeyState();
                if (KeyState.REVOKED.name().equalsIgnoreCase(stateStr)) {
                    revokedKeys.add(version);
                    return KeyState.REVOKED;
                }
                if (KeyState.RETIRED.name().equalsIgnoreCase(stateStr)) {
                    return KeyState.RETIRED;
                }
                if (KeyState.OVERLAP_VERIFY_ONLY.name().equalsIgnoreCase(stateStr)) {
                    if (Instant.now().isAfter(entity.getVerificationExpiresAt())) {
                        return KeyState.RETIRED;
                    }
                    return KeyState.OVERLAP_VERIFY_ONLY;
                }
                if (KeyState.ACTIVE.name().equalsIgnoreCase(stateStr)) {
                    return KeyState.ACTIVE;
                }
                return KeyState.valueOf(stateStr.toUpperCase(Locale.ROOT));
            } catch (Exception e) {
                log.error("Database query failed while resolving key state for version {}: {}", version, e.getMessage());
                return null;
            }
        }

        KeyEntry entry = keyStore.get(version);
        if (entry == null) {
            return null;
        }
        if (entry.state() == KeyState.OVERLAP_VERIFY_ONLY && Instant.now().isAfter(entry.verificationExpiresAt())) {
            return KeyState.RETIRED;
        }
        return entry.state();
    }

    /**
     * Resolves the secret bytes for a given key version, loading and decrypting from PostgreSQL if needed.
     */
    private KeyEntry resolveKeyEntry(int version) {
        if (revokedKeys.contains(version)) {
            return null;
        }

        KeyEntry cached = keyStore.get(version);
        if (cached != null) {
            if (keyRepository != null) {
                KeyState authoritativeState = getKeyState(version);
                if (authoritativeState == null || authoritativeState == KeyState.REVOKED || authoritativeState == KeyState.RETIRED) {
                    return null;
                }
                if (authoritativeState != cached.state()) {
                    cached = new KeyEntry(version, cached.secretBytes(), authoritativeState, cached.activatedAt(), cached.verificationExpiresAt());
                    keyStore.put(version, cached);
                }
            }
            return cached;
        }

        if (keyRepository != null) {
            try {
                var entityOpt = keyRepository.findByKeyVersion(version);
                if (entityOpt.isEmpty()) {
                    return null;
                }
                PadProvenanceKeyEntity entity = entityOpt.get();
                KeyState state = getKeyState(version);
                if (state == null || state == KeyState.REVOKED || state == KeyState.RETIRED) {
                    return null;
                }

                byte[] rawSecret = decryptKeyMaterial(
                        entity.getEncryptedKeyBytes(),
                        entity.getEncryptionIv(),
                        entity.getAadFormatVersion(),
                        entity.getId(),
                        entity.getKeyVersion(),
                        entity.getKeyPurpose(),
                        entity.getTenantScope(),
                        entity.getAlgorithm()
                );
                byte[] derived = derive256BitKey(rawSecret);
                KeyEntry loaded = new KeyEntry(
                        entity.getKeyVersion(),
                        derived,
                        state,
                        entity.getActivatedAt(),
                        entity.getVerificationExpiresAt()
                );
                keyStore.put(version, loaded);
                return loaded;
            } catch (Exception e) {
                log.error("Failed to load and decrypt key version {} from PostgreSQL: {}", version, e.getMessage());
                return null;
            }
        }

        return null;
    }

    /**
     * Signs a canonical assessment payload using the active key version.
     */
    public byte[] signAssessment(
            String providerId,
            String providerVersion,
            String algorithmVersion,
            String modelVersion,
            String calibrationVersion,
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            UUID assessmentId,
            PadStatus assessmentStatus,
            double score,
            ScoreSemantics scoreSemantics,
            Instant assessmentTimestamp,
            int keyVersion) {

        KeyState state = getKeyState(keyVersion);
        if (state != KeyState.ACTIVE) {
            throw new UnauthorizedException("Key version " + keyVersion + " is in state " + state + "; only ACTIVE keys can sign assessments");
        }

        KeyEntry entry = resolveKeyEntry(keyVersion);
        if (entry == null) {
            throw new UnauthorizedException("Key version " + keyVersion + " cannot be resolved for PAD provenance signing");
        }

        byte[] canonicalBinary = buildCanonicalBinaryPayload(
                providerId,
                providerVersion,
                algorithmVersion,
                modelVersion,
                calibrationVersion,
                tenantId,
                projectId,
                userId,
                ceremonyId,
                sessionId,
                challengeReference,
                assessmentId,
                assessmentStatus,
                score,
                scoreSemantics,
                assessmentTimestamp,
                keyVersion
        );

        return computeHmac(entry.secretBytes(), canonicalBinary);
    }

    /**
     * Verifies the provenance signature of a PAD assessment result against the request.
     * Enforces domain separation, 17-field canonical binding, constant-time verification,
     * authoritative key lifecycle states, in-memory atomic replay rejection, and distributed PostgreSQL persistence.
     */
    public boolean verifyProvenance(PadAssessmentRequest request, PadAssessmentResult result) {
        if (request == null || result == null) {
            log.warn("Provenance verification rejected: request or result is null");
            return false;
        }

        byte[] signature = result.provenanceSignature();
        if (signature == null || signature.length != 32) {
            log.warn("Provenance verification rejected: missing or invalid signature length");
            return false;
        }

        UUID assessmentId = result.assessmentId();
        if (assessmentId == null) {
            log.warn("Provenance verification rejected: assessmentId is null");
            return false;
        }

        // Key Version Resolution
        int keyVer = 1;
        String kvStr = result.evidenceMetadata().get("keyVersion");
        if (kvStr != null && !kvStr.isBlank()) {
            try {
                keyVer = Integer.parseInt(kvStr);
            } catch (NumberFormatException e) {
                log.warn("Provenance verification rejected: malformed keyVersion '{}'", kvStr);
                return false;
            }
        }

        // Authoritative Key State Validation
        KeyState state = getKeyState(keyVer);
        if (state == null) {
            log.warn("Provenance verification rejected: Unknown key version {}", keyVer);
            return false;
        }
        if (state == KeyState.REVOKED) {
            log.warn("Provenance verification rejected: Key version {} is explicitly REVOKED", keyVer);
            return false;
        }
        if (state == KeyState.RETIRED) {
            log.warn("Provenance verification rejected: Key version {} is RETIRED", keyVer);
            return false;
        }
        if (state != KeyState.ACTIVE && state != KeyState.OVERLAP_VERIFY_ONLY) {
            log.warn("Provenance verification rejected: Key version {} is in invalid state {}", keyVer, state);
            return false;
        }

        KeyEntry entry = resolveKeyEntry(keyVer);
        if (entry == null) {
            log.warn("Provenance verification rejected: Unable to resolve key material for version {}", keyVer);
            return false;
        }

        // Build canonical payload
        String calibrationVersion = result.evidenceMetadata().get("calibrationVersion");
        double score = result.rawScore() != null ? result.rawScore() : 0.0;

        // Format Identification & Strict Downgrade Protection
        String formatVer = result.evidenceMetadata() != null ? result.evidenceMetadata().get("formatVersion") : null;
        boolean isV1 = "1".equals(formatVer) || "v1".equalsIgnoreCase(formatVer);
        boolean isV2 = formatVer == null || "2".equals(formatVer) || "v2".equalsIgnoreCase(formatVer);

        if (!isV1 && !isV2) {
            log.warn("Provenance verification rejected: Unrecognized formatVersion '{}'", formatVer);
            return false;
        }

        if (isV1) {
            // Strict Downgrade Defense: V1 is rejected unless explicitly enabled
            if (!allowFormatV1) {
                log.warn("Provenance verification rejected: Format V1 is disabled for security (Downgrade protection)");
                return false;
            }
            if (formatV1SunsetTimestamp != null && Instant.now().isAfter(formatV1SunsetTimestamp)) {
                log.warn("Provenance verification rejected: Format V1 acceptance window has expired at {}", formatV1SunsetTimestamp);
                return false;
            }

            // Verify Format V1 pipe-delimited payload with DOMAIN_SEPARATOR_V1
            String canonicalPipe = buildCanonicalPayload(
                    result.providerId(),
                    result.providerVersion(),
                    result.algorithmVersion(),
                    result.modelVersion(),
                    calibrationVersion,
                    request.tenantId(),
                    request.projectId(),
                    request.userId(),
                    request.ceremonyId(),
                    request.sessionId(),
                    request.challengeReference(),
                    assessmentId,
                    result.status(),
                    score,
                    result.scoreSemantics(),
                    result.evaluationTimestamp(),
                    keyVer
            );
            byte[] calculatedPipe = computeHmac(entry.secretBytes(), canonicalPipe.getBytes(StandardCharsets.UTF_8));
            if (!MessageDigest.isEqual(calculatedPipe, signature)) {
                log.warn("Provenance verification rejected: Format V1 cryptographic signature mismatch (tampering detected)");
                return false;
            }
        } else {
            // Verify Format V2 length-prefixed binary framing with DOMAIN_SEPARATOR_V2
            byte[] canonicalBinary = buildCanonicalBinaryPayload(
                    result.providerId(),
                    result.providerVersion(),
                    result.algorithmVersion(),
                    result.modelVersion(),
                    calibrationVersion,
                    request.tenantId(),
                    request.projectId(),
                    request.userId(),
                    request.ceremonyId(),
                    request.sessionId(),
                    request.challengeReference(),
                    assessmentId,
                    result.status(),
                    score,
                    result.scoreSemantics(),
                    result.evaluationTimestamp(),
                    keyVer
            );
            byte[] calculatedBinary = computeHmac(entry.secretBytes(), canonicalBinary);
            if (!MessageDigest.isEqual(calculatedBinary, signature)) {
                log.warn("Provenance verification rejected: Format V2 cryptographic signature mismatch (tampering detected). NO FALLBACK TO V1.");
                return false;
            }
        }

        // Atomic in-memory replay rejection
        if (!consumedAssessmentIds.add(assessmentId)) {
            log.warn("Provenance verification rejected: Assessment ID {} has already been consumed in memory (Replay detected)", assessmentId);
            return false;
        }

        // Distributed persistent replay rejection via PostgreSQL atomic INSERT ON CONFLICT DO NOTHING
        if (consumedAssessmentRepository != null) {
            try {
                Instant expiresAt = result.evaluationTimestamp().plusSeconds(DEFAULT_OVERLAP_WINDOW_SECONDS);
                int inserted = consumedAssessmentRepository.insertIfUnconsumed(
                        assessmentId,
                        result.providerId(),
                        request.tenantId(),
                        request.projectId(),
                        expiresAt
                );
                if (inserted == 0) {
                    log.warn("Provenance verification rejected: Assessment ID {} already consumed across distributed cluster (PostgreSQL replay detected)", assessmentId);
                    return false;
                }
            } catch (Exception e) {
                log.error("Failed to execute distributed replay check in PostgreSQL: {}", e.getMessage());
                return false;
            }
        }

        log.debug("Provenance verified successfully for assessment ID {}", assessmentId);
        return true;
    }

    /**
     * Builds the length-prefixed binary canonical payload (Format V2).
     */
    public byte[] buildCanonicalBinaryPayload(
            String providerId,
            String providerVersion,
            String algorithmVersion,
            String modelVersion,
            String calibrationVersion,
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            UUID assessmentId,
            PadStatus assessmentStatus,
            double score,
            ScoreSemantics scoreSemantics,
            Instant assessmentTimestamp,
            int keyVersion) {

        java.nio.ByteBuffer buffer = java.nio.ByteBuffer.allocate(2048);
        writeLengthPrefixedUtf8(buffer, DOMAIN_SEPARATOR_V2);
        writeLengthPrefixedUtf8(buffer, providerId);
        writeLengthPrefixedUtf8(buffer, providerVersion);
        writeLengthPrefixedUtf8(buffer, algorithmVersion);
        writeLengthPrefixedUtf8(buffer, modelVersion);
        writeLengthPrefixedUtf8(buffer, calibrationVersion);
        writeUuid(buffer, tenantId);
        writeUuid(buffer, projectId);
        writeNullableUuid(buffer, userId);
        writeNullableUuid(buffer, ceremonyId);
        writeLengthPrefixedUtf8(buffer, sessionId);
        writeLengthPrefixedUtf8(buffer, challengeReference);
        writeUuid(buffer, assessmentId);
        writeLengthPrefixedUtf8(buffer, assessmentStatus != null ? assessmentStatus.name() : "");
        buffer.putLong(Double.doubleToRawLongBits(score));
        writeLengthPrefixedUtf8(buffer, scoreSemantics != null ? scoreSemantics.name() : "");
        buffer.putLong(assessmentTimestamp != null ? assessmentTimestamp.getEpochSecond() : 0L);
        buffer.putInt(keyVersion);

        buffer.flip();
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return bytes;
    }

    private void writeLengthPrefixedUtf8(java.nio.ByteBuffer buffer, String s) {
        if (s == null) {
            buffer.putInt(-1);
        } else {
            byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
            buffer.putInt(bytes.length);
            buffer.put(bytes);
        }
    }

    private void writeUuid(java.nio.ByteBuffer buffer, UUID uuid) {
        if (uuid == null) {
            buffer.put((byte) 0);
            buffer.putLong(0L);
            buffer.putLong(0L);
        } else {
            buffer.put((byte) 1);
            buffer.putLong(uuid.getMostSignificantBits());
            buffer.putLong(uuid.getLeastSignificantBits());
        }
    }

    private void writeNullableUuid(java.nio.ByteBuffer buffer, UUID uuid) {
        writeUuid(buffer, uuid);
    }

    /**
     * Builds the pipe-delimited canonical assessment string binding 17 fields (Format V1).
     */
    public String buildCanonicalPayload(
            String providerId,
            String providerVersion,
            String algorithmVersion,
            String modelVersion,
            String calibrationVersion,
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            UUID assessmentId,
            PadStatus assessmentStatus,
            double score,
            ScoreSemantics scoreSemantics,
            Instant assessmentTimestamp,
            int keyVersion) {

        return DOMAIN_SEPARATOR_V1 + "|" +
                (providerId != null ? providerId : "") + "|" +
                (providerVersion != null ? providerVersion : "") + "|" +
                (algorithmVersion != null ? algorithmVersion : "") + "|" +
                (modelVersion != null ? modelVersion : "") + "|" +
                (calibrationVersion != null ? calibrationVersion : "") + "|" +
                (tenantId != null ? tenantId.toString() : "") + "|" +
                (projectId != null ? projectId.toString() : "") + "|" +
                (userId != null ? userId.toString() : "") + "|" +
                (ceremonyId != null ? ceremonyId.toString() : "") + "|" +
                (sessionId != null ? sessionId : "") + "|" +
                (challengeReference != null ? challengeReference : "") + "|" +
                (assessmentId != null ? assessmentId.toString() : "") + "|" +
                (assessmentStatus != null ? assessmentStatus.name() : "") + "|" +
                String.format(Locale.ROOT, "%.4f", score) + "|" +
                (scoreSemantics != null ? scoreSemantics.name() : "") + "|" +
                (assessmentTimestamp != null ? assessmentTimestamp.getEpochSecond() : 0L) + "|" +
                keyVersion;
    }

    /**
     * Rotates to a new active key version.
     * In durable PostgreSQL mode, atomically demotes old ACTIVE key to OVERLAP_VERIFY_ONLY
     * and persists envelope-encrypted new key material with ACTIVE state.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public synchronized void rotateKey(int newVersion, byte[] newKeySecret) {
        if (newVersion <= activeKeyVersion) {
            throw new IllegalArgumentException("New key version (" + newVersion + ") must be > active (" + activeKeyVersion + ")");
        }
        Instant now = Instant.now();

        if (keyRepository != null) {
            // 1. Demote current active key in DB to OVERLAP_VERIFY_ONLY
            Instant overlapExpiry = now.plusSeconds(DEFAULT_OVERLAP_WINDOW_SECONDS);
            keyRepository.demoteActiveKey(KEY_PURPOSE_DEFAULT, TENANT_SCOPE_GLOBAL, overlapExpiry);

            UUID keyId = UUID.randomUUID();
            // 2. Encrypt new secret with AES-256-GCM + AAD
            EncryptedKeyResult encrypted = encryptKeyMaterial(
                    newKeySecret,
                    keyId,
                    newVersion,
                    KEY_PURPOSE_DEFAULT,
                    TENANT_SCOPE_GLOBAL,
                    ALGORITHM_HMAC_SHA256
            );

            // 3. Insert new row with ACTIVE state
            PadProvenanceKeyEntity newEntity = new PadProvenanceKeyEntity(
                    newVersion,
                    KeyState.ACTIVE.name(),
                    KEY_PURPOSE_DEFAULT,
                    TENANT_SCOPE_GLOBAL,
                    ALGORITHM_HMAC_SHA256,
                    encrypted.ciphertext(),
                    encrypted.iv(),
                    PadProvenanceAadCodec.FORMAT_V2,
                    now,
                    FAR_FUTURE_EXPIRY
            );
            newEntity.setId(keyId);
            keyRepository.save(newEntity);
            log.info("Persisted new active PAD provenance key version {} in PostgreSQL", newVersion);
        }

        // Update local in-memory cache
        KeyEntry oldActive = keyStore.get(activeKeyVersion);
        if (oldActive != null) {
            KeyEntry overlap = new KeyEntry(
                    oldActive.version(),
                    oldActive.secretBytes(),
                    KeyState.OVERLAP_VERIFY_ONLY,
                    oldActive.activatedAt(),
                    now.plusSeconds(DEFAULT_OVERLAP_WINDOW_SECONDS)
            );
            keyStore.put(activeKeyVersion, overlap);
        }

        byte[] derived = derive256BitKey(newKeySecret);
        KeyEntry newActive = new KeyEntry(newVersion, derived, KeyState.ACTIVE, now, FAR_FUTURE_EXPIRY);
        keyStore.put(newVersion, newActive);
        this.activeKeyVersion = newVersion;
        log.info("Successfully promoted PAD provenance key version {} to ACTIVE", newVersion);
    }

    /**
     * Emergency revocation of a key version.
     * Immediately terminates both signing and verification across all cluster nodes.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public synchronized void revokeKey(int version) {
        revokedKeys.add(version);

        if (keyRepository != null) {
            keyRepository.revokeKeyVersion(version, Instant.now());
            log.warn("Persisted emergency REVOCATION for PAD provenance key version {} in PostgreSQL", version);
        }

        KeyEntry entry = keyStore.get(version);
        if (entry != null) {
            KeyEntry revoked = new KeyEntry(version, entry.secretBytes(), KeyState.REVOKED, entry.activatedAt(), Instant.now());
            keyStore.put(version, revoked);
        }
        log.warn("CRITICAL: PAD provenance key version {} has been immediately REVOKED", version);
    }

    /**
     * Derives a 256-bit key incorporating domain separation.
     */
    private byte[] derive256BitKey(byte[] raw) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update(DOMAIN_SEPARATOR.getBytes(StandardCharsets.UTF_8));
            sha256.update((byte) ':');
            return sha256.digest(raw);
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }

    private byte[] computeHmac(byte[] key, byte[] payload) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM_HMAC_SHA256);
            mac.init(new SecretKeySpec(key, ALGORITHM_HMAC_SHA256));
            return mac.doFinal(payload);
        } catch (Exception e) {
            throw new RuntimeException("Failed to compute HMAC-SHA256 for PAD provenance", e);
        }
    }

    // =========================================================================
    // Stage 4.3 Gate 0 Approved Additive API: Pattern B-Typed V2 (Zero-Oracle)
    // =========================================================================

    /**
     * Deeply immutable JDK-only typed claims carrier for Stage 4.3 Format V2 (20 canonical tokens).
     * Enforces canonical bounds, normalized IEEE-754 zeros, and strictly positive fencingToken >= 1L.
     */
    public record StreamEvidenceSigningPayloadV2(
            UUID streamEvidenceId,
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReferenceHash,
            String providerId,
            String providerVersion,
            int integrityStatusOrdinal,
            double verifiedFrameRateFps,
            int exactDuplicateCount,
            long maxTimestampGapMs,
            long minTimestampDeltaMs,
            double perceptualFrozenRatio,
            Instant serverReceiptTimestamp,
            long fencingToken
    ) {
        public StreamEvidenceSigningPayloadV2 {
            Objects.requireNonNull(streamEvidenceId, "streamEvidenceId must not be null");
            Objects.requireNonNull(tenantId, "tenantId must not be null");
            Objects.requireNonNull(projectId, "projectId must not be null");
            Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
            sessionId = requireUtf8Bounded(sessionId, "sessionId", 128);
            if (challengeReferenceHash == null || !STREAM_CHAL_HASH_HEX.matcher(challengeReferenceHash).matches()) {
                throw new IllegalArgumentException("challengeReferenceHash must be exact 64-char lowercase SHA-256 hex");
            }
            providerId = requireUtf8Bounded(providerId, "providerId", 128);
            providerVersion = requireUtf8Bounded(providerVersion, "providerVersion", 64);
            if (integrityStatusOrdinal < 0 || integrityStatusOrdinal > STREAM_INTEGRITY_STATUS_MAX_ORDINAL) {
                throw new IllegalArgumentException("integrityStatusOrdinal out of bounds [0..3]");
            }
            if (!Double.isFinite(verifiedFrameRateFps) || verifiedFrameRateFps < 0.0) {
                throw new IllegalArgumentException("verifiedFrameRateFps must be finite and >= 0");
            }
            verifiedFrameRateFps = (verifiedFrameRateFps == 0.0) ? 0.0 : verifiedFrameRateFps;
            if (exactDuplicateCount < 0 || maxTimestampGapMs < 0L || minTimestampDeltaMs < 0L) {
                throw new IllegalArgumentException("stream duplicate count and timestamp deltas must be >= 0");
            }
            if (!Double.isFinite(perceptualFrozenRatio) || perceptualFrozenRatio < 0.0 || perceptualFrozenRatio > 1.0) {
                throw new IllegalArgumentException("perceptualFrozenRatio must be finite within [0.0, 1.0]");
            }
            perceptualFrozenRatio = (perceptualFrozenRatio == 0.0) ? 0.0 : perceptualFrozenRatio;
            Objects.requireNonNull(serverReceiptTimestamp, "serverReceiptTimestamp must not be null");
            if (serverReceiptTimestamp.toEpochMilli() < 0L) {
                throw new IllegalArgumentException("serverReceiptTimestamp epoch-ms must be >= 0");
            }
            if (fencingToken <= 0L) {
                throw new IllegalArgumentException("fencingToken must be >= 1");
            }
        }
    }

    /**
     * Defensively copied immutable signature return carrier for Stage 4.3 stream verification.
     */
    public record StreamVerificationSignature(int keyVersion, byte[] hmacSha256) {
        public StreamVerificationSignature {
            if (keyVersion < 1) {
                throw new IllegalArgumentException("keyVersion must be >= 1");
            }
            Objects.requireNonNull(hmacSha256, "hmacSha256 must not be null");
            if (hmacSha256.length != 32) {
                throw new IllegalArgumentException("hmacSha256 must be 32 bytes");
            }
            hmacSha256 = hmacSha256.clone();
        }

        @Override
        public byte[] hmacSha256() {
            return hmacSha256.clone();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof StreamVerificationSignature s
                    && keyVersion == s.keyVersion
                    && Arrays.equals(hmacSha256, s.hmacSha256);
        }

        @Override
        public int hashCode() {
            return 31 * Integer.hashCode(keyVersion) + Arrays.hashCode(hmacSha256);
        }

        @Override
        public String toString() {
            return "StreamVerificationSignature[keyVersion=" + keyVersion + ", hmacSha256=<32B>]";
        }
    }

    public int getActiveStreamKeyVersion() {
        return getActiveKeyVersion();
    }

    /**
     * Signs an immutable Stage 4.3 Format V2 claims carrier using an isolated 256-bit subkey
     * derived from DOMAIN_SEPARATOR_STREAM_V2 ("UMD-ID-STREAM-VERIFICATION-V2", 29 bytes).
     */
    public StreamVerificationSignature signStreamVerificationV2(StreamEvidenceSigningPayloadV2 claims) {
        Objects.requireNonNull(claims, "claims must not be null");
        int keyVersion = getActiveKeyVersion();
        KeyState state = getKeyState(keyVersion);
        if (state != KeyState.ACTIVE) {
            throw new UnauthorizedException("Key version " + keyVersion + " is in state " + state + "; only ACTIVE keys can sign stream evidence");
        }
        KeyEntry entry = resolveKeyEntry(keyVersion);
        if (entry == null) {
            throw new UnauthorizedException("Key version " + keyVersion + " cannot be resolved for stream signing");
        }
        byte[] canonicalPayload = encodeCanonicalStreamPayloadV2(claims, keyVersion);
        byte[] streamSubkey = computeHmac(entry.secretBytes(), STREAM_V2_DOMAIN_BYTES);
        try {
            byte[] sig = computeHmac(streamSubkey, canonicalPayload);
            return new StreamVerificationSignature(keyVersion, sig);
        } finally {
            Arrays.fill(streamSubkey, (byte) 0);
        }
    }

    /**
     * Constant-time HMAC-SHA256 verification for Stage 4.3 Format V2 stream claims under ACTIVE
     * or non-expired OVERLAP_VERIFY_ONLY provenance keys. Fails closed on REVOKED/RETIRED keys.
     */
    public boolean verifyStreamVerificationSignatureV2(
            StreamEvidenceSigningPayloadV2 claims,
            byte[] expectedSignature,
            int keyVersion) {
        if (claims == null || expectedSignature == null || expectedSignature.length != 32 || keyVersion < 1) {
            return false;
        }
        KeyState state = getKeyState(keyVersion);
        if (state != KeyState.ACTIVE && state != KeyState.OVERLAP_VERIFY_ONLY) {
            return false;
        }
        KeyEntry entry = resolveKeyEntry(keyVersion);
        if (entry == null) {
            return false;
        }
        byte[] canonicalPayload = encodeCanonicalStreamPayloadV2(claims, keyVersion);
        byte[] streamSubkey = computeHmac(entry.secretBytes(), STREAM_V2_DOMAIN_BYTES);
        try {
            byte[] calculated = computeHmac(streamSubkey, canonicalPayload);
            return MessageDigest.isEqual(calculated, expectedSignature);
        } finally {
            Arrays.fill(streamSubkey, (byte) 0);
        }
    }

    static byte[] encodeCanonicalStreamPayloadV2(StreamEvidenceSigningPayloadV2 claims, int keyVersion) {
        if (keyVersion < 1) {
            throw new IllegalArgumentException("keyVersion must be >= 1");
        }
        byte[] sessBytes = claims.sessionId().getBytes(StandardCharsets.UTF_8);
        byte[] chalHashBytes = claims.challengeReferenceHash().getBytes(StandardCharsets.US_ASCII);
        byte[] provIdBytes = claims.providerId().getBytes(StandardCharsets.UTF_8);
        byte[] provVerBytes = claims.providerVersion().getBytes(StandardCharsets.UTF_8);

        int totalLen = (4 + STREAM_V2_DOMAIN_BYTES.length)
                + 4 // aadFormatVersion
                + (5 * 16) // 5 UUIDs
                + (4 + sessBytes.length)
                + (4 + chalHashBytes.length)
                + (4 + provIdBytes.length)
                + (4 + provVerBytes.length)
                + 4 // integrityStatusOrdinal
                + 8 // verifiedFrameRateFps
                + 4 // exactDuplicateCount
                + 8 // maxTimestampGapMs
                + 8 // minTimestampDeltaMs
                + 8 // perceptualFrozenRatio
                + 8 // serverReceiptTimestampMs
                + 8 // fencingToken
                + 4; // keyVersion

        if (totalLen > 2048) {
            throw new IllegalArgumentException("Canonical stream payload length exceeds 2048 bytes: " + totalLen);
        }
        ByteBuffer buffer = ByteBuffer.allocate(totalLen).order(ByteOrder.BIG_ENDIAN);
        buffer.putInt(STREAM_V2_DOMAIN_BYTES.length).put(STREAM_V2_DOMAIN_BYTES);
        buffer.putInt(STREAM_FORMAT_VERSION_V2);
        putUuid16(buffer, claims.streamEvidenceId());
        putUuid16(buffer, claims.tenantId());
        putUuid16(buffer, claims.projectId());
        putUuid16(buffer, claims.userId());
        putUuid16(buffer, claims.ceremonyId());
        buffer.putInt(sessBytes.length).put(sessBytes);
        buffer.putInt(chalHashBytes.length).put(chalHashBytes);
        buffer.putInt(provIdBytes.length).put(provIdBytes);
        buffer.putInt(provVerBytes.length).put(provVerBytes);
        buffer.putInt(claims.integrityStatusOrdinal());
        buffer.putLong(Double.doubleToRawLongBits(claims.verifiedFrameRateFps()));
        buffer.putInt(claims.exactDuplicateCount());
        buffer.putLong(claims.maxTimestampGapMs());
        buffer.putLong(claims.minTimestampDeltaMs());
        buffer.putLong(Double.doubleToRawLongBits(claims.perceptualFrozenRatio()));
        buffer.putLong(claims.serverReceiptTimestamp().toEpochMilli());
        buffer.putLong(claims.fencingToken());
        buffer.putInt(keyVersion);
        if (buffer.hasRemaining()) {
            throw new IllegalStateException("Canonical buffer sizing mismatch");
        }
        return buffer.array();
    }

    private static void putUuid16(ByteBuffer buffer, UUID uuid) {
        if (uuid == null) {
            buffer.putLong(0L).putLong(0L);
        } else {
            buffer.putLong(uuid.getMostSignificantBits()).putLong(uuid.getLeastSignificantBits());
        }
    }

    private static String requireUtf8Bounded(String value, String field, int maxBytes) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException(field + " must not be null or empty");
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException(field + " contains forbidden control character");
            }
        }
        int len = value.getBytes(StandardCharsets.UTF_8).length;
        if (len < 1 || len > maxBytes) {
            throw new IllegalArgumentException(field + " UTF-8 length out of bounds [1.." + maxBytes + "]: " + len);
        }
        return value;
    }
}
