package uz.umd.id.biometric.broker;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import uz.umd.id.biometric.broker.BiometricKeyBrokerContract.DekReleaseRequest;
import uz.umd.id.biometric.broker.BiometricKeyBrokerContract.DualSplitDekBundle;
import uz.umd.id.biometric.broker.BiometricKeyBrokerContract.WormTombstoneReceipt;
import uz.umd.id.util.CryptoUtils;
import uz.umd.id.util.CryptoUtils.EncryptedPayload;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Dedicated Stage 4.4 Biometric Key Broker enforcing:
 * <ul>
 *   <li>2-of-2 XOR Dual-Split DEK generation ({@code DEK = K_KMS ^ K_Custody}) with 256-bit Shannon secrecy;</li>
 *   <li>Pre-release permanent revocation lookup ({@code biometric_generation_revocations}) + WORM check;</li>
 *   <li>SEC-01-G strict identifier whitelisting, 30s clock window &amp; single-use length-prefixed ACK dedup;</li>
 *   <li>Strongly consistent {@code SHA-256(K_Custody)} readback digest verification;</li>
 *   <li>7-year UTC calendar WORM hash-chain tombstone creation BEFORE key revocation during erasure.</li>
 * </ul>
 */
@Service
public class BiometricKeyBrokerService {

    private static final Logger log = LoggerFactory.getLogger(BiometricKeyBrokerService.class);

    private static final SecureRandom CSPRNG = new SecureRandom();
    private static final Pattern SAFE_IDENT = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");
    private static final Pattern LOWERCASE_HEX64 = Pattern.compile("^[0-9a-f]{64}$");
    private static final String GENESIS_HASH = "0".repeat(64);
    private static final String AUTHORITATIVE_REGION = "us-east-1";
    private static final long ACK_WINDOW_SECONDS = 30L;
    private static final int IV_LEN = 12;
    private static final int TAG_LEN = 16;

    private final NamedParameterJdbcTemplate jdbc;
    private final TransactionTemplate requiresNewTx;
    private final byte[] tenantKekKey;
    private final byte[] custodyWrappingKey;

    @Autowired
    public BiometricKeyBrokerService(
            NamedParameterJdbcTemplate jdbc,
            PlatformTransactionManager transactionManager,
            @Value("${app.biometric.kms-wrapping-key:UMD_ID_TENANT_KMS_KEK_DEV_32B_KEY!}") String kmsKekSecret,
            @Value("${app.biometric.bkcs-custody-key:UMD_ID_BKCS_CUSTODY_DEV_32B_KEY!}") String custodySecret) {
        this.jdbc = Objects.requireNonNull(jdbc, "jdbc must not be null");
        TransactionTemplate tt = new TransactionTemplate(Objects.requireNonNull(transactionManager));
        tt.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.requiresNewTx = tt;
        this.tenantKekKey = sha256Bytes(kmsKekSecret.getBytes(StandardCharsets.UTF_8));
        this.custodyWrappingKey = sha256Bytes(custodySecret.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Generates fresh CSPRNG Share A &amp; Share B under a new {@code share_generation_id}, stores
     * encrypted Share B + readback SHA-256 in isolated BKCS, and returns caller-zeroizable DEK + wrapped Share A.
     */
    public DualSplitDekBundle provisionDualSplitDek(UUID tenantId, UUID projectId, UUID userId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");

        UUID generationId = UUID.randomUUID();
        byte[] shareA = new byte[32];
        byte[] shareB = new byte[32];
        byte[] effectiveDek = new byte[32];
        CSPRNG.nextBytes(shareA);
        CSPRNG.nextBytes(shareB);

        try {
            for (int i = 0; i < 32; i++) {
                effectiveDek[i] = (byte) (shareA[i] ^ shareB[i]);
            }
            String shareBDigest = HexFormat.of().formatHex(sha256Bytes(shareB));
            EncryptedPayload wrappedShareA = CryptoUtils.encryptAesGcm(shareA, tenantKekKey);
            byte[] serializedShareA = serializeEncryptedPayload(wrappedShareA);
            EncryptedPayload wrappedShareB = CryptoUtils.encryptAesGcm(shareB, custodyWrappingKey);
            String kmsAlias = "alias/umd-tenant-" + tenantId.toString().substring(0, 8);

            requiresNewTx.executeWithoutResult(status -> {
                MapSqlParameterSource params = new MapSqlParameterSource()
                        .addValue("genId", generationId)
                        .addValue("tenantId", tenantId)
                        .addValue("projectId", projectId)
                        .addValue("userId", userId)
                        .addValue("encShareB", wrappedShareB.ciphertext())
                        .addValue("ivB", wrappedShareB.iv())
                        .addValue("tagB", wrappedShareB.authTag())
                        .addValue("digestB", shareBDigest);
                jdbc.update(
                        """
                        INSERT INTO biometric_key_custody_store (
                            share_generation_id, tenant_id, project_id, user_id,
                            encrypted_custody_share, custody_iv, custody_tag, share_digest_sha256, status
                        ) VALUES (
                            :genId, :tenantId, :projectId, :userId,
                            :encShareB, :ivB, :tagB, :digestB, 'ACTIVE'
                        )
                        """,
                        params);
            });

            return new DualSplitDekBundle(generationId, effectiveDek, serializedShareA, kmsAlias, shareBDigest);
        } catch (DataAccessException | TransactionException ex) {
            Arrays.fill(effectiveDek, (byte) 0);
            throw new AuthoritativeRevocationStateUnavailableException(
                    "Unable to persist custody share into authoritative BKCS; failing closed", ex);
        } finally {
            Arrays.fill(shareA, (byte) 0);
            Arrays.fill(shareB, (byte) 0);
        }
    }

    /**
     * Authoritatively verifies non-revocation, single-use ACK dedup, and SHA-256 readback digest
     * before returning XOR-reconstructed DEK. Caller MUST zeroize returned byte array in {@code finally}.
     */
    public byte[] releaseDecryptionDek(DekReleaseRequest req) {
        Objects.requireNonNull(req, "request must not be null");
        validateReleaseIdentifiers(req);

        Instant serverNow = Instant.now();
        long skewSeconds = Math.abs(Duration.between(req.ackTimestamp(), serverNow).getSeconds());
        if (skewSeconds > ACK_WINDOW_SECONDS) {
            throw new RevokedBiometricGenerationException(
                    "Replica ACK timestamp expired or future-skewed outside 30.0s bound");
        }

        String ackCompositeKey = buildDeterministicAckCompositeKey(req);

        byte[] shareA = null;
        byte[] shareB = null;
        try {
            shareA = CryptoUtils.decryptAesGcm(
                    extractCiphertext(req.kmsWrappedShareA()),
                    extractIv(req.kmsWrappedShareA()),
                    extractTag(req.kmsWrappedShareA()),
                    tenantKekKey);

            shareB = requiresNewTx.execute(status -> {
                // Step 1: Authoritative permanent revocation + WORM check FIRST (no TTL; blocks backup resurrection!)
                Integer revokedCount = jdbc.queryForObject(
                        """
                        SELECT COUNT(*) FROM (
                            SELECT share_generation_id FROM biometric_generation_revocations WHERE share_generation_id = :genId
                            UNION ALL
                            SELECT share_generation_id FROM biometric_worm_tombstones WHERE share_generation_id = :genId
                        ) t
                        """,
                        new MapSqlParameterSource("genId", req.shareGenerationId()),
                        Integer.class);
                if (revokedCount != null && revokedCount > 0) {
                    throw new RevokedBiometricGenerationException(
                            "Biometric generation " + req.shareGenerationId() + " is permanently revoked/tombstoned");
                }

                // Step 2: Atomic single-use ACK replay prevention (SEC-01-G)
                int ackInserted = jdbc.update(
                        """
                        INSERT INTO biometric_replica_ack_dedup (
                            ack_composite_key, share_generation_id, tenant_id, ack_nonce, region, ack_timestamp
                        ) VALUES (
                            :ackKey, :genId, :tenantId, :ackNonce, :region, :ackTs
                        ) ON CONFLICT (ack_composite_key) DO NOTHING
                        """,
                        new MapSqlParameterSource()
                                .addValue("ackKey", ackCompositeKey)
                                .addValue("genId", req.shareGenerationId())
                                .addValue("tenantId", req.tenantId())
                                .addValue("ackNonce", req.ackNonce())
                                .addValue("region", AUTHORITATIVE_REGION)
                                .addValue("ackTs", Timestamp.from(req.ackTimestamp())));
                if (ackInserted != 1) {
                    throw new RevokedBiometricGenerationException("Replayed replica ACK nonce rejected fail-closed");
                }

                // Step 3: Strongly consistent BKCS lookup + ownership check + readback digest verification
                List<CustodyRow> rows = jdbc.query(
                        """
                        SELECT tenant_id, project_id, user_id, encrypted_custody_share,
                               custody_iv, custody_tag, share_digest_sha256, status
                        FROM biometric_key_custody_store
                        WHERE share_generation_id = :genId
                        """,
                        new MapSqlParameterSource("genId", req.shareGenerationId()),
                        (rs, idx) -> new CustodyRow(
                                UUID.fromString(rs.getString("tenant_id")),
                                UUID.fromString(rs.getString("project_id")),
                                UUID.fromString(rs.getString("user_id")),
                                rs.getBytes("encrypted_custody_share"),
                                rs.getBytes("custody_iv"),
                                rs.getBytes("custody_tag"),
                                rs.getString("share_digest_sha256"),
                                rs.getString("status")
                        ));
                if (rows.isEmpty()) {
                    throw new RevokedBiometricGenerationException(
                            "Custody share not found or permanently purged for generation " + req.shareGenerationId());
                }
                CustodyRow row = rows.get(0);
                if (!"ACTIVE".equals(row.status())
                        || !row.tenantId().equals(req.tenantId())
                        || !row.projectId().equals(req.projectId())
                        || !row.userId().equals(req.userId())) {
                    throw new RevokedBiometricGenerationException("Custody share status or ownership mismatch");
                }

                byte[] unwrappedB = CryptoUtils.decryptAesGcm(
                        row.encryptedShare(), row.iv(), row.tag(), custodyWrappingKey);
                String computedDigest = HexFormat.of().formatHex(sha256Bytes(unwrappedB));
                if (!CryptoUtils.constantTimeEquals(computedDigest, row.digestSha256())) {
                    Arrays.fill(unwrappedB, (byte) 0);
                    throw new RevokedBiometricGenerationException("BKCS readback digest integrity check failed");
                }
                return unwrappedB;
            });

            if (shareB == null || shareA.length != 32 || shareB.length != 32) {
                throw new RevokedBiometricGenerationException("Invalid key share length during DEK reconstruction");
            }

            byte[] dek = new byte[32];
            for (int i = 0; i < 32; i++) {
                dek[i] = (byte) (shareA[i] ^ shareB[i]);
            }
            return dek;
        } catch (RevokedBiometricGenerationException rbe) {
            throw rbe;
        } catch (DataAccessException | TransactionException ex) {
            throw new AuthoritativeRevocationStateUnavailableException(
                    "Authoritative revocation ledger unavailable; failing closed", ex);
        } finally {
            if (shareA != null) {
                Arrays.fill(shareA, (byte) 0);
            }
            if (shareB != null) {
                Arrays.fill(shareB, (byte) 0);
            }
        }
    }

    /**
     * Executes SEC-01 cryptographic erasure: writes immutable WORM tombstone (UTC 7-year calendar retention)
     * FIRST, creates permanent no-TTL revocation ledger entry SECOND, and zeroes BKCS custody share THIRD.
     */
    public WormTombstoneReceipt eraseAndLockTombstone(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID shareGenerationId,
            String reason) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(shareGenerationId, "shareGenerationId must not be null");
        String cleanReason = (reason == null || reason.isBlank()) ? "GDPR_ART17_ERASURE" : reason.trim();

        try {
            return requiresNewTx.execute(status -> {
                // Serialize WORM hash-chain append strictly cleanly under advisory xact lock
                jdbc.queryForObject("SELECT pg_advisory_xact_lock(44, 1)", new MapSqlParameterSource(), Object.class);

                // If already tombstoned, return existing immutable receipt idempotently
                List<WormTombstoneReceipt> existing = jdbc.query(
                        """
                        SELECT tombstone_id, manifest_seq, share_generation_id, entry_hash_sha256,
                               parent_hash_sha256, revoked_at_utc, retain_until_utc
                        FROM biometric_worm_tombstones
                        WHERE share_generation_id = :genId
                        """,
                        new MapSqlParameterSource("genId", shareGenerationId),
                        (rs, idx) -> new WormTombstoneReceipt(
                                UUID.fromString(rs.getString("tombstone_id")),
                                rs.getLong("manifest_seq"),
                                UUID.fromString(rs.getString("share_generation_id")),
                                rs.getString("entry_hash_sha256"),
                                rs.getString("parent_hash_sha256"),
                                rs.getTimestamp("revoked_at_utc").toInstant(),
                                rs.getTimestamp("retain_until_utc").toInstant()
                        ));
                if (!existing.isEmpty()) {
                    return existing.get(0);
                }

                List<String> prevHashes = jdbc.query(
                        "SELECT entry_hash_sha256 FROM biometric_worm_tombstones ORDER BY manifest_seq DESC LIMIT 1",
                        new MapSqlParameterSource(),
                        (rs, idx) -> rs.getString("entry_hash_sha256"));
                String parentHash = prevHashes.isEmpty() ? GENESIS_HASH : prevHashes.get(0);

                long seq = jdbc.queryForObject(
                        "SELECT COALESCE(MAX(manifest_seq), 0) + 1 FROM biometric_worm_tombstones",
                        new MapSqlParameterSource(),
                        Long.class);
                UUID tombstoneId = UUID.randomUUID();
                ZonedDateTime nowUtc = ZonedDateTime.now(ZoneOffset.UTC);
                Instant revokedAtUtc = nowUtc.toInstant();
                Instant retainUntilUtc = nowUtc.plusYears(7).toInstant(); // Exact SEC-01-J calendar 7-year arithmetic
                String entryHash = computeWormEntryHash(seq, parentHash, shareGenerationId, revokedAtUtc, retainUntilUtc);

                // Step 1: Lock WORM tombstone FIRST
                jdbc.update(
                        """
                        INSERT INTO biometric_worm_tombstones (
                            tombstone_id, manifest_seq, share_generation_id, tenant_id, project_id, user_id,
                            revocation_reason, parent_hash_sha256, entry_hash_sha256, revoked_at_utc, retain_until_utc
                        ) VALUES (
                            :tombId, :seq, :genId, :tenantId, :projectId, :userId,
                            :reason, :parentHash, :entryHash, :revokedAt, :retainUntil
                        )
                        """,
                        new MapSqlParameterSource()
                                .addValue("tombId", tombstoneId)
                                .addValue("seq", seq)
                                .addValue("genId", shareGenerationId)
                                .addValue("tenantId", tenantId)
                                .addValue("projectId", projectId)
                                .addValue("userId", userId)
                                .addValue("reason", cleanReason)
                                .addValue("parentHash", parentHash)
                                .addValue("entryHash", entryHash)
                                .addValue("revokedAt", Timestamp.from(revokedAtUtc))
                                .addValue("retainUntil", Timestamp.from(retainUntilUtc)));

                // Step 2: Permanent authoritative revocation ledger (NO TTL)
                jdbc.update(
                        """
                        INSERT INTO biometric_generation_revocations (
                            share_generation_id, tenant_id, project_id, user_id, revocation_reason,
                            erasure_state, worm_tombstone_id, worm_retain_until_utc, manifest_seq, revoked_at
                        ) VALUES (
                            :genId, :tenantId, :projectId, :userId, :reason,
                            'ERASURE_CONFIRMED', :tombId, :retainUntil, :seq, :revokedAt
                        ) ON CONFLICT (share_generation_id) DO NOTHING
                        """,
                        new MapSqlParameterSource()
                                .addValue("genId", shareGenerationId)
                                .addValue("tenantId", tenantId)
                                .addValue("projectId", projectId)
                                .addValue("userId", userId)
                                .addValue("reason", cleanReason)
                                .addValue("tombId", tombstoneId)
                                .addValue("retainUntil", Timestamp.from(retainUntilUtc))
                                .addValue("seq", seq)
                                .addValue("revokedAt", Timestamp.from(revokedAtUtc)));

                // Step 3: Cryptographic purge of Share B inside BKCS
                byte[] zeroBytes = new byte[32];
                byte[] zeroIv = new byte[12];
                byte[] zeroTag = new byte[16];
                jdbc.update(
                        """
                        UPDATE biometric_key_custody_store
                        SET encrypted_custody_share = :zShare,
                            custody_iv = :zIv,
                            custody_tag = :zTag,
                            status = 'REVOKED',
                            revoked_at = :revokedAt
                        WHERE share_generation_id = :genId
                        """,
                        new MapSqlParameterSource()
                                .addValue("zShare", zeroBytes)
                                .addValue("zIv", zeroIv)
                                .addValue("zTag", zeroTag)
                                .addValue("revokedAt", Timestamp.from(revokedAtUtc))
                                .addValue("genId", shareGenerationId));

                log.info("SEC-01 Erasure confirmed: genId={}, manifestSeq={}, retainUntilUtc={}",
                        shareGenerationId, seq, retainUntilUtc);
                return new WormTombstoneReceipt(
                        tombstoneId, seq, shareGenerationId, entryHash, parentHash, revokedAtUtc, retainUntilUtc);
            });
        } catch (DataAccessException | TransactionException ex) {
            throw new AuthoritativeRevocationStateUnavailableException(
                    "Unable to lock WORM tombstone or persist permanent generation revocation", ex);
        }
    }

    /**
     * Disaster-recovery chain audit (SEC-01-H): verifies contiguous sequence links and cryptographic
     * SHA-256 chain across {@code biometric_worm_tombstones}. Fails closed on any gap or hash tamper.
     */
    public int verifyWormTombstoneChain() {
        List<WormChainRow> rows = jdbc.query(
                """
                SELECT manifest_seq, share_generation_id, parent_hash_sha256, entry_hash_sha256,
                       revoked_at_utc, retain_until_utc
                FROM biometric_worm_tombstones
                ORDER BY manifest_seq ASC
                """,
                new MapSqlParameterSource(),
                (rs, idx) -> new WormChainRow(
                        rs.getLong("manifest_seq"),
                        UUID.fromString(rs.getString("share_generation_id")),
                        rs.getString("parent_hash_sha256"),
                        rs.getString("entry_hash_sha256"),
                        rs.getTimestamp("revoked_at_utc").toInstant(),
                        rs.getTimestamp("retain_until_utc").toInstant()
                ));

        String expectedParent = GENESIS_HASH;
        long expectedPrevSeq = 0L;
        for (WormChainRow row : rows) {
            if (row.seq() != expectedPrevSeq + 1L) {
                throw new RevocationHistoryIncompleteException(
                        "WORM manifest sequence gap between " + expectedPrevSeq + " and " + row.seq());
            }
            if (!CryptoUtils.constantTimeEquals(expectedParent, row.parentHash())) {
                throw new RevocationHistoryIncompleteException(
                        "WORM parent hash mismatch at manifest_seq=" + row.seq());
            }
            String expectedEntry = computeWormEntryHash(
                    row.seq(), row.parentHash(), row.genId(), row.revokedAt(), row.retainUntil());
            if (!CryptoUtils.constantTimeEquals(expectedEntry, row.entryHash())) {
                throw new RevocationHistoryIncompleteException(
                        "WORM entry hash tampered at manifest_seq=" + row.seq());
            }
            expectedParent = row.entryHash();
            expectedPrevSeq = row.seq();
        }
        return rows.size();
    }

    private static void validateReleaseIdentifiers(DekReleaseRequest req) {
        if (req.tenantId() == null || req.projectId() == null || req.userId() == null
                || req.shareGenerationId() == null || req.challengeId() == null) {
            throw new RevokedBiometricGenerationException("Missing required UUID parameter in DEK release request");
        }
        if (req.sessionId() == null || !SAFE_IDENT.matcher(req.sessionId()).matches()) {
            throw new RevokedBiometricGenerationException("Invalid or disallowed characters in sessionId (SEC-01-G)");
        }
        if (req.ackNonce() == null || !LOWERCASE_HEX64.matcher(req.ackNonce()).matches()) {
            throw new RevokedBiometricGenerationException("ackNonce must be 64 lowercase hex characters (256-bit)");
        }
        if (req.ackTimestamp() == null) {
            throw new RevokedBiometricGenerationException("ackTimestamp is required");
        }
        if (req.kmsWrappedShareA() == null || req.kmsWrappedShareA().length <= IV_LEN + TAG_LEN) {
            throw new RevokedBiometricGenerationException("Missing or malformed KMS-wrapped Share A");
        }
    }

    private static String buildDeterministicAckCompositeKey(DekReleaseRequest req) {
        byte[] prefix = "ACK_DEDUP".getBytes(StandardCharsets.US_ASCII);
        byte[] t = req.tenantId().toString().getBytes(StandardCharsets.UTF_8);
        byte[] p = req.projectId().toString().getBytes(StandardCharsets.UTF_8);
        byte[] u = req.userId().toString().getBytes(StandardCharsets.UTF_8);
        byte[] s = req.sessionId().getBytes(StandardCharsets.UTF_8);
        byte[] c = req.challengeId().toString().getBytes(StandardCharsets.UTF_8);
        byte[] n = req.ackNonce().getBytes(StandardCharsets.UTF_8);

        int cap = prefix.length + 12 + t.length + p.length + u.length + s.length + c.length + n.length;
        ByteBuffer buf = ByteBuffer.allocate(cap);
        buf.put(prefix);
        writeLenPrefixed(buf, t);
        writeLenPrefixed(buf, p);
        writeLenPrefixed(buf, u);
        writeLenPrefixed(buf, s);
        writeLenPrefixed(buf, c);
        writeLenPrefixed(buf, n);
        return HexFormat.of().formatHex(sha256Bytes(buf.array()));
    }

    private static void writeLenPrefixed(ByteBuffer buf, byte[] data) {
        buf.putShort((short) data.length);
        buf.put(data);
    }

    private static String computeWormEntryHash(
            long seq,
            String parentHash,
            UUID generationId,
            Instant revokedAt,
            Instant retainUntil) {
        byte[] pBytes = parentHash.getBytes(StandardCharsets.US_ASCII);
        byte[] gBytes = generationId.toString().getBytes(StandardCharsets.UTF_8);
        ByteBuffer buf = ByteBuffer.allocate(1 + 8 + pBytes.length + gBytes.length + 8 + 8);
        buf.put((byte) 0x00);
        buf.putLong(seq);
        buf.put(pBytes);
        buf.put(gBytes);
        buf.putLong(revokedAt.toEpochMilli());
        buf.putLong(retainUntil.toEpochMilli());
        return HexFormat.of().formatHex(sha256Bytes(buf.array()));
    }

    private static byte[] serializeEncryptedPayload(EncryptedPayload payload) {
        byte[] out = new byte[IV_LEN + TAG_LEN + payload.ciphertext().length];
        System.arraycopy(payload.iv(), 0, out, 0, IV_LEN);
        System.arraycopy(payload.authTag(), 0, out, IV_LEN, TAG_LEN);
        System.arraycopy(payload.ciphertext(), 0, out, IV_LEN + TAG_LEN, payload.ciphertext().length);
        return out;
    }

    private static byte[] extractIv(byte[] serialized) {
        return Arrays.copyOfRange(serialized, 0, IV_LEN);
    }

    private static byte[] extractTag(byte[] serialized) {
        return Arrays.copyOfRange(serialized, IV_LEN, IV_LEN + TAG_LEN);
    }

    private static byte[] extractCiphertext(byte[] serialized) {
        return Arrays.copyOfRange(serialized, IV_LEN + TAG_LEN, serialized.length);
    }

    private static byte[] sha256Bytes(byte[] raw) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(raw);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private record CustodyRow(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            byte[] encryptedShare,
            byte[] iv,
            byte[] tag,
            String digestSha256,
            String status
    ) {}

    private record WormChainRow(
            long seq,
            UUID genId,
            String parentHash,
            String entryHash,
            Instant revokedAt,
            Instant retainUntil
    ) {}
}
