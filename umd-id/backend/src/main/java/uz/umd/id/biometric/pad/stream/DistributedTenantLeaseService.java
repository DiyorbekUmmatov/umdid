package uz.umd.id.biometric.pad.stream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Distributed per-tenant concurrency quota and monotonic fencing coordinator backed by
 * PostgreSQL {@code V9} tables ({@code pad_stream_concurrency_leases}, {@code pad_stream_fencing_seq},
 * and {@code pad_stream_ceremonies}).
 * <p>
 * Security &amp; correctness invariants (Gate 0 F05, F09, F13, F18):
 * <ul>
 *   <li>Cluster-wide valid DB leases per tenant capped at {@code <= 4} using {@code pg_advisory_xact_lock}.</li>
 *   <li>Every lease carries a 256-bit SHA-256 {@code owner_token_hash} and strictly monotonic global {@code fencing_token}.</li>
 *   <li>{@code 3,000 ms} lease slice TTL + {@code 1,000 ms} atomic DB heartbeat capped at {@code 12,000 ms} max lifetime,
 *       paired with a {@code 2,500 ms} local monotonic {@link System#nanoTime()} fence.</li>
 *   <li>Step 7 completion uses a single-statement atomic CTE inside {@code TransactionTemplate(REQUIRES_NEW)}
 *       and explicitly forces rollback + {@link StaleLeaseFencingException} if {@code updatedRows != 1}.</li>
 * </ul>
 */
@Service
public class DistributedTenantLeaseService {

    private static final Logger log = LoggerFactory.getLogger(DistributedTenantLeaseService.class);
    private static final SecureRandom CSPRNG = new SecureRandom();
    private static final HexFormat LOWER_HEX = HexFormat.of();

    public static final int DEFAULT_MAX_LEASES_PER_TENANT = 4;
    public static final long DEFAULT_SLICE_TTL_MS = 3_000L;
    public static final long DEFAULT_HEARTBEAT_INTERVAL_MS = 1_000L;
    public static final long DEFAULT_LOCAL_MONOTONIC_FENCE_MS = 2_500L;
    public static final long DEFAULT_MAX_LIFETIME_MS = 12_000L;
    public static final long DEFAULT_STATEMENT_TIMEOUT_MS = 500L;

    public static final class LeaseSession {
        private final UUID leaseId;
        private final UUID tenantId;
        private final String ownerTokenHash;
        private final long fencingToken;
        private final String instanceId;
        private final Instant acquiredAtDb;
        private volatile Instant expiresAtDb;
        private final Instant maxExpiresAtDb;
        private final AtomicLong leaseVersion;
        private final AtomicLong localDeadlineNanos;

        public LeaseSession(
                UUID leaseId,
                UUID tenantId,
                String ownerTokenHash,
                long fencingToken,
                String instanceId,
                Instant acquiredAtDb,
                Instant expiresAtDb,
                Instant maxExpiresAtDb,
                long initialLocalFenceMs) {
            this.leaseId = Objects.requireNonNull(leaseId);
            this.tenantId = Objects.requireNonNull(tenantId);
            this.ownerTokenHash = Objects.requireNonNull(ownerTokenHash);
            if (fencingToken <= 0L) {
                throw new IllegalArgumentException("fencingToken must be >= 1");
            }
            this.fencingToken = fencingToken;
            this.instanceId = Objects.requireNonNull(instanceId);
            this.acquiredAtDb = Objects.requireNonNull(acquiredAtDb);
            this.expiresAtDb = Objects.requireNonNull(expiresAtDb);
            this.maxExpiresAtDb = Objects.requireNonNull(maxExpiresAtDb);
            this.leaseVersion = new AtomicLong(1L);
            this.localDeadlineNanos = new AtomicLong(
                    System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1L, initialLocalFenceMs)));
        }

        public UUID leaseId() { return leaseId; }
        public UUID tenantId() { return tenantId; }
        public String ownerTokenHash() { return ownerTokenHash; }
        public long fencingToken() { return fencingToken; }
        public String instanceId() { return instanceId; }
        public Instant acquiredAtDb() { return acquiredAtDb; }
        public Instant expiresAtDb() { return expiresAtDb; }
        public Instant maxExpiresAtDb() { return maxExpiresAtDb; }
        public long currentVersion() { return leaseVersion.get(); }
        public long localDeadlineNanos() { return localDeadlineNanos.get(); }

        void recordRenewal(long newVersion, Instant newExpiresAt, long nextLocalFenceMs) {
            this.expiresAtDb = newExpiresAt;
            this.leaseVersion.set(newVersion);
            this.localDeadlineNanos.set(
                    System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1L, nextLocalFenceMs)));
        }
    }

    private final Stage43DedicatedDbExecutor dedicatedDb;
    private final NamedParameterJdbcTemplate jdbcTemplate;
    private final int maxLeasesPerTenant;
    private final long sliceTtlMs;
    private final long localMonotonicFenceMs;
    private final long maxLifetimeMs;
    private final long statementTimeoutMs;

    @Autowired
    public DistributedTenantLeaseService(
            Stage43DedicatedDbExecutor dedicatedDb,
            @Value("${stage43.pad.lease.max-concurrent-per-tenant:4}") int maxLeasesPerTenant,
            @Value("${stage43.pad.lease.slice-ttl-ms:3000}") long sliceTtlMs,
            @Value("${stage43.pad.lease.local-monotonic-fence-ms:2500}") long localMonotonicFenceMs,
            @Value("${stage43.pad.lease.max-lifetime-ms:12000}") long maxLifetimeMs,
            @Value("${stage43.pad.lease.statement-timeout-ms:500}") long statementTimeoutMs) {
        this.dedicatedDb = Objects.requireNonNull(dedicatedDb);
        this.jdbcTemplate = dedicatedDb.jdbcTemplate();
        this.maxLeasesPerTenant = Math.max(1, maxLeasesPerTenant);
        this.sliceTtlMs = Math.max(100L, sliceTtlMs);
        this.localMonotonicFenceMs = Math.max(50L, Math.min(this.sliceTtlMs, localMonotonicFenceMs));
        this.maxLifetimeMs = Math.max(this.sliceTtlMs, maxLifetimeMs);
        this.statementTimeoutMs = Math.max(50L, statementTimeoutMs);
    }

    /**
     * Atomically purges expired tenant leases, verifies {@code COUNT(*) < 4} under a PostgreSQL
     * per-tenant transaction advisory lock, and inserts a fenced lease returning a global monotonic
     * {@code fencingToken >= 1L}.
     */
    public LeaseSession acquireLease(UUID tenantId, String instanceId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String effectiveInstance = (instanceId == null || instanceId.isBlank()) ? "local-pod" : instanceId;

        try {
            return dedicatedDb.executeRequiresNew(status -> {
                applyLocalStatementTimeout();
                acquireTenantAdvisoryLock(tenantId);

                MapSqlParameterSource tenantParams = new MapSqlParameterSource("tenantId", tenantId);
                jdbcTemplate.update(
                        """
                        DELETE FROM pad_stream_concurrency_leases
                        WHERE tenant_id = :tenantId
                          AND (expires_at_db <= clock_timestamp() OR max_expires_at_db <= clock_timestamp())
                        """,
                        tenantParams);

                Integer active = jdbcTemplate.queryForObject(
                        """
                        SELECT COUNT(*) FROM pad_stream_concurrency_leases
                        WHERE tenant_id = :tenantId
                          AND expires_at_db > clock_timestamp()
                          AND max_expires_at_db > clock_timestamp()
                        """,
                        tenantParams,
                        Integer.class);
                int activeCount = active != null ? active : 0;
                if (activeCount >= maxLeasesPerTenant) {
                    throw new TenantConcurrencyLimitException(
                            "Cluster per-tenant concurrency quota exceeded ("
                                    + activeCount + "/" + maxLeasesPerTenant + " active leases)");
                }

                UUID leaseId = UUID.randomUUID();
                String ownerTokenHash = generateOwnerTokenHash();
                MapSqlParameterSource insertParams = new MapSqlParameterSource()
                        .addValue("leaseId", leaseId)
                        .addValue("tenantId", tenantId)
                        .addValue("ownerTokenHash", ownerTokenHash)
                        .addValue("instanceId", effectiveInstance)
                        .addValue("sliceInterval", sliceTtlMs + " milliseconds")
                        .addValue("maxInterval", maxLifetimeMs + " milliseconds");

                List<Object[]> inserted = jdbcTemplate.query(
                        """
                        WITH now_ts AS (SELECT clock_timestamp() AS ts)
                        INSERT INTO pad_stream_concurrency_leases (
                            lease_id, tenant_id, owner_token_hash, fencing_token, instance_id,
                            lease_version, acquired_at_db, expires_at_db, max_expires_at_db
                        )
                        SELECT
                            :leaseId,
                            :tenantId,
                            :ownerTokenHash,
                            nextval('pad_stream_fencing_seq'),
                            :instanceId,
                            1,
                            now_ts.ts,
                            now_ts.ts + CAST(:sliceInterval AS interval),
                            now_ts.ts + CAST(:maxInterval AS interval)
                        FROM now_ts
                        RETURNING fencing_token, acquired_at_db, expires_at_db, max_expires_at_db
                        """,
                        insertParams,
                        (rs, rowNum) -> new Object[]{
                                rs.getLong("fencing_token"),
                                rs.getObject("acquired_at_db", OffsetDateTime.class).toInstant(),
                                rs.getObject("expires_at_db", OffsetDateTime.class).toInstant(),
                                rs.getObject("max_expires_at_db", OffsetDateTime.class).toInstant()
                        });

                Object[] row = inserted.get(0);
                return new LeaseSession(
                        leaseId,
                        tenantId,
                        ownerTokenHash,
                        (Long) row[0],
                        effectiveInstance,
                        (Instant) row[1],
                        (Instant) row[2],
                        (Instant) row[3],
                        localMonotonicFenceMs
                );
            });
        } catch (TenantConcurrencyLimitException limitEx) {
            throw limitEx;
        } catch (DataAccessException | TransactionException ex) {
            throw new ProviderUnavailableException("Distributed tenant concurrency store unavailable", ex);
        }
    }

    /**
     * Atomically extends lease expiry using PostgreSQL {@code clock_timestamp()}, strictly capped
     * at {@code max_expires_at_db}. Fails closed if lease expired, missing, or owner/fence mismatched.
     */
    public void renewLease(LeaseSession lease) {
        Objects.requireNonNull(lease, "lease must not be null");
        assertLocalFenceActive(lease);

        try {
            dedicatedDb.executeRequiresNewWithoutResult(status -> {
                applyLocalStatementTimeout();
                MapSqlParameterSource params = new MapSqlParameterSource()
                        .addValue("leaseId", lease.leaseId())
                        .addValue("tenantId", lease.tenantId())
                        .addValue("ownerTokenHash", lease.ownerTokenHash())
                        .addValue("fencingToken", lease.fencingToken())
                        .addValue("sliceInterval", sliceTtlMs + " milliseconds");

                List<Object[]> updated = jdbcTemplate.query(
                        """
                        WITH now_ts AS (SELECT clock_timestamp() AS ts)
                        UPDATE pad_stream_concurrency_leases l
                        SET expires_at_db = LEAST(now_ts.ts + CAST(:sliceInterval AS interval), l.max_expires_at_db),
                            lease_version = l.lease_version + 1
                        FROM now_ts
                        WHERE l.lease_id = :leaseId
                          AND l.tenant_id = :tenantId
                          AND l.owner_token_hash = :ownerTokenHash
                          AND l.fencing_token = :fencingToken
                          AND l.expires_at_db > now_ts.ts
                          AND l.max_expires_at_db > now_ts.ts
                        RETURNING l.lease_version, l.expires_at_db, now_ts.ts AS db_now
                        """,
                        params,
                        (rs, rowNum) -> new Object[]{
                                rs.getLong("lease_version"),
                                rs.getObject("expires_at_db", OffsetDateTime.class).toInstant(),
                                rs.getObject("db_now", OffsetDateTime.class).toInstant()
                        });

                if (updated.isEmpty()) {
                    status.setRollbackOnly();
                    throw new StaleLeaseFencingException(
                            "Stream lease renewal rejected: lease expired or fenced for leaseId=" + lease.leaseId());
                }

                Object[] row = updated.get(0);
                long newVersion = (Long) row[0];
                Instant newExpiresAt = (Instant) row[1];
                Instant dbNow = (Instant) row[2];
                long remainingMs = Math.max(1L, Duration.between(dbNow, newExpiresAt).toMillis());
                long nextLocalFence = Math.min(localMonotonicFenceMs, Math.max(1L, remainingMs - Math.min(200L, remainingMs / 4)));
                lease.recordRenewal(newVersion, newExpiresAt, nextLocalFence);
            });
        } catch (StaleLeaseFencingException staleEx) {
            throw staleEx;
        } catch (DataAccessException | TransactionException ex) {
            throw new StaleLeaseFencingException("Lease heartbeat failed due to PostgreSQL error: " + ex.getMessage());
        }
    }

    /**
     * Checks local monotonic {@link System#nanoTime()} deadline before entering fenced DB commit or expensive compute.
     */
    public void assertLocalFenceActive(LeaseSession lease) {
        Objects.requireNonNull(lease, "lease must not be null");
        if (System.nanoTime() > lease.localDeadlineNanos()) {
            throw new StaleLeaseFencingException(
                    "Local monotonic lease fence elapsed for leaseId=" + lease.leaseId()
                            + ", fencingToken=" + lease.fencingToken());
        }
    }

    /**
     * Step 7 single-statement atomic CTE executing inside {@code TransactionTemplate(REQUIRES_NEW)}.
     * <p>
     * Deletes the lease ONLY if it is unexpired and owned by {@code (leaseId, tenantId, ownerTokenHash, fencingToken)}
     * and atomically publishes completion metadata to {@code pad_stream_ceremonies}. Because PostgreSQL commits
     * CTE {@code DELETE} statements when the outer {@code UPDATE} touches 0 rows, any {@code updatedRows != 1}
     * explicitly sets rollback-only and throws {@link StaleLeaseFencingException} so BOTH the lease deletion
     * and ceremony completion roll back cleanly.
     */
    public void completeCeremonyAndReleaseFenced(
            LeaseSession lease,
            UUID ceremonyId,
            UUID projectId,
            UUID userId,
            UUID streamEvidenceId) {
        Objects.requireNonNull(lease, "lease must not be null");
        Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(streamEvidenceId, "streamEvidenceId must not be null");

        assertLocalFenceActive(lease);

        try {
            dedicatedDb.executeRequiresNewWithoutResult(status -> {
                applyLocalStatementTimeout();
                MapSqlParameterSource params = new MapSqlParameterSource()
                        .addValue("leaseId", lease.leaseId())
                        .addValue("tenantId", lease.tenantId())
                        .addValue("ownerTokenHash", lease.ownerTokenHash())
                        .addValue("fencingToken", lease.fencingToken())
                        .addValue("ceremonyId", ceremonyId)
                        .addValue("projectId", projectId)
                        .addValue("userId", userId)
                        .addValue("streamEvidenceId", streamEvidenceId);

                int updatedRows = jdbcTemplate.update(
                        """
                        WITH deleted_lease AS (
                            DELETE FROM pad_stream_concurrency_leases
                            WHERE lease_id = :leaseId
                              AND tenant_id = :tenantId
                              AND owner_token_hash = :ownerTokenHash
                              AND fencing_token = :fencingToken
                              AND expires_at_db > clock_timestamp()
                              AND max_expires_at_db >= clock_timestamp()
                            RETURNING lease_id, tenant_id, fencing_token
                        )
                        UPDATE pad_stream_ceremonies c
                        SET stream_evidence_id = :streamEvidenceId,
                            completion_fencing_token = dl.fencing_token,
                            completed_at_db = clock_timestamp()
                        FROM deleted_lease dl
                        WHERE c.challenge_id = :ceremonyId
                          AND c.tenant_id = dl.tenant_id
                          AND c.project_id = :projectId
                          AND c.user_id = :userId
                          AND c.received_at_db IS NOT NULL
                          AND c.completed_at_db IS NULL
                        """,
                        params);

                if (updatedRows != 1) {
                    status.setRollbackOnly();
                    throw new StaleLeaseFencingException(
                            "Step 7 fenced completion failed (updatedRows=" + updatedRows
                                    + ") for ceremonyId=" + ceremonyId + ", fencingToken=" + lease.fencingToken());
                }
            });
        } catch (StaleLeaseFencingException staleEx) {
            throw staleEx;
        } catch (DataAccessException | TransactionException ex) {
            throw new StaleLeaseFencingException(
                    "Step 7 fenced completion rolled back on database failure: " + ex.getMessage());
        }
    }

    /**
     * Releases the lease cleanly on evaluation failure/timeout, verified strictly by
     * {@code (leaseId, tenantId, ownerTokenHash, fencingToken)} so a paused worker can never
     * delete a replacement lease.
     */
    public void releaseLeaseOnAbort(LeaseSession lease) {
        if (lease == null) {
            return;
        }
        try {
            dedicatedDb.executeRequiresNewWithoutResult(status -> {
                applyLocalStatementTimeout();
                MapSqlParameterSource params = new MapSqlParameterSource()
                        .addValue("leaseId", lease.leaseId())
                        .addValue("tenantId", lease.tenantId())
                        .addValue("ownerTokenHash", lease.ownerTokenHash())
                        .addValue("fencingToken", lease.fencingToken());
                jdbcTemplate.update(
                        """
                        DELETE FROM pad_stream_concurrency_leases
                        WHERE lease_id = :leaseId
                          AND tenant_id = :tenantId
                          AND owner_token_hash = :ownerTokenHash
                          AND fencing_token = :fencingToken
                        """,
                        params);
            });
        } catch (Exception ex) {
            log.warn("Best-effort release on abort failed for leaseId={}: {}", lease.leaseId(), ex.getMessage());
        }
    }

    private void applyLocalStatementTimeout() {
        jdbcTemplate.queryForObject(
                "SELECT set_config('statement_timeout', :timeoutMs, true)",
                new MapSqlParameterSource("timeoutMs", String.valueOf(statementTimeoutMs)),
                String.class);
    }

    private void acquireTenantAdvisoryLock(UUID tenantId) {
        long lockKey = tenantId.getMostSignificantBits() ^ tenantId.getLeastSignificantBits();
        jdbcTemplate.execute(
                "SELECT pg_advisory_xact_lock(:lockKey)",
                new MapSqlParameterSource("lockKey", lockKey),
                ps -> {
                    ps.execute();
                    return null;
                });
    }

    private static String generateOwnerTokenHash() {
        byte[] raw = new byte[32];
        CSPRNG.nextBytes(raw);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return LOWER_HEX.formatHex(md.digest(raw));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", ex);
        } finally {
            java.util.Arrays.fill(raw, (byte) 0);
        }
    }
}
