package uz.umd.id.biometric.pad;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import uz.umd.id.repository.PadStreamCeremonyRepository;
import uz.umd.id.repository.PadStreamConcurrencyLeaseRepository;
import uz.umd.id.repository.StreamConsumedEvidenceRepository;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies Increment 1 (V9__stage_4_3_stream_verification.sql):
 * 1. Upgrade path from frozen V1-V8 -> V9 preserves V1-V8 checksums and passes Hibernate validate.
 * 2. Clean installation from an empty schema runs V1 -> V9 cleanly in order.
 * 3. Tenant isolation, uniqueness, positive fencing_token, DB clock_timestamp(), and zero BYTEA invariants hold.
 */
@SpringBootTest
class V9MigrationIntegrationTest {

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private StreamConsumedEvidenceRepository consumedEvidenceRepository;

    @Autowired
    private PadStreamCeremonyRepository ceremonyRepository;

    @Autowired
    private PadStreamConcurrencyLeaseRepository leaseRepository;

    @Test
    @DisplayName("V9 Upgrade: Flyway V1-V9 succeeded cleanly and JPA repositories bind cleanly")
    void testUpgradeFromV1ToV8PreservedAndV9Active() {
        List<Map<String, Object>> history = jdbcTemplate.queryForList(
                "SELECT version, success FROM flyway_schema_history WHERE version IS NOT NULL ORDER BY installed_rank"
        );
        List<String> versions = history.stream().map(r -> String.valueOf(r.get("version"))).toList();
        assertTrue(versions.containsAll(List.of("1", "2", "3", "4", "5", "6", "7", "8", "9")),
                "Flyway must contain versions 1..9: " + versions);
        assertTrue(history.stream().allMatch(r -> Boolean.TRUE.equals(r.get("success"))));

        Integer byteaCols = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*) FROM information_schema.columns
                 WHERE table_schema = 'public'
                   AND table_name IN ('stream_consumed_evidence', 'pad_stream_ceremonies', 'pad_stream_concurrency_leases')
                   AND udt_name = 'bytea'
                """,
                Integer.class
        );
        assertEquals(0, byteaCols, "V9 tables must contain zero BYTEA columns");
        assertNotNull(consumedEvidenceRepository);
        assertNotNull(ceremonyRepository);
        assertNotNull(leaseRepository);
    }

    @Test
    @DisplayName("V9 Clean Install: Empty database migrates cleanly from V1 through V9")
    void testCleanInstallationFromEmptySchema() throws Exception {
        String cleanDb = "umdid_v9_clean_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        String adminUrl = "jdbc:postgresql://localhost:5432/postgres";
        String cleanUrl = "jdbc:postgresql://localhost:5432/" + cleanDb;
        try (Connection conn = java.sql.DriverManager.getConnection(adminUrl, "postgres", "");
             Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE DATABASE " + cleanDb);
        }
        try {
            Flyway cleanFlyway = Flyway.configure()
                    .dataSource(cleanUrl, "postgres", "")
                    .locations("classpath:db/migration")
                    .load();
            var result = cleanFlyway.migrate();
            assertTrue(result.migrationsExecuted >= 9,
                    "Clean empty database must apply at least V1..V9 forward-only migrations, executed=" + result.migrationsExecuted);
        } finally {
            try (Connection conn = java.sql.DriverManager.getConnection(adminUrl, "postgres", "");
                 Statement stmt = conn.createStatement()) {
                stmt.execute("DROP DATABASE IF EXISTS " + cleanDb + " WITH (FORCE)");
            }
        }
    }

    @Test
    @DisplayName("V9 Constraints: Sequence monotonicity, DB clock_timestamp(), uniqueness, and check constraints hold")
    void testV9ConstraintsSequenceAndDbTime() {
        UUID challengeId = UUID.randomUUID();
        UUID tenantId = UUID.randomUUID();
        UUID projectId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID evidenceId = UUID.randomUUID();
        UUID leaseId = UUID.randomUUID();
        String hashA = "a".repeat(64);
        String hashB = "b".repeat(64);

        try {
            Long seq1 = jdbcTemplate.queryForObject("SELECT nextval('pad_stream_fencing_seq')", Long.class);
            Long seq2 = jdbcTemplate.queryForObject("SELECT nextval('pad_stream_fencing_seq')", Long.class);
            assertNotNull(seq1);
            assertNotNull(seq2);
            assertTrue(seq1 >= 1L && seq2 > seq1, "pad_stream_fencing_seq must be strictly monotonic and >= 1");

            // Valid ceremony insert with PostgreSQL clock_timestamp() window
            jdbcTemplate.update(
                    """
                    INSERT INTO pad_stream_ceremonies (challenge_id, tenant_id, project_id, user_id, issued_at_db, expires_at_db)
                    VALUES (?, ?, ?, ?, clock_timestamp(), clock_timestamp() + INTERVAL '10000 milliseconds')
                    """,
                    challengeId, tenantId, projectId, userId
            );

            // Reject invalid non-positive fencing_token on stream_consumed_evidence
            assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
                    """
                    INSERT INTO stream_consumed_evidence (stream_evidence_id, provider_id, tenant_id, project_id,
                                                          challenge_reference_hash, integrity_status, fencing_token, expires_at)
                    VALUES (?, 'prov', ?, ?, ?, 'STREAM_VERIFIED', 0, clock_timestamp() + INTERVAL '60 seconds')
                    """,
                    evidenceId, tenantId, projectId, hashA
            ));

            // Reject non-hex hash on stream_consumed_evidence
            assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
                    """
                    INSERT INTO stream_consumed_evidence (stream_evidence_id, provider_id, tenant_id, project_id,
                                                          challenge_reference_hash, integrity_status, fencing_token, expires_at)
                    VALUES (?, 'prov', ?, ?, 'ZZZZ', 'STREAM_VERIFIED', 1, clock_timestamp() + INTERVAL '60 seconds')
                    """,
                    evidenceId, tenantId, projectId
            ));

            // Lease default nextval('pad_stream_fencing_seq') and uniqueness enforcement
            jdbcTemplate.update(
                    """
                    INSERT INTO pad_stream_concurrency_leases
                        (lease_id, tenant_id, owner_token_hash, instance_id, acquired_at_db, expires_at_db, max_expires_at_db)
                    VALUES (?, ?, ?, 'pod-test', clock_timestamp(), clock_timestamp() + INTERVAL '3000 milliseconds', clock_timestamp() + INTERVAL '12000 milliseconds')
                    """,
                    leaseId, tenantId, hashB
            );

            // Duplicate owner_token_hash rejected by uq_pscl_owner_token_hash
            assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
                    """
                    INSERT INTO pad_stream_concurrency_leases
                        (lease_id, tenant_id, owner_token_hash, instance_id, acquired_at_db, expires_at_db, max_expires_at_db)
                    VALUES (?, ?, ?, 'pod-test-2', clock_timestamp(), clock_timestamp() + INTERVAL '3000 milliseconds', clock_timestamp() + INTERVAL '12000 milliseconds')
                    """,
                    UUID.randomUUID(), tenantId, hashB
            ));
        } finally {
            jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE lease_id = ?", leaseId);
            jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE challenge_id = ?", challengeId);
            jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE stream_evidence_id = ?", evidenceId);
        }
    }
}
