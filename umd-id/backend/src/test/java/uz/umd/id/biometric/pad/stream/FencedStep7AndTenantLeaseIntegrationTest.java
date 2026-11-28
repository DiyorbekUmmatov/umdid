package uz.umd.id.biometric.pad.stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import uz.umd.id.biometric.pad.stream.DistributedTenantLeaseService.LeaseSession;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Increment 7 real PostgreSQL 16 verification covering:
 * - Global <= 4 active lease enforcement per tenant & isolated multi-tenant headroom
 * - Expired lease eviction & atomic heartbeat renewal capped at max_expires_at_db
 * - Owner-token + fencing-token protection against stale worker release
 * - Step 7 single-statement CTE 0-row rollback guarantee inside TransactionTemplate(REQUIRES_NEW) (Gate 0 F18)
 */
@SpringBootTest
class FencedStep7AndTenantLeaseIntegrationTest {

    @Autowired private DistributedTenantLeaseService leaseService;
    @Autowired private JdbcTemplate jdbcTemplate;

    private UUID tenantA;
    private UUID tenantB;
    private UUID projectId;
    private UUID userId;

    @BeforeEach
    void setUp() {
        tenantA = UUID.randomUUID();
        tenantB = UUID.randomUUID();
        projectId = UUID.randomUUID();
        userId = UUID.randomUUID();
    }

    @AfterEach
    void tearDown() {
        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id IN (?, ?)", tenantA, tenantB);
        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id IN (?, ?)", tenantA, tenantB);
    }

    @Test
    void enforcesMaxFourLeasesPerTenantHeartbeatRenewalAndStaleWorkerIsolation() {
        List<LeaseSession> heldA = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            LeaseSession lease = leaseService.acquireLease(tenantA, "pod-" + i);
            assertTrue(lease.fencingToken() >= 1L);
            heldA.add(lease);
        }
        // Strictly monotonic fencing tokens across acquisitions
        for (int i = 1; i < heldA.size(); i++) {
            assertTrue(heldA.get(i).fencingToken() > heldA.get(i - 1).fencingToken());
        }

        // 5th concurrent lease for tenantA rejected with 429 TenantConcurrencyLimitException
        assertThrows(TenantConcurrencyLimitException.class,
                () -> leaseService.acquireLease(tenantA, "pod-overflow"));

        // Isolated tenantB still acquires cleanly without cross-tenant interference
        LeaseSession leaseB = leaseService.acquireLease(tenantB, "pod-b");
        assertTrue(leaseB.fencingToken() > heldA.get(3).fencingToken());

        // Atomic heartbeat renewal bumps version cleanly and stays <= max_expires_at_db
        leaseService.renewLease(heldA.get(0));
        assertEquals(2L, heldA.get(0).currentVersion());
        assertFalse(heldA.get(0).expiresAtDb().isAfter(heldA.get(0).maxExpiresAtDb()));

        // Simulate expired lease L1 in PostgreSQL -> next acquireLease purges L1 and grants L_replacement
        LeaseSession expiredL1 = heldA.get(0);
        jdbcTemplate.update(
                "UPDATE pad_stream_concurrency_leases SET expires_at_db = acquired_at_db + INTERVAL '1 millisecond' WHERE lease_id = ?",
                expiredL1.leaseId());

        LeaseSession replacement = leaseService.acquireLease(tenantA, "pod-replacement");
        assertTrue(replacement.fencingToken() > expiredL1.fencingToken());

        // Stale paused worker L1 abort-release deletes 0 rows and CANNOT disturb replacement or heldA(1..3)
        leaseService.releaseLeaseOnAbort(expiredL1);
        Integer activeA = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_concurrency_leases WHERE tenant_id = ?",
                Integer.class, tenantA);
        assertEquals(4, activeA);

        // Stale paused worker L1 Step 7 completion fails closed
        UUID ceremonyId = insertReadyCeremony(tenantA);
        assertThrows(StaleLeaseFencingException.class, () -> leaseService.completeCeremonyAndReleaseFenced(
                expiredL1, ceremonyId, projectId, userId, UUID.randomUUID()));

        // Replacement worker commits Step 7 atomically and removes its own lease cleanly
        UUID evidenceId = UUID.randomUUID();
        leaseService.completeCeremonyAndReleaseFenced(replacement, ceremonyId, projectId, userId, evidenceId);

        Integer remainingReplacement = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_concurrency_leases WHERE lease_id = ?",
                Integer.class, replacement.leaseId());
        assertEquals(0, remainingReplacement);

        Long recordedFence = jdbcTemplate.queryForObject(
                "SELECT completion_fencing_token FROM pad_stream_ceremonies WHERE challenge_id = ?",
                Long.class, ceremonyId);
        assertEquals(replacement.fencingToken(), recordedFence);

        // Clean up remaining leases
        leaseService.releaseLeaseOnAbort(leaseB);
        for (int i = 1; i < heldA.size(); i++) {
            leaseService.releaseLeaseOnAbort(heldA.get(i));
        }
    }

    @Test
    void zeroRowOuterUpdateRollsBackCteLeaseDeletionCleanly() {
        LeaseSession validLease = leaseService.acquireLease(tenantA, "pod-cte-test");
        UUID ceremonyId = insertReadyCeremony(tenantA);
        // Pre-complete ceremony so Step 7 outer UPDATE matches 0 rows even though validLease is LIVE & matching!
        jdbcTemplate.update(
                """
                UPDATE pad_stream_ceremonies
                SET stream_evidence_id = ?, completion_fencing_token = 99999999, completed_at_db = clock_timestamp()
                WHERE challenge_id = ?
                """,
                UUID.randomUUID(), ceremonyId);

        // Without TransactionTemplate rollback-on-0-rows, PostgreSQL WITH deleted_lease AS (DELETE...) commits DELETE!
        // Verify StaleLeaseFencingException + status.setRollbackOnly() preserves validLease intact in DB.
        assertThrows(StaleLeaseFencingException.class, () -> leaseService.completeCeremonyAndReleaseFenced(
                validLease, ceremonyId, projectId, userId, UUID.randomUUID()));

        Integer leaseStillExists = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_concurrency_leases WHERE lease_id = ?",
                Integer.class, validLease.leaseId());
        assertEquals(1, leaseStillExists,
                "Step 7 0-row outer UPDATE must roll back CTE DELETE so valid lease is not silently dropped");

        leaseService.releaseLeaseOnAbort(validLease);
    }

    private UUID insertReadyCeremony(UUID tenant) {
        UUID ceremonyId = UUID.randomUUID();
        jdbcTemplate.update(
                """
                INSERT INTO pad_stream_ceremonies (
                    challenge_id, tenant_id, project_id, user_id, issued_at_db, expires_at_db, received_at_db
                ) VALUES (
                    ?, ?, ?, ?, clock_timestamp(), clock_timestamp() + INTERVAL '10000 milliseconds', clock_timestamp()
                )
                """,
                ceremonyId, tenant, projectId, userId);
        return ceremonyId;
    }
}
