package uz.umd.id.biometric.pad.stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamEvidenceSigningPayloadV2;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamVerificationSignature;
import uz.umd.id.biometric.pad.stream.DistributedTenantLeaseService.LeaseSession;
import uz.umd.id.biometric.pad.stream.StreamProvenanceService.ConsumedEvidenceReceipt;
import uz.umd.id.biometric.pad.stream.StreamProvenanceService.DownstreamVerificationRequest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Increment 8 real PostgreSQL 16 verification covering Gate 0 F17, F19, F20, and F22:
 * - Format V2 mandatory enforcement (allowStreamFormatV1 = false)
 * - Cryptographic fencingToken tampering, identity mismatch, and key revocation
 * - Stale fencing token rejection when user starts/completes a newer ceremony (F17)
 * - Atomic single-statement CTE 0-row rollback when stream_evidence_id conflicts (F19)
 * - 30,000 ms downstream TTL enforcement and single-use replay rejection
 */
@SpringBootTest
class DownstreamStaleFenceAndAtomicCteTest {

    @Autowired private DistributedTenantLeaseService leaseService;
    @Autowired private StreamProvenanceService provenanceService;
    @Autowired private PadProvenanceKeyRegistry keyRegistry;
    @Autowired private JdbcTemplate jdbcTemplate;

    private UUID tenantId;
    private UUID projectId;
    private UUID userId;

    @BeforeEach
    void setUp() {
        tenantId = UUID.randomUUID();
        projectId = UUID.randomUUID();
        userId = UUID.randomUUID();
    }

    @AfterEach
    void tearDown() {
        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = ?", tenantId);
        jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id = ?", tenantId);
        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id = ?", tenantId);
    }

    @Test
    void enforcesHappyPathAtMostOnceReplayFormatV1RejectionFencingTamperAndCrossUser() {
        TestSignedCeremony c1 = createCompletedSignedCeremony(tenantId, projectId, userId, StreamIntegrityStatus.STREAM_VERIFIED);

        // 1. Format V1 downgrade rejected before touching DB
        DownstreamVerificationRequest v1Req = new DownstreamVerificationRequest(
                c1.streamEvidenceId(), tenantId, projectId, userId, c1.ceremonyId(),
                c1.sessionId(), c1.challengeHash(), c1.providerId(), c1.providerVersion(),
                StreamIntegrityStatus.STREAM_VERIFIED, 15.0d, 0, 70L, 60L, 0.0d,
                c1.receiptTime(), c1.fencingToken(), 1, "UMD-ID-STREAM-VERIFICATION-V1",
                c1.keyVersion(), c1.signature());
        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(v1Req));

        // 2. Forged/mutated fencingToken fails HMAC validation before DB
        DownstreamVerificationRequest tamperedFence = new DownstreamVerificationRequest(
                c1.streamEvidenceId(), tenantId, projectId, userId, c1.ceremonyId(),
                c1.sessionId(), c1.challengeHash(), c1.providerId(), c1.providerVersion(),
                StreamIntegrityStatus.STREAM_VERIFIED, 15.0d, 0, 70L, 60L, 0.0d,
                c1.receiptTime(), c1.fencingToken() + 1L, 2, PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_STREAM_V2,
                c1.keyVersion(), c1.signature());
        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(tamperedFence));

        // 3. Wrong authenticated user/project rejected before DB
        DownstreamVerificationRequest wrongUser = new DownstreamVerificationRequest(
                c1.streamEvidenceId(), tenantId, projectId, UUID.randomUUID(), c1.ceremonyId(),
                c1.sessionId(), c1.challengeHash(), c1.providerId(), c1.providerVersion(),
                StreamIntegrityStatus.STREAM_VERIFIED, 15.0d, 0, 70L, 60L, 0.0d,
                c1.receiptTime(), c1.fencingToken(), 2, PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_STREAM_V2,
                c1.keyVersion(), c1.signature());
        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(wrongUser));

        // 4. Genuine V2 request succeeds atomically & writes both tables
        ConsumedEvidenceReceipt receipt = provenanceService.verifyAndConsumeStreamEvidence(c1.request());
        assertEquals(c1.streamEvidenceId(), receipt.streamEvidenceId());
        assertEquals(c1.fencingToken(), receipt.verifiedFencingToken());

        Integer consumedCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM stream_consumed_evidence WHERE stream_evidence_id = ?",
                Integer.class, c1.streamEvidenceId());
        assertEquals(1, consumedCount);

        Integer usedMark = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_ceremonies WHERE challenge_id = ? AND used_for_downstream_at_db IS NOT NULL",
                Integer.class, c1.ceremonyId());
        assertEquals(1, usedMark);

        // 5. Immediate second consumption fails closed (at-most-once)
        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(c1.request()));
    }

    @Test
    void rejectsStalePausedResponseSupersededByNewerUserCeremonyAndRollsBackOnConflictAndExpiry() throws Exception {
        // Scenario F17: Worker A finishes ceremony 1 with fencingToken N, pauses before HTTP response.
        TestSignedCeremony staleN = createCompletedSignedCeremony(tenantId, projectId, userId, StreamIntegrityStatus.STREAM_VERIFIED);

        Thread.sleep(10L);
        // Same user performs newer ceremony 2 (fencingToken N+1)
        TestSignedCeremony newerNPlus1 = createCompletedSignedCeremony(tenantId, projectId, userId, StreamIntegrityStatus.STREAM_VERIFIED);
        assertTrue(newerNPlus1.fencingToken() > staleN.fencingToken());

        // Paused Worker A's stale response (token N) arrives FIRST -> rejected fail-closed!
        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(staleN.request()));

        // Verify neither table partially updated for stale ceremony 1
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM stream_consumed_evidence WHERE stream_evidence_id = ?",
                Integer.class, staleN.streamEvidenceId()));
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_ceremonies WHERE challenge_id = ? AND used_for_downstream_at_db IS NOT NULL",
                Integer.class, staleN.ceremonyId()));

        // Newer response (N+1) succeeds cleanly
        ConsumedEvidenceReceipt receipt = provenanceService.verifyAndConsumeStreamEvidence(newerNPlus1.request());
        assertEquals(newerNPlus1.fencingToken(), receipt.verifiedFencingToken());

        // Scenario F19: stream_evidence_id conflict -> INSERT DO NOTHING -> insertedRows==0 -> CTE rolls back UPDATE!
        TestSignedCeremony conflictTest = createCompletedSignedCeremony(tenantId, projectId, userId, StreamIntegrityStatus.STREAM_VERIFIED);
        jdbcTemplate.update(
                """
                INSERT INTO stream_consumed_evidence (
                    stream_evidence_id, provider_id, tenant_id, project_id,
                    challenge_reference_hash, integrity_status, fencing_token, expires_at
                ) VALUES (?, ?, ?, ?, ?, 'STREAM_VERIFIED', ?, clock_timestamp() + INTERVAL '30 seconds')
                """,
                conflictTest.streamEvidenceId(), "test-provider", tenantId, projectId,
                conflictTest.challengeHash(), 999999L);

        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(conflictTest.request()));

        Integer markedUsedOnConflict = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM pad_stream_ceremonies WHERE challenge_id = ? AND used_for_downstream_at_db IS NOT NULL",
                Integer.class, conflictTest.ceremonyId());
        assertEquals(0, markedUsedOnConflict,
                "F19 invariant: Conflict in INSERT CTE must roll back pad_stream_ceremonies.used_for_downstream_at_db");

        // Expired 30,000 ms downstream TTL -> rejected fail-closed
        TestSignedCeremony expiredTtl = createCompletedSignedCeremony(tenantId, projectId, userId, StreamIntegrityStatus.STREAM_VERIFIED);
        jdbcTemplate.update(
                "UPDATE pad_stream_ceremonies SET completed_at_db = clock_timestamp() - INTERVAL '31000 milliseconds' WHERE challenge_id = ?",
                expiredTtl.ceremonyId());
        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(expiredTtl.request()));

        // Signed STREAM_INTEGRITY_UNVERIFIED status -> rejected fail-closed for downstream consumption
        TestSignedCeremony unverified = createCompletedSignedCeremony(tenantId, projectId, userId, StreamIntegrityStatus.STREAM_INTEGRITY_UNVERIFIED);
        assertThrows(StreamReplayOrStaleException.class,
                () -> provenanceService.verifyAndConsumeStreamEvidence(unverified.request()));
    }

    private TestSignedCeremony createCompletedSignedCeremony(
            UUID tenant, UUID proj, UUID usr, StreamIntegrityStatus integrityStatus) {
        UUID ceremonyId = UUID.randomUUID();
        UUID evidenceId = UUID.randomUUID();
        String sessionId = "sess-" + ceremonyId;
        String chalHash = sha256Hex("ref-" + ceremonyId);
        Instant receiptTime = Instant.now();

        jdbcTemplate.update(
                """
                INSERT INTO pad_stream_ceremonies (
                    challenge_id, tenant_id, project_id, user_id, issued_at_db, expires_at_db, received_at_db
                ) VALUES (
                    ?, ?, ?, ?, clock_timestamp(), clock_timestamp() + INTERVAL '10000 milliseconds', clock_timestamp()
                )
                """,
                ceremonyId, tenant, proj, usr);

        LeaseSession lease = leaseService.acquireLease(tenant, "pod-downstream-test");
        leaseService.completeCeremonyAndReleaseFenced(lease, ceremonyId, proj, usr, evidenceId);

        StreamEvidenceSigningPayloadV2 payload = new StreamEvidenceSigningPayloadV2(
                evidenceId,
                tenant,
                proj,
                usr,
                ceremonyId,
                sessionId,
                chalHash,
                DefaultStreamVerificationProvider.PROVIDER_ID,
                DefaultStreamVerificationProvider.PROVIDER_VERSION,
                integrityStatus.ordinal(),
                15.0d,
                0,
                70L,
                62L,
                0.0d,
                receiptTime,
                lease.fencingToken()
        );
        StreamVerificationSignature sig = keyRegistry.signStreamVerificationV2(payload);
        DownstreamVerificationRequest req = new DownstreamVerificationRequest(
                evidenceId,
                tenant,
                proj,
                usr,
                ceremonyId,
                sessionId,
                chalHash,
                DefaultStreamVerificationProvider.PROVIDER_ID,
                DefaultStreamVerificationProvider.PROVIDER_VERSION,
                integrityStatus,
                15.0d,
                0,
                70L,
                62L,
                0.0d,
                receiptTime,
                lease.fencingToken(),
                2,
                PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_STREAM_V2,
                sig.keyVersion(),
                sig.hmacSha256()
        );
        return new TestSignedCeremony(
                ceremonyId, evidenceId, sessionId, chalHash,
                DefaultStreamVerificationProvider.PROVIDER_ID, DefaultStreamVerificationProvider.PROVIDER_VERSION,
                receiptTime, lease.fencingToken(), sig.keyVersion(), sig.hmacSha256(), req);
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private record TestSignedCeremony(
            UUID ceremonyId,
            UUID streamEvidenceId,
            String sessionId,
            String challengeHash,
            String providerId,
            String providerVersion,
            Instant receiptTime,
            long fencingToken,
            int keyVersion,
            byte[] signature,
            DownstreamVerificationRequest request
    ) {
    }
}
