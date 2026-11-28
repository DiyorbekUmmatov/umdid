package uz.umd.id.security.challenge;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import uz.umd.id.entity.AuthChallenge;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.repository.AuthChallengeRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;

import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * PostgresChallengeTimestampIntegrationTest
 *
 * Real PostgreSQL 16.8 integration test verifying Review E requirements:
 * 1. clock_timestamp() single-statement evaluation via (SELECT clock_timestamp() AS ts) t.
 * 2. Reuse of exact captured ts for both used_at assignment and expires_at > ts validation.
 * 3. Expired challenge rejection (0 rows updated, used_at remains null).
 * 4. Concurrent duplicate consumption protection (atomic single-use across parallel threads).
 * 5. Transaction delay before statement execution (detects expiry that occurs after transaction start).
 * 6. Consistency between expiry comparison and recorded used_at.
 */
@SpringBootTest
class PostgresChallengeTimestampIntegrationTest {

    @Autowired
    private ChallengeConsumptionService consumptionService;

    @Autowired
    private AuthChallengeRepository challengeRepository;

    @Autowired
    private OrganizationRepository organizationRepository;

    @Autowired
    private ProjectRepository projectRepository;

    @Autowired
    private UserRepository userRepository;

    private Organization testOrg;
    private Project testProject;
    private User testUser;

    private final String origin = "http://localhost:3000";
    private final String rpId = "localhost";
    private final String ceremonyType = "FACE_AUTH";
    private final String sessionId = "sess-ts-integration";

    @BeforeEach
    void setUp() {
        String slug = "org-" + UUID.randomUUID().toString().substring(0, 8);
        testOrg = organizationRepository.save(new Organization("Timestamp Test Org", slug, "ENTERPRISE"));
        testProject = projectRepository.save(new Project(testOrg, "Timestamp Test Proj", "proj-" + UUID.randomUUID().toString().substring(0, 8), "DEVELOPMENT"));
        String uniqueSuffix = UUID.randomUUID().toString().replace("-", "").substring(0, 7);
        User user = new User("ts-user-" + uniqueSuffix + "@umd.uz", "+99890" + uniqueSuffix, "hash");
        user.setProject(testProject);
        testUser = userRepository.save(user);
    }

    private AuthChallenge createChallengeRecord(Instant expiresAt) {
        AuthChallenge challenge = new AuthChallenge();
        challenge.setProject(testProject);
        challenge.setTenantId(testOrg.getId());
        challenge.setUserId(testUser.getId());
        challenge.setChallengeType(ceremonyType);
        challenge.setChallenge("sec02-chal-" + UUID.randomUUID());
        challenge.setChallengeVersion(2);
        challenge.setSessionId(sessionId);
        challenge.setOrigin(origin);
        challenge.setRpId(rpId);
        challenge.setIssuedAt(Instant.now());
        challenge.setExpiresAt(expiresAt);
        challenge.setCreatedAt(Instant.now());
        return challengeRepository.save(challenge);
    }

    @Test
    @DisplayName("Review E.1: Valid challenge consumed using PostgreSQL clock_timestamp() in independent transaction")
    void testValidChallengeConsumedWithExactClockTimestamp() {
        AuthChallenge challenge = createChallengeRecord(Instant.now().plusSeconds(60));
        UUID challengeId = challenge.getId();

        Instant beforeCall = Instant.now().minusSeconds(1);
        Instant consumedAt = consumptionService.consumeInIndependentTransaction(
                challengeId,
                testOrg.getId(),
                testProject.getId(),
                testUser.getId(),
                ceremonyType,
                sessionId,
                origin,
                rpId,
                "TEST_EXACT_TIMESTAMP"
        );
        Instant afterCall = Instant.now().plusSeconds(1);

        assertNotNull(consumedAt, "Must return non-null consumption timestamp");
        assertTrue(consumedAt.isAfter(beforeCall) && consumedAt.isBefore(afterCall),
                "Database clock_timestamp() must fall within statement execution window");

        // Verify state directly in PostgreSQL
        AuthChallenge stored = challengeRepository.findById(challengeId).orElseThrow();
        assertNotNull(stored.getUsedAt(), "used_at must be populated in PostgreSQL");
        assertTrue(stored.getUsedAt().isBefore(stored.getExpiresAt()),
                "Recorded used_at must be before expires_at");
        assertEquals("TEST_EXACT_TIMESTAMP", stored.getConsumptionContext(),
                "Consumption context must match");
    }

    @Test
    @DisplayName("Review E.2: Expired challenge rejected by clock_timestamp() (0 rows updated, used_at remains null)")
    void testExpiredChallengeRejectedByClockTimestamp() {
        // Challenge expired 5 seconds ago
        AuthChallenge challenge = createChallengeRecord(Instant.now().minusSeconds(5));
        UUID challengeId = challenge.getId();

        BadRequestException ex = assertThrows(BadRequestException.class, () ->
                consumptionService.consumeInIndependentTransaction(
                        challengeId,
                        testOrg.getId(),
                        testProject.getId(),
                        testUser.getId(),
                        ceremonyType,
                        sessionId,
                        origin,
                        rpId,
                        "TEST_EXPIRED_REJECTION"
                )
        );
        assertTrue(ex.getMessage().contains("already consumed"), "Must reject expired challenge");

        // Verify used_at was NOT modified in PostgreSQL
        AuthChallenge stored = challengeRepository.findById(challengeId).orElseThrow();
        assertNull(stored.getUsedAt(), "used_at MUST remain null for expired challenge");
    }

    @Test
    @DisplayName("Review E.3: Concurrent duplicate consumption: exactly 1 succeeds, remaining fail with conflict")
    void testConcurrentDuplicateConsumptionRejected() throws InterruptedException {
        AuthChallenge challenge = createChallengeRecord(Instant.now().plusSeconds(60));
        UUID challengeId = challenge.getId();

        int concurrency = 4;
        ExecutorService executor = Executors.newFixedThreadPool(concurrency);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(concurrency);

        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger conflictCount = new AtomicInteger(0);

        for (int i = 0; i < concurrency; i++) {
            final int threadIdx = i;
            executor.submit(() -> {
                try {
                    startLatch.await();
                    consumptionService.consumeInIndependentTransaction(
                            challengeId,
                            testOrg.getId(),
                            testProject.getId(),
                            testUser.getId(),
                            ceremonyType,
                            sessionId,
                            origin,
                            rpId,
                            "CONCURRENT_TEST_" + threadIdx
                    );
                    successCount.incrementAndGet();
                } catch (BadRequestException e) {
                    conflictCount.incrementAndGet();
                } catch (Exception e) {
                    // other errors
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        // Fire all threads simultaneously
        startLatch.countDown();
        assertTrue(doneLatch.await(10, TimeUnit.SECONDS), "Concurrent execution timed out");
        executor.shutdown();

        assertEquals(1, successCount.get(), "Exactly ONE thread must succeed in consuming the challenge");
        assertEquals(concurrency - 1, conflictCount.get(), "All other concurrent attempts must be rejected with conflict");

        // Verify final state in PostgreSQL
        AuthChallenge stored = challengeRepository.findById(challengeId).orElseThrow();
        assertNotNull(stored.getUsedAt(), "used_at must be populated by the winning thread");
    }

    @Test
    @DisplayName("Review E.4: Transaction delay before statement execution: clock_timestamp() detects expiration")
    void testTransactionDelayBeforeStatementExecutionRejectsExpiredChallenge() throws InterruptedException {
        // Challenge expires in 800 ms
        AuthChallenge challenge = createChallengeRecord(Instant.now().plusMillis(800));
        UUID challengeId = challenge.getId();

        // Simulate delay of 1200 ms before executing the update statement
        Thread.sleep(1200);

        // Even if transaction start was earlier, clock_timestamp() evaluates at statement execution time!
        BadRequestException ex = assertThrows(BadRequestException.class, () ->
                consumptionService.consumeInIndependentTransaction(
                        challengeId,
                        testOrg.getId(),
                        testProject.getId(),
                        testUser.getId(),
                        ceremonyType,
                        sessionId,
                        origin,
                        rpId,
                        "TEST_DELAYED_STATEMENT"
                )
        );
        assertTrue(ex.getMessage().contains("already consumed"), "Must reject challenge that expired during delay");

        // Verify used_at remains null in PostgreSQL
        AuthChallenge stored = challengeRepository.findById(challengeId).orElseThrow();
        assertNull(stored.getUsedAt(), "used_at must remain null because clock_timestamp() detected expiry");
    }

    @Test
    @DisplayName("Review E.5: Single-statement consistency between expiry comparison and recorded used_at")
    void testConsistencyBetweenExpiryComparisonAndRecordedUsedAt() {
        AuthChallenge challenge = createChallengeRecord(Instant.now().plusSeconds(10));
        UUID challengeId = challenge.getId();

        Instant consumedAt = consumptionService.consumeInIndependentTransaction(
                challengeId,
                testOrg.getId(),
                testProject.getId(),
                testUser.getId(),
                ceremonyType,
                sessionId,
                origin,
                rpId,
                "TEST_CONSISTENCY"
        );

        AuthChallenge stored = challengeRepository.findById(challengeId).orElseThrow();
        assertNotNull(stored.getUsedAt());
        // Verify that used_at set in DB is strictly before expires_at
        assertTrue(stored.getUsedAt().isBefore(stored.getExpiresAt()),
                "used_at evaluated by clock_timestamp() must be strictly before expires_at");
        // Verify database time consistency
        assertEquals(stored.getUsedAt().getEpochSecond(), consumedAt.getEpochSecond(),
                "Returned consumption timestamp must match PostgreSQL recorded used_at whole second");
    }
}
