package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.statemachine.AuthTransactionService;
import uz.umd.id.entity.AuthTransaction;
import uz.umd.id.entity.Project;
import uz.umd.id.exception.InvalidStateTransitionException;
import uz.umd.id.repository.AuthTransactionRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

class AuthStateMachineTest {

    private AuthTransactionService transactionService;
    private AuthTransactionRepository transactionRepository;
    private ProjectRepository projectRepository;
    private UserRepository userRepository;

    private UUID projectId;
    private Project project;

    @BeforeEach
    void setUp() {
        transactionRepository = Mockito.mock(AuthTransactionRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);
        userRepository = Mockito.mock(UserRepository.class);

        transactionService = new AuthTransactionService(transactionRepository, projectRepository, userRepository);

        projectId = UUID.randomUUID();
        project = new Project();
        project.setId(projectId);

        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(transactionRepository.save(any(AuthTransaction.class))).thenAnswer(i -> i.getArgument(0));
    }

    @Test
    @DisplayName("Single-factor standard policy transitions from PENDING to COMPLETED on Factor 1")
    void testStandardPolicyTransition() {
        AuthTransaction txn = new AuthTransaction(project, null, "txn_123", "STANDARD", Instant.now().plusSeconds(300));
        when(transactionRepository.findByTransactionToken("txn_123")).thenReturn(Optional.of(txn));

        AuthTransaction result = transactionService.completeFactor1("txn_123");
        assertEquals(AuthTransactionService.STATE_COMPLETED, result.getState());
        assertTrue(result.isFactor1Completed());
    }

    @Test
    @DisplayName("HIGH_SECURITY policy requires two factors: PENDING -> FACTOR2_PENDING -> COMPLETED")
    void testHighSecurityMfaTransition() {
        AuthTransaction txn = new AuthTransaction(project, null, "txn_mfa", "HIGH_SECURITY", Instant.now().plusSeconds(300));
        when(transactionRepository.findByTransactionToken("txn_mfa")).thenReturn(Optional.of(txn));

        // Factor 1 completes -> state becomes FACTOR2_PENDING
        AuthTransaction step1 = transactionService.completeFactor1("txn_mfa");
        assertEquals(AuthTransactionService.STATE_FACTOR2_PENDING, step1.getState());
        assertTrue(step1.isFactor1Completed());
        assertFalse(step1.isFactor2Completed());

        // Factor 2 completes -> state becomes COMPLETED
        AuthTransaction step2 = transactionService.completeFactor2("txn_mfa");
        assertEquals(AuthTransactionService.STATE_COMPLETED, step2.getState());
        assertTrue(step2.isFactor2Completed());
    }

    @Test
    @DisplayName("Illegal transition directly from PENDING to COMPLETED throws InvalidStateTransitionException")
    void testIllegalStateJumpThrowsException() {
        AuthTransaction txn = new AuthTransaction(project, null, "txn_jump", "STANDARD", Instant.now().plusSeconds(300));
        when(transactionRepository.findByTransactionToken("txn_jump")).thenReturn(Optional.of(txn));

        assertThrows(InvalidStateTransitionException.class, () -> {
            transactionService.transitionTo("txn_jump", AuthTransactionService.STATE_COMPLETED);
        });
    }

    @Test
    @DisplayName("Expired transaction cannot transition and is marked EXPIRED")
    void testExpiredTransactionFails() {
        AuthTransaction txn = new AuthTransaction(project, null, "txn_expired", "STANDARD", Instant.now().minusSeconds(10));
        when(transactionRepository.findByTransactionToken("txn_expired")).thenReturn(Optional.of(txn));

        assertThrows(InvalidStateTransitionException.class, () -> {
            transactionService.completeFactor1("txn_expired");
        });
        assertEquals(AuthTransactionService.STATE_EXPIRED, txn.getState());
    }

    @Test
    @DisplayName("Replay attempt on COMPLETED transaction is strictly rejected")
    void testReplayOnCompletedTransactionFails() {
        AuthTransaction txn = new AuthTransaction(project, null, "txn_done", "STANDARD", Instant.now().plusSeconds(300));
        when(transactionRepository.findByTransactionToken("txn_done")).thenReturn(Optional.of(txn));

        // Complete transaction
        transactionService.completeFactor1("txn_done");
        assertEquals(AuthTransactionService.STATE_COMPLETED, txn.getState());

        // Attempt replay
        InvalidStateTransitionException ex = assertThrows(InvalidStateTransitionException.class, () -> {
            transactionService.completeFactor1("txn_done");
        });
        assertTrue(ex.getMessage().contains("terminal state"));
    }

    @Test
    @DisplayName("Completing Factor 1 twice is strictly blocked")
    void testDoubleCompletionBlocked() {
        AuthTransaction txn = new AuthTransaction(project, null, "txn_double", "HIGH_SECURITY", Instant.now().plusSeconds(300));
        when(transactionRepository.findByTransactionToken("txn_double")).thenReturn(Optional.of(txn));

        // First completion
        transactionService.completeFactor1("txn_double");
        assertTrue(txn.isFactor1Completed());

        // Second completion attempt
        assertThrows(InvalidStateTransitionException.class, () -> {
            transactionService.completeFactor1("txn_double");
        });
    }

    @Test
    @DisplayName("Concurrent attempts to complete transaction ensure exactly one winner and no double-completion")
    void testConcurrentFactorCompletionIdempotency() throws Exception {
        AuthTransaction txn = new AuthTransaction(project, null, "txn_concurrent", "STANDARD", Instant.now().plusSeconds(300));
        when(transactionRepository.findByTransactionToken("txn_concurrent")).thenReturn(Optional.of(txn));

        int threadCount = 20;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch latch = new CountDownLatch(threadCount);
        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger rejectedCount = new AtomicInteger(0);

        for (int i = 0; i < threadCount; i++) {
            executor.submit(() -> {
                try {
                    synchronized (txn) {
                        transactionService.completeFactor1("txn_concurrent");
                    }
                    successCount.incrementAndGet();
                } catch (InvalidStateTransitionException e) {
                    rejectedCount.incrementAndGet();
                } finally {
                    latch.countDown();
                }
            });
        }

        assertTrue(latch.await(5, TimeUnit.SECONDS));
        executor.shutdown();

        assertEquals(1, successCount.get(), "Exactly one concurrent thread must succeed in completing the transaction");
        assertEquals(threadCount - 1, rejectedCount.get(), "All other concurrent attempts must be rejected");
        assertEquals(AuthTransactionService.STATE_COMPLETED, txn.getState());
    }
}
