package uz.umd.id.biometric.pad.stream;

import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.pad.stream.BufferLease.SlotHandle;
import uz.umd.id.biometric.pad.stream.BufferLease.SlotLifecycleState;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Targeted security and concurrency verification for Stage 4.3 Finding 2:
 * validates bit-packed 64-bit CAS state transitions in {@link BufferLease} across
 * stale handles, retain/release/cancel races, overflow/underflow guards, and generation caps.
 */
class BufferLeaseCasConcurrencyTest {

    @Test
    void staleHandleTryRetainAfterRecycleToNewGenerationReturnsNullAndPreservesNewGeneration() {
        try (BufferLease lease = new BufferLease(1)) {
            SlotHandle gen1Handle = lease.acquireSlot(500);
            assertEquals(1L, gen1Handle.generation());
            assertEquals(SlotLifecycleState.ACQUIRED, gen1Handle.lifecycleState());
            SlotHandle unclosedStaleAlias = gen1Handle.duplicateHandleForStaleTest();

            gen1Handle.close();
            assertEquals(1L, lease.getWipeCount());
            assertEquals(0, lease.getActiveSlotCount());

            SlotHandle gen2Handle = lease.acquireSlot(500);
            assertEquals(2L, gen2Handle.generation());
            assertEquals(1, gen2Handle.currentRefCount());
            assertEquals(SlotLifecycleState.ACQUIRED, gen2Handle.lifecycleState());

            // Stale alias pointing to gen 1 must not retain gen 2
            assertNull(unclosedStaleAlias.tryRetain());
            assertEquals(0, unclosedStaleAlias.currentRefCount());
            assertEquals(SlotLifecycleState.RECYCLED, unclosedStaleAlias.lifecycleState());
            assertThrows(IllegalStateException.class, unclosedStaleAlias::rgbData);

            // Gen 2 remains completely intact
            assertEquals(1, gen2Handle.currentRefCount());
            assertEquals(SlotLifecycleState.ACQUIRED, gen2Handle.lifecycleState());

            gen2Handle.close();
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(2L, lease.getWipeCount());
        }
    }

    @Test
    void staleHandleReleaseAfterGenerationIncrementThrowsAndPreservesNewGeneration() {
        try (BufferLease lease = new BufferLease(1)) {
            SlotHandle gen1Handle = lease.acquireSlot(500);
            SlotHandle staleAlias = gen1Handle.duplicateHandleForStaleTest();
            gen1Handle.close();

            SlotHandle gen2Handle = lease.acquireSlot(500);
            gen2Handle.rgbData()[0] = (byte) 0x5A;
            gen2Handle.roiScratch()[0] = 42.5d;
            long wipesBeforeStaleClose = lease.getWipeCount();

            assertThrows(IllegalStateException.class, staleAlias::close);

            // Stale release failure did NOT decrement, wipe, or corrupt generation 2
            assertEquals(1, gen2Handle.currentRefCount());
            assertEquals(SlotLifecycleState.ACQUIRED, gen2Handle.lifecycleState());
            assertEquals(wipesBeforeStaleClose, lease.getWipeCount());
            assertEquals((byte) 0x5A, gen2Handle.rgbData()[0]);
            assertEquals(42.5d, gen2Handle.roiScratch()[0]);

            gen2Handle.close();
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(wipesBeforeStaleClose + 1, lease.getWipeCount());
        }
    }

    @Test
    void concurrentTryRetainVsFinalCloseMaintainsSingleAtomicConsistencyAndZeroMissedWipes() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(16);
        try (BufferLease lease = new BufferLease(1)) {
            final int rounds = 250;
            for (int r = 0; r < rounds; r++) {
                SlotHandle primary = lease.acquireSlot(1_000);
                long expectedGen = primary.generation();
                primary.rgbData()[0] = (byte) 0x7F;
                CountDownLatch startGate = new CountDownLatch(1);
                AtomicInteger retainedWins = new AtomicInteger(0);
                List<Future<?>> futures = new ArrayList<>();

                // Thread 0 executes the final primary.close() concurrently with 7 retainers
                futures.add(pool.submit(() -> {
                    awaitLatch(startGate);
                    primary.close();
                }));

                for (int t = 0; t < 7; t++) {
                    futures.add(pool.submit(() -> {
                        awaitLatch(startGate);
                        SlotHandle retained = primary.tryRetain();
                        if (retained != null) {
                            retainedWins.incrementAndGet();
                            try {
                                assertEquals(expectedGen, retained.generation());
                                assertEquals((byte) 0x7F, retained.rgbData()[0]);
                            } finally {
                                retained.close();
                            }
                        }
                    }));
                }

                startGate.countDown();
                for (Future<?> future : futures) {
                    future.get(5, TimeUnit.SECONDS);
                }

                assertEquals(0, lease.getActiveSlotCount(), "Round " + r + " leaked active slot");
                assertEquals(r + 1L, lease.getWipeCount(), "Round " + r + " missed or duplicated wipe (wins=" + retainedWins.get() + ")");
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void concurrentTryRetainVsCancelRespectsCancellationWithoutPrematureWipeOrLeaks() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(10);
        try {
            for (int r = 0; r < 100; r++) {
                try (BufferLease lease = new BufferLease(2)) {
                    SlotHandle h1 = lease.acquireSlot(1_000);
                    SlotHandle h2 = lease.acquireSlot(1_000);
                    h1.rgbData()[5] = (byte) 0x22;
                    h2.rgbData()[5] = (byte) 0x33;

                    CountDownLatch startGate = new CountDownLatch(1);
                    List<Future<?>> tasks = new ArrayList<>();

                    tasks.add(pool.submit(() -> {
                        awaitLatch(startGate);
                        lease.cancel();
                    }));

                    for (int t = 0; t < 6; t++) {
                        final SlotHandle target = (t % 2 == 0) ? h1 : h2;
                        tasks.add(pool.submit(() -> {
                            awaitLatch(startGate);
                            SlotHandle retained = target.tryRetain();
                            if (retained != null) {
                                try {
                                    assertTrue(retained.rgbData()[5] == (byte) 0x22 || retained.rgbData()[5] == (byte) 0x33);
                                } finally {
                                    retained.close();
                                }
                            }
                        }));
                    }

                    startGate.countDown();
                    for (Future<?> task : tasks) {
                        task.get(5, TimeUnit.SECONDS);
                    }

                    // Once cancelled, any subsequent tryRetain must return null while active handles stay readable until close
                    assertTrue(lease.isCancelled());
                    assertNull(h1.tryRetain());
                    assertNull(h2.tryRetain());
                    assertEquals((byte) 0x22, h1.rgbData()[5]);
                    assertEquals((byte) 0x33, h2.rgbData()[5]);

                    h1.close();
                    h2.close();
                    assertEquals(0, lease.getActiveSlotCount());
                    assertEquals(2L, lease.getWipeCount());
                }
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void referenceCountOverflowBoundaryFailsClosedAtMaxRefCountAndReleasesCleanly() {
        try (BufferLease lease = new BufferLease(1)) {
            SlotHandle root = lease.acquireSlot(500);
            List<SlotHandle> retained = new ArrayList<>(BufferLease.MAX_REF_COUNT - 1);
            for (int i = 1; i < BufferLease.MAX_REF_COUNT; i++) {
                SlotHandle next = root.tryRetain();
                assertNotNull(next);
                retained.add(next);
            }
            assertEquals(BufferLease.MAX_REF_COUNT, root.currentRefCount());
            assertEquals(SlotLifecycleState.RETAINED, root.lifecycleState());

            // One beyond MAX_REF_COUNT must fail closed with IllegalStateException instead of silent overflow
            assertThrows(IllegalStateException.class, root::tryRetain);
            assertEquals(BufferLease.MAX_REF_COUNT, root.currentRefCount());

            for (SlotHandle handle : retained) {
                handle.close();
            }
            assertEquals(1, root.currentRefCount());
            assertEquals(SlotLifecycleState.ACQUIRED, root.lifecycleState());
            assertEquals(0L, lease.getWipeCount());

            root.close();
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(1L, lease.getWipeCount());
        }
    }

    @Test
    void referenceCountUnderflowAndDoubleCloseAreGuarded() {
        try (BufferLease lease = new BufferLease(1)) {
            SlotHandle handle = lease.acquireSlot(500);
            SlotHandle sameGenAlias = handle.duplicateHandleForStaleTest();

            handle.close();
            // Idempotent close on the same handle is safe
            assertDoesNotThrow(handle::close);
            assertEquals(1L, lease.getWipeCount());
            assertEquals(SlotLifecycleState.AVAILABLE, sameGenAlias.lifecycleState());

            // Un-closed duplicate attempt at underflow must be rejected cleanly
            assertThrows(IllegalStateException.class, sameGenAlias::close);
            assertEquals(0, lease.getActiveSlotCount());

            // Slot remains healthy and reusable afterwards
            SlotHandle next = lease.acquireSlot(500);
            assertEquals(2L, next.generation());
            assertEquals(1, next.currentRefCount());
            next.close();
            assertEquals(2L, lease.getWipeCount());
        }
    }

    @Test
    void zeroizationOccursStrictlyAfterFinalHandleClose() {
        try (BufferLease lease = new BufferLease(1)) {
            SlotHandle h1 = lease.acquireSlot(500);
            h1.rgbData()[12] = (byte) 0xAB;
            h1.roiScratch()[7] = 99.25d;
            assertEquals(SlotLifecycleState.ACQUIRED, h1.lifecycleState());

            SlotHandle h2 = h1.tryRetain();
            SlotHandle h3 = h2.tryRetain();
            assertNotNull(h2);
            assertNotNull(h3);
            assertEquals(3, h1.currentRefCount());
            assertEquals(SlotLifecycleState.RETAINED, h1.lifecycleState());

            h1.close();
            assertEquals(0L, lease.getWipeCount());
            assertEquals(2, h2.currentRefCount());
            assertEquals(SlotLifecycleState.RETAINED, h2.lifecycleState());
            assertEquals((byte) 0xAB, h2.rgbData()[12]);

            h2.close();
            assertEquals(0L, lease.getWipeCount());
            assertEquals(1, h3.currentRefCount());
            assertEquals(SlotLifecycleState.ACQUIRED, h3.lifecycleState());
            assertEquals(99.25d, h3.roiScratch()[7]);

            SlotHandle postCloseView = h3.duplicateHandleForStaleTest();
            h3.close();
            assertEquals(1L, lease.getWipeCount());
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(SlotLifecycleState.AVAILABLE, postCloseView.lifecycleState());

            SlotHandle reacquired = lease.acquireSlot(500);
            assertEquals((byte) 0, reacquired.rgbData()[12]);
            assertEquals(0.0d, reacquired.roiScratch()[7]);
            reacquired.close();
        }
    }

    @Test
    void multiGenerationReuseAndMaxGenerationLimitPreventSilentWrapOrAliasing() {
        try (BufferLease lease = new BufferLease(1)) {
            long lastGen = 0L;
            for (int i = 1; i <= 500; i++) {
                SlotHandle h = lease.acquireSlot(500);
                assertTrue(h.generation() > lastGen);
                lastGen = h.generation();
                assertEquals((long) i, lastGen);
                h.close();
            }
            assertEquals(500L, lease.getWipeCount());

            // Approaching MAX_GENERATION fails closed instead of silently wrapping to generation 0 or 1
            lease.forceIdleSlotGenerationForTest(BufferLease.MAX_GENERATION);
            assertThrows(IllegalStateException.class, () -> lease.acquireSlot(500));
            assertEquals(0, lease.getActiveSlotCount());
        }
    }

    @Test
    void highContention32ThreadsAcquireRetainReleaseAndCancelCompletesWithoutDeadlockOrLeak() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(32);
        try (BufferLease lease = new BufferLease(3)) {
            CountDownLatch startGate = new CountDownLatch(1);
            AtomicInteger unexpectedErrors = new AtomicInteger(0);
            List<Future<?>> futures = new ArrayList<>();

            for (int t = 0; t < 32; t++) {
                final int tid = t;
                futures.add(pool.submit(() -> {
                    awaitLatch(startGate);
                    for (int iter = 0; iter < 50; iter++) {
                        try {
                            SlotHandle primary = lease.acquireSlot(200);
                            try {
                                assertTrue(lease.getActiveSlotCount() <= 3);
                                SlotHandle retained = primary.tryRetain();
                                if (retained != null) {
                                    retained.close();
                                }
                            } finally {
                                primary.close();
                            }
                        } catch (StreamInterruptedException timeoutOrCancel) {
                            // Expected under bounded 3-slot contention or terminal cancel
                        } catch (Throwable ex) {
                            unexpectedErrors.incrementAndGet();
                        }
                        if (tid == 0 && iter == 49) {
                            lease.cancel();
                        }
                    }
                }));
            }

            startGate.countDown();
            for (Future<?> future : futures) {
                future.get(15, TimeUnit.SECONDS);
            }
            assertEquals(0, unexpectedErrors.get(), "Unexpected concurrency errors during stress test");
            assertEquals(0, lease.getActiveSlotCount(), "Active slots leaked after stress test completion");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void interruptedThreadDuringAcquireThrowsStreamInterruptedPreservesInterruptAndDoesNotLeakSlots() throws Exception {
        try (BufferLease lease = new BufferLease(1)) {
            SlotHandle active = lease.acquireSlot(500);
            assertEquals(1, lease.getActiveSlotCount());

            AtomicInteger caughtInterrupt = new AtomicInteger(0);
            AtomicInteger preservedFlag = new AtomicInteger(0);
            CountDownLatch awaiting = new CountDownLatch(1);
            Thread waiter = new Thread(() -> {
                awaiting.countDown();
                try {
                    lease.acquireSlot(5_000);
                } catch (StreamInterruptedException expected) {
                    caughtInterrupt.incrementAndGet();
                    if (Thread.currentThread().isInterrupted()) {
                        preservedFlag.incrementAndGet();
                    }
                    Thread.interrupted();
                }
            });
            waiter.start();
            assertTrue(awaiting.await(2, TimeUnit.SECONDS));
            Thread.sleep(50);
            waiter.interrupt();
            waiter.join(3_000);

            assertFalse(waiter.isAlive());
            assertEquals(1, caughtInterrupt.get());
            assertEquals(1, preservedFlag.get());
            assertEquals(1, lease.getActiveSlotCount());

            active.close();
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(1L, lease.getWipeCount());
        }
    }

    @Test
    void acquireTimeoutWhileSlotsExhaustedLeavesActiveSlotCountAndFutureReuseIntact() {
        try (BufferLease lease = new BufferLease(1)) {
            SlotHandle active = lease.acquireSlot(500);
            assertEquals(1, lease.getActiveSlotCount());

            assertThrows(StreamInterruptedException.class, () -> lease.acquireSlot(30));
            assertEquals(1, lease.getActiveSlotCount());
            assertEquals(0L, lease.getWipeCount());

            active.close();
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(1L, lease.getWipeCount());

            SlotHandle reused = lease.acquireSlot(500);
            assertEquals(2L, reused.generation());
            assertEquals(1, lease.getActiveSlotCount());
            reused.close();
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(2L, lease.getWipeCount());
        }
    }

    private static void awaitLatch(CountDownLatch latch) {
        try {
            assertTrue(latch.await(5, TimeUnit.SECONDS));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new AssertionError("Interrupted waiting for test barrier", ex);
        }
    }
}
