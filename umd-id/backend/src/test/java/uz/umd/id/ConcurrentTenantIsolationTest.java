package uz.umd.id;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.core.tenant.TenantContext;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class ConcurrentTenantIsolationTest {

    @Test
    @DisplayName("TenantContext remains strictly isolated across 50 concurrent threads")
    void testConcurrentTenantIsolation() throws Exception {
        int threadCount = 50;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch latch = new CountDownLatch(threadCount);
        Map<Integer, Boolean> isolationResults = new ConcurrentHashMap<>();

        for (int i = 0; i < threadCount; i++) {
            final int index = i;
            executor.submit(() -> {
                try {
                    UUID orgId = UUID.randomUUID();
                    UUID projId = UUID.randomUUID();
                    UUID userId = UUID.randomUUID();
                    Set<String> roles = Set.of("ROLE_" + index);

                    TenantContext.set(TenantContext.TenantInfo.of(orgId, projId, userId, roles, "client_" + index));

                    // Sleep briefly to interleave concurrent thread execution
                    Thread.sleep(10 + (index % 15));

                    // Verify thread sees only its own tenant
                    TenantContext.TenantInfo current = TenantContext.get();
                    boolean valid = current != null
                            && orgId.equals(current.organizationId())
                            && projId.equals(current.projectId())
                            && userId.equals(current.userId())
                            && roles.equals(current.roles())
                            && ("client_" + index).equals(current.clientId());

                    isolationResults.put(index, valid);
                } catch (Exception e) {
                    isolationResults.put(index, false);
                } finally {
                    TenantContext.clear();
                    latch.countDown();
                }
            });
        }

        assertTrue(latch.await(10, TimeUnit.SECONDS), "Concurrent tasks timed out");
        executor.shutdown();

        assertEquals(threadCount, isolationResults.size());
        for (int i = 0; i < threadCount; i++) {
            assertTrue(isolationResults.get(i), "Tenant context contamination detected for thread " + i);
        }

        // Post-execution: main thread must have null context
        assertNull(TenantContext.get(), "TenantContext was not cleared in calling thread");
    }

    @Test
    @DisplayName("ThreadLocal is reliably cleared even when operations throw uncaught runtime exceptions")
    void testTenantContextClearedOnException() {
        assertNull(TenantContext.get());

        try {
            TenantContext.set(TenantContext.TenantInfo.of(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), Set.of("ADMIN"), "client_err"));
            assertNotNull(TenantContext.get());
            throw new RuntimeException("Simulated catastrophic service failure");
        } catch (RuntimeException ignored) {
            // Expected
        } finally {
            TenantContext.clear();
        }

        assertNull(TenantContext.get(), "TenantContext must be cleared after exception in finally block");
    }

    @Test
    @DisplayName("No leakage between independent sequential tasks on the same thread pool worker")
    void testWorkerReuseDoesNotLeakContext() throws Exception {
        ExecutorService singleWorker = Executors.newSingleThreadExecutor();

        // Task 1: sets tenant and clears
        singleWorker.submit(() -> {
            TenantContext.set(TenantContext.TenantInfo.of(UUID.randomUUID(), UUID.randomUUID(), null, Set.of("DEV"), "c1"));
            TenantContext.clear();
        }).get(5, TimeUnit.SECONDS);

        // Task 2: executed on the same thread, must see clean context before setting its own
        Future<Boolean> task2 = singleWorker.submit(() -> {
            boolean wasClean = TenantContext.get() == null;
            TenantContext.set(TenantContext.TenantInfo.of(UUID.randomUUID(), UUID.randomUUID(), null, Set.of("DEV"), "c2"));
            TenantContext.clear();
            return wasClean;
        });

        assertTrue(task2.get(5, TimeUnit.SECONDS), "Subsequent task inherited uncleaned TenantContext from previous task");
        singleWorker.shutdown();
    }
}
