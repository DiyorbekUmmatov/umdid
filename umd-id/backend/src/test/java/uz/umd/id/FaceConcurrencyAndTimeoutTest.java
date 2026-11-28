package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.BiometricEngineAdapter;
import uz.umd.id.biometric.LocalBiometricEngineAdapter;
import uz.umd.id.biometric.pipeline.FaceAligner;
import uz.umd.id.biometric.pipeline.FaceDetector;
import uz.umd.id.biometric.pipeline.FaceVerifier;
import uz.umd.id.biometric.pipeline.FeatureExtractor;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class FaceConcurrencyAndTimeoutTest {

    private LocalBiometricEngineAdapter adapter;

    @BeforeEach
    void setUp() {
        adapter = new LocalBiometricEngineAdapter(
                0.72,
                "v1.2-facenet-512",
                true,
                "LOCAL_ENGINE",
                new FaceDetector(),
                new FaceAligner(),
                new FeatureExtractor(),
                new FaceVerifier()
        );
    }

    @Test
    @DisplayName("Concurrency: Concurrent verification requests run thread-safely without state corruption")
    void testConcurrentVerificationThreadSafety() throws InterruptedException {
        int threadCount = 16;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threadCount);

        AtomicInteger matchedCount = new AtomicInteger(0);

        List<double[]> testVectors = new ArrayList<>();
        for (int i = 0; i < threadCount; i++) {
            double[] vec = new double[128];
            for (int j = 0; j < 128; j++) {
                vec[j] = Math.sin(j * 0.1 + i);
            }
            testVectors.add(vec);
        }

        for (int i = 0; i < threadCount; i++) {
            final int index = i;
            executor.submit(() -> {
                try {
                    startLatch.await();
                    double[] enrolled = testVectors.get(index);
                    double[] captured = testVectors.get(index).clone();

                    BiometricEngineAdapter.VerificationResult res = adapter.verify(captured, enrolled, true);
                    if (res.matched()) {
                        matchedCount.incrementAndGet();
                    }
                } catch (Exception ignored) {
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        assertTrue(doneLatch.await(5, TimeUnit.SECONDS));
        executor.shutdown();

        assertEquals(threadCount, matchedCount.get(), "All 16 concurrent 1:1 match requests must succeed without thread corruption");
    }

    @Test
    @DisplayName("Robustness: Engine status reflects operational state and anti-spoofing tier")
    void testEngineStatusMetadata() {
        var status = adapter.getStatus();
        assertTrue(status.operational());
        assertEquals("v1.2-facenet-512", status.modelVersion());
        assertEquals(128, status.defaultDimensions());
        assertNotNull(status.metadata().get("antiSpoofingTier"));
        assertTrue(status.metadata().get("pipelineStages").toString().contains("FaceDetection"));
    }
}
