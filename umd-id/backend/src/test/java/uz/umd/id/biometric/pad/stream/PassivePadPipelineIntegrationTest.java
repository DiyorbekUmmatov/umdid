package uz.umd.id.biometric.pad.stream;

import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.pad.ActiveGesturePadProvider;
import uz.umd.id.biometric.pad.ConsentAssertion;
import uz.umd.id.biometric.pad.EvaluationMode;
import uz.umd.id.biometric.pad.MediaFormat;
import uz.umd.id.biometric.pad.PadAssessmentRequest;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamEvidenceSigningPayloadV2;
import uz.umd.id.biometric.pad.PadProviderRegistry;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.PresentationPayload;
import uz.umd.id.biometric.pad.passive.SignalPassivePadProvider;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Increment 5 verification covering {@link DefaultStreamVerificationProvider},
 * {@link SignalPassivePadProvider}, {@link PassivePadOrchestrator}, Stage 4.1
 * {@link PadProviderRegistry} integration, Format V2 HMAC signatures,
 * replay/frozen detection, pool queue saturation (503), and timeout enforcement (504).
 */
class PassivePadPipelineIntegrationTest {

    private static byte[] encodeBurst(List<byte[]> jpegs, int w, int h, long stepMs, boolean monotonicSeq)
            throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
        dos.writeInt(1);
        dos.writeInt(jpegs.size());
        for (int i = 0; i < jpegs.size(); i++) {
            dos.writeInt(monotonicSeq ? i : (i == 2 ? 99 : i));
            dos.writeLong(10_000L + i * stepMs);
            dos.writeInt(w);
            dos.writeInt(h);
            dos.writeInt(jpegs.get(i).length);
            dos.write(jpegs.get(i));
        }
        dos.flush();
        return baos.toByteArray();
    }

    private static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Generates a textured skin-chroma portrait ROI where the inner oval moves naturally relative to background.
     */
    private static byte[] generateNaturalFaceRgb(int w, int h, double innerDx, double innerDy) {
        byte[] rgb = new byte[w * h * 3];
        double cx = w * 0.5d;
        double cy = h * 0.5d;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                double d = Math.hypot((x - cx) / (w * 0.18d), (y - cy) / (h * 0.25d));
                double sx = d <= 1.0d ? x - innerDx : x;
                double sy = d <= 1.0d ? y - innerDy : y;
                double tex = 26.0d * Math.sin(sx * 0.12d) * Math.cos(sy * 0.11d)
                        + 18.0d * Math.cos(sx * 0.07d + sy * 0.08d);
                int r = (int) Math.max(0, Math.min(255, Math.round(196 + tex)));
                int g = (int) Math.max(0, Math.min(255, Math.round(146 + tex * 0.9d)));
                int b = (int) Math.max(0, Math.min(255, Math.round(118 + tex * 0.8d)));
                int off = (y * w + x) * 3;
                rgb[off] = (byte) r;
                rgb[off + 1] = (byte) g;
                rgb[off + 2] = (byte) b;
            }
        }
        return rgb;
    }

    private static byte[] encodeRgbToSof0Jpeg(byte[] rgb, int w, int h, int appMarkerCount) {
        return PureJavaSof0JpegDecoderTest.TestBaselineJpegEncoder.encodeColorSof0(
                rgb, w, h, true, 0, appMarkerCount);
    }

    @Test
    void registersInPadProviderRegistryAndEvaluatesLiveVsReplayVsPerceptuallyFrozenBursts() throws Exception {
        PadProvenanceKeyRegistry keyRegistry = new PadProvenanceKeyRegistry();
        SignalPassivePadProvider passiveProvider = new SignalPassivePadProvider(keyRegistry);
        ActiveGesturePadProvider activeProvider = new ActiveGesturePadProvider(keyRegistry);
        PadProviderRegistry providerRegistry = new PadProviderRegistry(List.of(activeProvider, passiveProvider));

        assertTrue(providerRegistry.getProvider(SignalPassivePadProvider.PROVIDER_ID).isPresent());
        assertEquals("READY", passiveProvider.checkHealth().state().name());
        assertEquals(2, providerRegistry.listDescriptors().size());

        DefaultStreamVerificationProvider streamVerifier = new DefaultStreamVerificationProvider(keyRegistry);
        PassivePadOrchestrator orchestrator = new PassivePadOrchestrator(streamVerifier, passiveProvider);
        try {
            int w = 256;
            int h = 256;

            // 1. Live non-planar micro-motion burst -> STREAM_VERIFIED + BONA_FIDE + valid Format V2 signature + calibratedProbability == null
            List<byte[]> liveFrames = List.of(
                    encodeRgbToSof0Jpeg(generateNaturalFaceRgb(w, h, 0.0d, 0.0d), w, h, 1),
                    encodeRgbToSof0Jpeg(generateNaturalFaceRgb(w, h, 1.5d, 0.4d), w, h, 1),
                    encodeRgbToSof0Jpeg(generateNaturalFaceRgb(w, h, 3.0d, 1.0d), w, h, 1),
                    encodeRgbToSof0Jpeg(generateNaturalFaceRgb(w, h, 4.2d, 1.8d), w, h, 1),
                    encodeRgbToSof0Jpeg(generateNaturalFaceRgb(w, h, 5.5d, 2.2d), w, h, 1)
            );
            byte[] liveBurst = encodeBurst(liveFrames, w, h, 66L, true);

            UUID tenantId = UUID.randomUUID();
            UUID projectId = UUID.randomUUID();
            UUID userId = UUID.randomUUID();
            UUID ceremonyId = UUID.randomUUID();
            String sessionId = "sess-" + ceremonyId;
            String challengeRef = "mock-challenge-ref-token";
            String challengeHash = sha256Hex(challengeRef);
            Instant receiptTime = Instant.now();

            PassivePadOrchestrator.OrchestratedResult liveResult = orchestrator.evaluateStreamingBurst(
                    tenantId, projectId, userId, ceremonyId, sessionId, challengeRef, challengeHash,
                    new ByteArrayInputStream(liveBurst), 8_388_608L, 42L, receiptTime, 5_000L, 1_500L);

            StreamVerificationResult sv = liveResult.streamVerification();
            PadAssessmentResult pa = liveResult.passiveAssessment();

            assertEquals(StreamIntegrityStatus.STREAM_VERIFIED, sv.integrityStatus());
            assertEquals(5, sv.frameCount());
            assertEquals(0, sv.exactDuplicateCount());
            assertEquals(0.0d, sv.perceptualFrozenRatio(), 0.01d);
            assertEquals(42L, sv.fencingToken());
            assertEquals(PadStatus.BONA_FIDE, pa.status());
            assertNull(pa.calibratedProbability(), "Track A invariant: calibratedProbability must always be null");
            assertTrue(keyRegistry.verifyStreamVerificationSignatureV2(
                    new StreamEvidenceSigningPayloadV2(
                            sv.streamEvidenceId(), tenantId, projectId, userId, ceremonyId, sessionId,
                            challengeHash, sv.providerId(), sv.providerVersion(),
                            sv.integrityStatus().ordinal(), sv.verifiedFrameRateFps(),
                            sv.exactDuplicateCount(), sv.maxTimestampGapMs(), sv.minTimestampDeltaMs(),
                            sv.perceptualFrozenRatio(), sv.serverReceiptTimestamp(), sv.fencingToken()),
                    sv.provenanceSignature(), sv.keyVersion()));

            // 2. Exact byte-duplicate replay attack
            byte[] singleJpeg = liveFrames.get(0);
            byte[] dupBurst = encodeBurst(
                    List.of(singleJpeg, singleJpeg, singleJpeg, singleJpeg, singleJpeg), w, h, 66L, true);
            PassivePadOrchestrator.OrchestratedResult dupResult = orchestrator.evaluateStreamingBurst(
                    tenantId, projectId, userId, UUID.randomUUID(), sessionId, challengeRef, challengeHash,
                    new ByteArrayInputStream(dupBurst), 8_388_608L, 43L, Instant.now(), 5_000L, 1_500L);
            assertEquals(StreamIntegrityStatus.STREAM_INTEGRITY_UNVERIFIED, dupResult.streamVerification().integrityStatus());
            assertTrue(dupResult.streamVerification().detectedAnomalies().contains("REPLAY_OR_FROZEN_STREAM_DETECTED"));
            assertEquals(4, dupResult.streamVerification().exactDuplicateCount());
            assertEquals(PadStatus.ATTACK_DETECTED, dupResult.passiveAssessment().status());

            // 3. Perceptually frozen burst with distinct SHA-256 hashes (different APP0 counts -> different bytes, same frozen scene)
            byte[] stillRgb = generateNaturalFaceRgb(w, h, 0.0d, 0.0d);
            byte[] frozenBurst = encodeBurst(List.of(
                    encodeRgbToSof0Jpeg(stillRgb, w, h, 1),
                    encodeRgbToSof0Jpeg(stillRgb, w, h, 2),
                    encodeRgbToSof0Jpeg(stillRgb, w, h, 3),
                    encodeRgbToSof0Jpeg(stillRgb, w, h, 4),
                    encodeRgbToSof0Jpeg(stillRgb, w, h, 5)
            ), w, h, 66L, true);
            PassivePadOrchestrator.OrchestratedResult frozenResult = orchestrator.evaluateStreamingBurst(
                    tenantId, projectId, userId, UUID.randomUUID(), sessionId, challengeRef, challengeHash,
                    new ByteArrayInputStream(frozenBurst), 8_388_608L, 44L, Instant.now(), 5_000L, 1_500L);
            assertEquals(0, frozenResult.streamVerification().exactDuplicateCount());
            assertEquals(1.0d, frozenResult.streamVerification().perceptualFrozenRatio(), 0.01d);
            assertEquals(StreamIntegrityStatus.STREAM_INTEGRITY_UNVERIFIED, frozenResult.streamVerification().integrityStatus());
            assertTrue(frozenResult.streamVerification().detectedAnomalies().contains("REPLAY_OR_FROZEN_STREAM_DETECTED"));
            assertEquals(PadStatus.ATTACK_DETECTED, frozenResult.passiveAssessment().status());

            // Direct Stage 4.1 SPI evaluate() invocation works with PresentationPayload too
            try (PresentationPayload payload = new PresentationPayload(MediaFormat.IMAGE_JPEG, w, h, System.currentTimeMillis(), singleJpeg)) {
                PadAssessmentResult spiResult = passiveProvider.evaluate(new PadAssessmentRequest(
                        UUID.randomUUID(), tenantId, projectId, userId, UUID.randomUUID(),
                        sessionId, Instant.now(), challengeRef,
                        new ConsentAssertion(true, "v1.0", Instant.now()),
                        EvaluationMode.SYNCHRONOUS_INLINE, payload));
                assertNull(spiResult.calibratedProbability());
                assertTrue(spiResult.provenanceSignature().length == 32);
            }
        } finally {
            orchestrator.shutdown();
        }
    }

    @Test
    void enforcesQueueSaturation503AndQueueWaitTimeout504FailClosed() throws Exception {
        PadProvenanceKeyRegistry keyRegistry = new PadProvenanceKeyRegistry();
        SignalPassivePadProvider passive = new SignalPassivePadProvider(keyRegistry);
        DefaultStreamVerificationProvider verifier = new DefaultStreamVerificationProvider(keyRegistry);

        byte[] jpeg = encodeRgbToSof0Jpeg(generateNaturalFaceRgb(240, 240, 1.0d, 0.5d), 240, 240, 1);
        byte[] burst = encodeBurst(List.of(jpeg, jpeg, jpeg, jpeg, jpeg), 240, 240, 66L, true);

        // 1) Pool with 1 worker + queue cap 1: fill worker AND queue slot -> next call hits AbortPolicy (503)
        ThreadPoolExecutor saturatedPool = PassivePadOrchestrator.buildBoundedPool(1, 1, 1);
        PassivePadOrchestrator saturatedOrchestrator = new PassivePadOrchestrator(verifier, passive, saturatedPool);
        CountDownLatch releaseHolders = new CountDownLatch(1);
        CountDownLatch workerEntered = new CountDownLatch(1);
        try {
            saturatedPool.submit(() -> {
                workerEntered.countDown();
                try {
                    releaseHolders.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(workerEntered.await(2, TimeUnit.SECONDS));
            // Fill the single queue slot deterministically
            saturatedPool.submit(() -> {
                try {
                    releaseHolders.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            });

            assertThrows(ProviderUnavailableException.class, () -> saturatedOrchestrator.evaluateStreamingBurst(
                    UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                    "sess-u", "ref-u", sha256Hex("ref-u"),
                    new ByteArrayInputStream(burst), 8_388_608L, 2L, Instant.now(), 2_000L, 1_500L));
            releaseHolders.countDown();

            // 2) Queue-wait deadline test: 1 worker busy -> queued eval exceeds 120 ms deadline -> 504
            ThreadPoolExecutor slowQueuePool = PassivePadOrchestrator.buildBoundedPool(1, 1, 5);
            PassivePadOrchestrator timeoutOrchestrator = new PassivePadOrchestrator(verifier, passive, slowQueuePool);
            CountDownLatch slowStarted = new CountDownLatch(1);
            CountDownLatch slowRelease = new CountDownLatch(1);
            try {
                slowQueuePool.submit(() -> {
                    slowStarted.countDown();
                    try {
                        slowRelease.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                });
                assertTrue(slowStarted.await(2, TimeUnit.SECONDS));

                assertThrows(ProviderTimeoutException.class, () -> timeoutOrchestrator.evaluateStreamingBurst(
                        UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                        "sess-t", "ref-t", sha256Hex("ref-t"),
                        new ByteArrayInputStream(burst), 8_388_608L, 1L, Instant.now(), 2_000L, 120L));
            } finally {
                slowRelease.countDown();
                slowQueuePool.shutdownNow();
            }
        } finally {
            releaseHolders.countDown();
            saturatedPool.shutdownNow();
        }
    }
}
