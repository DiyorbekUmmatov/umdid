package uz.umd.id.biometric.pad.stream;

import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.QualityLimitation;
import uz.umd.id.biometric.pad.SignalAvailability;
import uz.umd.id.biometric.pad.ml.ModelGovernanceException;
import uz.umd.id.biometric.pad.ml.ServerFrameCropPreprocessor;
import uz.umd.id.biometric.pad.ml.SidecarNeuralPassivePadProvider;
import uz.umd.id.biometric.pad.ml.TrackBPadProperties;
import uz.umd.id.biometric.pad.passive.SignalPassivePadProvider;
import uz.umd.id.biometric.pad.passive.dsp.Fft2DAnalyzer;
import uz.umd.id.biometric.pad.passive.dsp.OpticalFlowAnalyzer;
import uz.umd.id.biometric.pad.passive.dsp.PhotometricReflectanceAnalyzer;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Bounded pipeline coordinator combining incremental {@code UMD-STREAM-BURST-V1} decoding,
 * {@code 1 + 2} lookahead {@link ArrayBlockingQueue}, ref-counted {@link BufferLease} memory safety,
 * bounded {@code pad-evaluator-pool} execution, and fail-closed timeout/cancellation cleanup.
 */
@Component
public class PassivePadOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(PassivePadOrchestrator.class);

    public static final int DEFAULT_EVALUATOR_QUEUE_CAPACITY = 50;
    public static final int DEFAULT_LOOKAHEAD_CAPACITY = 2;
    public static final int DEFAULT_BUFFER_SLOTS = 3; // 1 active + 2 lookahead max 720p frames
    public static final long DEFAULT_EVAL_DEADLINE_MS = 1_500L;
    public static final long DEFAULT_UPLOAD_DEADLINE_MS = 8_000L;

    public record OrchestratedResult(
            StreamVerificationResult streamVerification,
            PadAssessmentResult passiveAssessment,
            PadAssessmentResult mlPassiveAssessment
    ) {
        public OrchestratedResult(
                StreamVerificationResult streamVerification,
                PadAssessmentResult passiveAssessment) {
            this(streamVerification, passiveAssessment, null);
        }
    }

    private record LookaheadItem(boolean endOfStream, BufferLease.SlotHandle handle) {
        static LookaheadItem ofFrame(BufferLease.SlotHandle handle) {
            return new LookaheadItem(false, Objects.requireNonNull(handle));
        }

        static LookaheadItem end() {
            return new LookaheadItem(true, null);
        }
    }

    private final StreamVerificationProvider streamVerificationProvider;
    private final SignalPassivePadProvider signalPassivePadProvider;
    private final SidecarNeuralPassivePadProvider mlPassivePadProvider;
    private final TrackBPadProperties trackBProperties;
    private final StreamBurstContainerReader burstReader;
    private final ThreadPoolExecutor evaluatorPool;
    private final boolean ownsPool;

    @Autowired
    public PassivePadOrchestrator(
            StreamVerificationProvider streamVerificationProvider,
            SignalPassivePadProvider signalPassivePadProvider,
            @Autowired(required = false) SidecarNeuralPassivePadProvider mlPassivePadProvider,
            @Autowired(required = false) TrackBPadProperties trackBProperties) {
        this(streamVerificationProvider, signalPassivePadProvider, mlPassivePadProvider, trackBProperties,
                buildDefaultPool(), true);
    }

    public PassivePadOrchestrator(
            StreamVerificationProvider streamVerificationProvider,
            SignalPassivePadProvider signalPassivePadProvider) {
        this(streamVerificationProvider, signalPassivePadProvider, null, null, buildDefaultPool(), true);
    }

    public PassivePadOrchestrator(
            StreamVerificationProvider streamVerificationProvider,
            SignalPassivePadProvider signalPassivePadProvider,
            ThreadPoolExecutor evaluatorPool) {
        this(streamVerificationProvider, signalPassivePadProvider, null, null, evaluatorPool, true);
    }

    private PassivePadOrchestrator(
            StreamVerificationProvider streamVerificationProvider,
            SignalPassivePadProvider signalPassivePadProvider,
            SidecarNeuralPassivePadProvider mlPassivePadProvider,
            TrackBPadProperties trackBProperties,
            ThreadPoolExecutor evaluatorPool,
            boolean ownsPool) {
        this.streamVerificationProvider = Objects.requireNonNull(streamVerificationProvider);
        this.signalPassivePadProvider = Objects.requireNonNull(signalPassivePadProvider);
        this.mlPassivePadProvider = mlPassivePadProvider;
        this.trackBProperties = trackBProperties;
        this.burstReader = new StreamBurstContainerReader(new PureJavaSof0JpegDecoder());
        this.evaluatorPool = Objects.requireNonNull(evaluatorPool);
        this.ownsPool = ownsPool;
    }

    public static ThreadPoolExecutor buildDefaultPool() {
        int threads = Math.min(16, Math.max(2, Runtime.getRuntime().availableProcessors() * 2));
        return buildBoundedPool(threads, threads, DEFAULT_EVALUATOR_QUEUE_CAPACITY);
    }

    public static ThreadPoolExecutor buildBoundedPool(int coreThreads, int maxThreads, int queueCapacity) {
        AtomicInteger seq = new AtomicInteger(1);
        ThreadFactory factory = runnable -> {
            Thread t = new Thread(runnable, "pad-evaluator-pool-" + seq.getAndIncrement());
            t.setDaemon(true);
            return t;
        };
        return new ThreadPoolExecutor(
                coreThreads,
                maxThreads,
                60L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(queueCapacity),
                factory,
                new ThreadPoolExecutor.AbortPolicy()
        );
    }

    @PreDestroy
    public void shutdown() {
        if (ownsPool) {
            evaluatorPool.shutdownNow();
        }
    }

    public int getActivePoolThreads() {
        return evaluatorPool.getActiveCount();
    }

    public int getPoolQueueDepth() {
        return evaluatorPool.getQueue().size();
    }

    public OrchestratedResult evaluateStreamingBurst(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            String challengeReferenceHash,
            InputStream rawInputStream,
            long maxCompressedBytes,
            long fencingToken,
            Instant serverReceiptTimestamp,
            long uploadTimeoutMs,
            long evalTimeoutMs) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
        Objects.requireNonNull(rawInputStream, "rawInputStream must not be null");

        long effectiveUploadTimeout = uploadTimeoutMs > 0L ? uploadTimeoutMs : DEFAULT_UPLOAD_DEADLINE_MS;
        long effectiveEvalTimeout = evalTimeoutMs > 0L ? evalTimeoutMs : DEFAULT_EVAL_DEADLINE_MS;

        // BufferLease capacity = 3 strictly caps simultaneous raw 720p frames at 3 (<= 8.29 MB)
        // Queue capacity = 3 holds up to 2 decoded lookahead items plus non-blocking EOF marker
        BufferLease bufferLease = new BufferLease(DEFAULT_BUFFER_SLOTS);
        ArrayBlockingQueue<LookaheadItem> lookaheadQueue = new ArrayBlockingQueue<>(DEFAULT_LOOKAHEAD_CAPACITY + 1);
        AtomicReference<Throwable> producerFailure = new AtomicReference<>();
        AtomicBoolean cancelled = new AtomicBoolean(false);
        AtomicLong workerStartedNanos = new AtomicLong(0L);
        AtomicLong activeProcessingNanos = new AtomicLong(0L);

        long submitNanos = System.nanoTime();
        Future<OrchestratedResult> future;
        try {
            future = evaluatorPool.submit(() -> runConsumerPipeline(
                    tenantId, projectId, userId, ceremonyId, sessionId,
                    challengeReference, challengeReferenceHash, fencingToken,
                    serverReceiptTimestamp, bufferLease, lookaheadQueue,
                    producerFailure, cancelled, submitNanos, workerStartedNanos,
                    activeProcessingNanos, effectiveUploadTimeout, effectiveEvalTimeout));
        } catch (RejectedExecutionException rejected) {
            bufferLease.close();
            throw new ProviderUnavailableException("PAD evaluator work queue saturated", rejected);
        }

        try {
            try (BoundedCountingInputStream bounded = new BoundedCountingInputStream(
                    rawInputStream, maxCompressedBytes, effectiveUploadTimeout)) {
                burstReader.readAndDecodeStream(bounded, bufferLease, effectiveUploadTimeout, slotHandle -> {
                    if (cancelled.get() || Thread.currentThread().isInterrupted()) {
                        slotHandle.close();
                        throw new StreamInterruptedException("Stream producer aborted after cancellation");
                    }
                    try {
                        while (!lookaheadQueue.offer(LookaheadItem.ofFrame(slotHandle), 50L, TimeUnit.MILLISECONDS)) {
                            if (cancelled.get() || bufferLease.isCancelled()) {
                                slotHandle.close();
                                throw new StreamInterruptedException("Consumer cancelled while lookahead queue full");
                            }
                            long queueWaitMs = workerStartedNanos.get() == 0L
                                    ? TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - submitNanos)
                                    : 0L;
                            if (queueWaitMs > effectiveEvalTimeout) {
                                slotHandle.close();
                                throw new ProviderTimeoutException("Worker queue wait exceeded " + effectiveEvalTimeout + " ms");
                            }
                        }
                    } catch (InterruptedException ie) {
                        slotHandle.close();
                        Thread.currentThread().interrupt();
                        throw new StreamInterruptedException("Interrupted placing frame into lookahead queue", ie);
                    }
                });
            }

            lookaheadQueue.put(LookaheadItem.end());

            // Compute remaining worker evaluation budget (including queue wait & active DSP compute)
            long started = workerStartedNanos.get();
            long queueWaitNs = started > 0L ? (started - submitNanos) : (System.nanoTime() - submitNanos);
            long evalBudgetUsedMs = TimeUnit.NANOSECONDS.toMillis(queueWaitNs + activeProcessingNanos.get());
            long remainingEvalMs = Math.max(1L, effectiveEvalTimeout - evalBudgetUsedMs);

            return future.get(remainingEvalMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException te) {
            cancelled.set(true);
            future.cancel(true);
            bufferLease.cancel();
            throw new ProviderTimeoutException("Passive PAD evaluation exceeded " + effectiveEvalTimeout + " ms deadline", te);
        } catch (ExecutionException ee) {
            cancelled.set(true);
            bufferLease.cancel();
            throw unwrapExecutionException(ee.getCause());
        } catch (InterruptedException ie) {
            cancelled.set(true);
            future.cancel(true);
            bufferLease.cancel();
            Thread.currentThread().interrupt();
            throw new ProviderTimeoutException("Passive PAD evaluation interrupted", ie);
        } catch (PayloadTooLargeException | StreamDecodingException | ProviderUnavailableException | ProviderTimeoutException known) {
            producerFailure.compareAndSet(null, known);
            cancelled.set(true);
            future.cancel(true);
            bufferLease.cancel();
            throw known;
        } catch (StreamInterruptedException sie) {
            producerFailure.compareAndSet(null, sie);
            cancelled.set(true);
            future.cancel(true);
            bufferLease.cancel();
            // If interrupted due to worker timeout vs upload deadline
            if (sie.getMessage() != null && sie.getMessage().contains("queue")) {
                throw new ProviderTimeoutException(sie.getMessage(), sie);
            }
            throw new ProviderTimeoutException("Stream processing exceeded deadline or was cancelled", sie);
        } catch (IOException ioe) {
            producerFailure.compareAndSet(null, ioe);
            cancelled.set(true);
            future.cancel(true);
            bufferLease.cancel();
            throw new StreamDecodingException("Stream I/O error reading request body: " + ioe.getMessage());
        } finally {
            cancelled.set(true);
            drainAndReleaseLookahead(lookaheadQueue);
            bufferLease.close();
        }
    }

    private OrchestratedResult runConsumerPipeline(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            String challengeReferenceHash,
            long fencingToken,
            Instant serverReceiptTimestamp,
            BufferLease bufferLease,
            ArrayBlockingQueue<LookaheadItem> lookaheadQueue,
            AtomicReference<Throwable> producerFailure,
            AtomicBoolean cancelled,
            long submitNanos,
            AtomicLong workerStartedNanos,
            AtomicLong activeProcessingNanos,
            long uploadTimeoutMs,
            long evalTimeoutMs) throws InterruptedException {
        long startNs = System.nanoTime();
        workerStartedNanos.compareAndSet(0L, startNs);

        // Enforce pool queue-wait deadline right when thread starts running
        long queueWaitMs = TimeUnit.NANOSECONDS.toMillis(startNs - submitNanos);
        if (queueWaitMs > evalTimeoutMs) {
            throw new ProviderTimeoutException(
                    "Evaluator worker queue wait " + queueWaitMs + " ms exceeded deadline " + evalTimeoutMs + " ms");
        }

        Fft2DAnalyzer fftAnalyzer = new Fft2DAnalyzer();
        OpticalFlowAnalyzer flowAnalyzer = new OpticalFlowAnalyzer();
        PhotometricReflectanceAnalyzer photometricAnalyzer = new PhotometricReflectanceAnalyzer();

        List<Fft2DAnalyzer.FftAnalysisResult> fftResults = new ArrayList<>();
        List<OpticalFlowAnalyzer.PairFlowMetrics> flowResults = new ArrayList<>();
        List<PhotometricReflectanceAnalyzer.PhotometricResult> photoResults = new ArrayList<>();

        boolean trackBEnabled = isTrackBEnabled();
        int trackBMaxFrames = trackBEnabled ? Math.max(1, trackBProperties.getMaxBurstSampleFrames()) : 0;
        int trackBTileSize = trackBEnabled ? trackBProperties.getSidecarInputSize() : 256;
        List<byte[]> sampledMlTiles = trackBEnabled ? new ArrayList<>(trackBMaxFrames) : null;
        List<Long> sampledMlTimestamps = trackBEnabled ? new ArrayList<>(trackBMaxFrames) : null;

        StreamVerificationProvider.IncrementalSession streamSession = streamVerificationProvider.openSession(
                tenantId, projectId, userId, ceremonyId, sessionId,
                challengeReferenceHash, fencingToken, serverReceiptTimestamp);

        // Store previous frame luma only (<= 921 KB vs 2.76 MB RGB) so we NEVER hold 2 BufferLease slots across waits
        byte[] prevLumaScratch = new byte[PureJavaSof0JpegDecoder.MAX_WIDTH * PureJavaSof0JpegDecoder.MAX_HEIGHT];
        byte[] currLumaScratch = new byte[PureJavaSof0JpegDecoder.MAX_WIDTH * PureJavaSof0JpegDecoder.MAX_HEIGHT];
        int prevWidth = 0;
        int prevHeight = 0;
        int ordinal = 0;
        long pollDeadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(uploadTimeoutMs + evalTimeoutMs);

        try {
            while (!cancelled.get() && !Thread.currentThread().isInterrupted()) {
                Throwable err = producerFailure.get();
                if (err != null) {
                    throw unwrapExecutionException(err);
                }
                long waitRemainingMs = TimeUnit.NANOSECONDS.toMillis(pollDeadlineNs - System.nanoTime());
                if (waitRemainingMs <= 0L) {
                    throw new ProviderTimeoutException("Worker pipeline timed out awaiting stream frame");
                }
                LookaheadItem item = lookaheadQueue.poll(Math.min(100L, waitRemainingMs), TimeUnit.MILLISECONDS);
                if (item == null) {
                    continue;
                }
                if (item.endOfStream()) {
                    break;
                }

                long workT0 = System.nanoTime();
                try (BufferLease.SlotHandle handle = item.handle()) {
                    if (cancelled.get() || Thread.currentThread().isInterrupted()) {
                        throw new ProviderTimeoutException("Worker aborted at frame processing checkpoint");
                    }

                    int w = handle.width();
                    int h = handle.height();
                    byte[] currRgb = handle.rgbData();
                    extractLuma(currRgb, w, h, currLumaScratch);

                    Fft2DAnalyzer.FftAnalysisResult fft = fftAnalyzer.analyzeFrame(currRgb, w, h, handle.roiScratch());
                    PhotometricReflectanceAnalyzer.PhotometricResult photo = photometricAnalyzer.analyzeFrame(currRgb, w, h);

                    double pairMeanFlow = 0.0d;
                    if (prevWidth == w && prevHeight == h && ordinal > 0) {
                        OpticalFlowAnalyzer.PairFlowMetrics flow = flowAnalyzer.analyzeLumaPair(
                                prevLumaScratch, currLumaScratch, w, h);
                        flowResults.add(flow);
                        pairMeanFlow = flow.meanDisplacementPx();
                    }

                    streamSession.observeFrame(
                            ordinal,
                            handle.sequenceIndex(),
                            handle.clientTimestampMs(),
                            w,
                            h,
                            handle.sha256Hex(),
                            currRgb,
                            ordinal > 0 ? prevLumaScratch : null,
                            prevWidth,
                            prevHeight,
                            pairMeanFlow
                    );

                    fftResults.add(fft);
                    photoResults.add(photo);
                    if (sampledMlTiles != null && sampledMlTiles.size() < trackBMaxFrames) {
                        sampledMlTiles.add(ServerFrameCropPreprocessor.resizeLetterboxRgb24(
                                currRgb, w, h, trackBTileSize));
                        sampledMlTimestamps.add(handle.clientTimestampMs());
                    }

                    System.arraycopy(currLumaScratch, 0, prevLumaScratch, 0, w * h);
                    prevWidth = w;
                    prevHeight = h;
                    ordinal++;
                } finally {
                    long workNs = System.nanoTime() - workT0;
                    long totalEvalUsedMs = queueWaitMs + TimeUnit.NANOSECONDS.toMillis(activeProcessingNanos.addAndGet(workNs));
                    if (totalEvalUsedMs > evalTimeoutMs) {
                        throw new ProviderTimeoutException(
                                "Passive PAD compute + queue time (" + totalEvalUsedMs + " ms) exceeded " + evalTimeoutMs + " ms");
                    }
                }
            }

            if (cancelled.get() || Thread.currentThread().isInterrupted()) {
                throw new ProviderTimeoutException("Passive PAD worker interrupted or cancelled");
            }

            StreamVerificationResult streamResult = streamSession.finalizeAndSign();
            PadAssessmentResult passiveResult = signalPassivePadProvider.finalizeIncrementalAssessment(
                    tenantId, projectId, userId, ceremonyId, sessionId, challengeReference,
                    fftResults, flowResults, photoResults,
                    streamResult.perceptualFrozenRatio(),
                    streamResult.integrityStatus());

            PadAssessmentResult mlResult = null;
            if (sampledMlTiles != null) {
                long mlStartNs = System.nanoTime();
                long evalUsedMs = queueWaitMs + TimeUnit.NANOSECONDS.toMillis(activeProcessingNanos.get());
                long remainingMs = Math.max(0L, evalTimeoutMs - evalUsedMs);
                long sidecarDeadlineMs = Math.min(
                        Math.max(0L, trackBProperties.getSidecarRequestTimeoutMs()),
                        Math.max(0L, remainingMs - 100L));
                TrackBOutcome outcome = evaluateTrackBWithinBudget(
                        tenantId, projectId, userId, ceremonyId, sessionId, challengeReference,
                        trackBTileSize, sampledMlTiles, sampledMlTimestamps, sidecarDeadlineMs, passiveResult);
                activeProcessingNanos.addAndGet(System.nanoTime() - mlStartNs);
                mlResult = outcome.mlResult();
                passiveResult = outcome.effectiveDspResult();
            }
            return new OrchestratedResult(streamResult, passiveResult, mlResult);
        } finally {
            Arrays.fill(currLumaScratch, (byte) 0);
            Arrays.fill(prevLumaScratch, (byte) 0);
            if (sampledMlTiles != null) {
                for (byte[] tile : sampledMlTiles) {
                    if (tile != null) {
                        Arrays.fill(tile, (byte) 0);
                    }
                }
            }
        }
    }

    private boolean isTrackBEnabled() {
        return mlPassivePadProvider != null && trackBProperties != null && trackBProperties.isEnabled();
    }

    private record TrackBOutcome(PadAssessmentResult mlResult, PadAssessmentResult effectiveDspResult) {}

    private TrackBOutcome evaluateTrackBWithinBudget(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            int tileSize,
            List<byte[]> sampledMlTiles,
            List<Long> sampledMlTimestamps,
            long remainingMs,
            PadAssessmentResult dspResult) {
        try {
            PadAssessmentResult ml = mlPassivePadProvider.evaluatePreparedTiles(
                    tenantId, projectId, userId, ceremonyId, sessionId, challengeReference,
                    tileSize, sampledMlTiles, sampledMlTimestamps, remainingMs);
            return new TrackBOutcome(ml, dspResult);
        } catch (ModelGovernanceException govEx) {
            // Security/integrity/revocation failures NEVER silently degrade to Track A heuristics
            throw govEx;
        } catch (ProviderTimeoutException | ProviderUnavailableException outage) {
            if (!trackBProperties.isAllowTrackADegradedFallback()) {
                throw outage;
            }
            log.warn("Track B sidecar transient unavailability ({}); degrading strictly to Track A DSP telemetry (calibratedProbability=null)",
                    outage.getMessage());
            List<QualityLimitation> updatedLimits = new ArrayList<>(dspResult.qualityLimitations());
            updatedLimits.add(new QualityLimitation(
                    "ML_SIDECAR_DEGRADED_FALLBACK",
                    "Track B sidecar unavailable (" + outage.getClass().getSimpleName()
                            + "); degraded to Track A classical DSP telemetry only"));
            PadAssessmentResult degradedDsp = new PadAssessmentResult(
                    dspResult.assessmentId(),
                    dspResult.providerId(),
                    dspResult.providerVersion(),
                    dspResult.algorithmVersion(),
                    dspResult.modelVersion(),
                    dspResult.status(),
                    dspResult.rawScore(),
                    dspResult.scoreSemantics(),
                    null, // STRICT INVARIANT: Track A fallback NEVER synthesizes calibratedProbability
                    SignalAvailability.PARTIAL,
                    updatedLimits,
                    dspResult.failureCategory(),
                    dspResult.evaluationTimestamp(),
                    dspResult.evidenceMetadata(),
                    dspResult.provenanceSignature()
            );
            return new TrackBOutcome(null, degradedDsp);
        }
    }

    private static void extractLuma(byte[] rgb, int width, int height, byte[] outLuma) {
        int pixels = width * height;
        for (int i = 0; i < pixels; i++) {
            int off = i * 3;
            int y = (int) Math.round(0.299d * (rgb[off] & 0xFF)
                    + 0.587d * (rgb[off + 1] & 0xFF)
                    + 0.114d * (rgb[off + 2] & 0xFF));
            outLuma[i] = (byte) Math.max(0, Math.min(255, y));
        }
    }

    private static void drainAndReleaseLookahead(ArrayBlockingQueue<LookaheadItem> queue) {
        LookaheadItem leftover;
        while ((leftover = queue.poll()) != null) {
            if (leftover.handle() != null) {
                leftover.handle().close();
            }
        }
    }

    private static RuntimeException unwrapExecutionException(Throwable cause) {
        if (cause instanceof RuntimeException re) {
            return re;
        }
        return new StreamDecodingException("Passive PAD pipeline execution error: " + cause.getMessage());
    }
}
