package uz.umd.id.biometric.pad.passive;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import uz.umd.id.biometric.pad.EvaluationMode;
import uz.umd.id.biometric.pad.FailureReasonCategory;
import uz.umd.id.biometric.pad.MediaFormat;
import uz.umd.id.biometric.pad.PadAssessmentRequest;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.PadCapability;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadProvider;
import uz.umd.id.biometric.pad.PadProviderDescriptor;
import uz.umd.id.biometric.pad.PadProviderHealth;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.PresentationPayload;
import uz.umd.id.biometric.pad.QualityLimitation;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.SignalAvailability;
import uz.umd.id.biometric.pad.passive.dsp.Fft2DAnalyzer;
import uz.umd.id.biometric.pad.passive.dsp.OpticalFlowAnalyzer;
import uz.umd.id.biometric.pad.passive.dsp.PhotometricReflectanceAnalyzer;
import uz.umd.id.biometric.pad.stream.BoundedCountingInputStream;
import uz.umd.id.biometric.pad.stream.BufferLease;
import uz.umd.id.biometric.pad.stream.PureJavaSof0JpegDecoder;
import uz.umd.id.biometric.pad.stream.StreamBurstContainerReader;
import uz.umd.id.biometric.pad.stream.StreamDecodingException;
import uz.umd.id.biometric.pad.stream.StreamIntegrityStatus;
import uz.umd.id.biometric.pad.stream.StreamVerificationResult;

import java.io.ByteArrayInputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Track A Pure Java Passive PAD Provider ({@code uz.umd.id.biometric.pad.passive}).
 * <p>
 * Auto-discovered by Stage 4.1 {@link uz.umd.id.biometric.pad.PadProviderRegistry}.
 * Combines Pure Java 2D FFT spectral moire heuristics, Lucas-Kanade optical flow non-planar parallax,
 * and BT.601 photometric reflectance signals into signed advisory telemetry.
 * <p>
 * Invariant: {@code calibratedProbability} is ALWAYS {@code null} in Track A (no calibrated
 * statistical model weights in Phase 4 Stage 4.3 Track A); NEVER issues sessions or JWTs.
 */
@Component
public class SignalPassivePadProvider implements PadProvider {

    private static final Logger log = LoggerFactory.getLogger(SignalPassivePadProvider.class);

    public static final String PROVIDER_ID = "uz.umd.pad.passive-dsp.v1";
    public static final String PROVIDER_VERSION = "1.0.0";
    public static final String ALGORITHM_VERSION = "fft-flow-photometric-v1";
    public static final String MODEL_VERSION = "heuristic-passive-v1";
    public static final String CALIBRATION_VERSION = "track-a-uncalibrated-v1";
    public static final String CONFIG_VERSION = "v1.0";

    private static final double BONA_FIDE_SCORE_THRESHOLD = 0.55d;

    private final PadProviderDescriptor descriptor;
    private final PadProvenanceKeyRegistry provenanceKeyRegistry;
    private final PureJavaSof0JpegDecoder jpegDecoder = new PureJavaSof0JpegDecoder();
    private final Fft2DAnalyzer fftAnalyzer = new Fft2DAnalyzer();
    private final OpticalFlowAnalyzer opticalFlowAnalyzer = new OpticalFlowAnalyzer();
    private final PhotometricReflectanceAnalyzer photometricAnalyzer = new PhotometricReflectanceAnalyzer();

    @Autowired
    public SignalPassivePadProvider(
            @Autowired(required = false) PadProvenanceKeyRegistry provenanceKeyRegistry) {
        this.provenanceKeyRegistry = provenanceKeyRegistry != null
                ? provenanceKeyRegistry
                : new PadProvenanceKeyRegistry();
        this.descriptor = new PadProviderDescriptor(
                PROVIDER_ID,
                PROVIDER_VERSION,
                ALGORITHM_VERSION,
                MODEL_VERSION,
                CALIBRATION_VERSION,
                CONFIG_VERSION,
                Set.of(PadCapability.PASSIVE_TEXTURE_2D, PadCapability.STREAM_INTEGRITY_ATTESTATION),
                Set.of(MediaFormat.VIDEO_FRAME_STREAM_MJPEG, MediaFormat.IMAGE_JPEG),
                Set.of(EvaluationMode.SYNCHRONOUS_INLINE, EvaluationMode.ASYNCHRONOUS_BURST),
                List.of(
                        "Track A uncalibrated classical DSP heuristics; calibratedProbability is strictly null",
                        "Advisory PAD evidence only; Stage 4.4 Risk Fusion required for authentication authority",
                        "Skin chromaticity heuristic degrades under severe non-white ambient lighting"
                )
        );
    }

    @Override
    public PadProviderDescriptor getDescriptor() {
        return descriptor;
    }

    @Override
    public PadProviderHealth checkHealth() {
        return PadProviderHealth.ready(PROVIDER_ID);
    }

    /**
     * Direct Stage 4.1 SPI entrypoint for single baseline JPEG or enclosed UMD-STREAM-BURST-V1 buffer.
     */
    @Override
    public PadAssessmentResult evaluate(PadAssessmentRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        PresentationPayload payload = request.presentationPayload();
        if (payload == null || payload.isClosed()) {
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                    "Missing or closed presentation payload");
        }
        byte[] bytes = payload.getBufferReadOnly();
        if (bytes.length == 0) {
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                    "Empty sensory payload buffer");
        }

        try (BufferLease lease = new BufferLease(2)) {
            if (payload.getFormat() == MediaFormat.IMAGE_JPEG) {
                try (BufferLease.SlotHandle slot = lease.acquireSlot(1_000L)) {
                    PureJavaSof0JpegDecoder.JpegHeader hdr = jpegDecoder.decodeIntoSlot(
                            bytes, 0, bytes.length,
                            payload.getWidth() > 0 ? payload.getWidth() : -1,
                            payload.getHeight() > 0 ? payload.getHeight() : -1,
                            slot);
                    Fft2DAnalyzer.FftAnalysisResult fft = fftAnalyzer.analyzeFrame(
                            slot.rgbData(), hdr.width(), hdr.height(), slot.roiScratch());
                    PhotometricReflectanceAnalyzer.PhotometricResult photo = photometricAnalyzer.analyzeFrame(
                            slot.rgbData(), hdr.width(), hdr.height());
                    double singleFrameScore = 0.55d * fft.livenessScoreContribution() + 0.45d * photo.photometricScore();
                    PadStatus status = (fft.periodicMoirePeakDetected() || singleFrameScore < 0.45d)
                            ? PadStatus.ATTACK_DETECTED
                            : PadStatus.BONA_FIDE;
                    return buildSignedAssessment(
                            request.tenantId(), request.projectId(), request.userId(),
                            request.ceremonyId(), request.sessionId(), request.challengeReference(),
                            status, singleFrameScore, SignalAvailability.PARTIAL,
                            photo.limitations(),
                            status == PadStatus.ATTACK_DETECTED ? FailureReasonCategory.NONE : FailureReasonCategory.NONE,
                            Map.of(
                                    "evaluatedFrames", "1",
                                    "fftHighFreqRatio", fmt(fft.highFrequencyRatio()),
                                    "periodicMoireDetected", String.valueOf(fft.periodicMoirePeakDetected())
                            ));
                }
            } else if (payload.getFormat() == MediaFormat.VIDEO_FRAME_STREAM_MJPEG) {
                List<Fft2DAnalyzer.FftAnalysisResult> ffts = new ArrayList<>();
                List<OpticalFlowAnalyzer.PairFlowMetrics> flows = new ArrayList<>();
                List<PhotometricReflectanceAnalyzer.PhotometricResult> photos = new ArrayList<>();

                StreamBurstContainerReader reader = new StreamBurstContainerReader(jpegDecoder);
                final byte[][] prevRgbHolder = new byte[1][];
                final int[] prevDims = new int[2];

                try (BoundedCountingInputStream bis = new BoundedCountingInputStream(
                        new ByteArrayInputStream(bytes), 8_388_608L, 1_500L)) {
                    reader.readAndDecodeStream(bis, lease, 1_500L, handle -> {
                        try (handle) {
                            ffts.add(fftAnalyzer.analyzeFrame(
                                    handle.rgbData(), handle.width(), handle.height(), handle.roiScratch()));
                            photos.add(photometricAnalyzer.analyzeFrame(
                                    handle.rgbData(), handle.width(), handle.height()));
                            if (prevRgbHolder[0] != null
                                    && prevDims[0] == handle.width()
                                    && prevDims[1] == handle.height()) {
                                flows.add(opticalFlowAnalyzer.analyzeFramePair(
                                        prevRgbHolder[0], handle.rgbData(), handle.width(), handle.height()));
                            }
                            if (prevRgbHolder[0] == null || prevRgbHolder[0].length < handle.activeRgbLength()) {
                                prevRgbHolder[0] = new byte[handle.activeRgbLength()];
                            }
                            System.arraycopy(handle.rgbData(), 0, prevRgbHolder[0], 0, handle.activeRgbLength());
                            prevDims[0] = handle.width();
                            prevDims[1] = handle.height();
                        }
                    });
                } finally {
                    if (prevRgbHolder[0] != null) {
                        java.util.Arrays.fill(prevRgbHolder[0], (byte) 0);
                    }
                }
                return finalizeIncrementalAssessment(
                        request.tenantId(), request.projectId(), request.userId(),
                        request.ceremonyId(), request.sessionId(), request.challengeReference(),
                        ffts, flows, photos, 0.0d, StreamIntegrityStatus.STREAM_VERIFIED);
            }
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                    "Unsupported MediaFormat for SignalPassivePadProvider: " + payload.getFormat());
        } catch (StreamDecodingException ex) {
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                    ex.getMessage());
        } catch (Exception ex) {
            log.warn("Passive PAD direct evaluation failed cleanly: {}", ex.getMessage());
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.PROVIDER_ERROR, FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION,
                    ex.getMessage());
        }
    }

    /**
     * Fuses incremental stream DSP observations collected inside {@link PassivePadOrchestrator}
     * without duplicating raw multi-megabyte image buffers.
     */
    public PadAssessmentResult finalizeIncrementalAssessment(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            List<Fft2DAnalyzer.FftAnalysisResult> fftResults,
            List<OpticalFlowAnalyzer.PairFlowMetrics> flowResults,
            List<PhotometricReflectanceAnalyzer.PhotometricResult> photoResults,
            double frozenRatio,
            StreamIntegrityStatus streamStatus) {
        if (fftResults.isEmpty() || photoResults.isEmpty()) {
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.SEVERE_MOTION_BLUR,
                    "No decoded frames available for passive DSP evaluation");
        }

        double avgFftScore = fftResults.stream()
                .mapToDouble(Fft2DAnalyzer.FftAnalysisResult::livenessScoreContribution)
                .average().orElse(0.0d);
        long moireFlagged = fftResults.stream()
                .filter(Fft2DAnalyzer.FftAnalysisResult::periodicMoirePeakDetected)
                .count();
        boolean persistentMoire = moireFlagged * 2 >= fftResults.size() || moireFlagged >= 2;

        double avgPhotoScore = photoResults.stream()
                .mapToDouble(PhotometricReflectanceAnalyzer.PhotometricResult::photometricScore)
                .average().orElse(0.0d);
        double avgGlare = photoResults.stream()
                .mapToDouble(PhotometricReflectanceAnalyzer.PhotometricResult::specularGlareRatio)
                .average().orElse(0.0d);

        double meanFlowMag = flowResults.stream()
                .mapToDouble(OpticalFlowAnalyzer.PairFlowMetrics::meanDisplacementPx)
                .average().orElse(0.0d);
        double meanNonPlanar = flowResults.stream()
                .mapToDouble(OpticalFlowAnalyzer.PairFlowMetrics::nonPlanarResidualPx)
                .average().orElse(0.0d);
        double flowScore = flowResults.isEmpty()
                ? 0.35d
                : OpticalFlowAnalyzer.scoreBurstFlow(meanFlowMag, meanNonPlanar, frozenRatio);

        Map<String, QualityLimitation> uniqueLimitations = new LinkedHashMap<>();
        for (PhotometricReflectanceAnalyzer.PhotometricResult pr : photoResults) {
            for (QualityLimitation ql : pr.limitations()) {
                uniqueLimitations.putIfAbsent(ql.code(), ql);
            }
        }
        if (persistentMoire) {
            uniqueLimitations.putIfAbsent("PERIODIC_MOIRE_DETECTED",
                    new QualityLimitation("PERIODIC_MOIRE_DETECTED",
                            "2D FFT detected high-frequency periodic display harmonics"));
        }

        boolean streamUnverifiedOrReplay = (streamStatus == StreamIntegrityStatus.STREAM_INTEGRITY_UNVERIFIED
                || streamStatus == StreamIntegrityStatus.STREAM_EXPIRED);
        double compositeScore = Math.max(0.0d, Math.min(1.0d,
                0.38d * avgFftScore + 0.34d * flowScore + 0.28d * avgPhotoScore));
        if (persistentMoire) {
            compositeScore = Math.min(compositeScore, 0.35d);
        }
        if (streamUnverifiedOrReplay) {
            compositeScore = Math.min(compositeScore, 0.20d);
        }

        PadStatus status;
        SignalAvailability availability = flowResults.isEmpty()
                ? SignalAvailability.PARTIAL
                : SignalAvailability.COMPLETE;

        boolean poorLightingOnly = uniqueLimitations.containsKey("UNDEREXPOSED")
                && !persistentMoire
                && streamStatus == StreamIntegrityStatus.STREAM_VERIFIED;

        if (streamUnverifiedOrReplay
                || persistentMoire
                || avgGlare > 0.20d
                || (compositeScore < BONA_FIDE_SCORE_THRESHOLD && !poorLightingOnly)) {
            status = PadStatus.ATTACK_DETECTED;
        } else if (poorLightingOnly && compositeScore < BONA_FIDE_SCORE_THRESHOLD) {
            status = PadStatus.INSUFFICIENT_QUALITY;
        } else {
            status = PadStatus.BONA_FIDE;
        }

        Map<String, String> metadata = new HashMap<>();
        metadata.put("evaluatedFrames", String.valueOf(fftResults.size()));
        metadata.put("avgFftScore", fmt(avgFftScore));
        metadata.put("flowScore", fmt(flowScore));
        metadata.put("avgPhotometricScore", fmt(avgPhotoScore));
        metadata.put("meanFlowPx", fmt(meanFlowMag));
        metadata.put("meanPlanarResidualPx", fmt(meanNonPlanar));
        metadata.put("moireFlaggedFrames", String.valueOf(moireFlagged));
        metadata.put("trackACalibrationStatus", CALIBRATION_VERSION);

        FailureReasonCategory failureCat = (status == PadStatus.INSUFFICIENT_QUALITY)
                ? FailureReasonCategory.POOR_LIGHTING_CONDITION
                : FailureReasonCategory.NONE;

        return buildSignedAssessment(
                tenantId, projectId, userId, ceremonyId, sessionId, challengeReference,
                status, compositeScore, availability,
                new ArrayList<>(uniqueLimitations.values()),
                failureCat, metadata);
    }

    private PadAssessmentResult buildSignedAssessment(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            UUID ceremonyId,
            String sessionId,
            String challengeReference,
            PadStatus status,
            double rawScore,
            SignalAvailability availability,
            List<QualityLimitation> limitations,
            FailureReasonCategory failureCategory,
            Map<String, String> extraMetadata) {
        UUID assessmentId = UUID.randomUUID();
        Instant now = Instant.now();
        int keyVersion = provenanceKeyRegistry.getActiveKeyVersion();

        byte[] signature = provenanceKeyRegistry.signAssessment(
                PROVIDER_ID,
                PROVIDER_VERSION,
                ALGORITHM_VERSION,
                MODEL_VERSION,
                CALIBRATION_VERSION,
                tenantId,
                projectId,
                userId,
                ceremonyId,
                sessionId != null ? sessionId : "stage43-stream-session",
                challengeReference != null ? challengeReference : "stage43-stream-challenge",
                assessmentId,
                status,
                rawScore,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                now,
                keyVersion
        );

        Map<String, String> metadata = new HashMap<>(extraMetadata);
        metadata.put("keyVersion", String.valueOf(keyVersion));
        metadata.put("calibrationVersion", CALIBRATION_VERSION);
        metadata.put("domainSeparator", PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2);
        metadata.put("formatVersion", "2");

        return new PadAssessmentResult(
                assessmentId,
                PROVIDER_ID,
                PROVIDER_VERSION,
                ALGORITHM_VERSION,
                MODEL_VERSION,
                status,
                rawScore,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                null, // STRICT TRACK A INVARIANT: never fabricate calibrated probabilities
                availability,
                limitations,
                failureCategory,
                now,
                metadata,
                signature
        );
    }

    private static String fmt(double val) {
        return String.format(Locale.ROOT, "%.4f", val);
    }
}
