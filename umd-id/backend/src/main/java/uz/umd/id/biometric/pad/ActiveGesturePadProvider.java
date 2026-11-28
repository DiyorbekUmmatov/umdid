package uz.umd.id.biometric.pad;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;

/**
 * ActiveGesturePadProvider
 * Stage 4.2 canonical active liveness PAD engine.
 * Evaluates random challenge-response gestures (e.g. BLINK, SMILE, TURN_LEFT, TURN_RIGHT, NOD).
 * Validates temporal sequence, prompt compliance, kinematic timing, and generates signed provenance tokens.
 */
@Component
public class ActiveGesturePadProvider implements PadProvider {

    private static final Logger log = LoggerFactory.getLogger(ActiveGesturePadProvider.class);

    public static final String PROVIDER_ID = "uz.umd.pad.active-gesture.v1";
    public static final String PROVIDER_VERSION = "1.0.0";
    public static final String ALGORITHM_VERSION = "kinematic-sequence-v1";
    public static final String MODEL_VERSION = "heuristic-active-v1";
    public static final String CALIBRATION_VERSION = "calib-active-2026";
    public static final String CONFIG_VERSION = "v1.0";

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final PadProviderDescriptor descriptor;
    private final PadProvenanceKeyRegistry provenanceKeyRegistry;

    @org.springframework.beans.factory.annotation.Autowired
    public ActiveGesturePadProvider(@org.springframework.beans.factory.annotation.Autowired(required = false) PadProvenanceKeyRegistry provenanceKeyRegistry) {
        this.descriptor = new PadProviderDescriptor(
                PROVIDER_ID,
                PROVIDER_VERSION,
                ALGORITHM_VERSION,
                MODEL_VERSION,
                CALIBRATION_VERSION,
                CONFIG_VERSION,
                Set.of(PadCapability.ACTIVE_GESTURE_CHALLENGE),
                Set.of(MediaFormat.GESTURE_ACTION_SEQUENCE, MediaFormat.LANDMARK_COORDINATE_SERIES),
                Set.of(EvaluationMode.SYNCHRONOUS_INLINE, EvaluationMode.ASYNCHRONOUS_BURST),
                List.of("Requires front camera view", "Subject must follow prompts within 10 seconds")
        );
        this.provenanceKeyRegistry = provenanceKeyRegistry != null ? provenanceKeyRegistry : new PadProvenanceKeyRegistry();
    }

    public ActiveGesturePadProvider() {
        this(new PadProvenanceKeyRegistry());
    }

    @Override
    public PadProviderDescriptor getDescriptor() {
        return descriptor;
    }

    @Override
    public PadProviderHealth checkHealth() {
        return PadProviderHealth.ready(PROVIDER_ID);
    }

    @Override
    public PadAssessmentResult evaluate(PadAssessmentRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        PresentationPayload payload = request.presentationPayload();
        if (payload == null || payload.isClosed()) {
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                    "Missing or closed presentation payload buffer"
            );
        }

        try {
            byte[] rawBytes = payload.getBufferReadOnly();
            if (rawBytes.length == 0) {
                return PadAssessmentResult.failure(
                        PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                        PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.SEVERE_MOTION_BLUR,
                        "Sensory payload buffer is empty"
                );
            }

            // Parse gesture payload
            ActiveGesturePayload gesturePayload;
            try {
                gesturePayload = objectMapper.readValue(rawBytes, ActiveGesturePayload.class);
            } catch (Exception e) {
                log.warn("Failed to deserialize ActiveGesturePayload: {}", e.getMessage());
                return PadAssessmentResult.failure(
                        PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                        PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.UNSUPPORTED_MEDIA_FORMAT,
                        "Malformed sensory payload format: " + e.getMessage()
                );
            }

            List<ActiveGestureAction> actions = gesturePayload.actions();
            if (actions.isEmpty()) {
                return PadAssessmentResult.failure(
                        PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                        PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.PARTIAL_FACE_OCCLUSION,
                        "No gesture actions recorded in capture sequence"
                );
            }

            // Expected prompts derived from challengeReference or session context
            List<ActiveGesturePrompt> expectedPrompts = resolveExpectedPrompts(request.challengeReference());

            // 1. Verify sequence completeness & order
            if (actions.size() < expectedPrompts.size()) {
                log.warn("Active gesture check failed: incomplete sequence (submitted {} vs expected {})",
                        actions.size(), expectedPrompts.size());
                return PadAssessmentResult.failure(
                        PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                        PadStatus.INSUFFICIENT_QUALITY, FailureReasonCategory.CHALLENGE_SEQUENCE_MISMATCH,
                        "Incomplete gesture response: submitted " + actions.size() + " of " + expectedPrompts.size() + " required actions"
                );
            }

            double totalConfidence = 0.0;
            long previousTimestamp = 0;

            for (int i = 0; i < expectedPrompts.size(); i++) {
                ActiveGesturePrompt expected = expectedPrompts.get(i);
                ActiveGestureAction action = actions.get(i);

                // Prompt type match
                if (action.prompt() != expected) {
                    log.warn("Active gesture sequence mismatch at step {}: expected {} but got {}",
                            i, expected, action.prompt());
                    return createAssessmentResult(
                            request,
                            UUID.randomUUID(),
                            PadStatus.ATTACK_DETECTED,
                            0.05,
                            0.02,
                            SignalAvailability.COMPLETE,
                            List.of(new QualityLimitation("SEQUENCE_MISMATCH", "Expected " + expected + " but received " + action.prompt())),
                            FailureReasonCategory.CHALLENGE_SEQUENCE_MISMATCH,
                            Map.of("step", String.valueOf(i), "expected", expected.name(), "actual", action.prompt().name())
                    );
                }

                // Timing check: strictly monotonic increasing timestamps
                if (action.timestampMs() <= previousTimestamp) {
                    log.warn("Non-monotonic timestamp detected in gesture sequence: current={}, previous={}",
                            action.timestampMs(), previousTimestamp);
                    return PadAssessmentResult.failure(
                            PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                            PadStatus.ATTACK_DETECTED, FailureReasonCategory.CHALLENGE_TIMING_INVALID,
                            "Non-monotonic gesture timestamps detected (simulated or injected playback)"
                    );
                }

                // Minimum duration between distinct gestures (human response limits: >= 150ms)
                if (previousTimestamp > 0 && (action.timestampMs() - previousTimestamp) < 150) {
                    log.warn("Superhuman gesture velocity detected: {} ms between actions",
                            (action.timestampMs() - previousTimestamp));
                    return PadAssessmentResult.failure(
                            PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                            PadStatus.ATTACK_DETECTED, FailureReasonCategory.CHALLENGE_TIMING_INVALID,
                            "Superhuman reaction speed detected (synthetic injection anomaly)"
                    );
                }

                // Gesture confidence check (must be >= 0.60)
                if (action.confidence() < 0.60) {
                    log.warn("Gesture action confidence too low for {}: {}", expected, action.confidence());
                    return createAssessmentResult(
                            request,
                            UUID.randomUUID(),
                            PadStatus.INSUFFICIENT_QUALITY,
                            action.confidence(),
                            null,
                            SignalAvailability.PARTIAL,
                            List.of(new QualityLimitation("LOW_CONFIDENCE", "Gesture confidence " + action.confidence() + " below 0.60")),
                            FailureReasonCategory.POOR_LIGHTING_CONDITION,
                            Map.of("prompt", expected.name())
                    );
                }

                totalConfidence += action.confidence();
                previousTimestamp = action.timestampMs();
            }

            // Total ceremony duration bounds: 300ms to 15,000ms
            long totalDuration = gesturePayload.durationMs() > 0 ? gesturePayload.durationMs() : (previousTimestamp - actions.get(0).timestampMs());
            if (totalDuration < 300 || totalDuration > 15000) {
                log.warn("Gesture sequence duration out of bounds: {} ms", totalDuration);
                return PadAssessmentResult.failure(
                        PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                        PadStatus.ATTACK_DETECTED, FailureReasonCategory.CHALLENGE_TIMING_INVALID,
                        "Gesture sequence total duration (" + totalDuration + " ms) violates human kinematic limits"
                );
            }

            double averageScore = totalConfidence / expectedPrompts.size();
            double calibratedProb = Math.min(0.99, Math.max(0.01, (averageScore - 0.5) * 2.0));

            PadStatus finalStatus = averageScore >= 0.70 ? PadStatus.BONA_FIDE : PadStatus.ATTACK_DETECTED;
            FailureReasonCategory failureCategory = finalStatus == PadStatus.BONA_FIDE ? FailureReasonCategory.NONE : FailureReasonCategory.CHALLENGE_SEQUENCE_MISMATCH;

            return createAssessmentResult(
                    request,
                    UUID.randomUUID(),
                    finalStatus,
                    averageScore,
                    calibratedProb,
                    SignalAvailability.COMPLETE,
                    List.of(),
                    failureCategory,
                    Map.of(
                            "promptsEvaluated", String.valueOf(expectedPrompts.size()),
                            "totalDurationMs", String.valueOf(totalDuration),
                            "meanConfidence", String.format(Locale.ROOT, "%.4f", averageScore)
                    )
            );

        } catch (Exception e) {
            log.error("Unhandled exception during active gesture evaluation", e);
            return PadAssessmentResult.failure(
                    PROVIDER_ID, PROVIDER_VERSION, ALGORITHM_VERSION, MODEL_VERSION,
                    PadStatus.PROVIDER_ERROR, FailureReasonCategory.INTERNAL_SYSTEM_EXCEPTION,
                    "Internal provider failure: " + e.getClass().getSimpleName()
            );
        }
    }

    public List<ActiveGesturePrompt> getExpectedPrompts(String challengeReference) {
        return resolveExpectedPrompts(challengeReference);
    }

    private List<ActiveGesturePrompt> resolveExpectedPrompts(String challengeReference) {
        if (challengeReference == null || challengeReference.isBlank()) {
            return List.of(ActiveGesturePrompt.BLINK, ActiveGesturePrompt.TURN_LEFT);
        }
        // Deterministically map challenge reference hash into 2 prompt sequence
        int hash = Math.abs(challengeReference.hashCode());
        ActiveGesturePrompt[] all = ActiveGesturePrompt.values();
        ActiveGesturePrompt p1 = all[hash % all.length];
        ActiveGesturePrompt p2 = all[(hash / all.length + 1) % all.length];
        return List.of(p1, p2);
    }

    private PadAssessmentResult createAssessmentResult(
            PadAssessmentRequest request,
            UUID assessmentId,
            PadStatus status,
            double score,
            Double calibratedProb,
            SignalAvailability signalAvailability,
            List<QualityLimitation> qualityLimitations,
            FailureReasonCategory failureCategory,
            Map<String, String> extraMetadata) {

        Instant now = Instant.now();
        int keyVersion = provenanceKeyRegistry.getActiveKeyVersion();

        byte[] provenance = provenanceKeyRegistry.signAssessment(
                PROVIDER_ID,
                PROVIDER_VERSION,
                ALGORITHM_VERSION,
                MODEL_VERSION,
                CALIBRATION_VERSION,
                request.tenantId(),
                request.projectId(),
                request.userId(),
                request.ceremonyId(),
                request.sessionId(),
                request.challengeReference(),
                assessmentId,
                status,
                score,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                now,
                keyVersion
        );

        Map<String, String> metadata = new HashMap<>(extraMetadata != null ? extraMetadata : Map.of());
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
                score,
                ScoreSemantics.HIGHER_IS_BONA_FIDE,
                calibratedProb,
                signalAvailability,
                qualityLimitations,
                failureCategory,
                now,
                metadata,
                provenance
        );
    }

    /**
     * Verifies cryptographic provenance and tamper-proofing of an assessment result.
     */
    public boolean verifyProvenance(PadAssessmentRequest request, PadAssessmentResult result) {
        return provenanceKeyRegistry.verifyProvenance(request, result);
    }

    public PadProvenanceKeyRegistry getProvenanceKeyRegistry() {
        return provenanceKeyRegistry;
    }
}
