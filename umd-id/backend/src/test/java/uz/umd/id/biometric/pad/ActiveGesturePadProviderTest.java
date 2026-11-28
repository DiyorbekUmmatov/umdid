package uz.umd.id.biometric.pad;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ActiveGesturePadProviderTest {

    private ActiveGesturePadProvider provider;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final UUID tenantId = UUID.randomUUID();
    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        provider = new ActiveGesturePadProvider();
    }

    private PadAssessmentRequest createRequest(String challengeRef, ActiveGesturePayload gesturePayload) throws Exception {
        byte[] buffer = gesturePayload != null ? objectMapper.writeValueAsBytes(gesturePayload) : new byte[0];
        PresentationPayload presPayload = new PresentationPayload(MediaFormat.GESTURE_ACTION_SEQUENCE, buffer);

        return new PadAssessmentRequest(
                UUID.randomUUID(),
                tenantId,
                projectId,
                userId,
                UUID.randomUUID(),
                "sess-12345",
                Instant.now(),
                challengeRef,
                new ConsentAssertion(true, "v1.0", Instant.now()),
                EvaluationMode.SYNCHRONOUS_INLINE,
                presPayload
        );
    }

    @Test
    @DisplayName("PAD Evaluation: Compliant gesture sequence passes with BONA_FIDE and valid provenance token")
    void testCompliantActiveGestureSequencePasses() throws Exception {
        String challengeRef = "challenge-sample-123";
        List<ActiveGesturePrompt> expected = provider.getExpectedPrompts(challengeRef);
        assertEquals(2, expected.size());

        ActiveGestureAction action1 = new ActiveGestureAction(expected.get(0), 400L, 0.95, Map.of("yaw", 0.05));
        ActiveGestureAction action2 = new ActiveGestureAction(expected.get(1), 1200L, 0.92, Map.of("yaw", 0.42));

        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(action1, action2), 1500L, "client-sig");
        PadAssessmentRequest request = createRequest(challengeRef, payload);

        PadAssessmentResult result = provider.evaluate(request);

        assertEquals(PadStatus.BONA_FIDE, result.status());
        assertTrue(result.score() >= 0.70, "Score should be >= 0.70");
        assertEquals(FailureReasonCategory.NONE, result.failureCategory());
        assertNotNull(result.provenanceToken());
        assertEquals(32, result.provenanceToken().length);
        assertTrue(provider.verifyProvenance(request, result), "Provenance signature must verify successfully");
    }

    @Test
    @DisplayName("Attack Vector: Sequence order mismatch rejected as ATTACK_DETECTED")
    void testSequenceOrderMismatchRejected() throws Exception {
        String challengeRef = "challenge-sample-456";
        List<ActiveGesturePrompt> expected = provider.getExpectedPrompts(challengeRef);

        // Submit gestures in reverse order
        ActiveGesturePrompt wrongFirst = expected.get(1);
        ActiveGesturePrompt wrongSecond = expected.get(0);

        ActiveGestureAction action1 = new ActiveGestureAction(wrongFirst, 400L, 0.95, Map.of());
        ActiveGestureAction action2 = new ActiveGestureAction(wrongSecond, 1200L, 0.92, Map.of());

        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(action1, action2), 1500L, "sig");
        PadAssessmentRequest request = createRequest(challengeRef, payload);

        PadAssessmentResult result = provider.evaluate(request);

        assertEquals(PadStatus.ATTACK_DETECTED, result.status());
        assertEquals(FailureReasonCategory.CHALLENGE_SEQUENCE_MISMATCH, result.failureCategory());
        assertTrue(result.score() < 0.50);
    }

    @Test
    @DisplayName("Attack Vector: Superhuman reaction timing (<150ms between actions) rejected as injection attack")
    void testSuperhumanTimingRejected() throws Exception {
        String challengeRef = "challenge-sample-789";
        List<ActiveGesturePrompt> expected = provider.getExpectedPrompts(challengeRef);

        // Interval is only 50ms (physiologically impossible for human kinematic response)
        ActiveGestureAction action1 = new ActiveGestureAction(expected.get(0), 400L, 0.95, Map.of());
        ActiveGestureAction action2 = new ActiveGestureAction(expected.get(1), 450L, 0.92, Map.of());

        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(action1, action2), 600L, "sig");
        PadAssessmentRequest request = createRequest(challengeRef, payload);

        PadAssessmentResult result = provider.evaluate(request);

        assertEquals(PadStatus.ATTACK_DETECTED, result.status());
        assertEquals(FailureReasonCategory.CHALLENGE_TIMING_INVALID, result.failureCategory());
    }

    @Test
    @DisplayName("Attack Vector: Non-monotonic timestamps (t2 <= t1) rejected as playback simulation")
    void testNonMonotonicTimestampsRejected() throws Exception {
        String challengeRef = "challenge-sample-999";
        List<ActiveGesturePrompt> expected = provider.getExpectedPrompts(challengeRef);

        // Second action timestamp is before first action
        ActiveGestureAction action1 = new ActiveGestureAction(expected.get(0), 800L, 0.95, Map.of());
        ActiveGestureAction action2 = new ActiveGestureAction(expected.get(1), 700L, 0.92, Map.of());

        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(action1, action2), 1000L, "sig");
        PadAssessmentRequest request = createRequest(challengeRef, payload);

        PadAssessmentResult result = provider.evaluate(request);

        assertEquals(PadStatus.ATTACK_DETECTED, result.status());
        assertEquals(FailureReasonCategory.CHALLENGE_TIMING_INVALID, result.failureCategory());
    }

    @Test
    @DisplayName("Attack Vector: Total duration out of bounds (<300ms or >15000ms) rejected")
    void testDurationOutOfBoundsRejected() throws Exception {
        String challengeRef = "challenge-sample-duration";
        List<ActiveGesturePrompt> expected = provider.getExpectedPrompts(challengeRef);

        ActiveGestureAction action1 = new ActiveGestureAction(expected.get(0), 100L, 0.95, Map.of());
        ActiveGestureAction action2 = new ActiveGestureAction(expected.get(1), 260L, 0.92, Map.of());

        // Total duration is 200ms (< 300ms minimum)
        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(action1, action2), 200L, "sig");
        PadAssessmentRequest request = createRequest(challengeRef, payload);

        PadAssessmentResult result = provider.evaluate(request);

        assertEquals(PadStatus.ATTACK_DETECTED, result.status());
        assertEquals(FailureReasonCategory.CHALLENGE_TIMING_INVALID, result.failureCategory());
    }

    @Test
    @DisplayName("Quality Limiter: Gesture action confidence below 0.60 rejected as INSUFFICIENT_QUALITY")
    void testLowConfidenceGestureRejected() throws Exception {
        String challengeRef = "challenge-sample-lowconf";
        List<ActiveGesturePrompt> expected = provider.getExpectedPrompts(challengeRef);

        ActiveGestureAction action1 = new ActiveGestureAction(expected.get(0), 400L, 0.95, Map.of());
        ActiveGestureAction action2 = new ActiveGestureAction(expected.get(1), 1200L, 0.45, Map.of()); // Low confidence 0.45

        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(action1, action2), 1500L, "sig");
        PadAssessmentRequest request = createRequest(challengeRef, payload);

        PadAssessmentResult result = provider.evaluate(request);

        assertEquals(PadStatus.INSUFFICIENT_QUALITY, result.status());
    }

    @Test
    @DisplayName("Safety: Empty or closed sensory presentation payload fails closed")
    void testEmptyOrClosedPayloadFailsClosed() throws Exception {
        PadAssessmentRequest emptyReq = createRequest("challenge", null);
        PadAssessmentResult emptyRes = provider.evaluate(emptyReq);
        assertEquals(PadStatus.INSUFFICIENT_QUALITY, emptyRes.status());

        PresentationPayload closedPayload = new PresentationPayload(MediaFormat.GESTURE_ACTION_SEQUENCE, new byte[16]);
        closedPayload.close();

        PadAssessmentRequest closedReq = new PadAssessmentRequest(
                UUID.randomUUID(), tenantId, projectId, userId, UUID.randomUUID(), "sess",
                Instant.now(), "ref", new ConsentAssertion(true, "v1.0", Instant.now()),
                EvaluationMode.SYNCHRONOUS_INLINE, closedPayload
        );
        PadAssessmentResult closedRes = provider.evaluate(closedReq);
        assertEquals(PadStatus.INSUFFICIENT_QUALITY, closedRes.status());
    }
}
