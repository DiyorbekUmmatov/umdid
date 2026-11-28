package uz.umd.id.biometric.pad;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record PadAssessmentRequest(
        UUID requestId,
        UUID tenantId,
        UUID projectId,
        UUID userId,
        UUID ceremonyId,
        String sessionId,
        Instant evaluationTimestamp,
        String challengeReference,
        ConsentAssertion consentAssertion,
        EvaluationMode requestedMode,
        PresentationPayload presentationPayload
) {
    public PadAssessmentRequest {
        Objects.requireNonNull(requestId, "requestId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(evaluationTimestamp, "evaluationTimestamp must not be null");
        Objects.requireNonNull(consentAssertion, "consentAssertion must not be null");
        Objects.requireNonNull(requestedMode, "requestedMode must not be null");
        Objects.requireNonNull(presentationPayload, "presentationPayload must not be null");
    }
}
