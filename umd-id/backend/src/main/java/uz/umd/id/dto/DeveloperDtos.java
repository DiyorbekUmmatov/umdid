package uz.umd.id.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class DeveloperDtos {

    public record CreateWebhookRequest(
            @NotBlank @Size(max = 500) String url,
            @Size(max = 255) String description,
            @NotEmpty List<String> events
    ) {}

    public record UpdateWebhookRequest(
            @Size(max = 500) String url,
            @Size(max = 255) String description,
            List<String> events,
            Boolean active
    ) {}

    public record WebhookEndpointResponse(
            UUID id,
            UUID projectId,
            String url,
            String description,
            List<String> events,
            String secretPrefix,
            boolean active,
            Integer lastDeliveryStatus,
            Instant lastDeliveredAt,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record WebhookCreatedResponse(
            UUID id,
            UUID projectId,
            String url,
            String description,
            List<String> events,
            String secretPrefix,
            String signingSecret,
            boolean active,
            Instant createdAt
    ) {}

    public record TestWebhookRequest(
            UUID webhookId,
            String eventType,
            Map<String, Object> sampleData,
            String idempotencyKey
    ) {
        public TestWebhookRequest(UUID webhookId, String eventType, Map<String, Object> sampleData) {
            this(webhookId, eventType, sampleData, null);
        }
    }

    public record WebhookDeliveryResponse(
            UUID id,
            UUID webhookEndpointId,
            UUID projectId,
            String eventId,
            String eventType,
            String payloadJson,
            String signatureHeader,
            String status,
            Integer httpStatus,
            String responseBody,
            String errorMessage,
            int attemptCount,
            long durationMs,
            Instant deliveredAt,
            Instant createdAt,
            String idempotencyKey,
            Instant nextRetryAt,
            Instant exhaustedAt
    ) {
        public WebhookDeliveryResponse(
                UUID id, UUID webhookEndpointId, UUID projectId, String eventId, String eventType,
                String payloadJson, String signatureHeader, String status, Integer httpStatus,
                String responseBody, String errorMessage, int attemptCount, long durationMs,
                Instant deliveredAt, Instant createdAt) {
            this(id, webhookEndpointId, projectId, eventId, eventType, payloadJson, signatureHeader,
                    status, httpStatus, responseBody, errorMessage, attemptCount, durationMs,
                    deliveredAt, createdAt, null, null, null);
        }
    }

    public record VerifySignatureRequest(
            @NotBlank String payload,
            @NotBlank String signatureHeader,
            @NotBlank String secret,
            Integer toleranceSeconds
    ) {}

    public record VerifySignatureResponse(
            boolean valid,
            Long timestampEpoch,
            String computedV1,
            String reason
    ) {}

    public record SdkSnippetsResponse(
            UUID projectId,
            String projectName,
            String projectIdentifier,
            String environment,
            String baseUrl,
            List<String> allowedOrigins,
            String packageName,
            List<String> supportedWebhookEvents,
            String typescriptQuickstart,
            String reactComponentSnippet,
            String webhookVerifierSnippet
    ) {}
}
