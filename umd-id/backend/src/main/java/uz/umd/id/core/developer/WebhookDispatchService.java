package uz.umd.id.core.developer;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.core.developer.WebhookSigningService.ResolvedWebhookTarget;
import uz.umd.id.dto.DeveloperDtos.*;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.ProjectOrigin;
import uz.umd.id.entity.WebhookDelivery;
import uz.umd.id.entity.WebhookEndpoint;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.repository.ProjectOriginRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.WebhookDeliveryRepository;
import uz.umd.id.repository.WebhookEndpointRepository;
import uz.umd.id.util.CryptoUtils;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/**
 * Phase 8 Webhook registration, lifecycle management, HMAC-SHA256 signing,
 * HTTP delivery dispatch, and SDK integration code snippet generator.
 */
@Service
public class WebhookDispatchService {

    private static final Logger log = LoggerFactory.getLogger(WebhookDispatchService.class);

    public static final List<String> SUPPORTED_EVENTS = List.of(
            "auth.login.succeeded",
            "auth.login.failed",
            "passkey.registered",
            "passkey.revoked",
            "face.enrolled",
            "face.verified",
            "security.risk.escalated",
            "recovery.completed",
            "developer.webhook.test",
            "*"
    );

    private static final Set<String> ALLOWED_EVENT_SET = Set.copyOf(SUPPORTED_EVENTS);
    private static final int CONNECT_TIMEOUT_MS = 3000;
    private static final int READ_TIMEOUT_MS = 3000;

    private final WebhookEndpointRepository endpointRepository;
    private final WebhookDeliveryRepository deliveryRepository;
    private final ProjectRepository projectRepository;
    private final ProjectOriginRepository originRepository;
    private final WebhookSigningService signingService;
    private final ObjectMapper objectMapper;
    private final PinnedWebhookHttpClient pinnedHttpClient = new PinnedWebhookHttpClient();
    private final int maxAttempts;
    private final long initialBackoffMs;
    private final long maxBackoffMs;
    private final boolean synchronousRetryEnabled;

    public WebhookDispatchService(
            WebhookEndpointRepository endpointRepository,
            WebhookDeliveryRepository deliveryRepository,
            ProjectRepository projectRepository,
            ProjectOriginRepository originRepository,
            WebhookSigningService signingService,
            ObjectMapper objectMapper) {
        this(endpointRepository, deliveryRepository, projectRepository, originRepository, signingService, objectMapper,
                3, 100L, 2000L, true);
    }

    @Autowired
    public WebhookDispatchService(
            WebhookEndpointRepository endpointRepository,
            WebhookDeliveryRepository deliveryRepository,
            ProjectRepository projectRepository,
            ProjectOriginRepository originRepository,
            WebhookSigningService signingService,
            ObjectMapper objectMapper,
            @Value("${app.webhooks.max-attempts:3}") int maxAttempts,
            @Value("${app.webhooks.initial-backoff-ms:100}") long initialBackoffMs,
            @Value("${app.webhooks.max-backoff-ms:2000}") long maxBackoffMs,
            @Value("${app.webhooks.synchronous-retry-enabled:true}") boolean synchronousRetryEnabled) {
        this.endpointRepository = endpointRepository;
        this.deliveryRepository = deliveryRepository;
        this.projectRepository = projectRepository;
        this.originRepository = originRepository;
        this.signingService = signingService;
        this.objectMapper = objectMapper;
        this.maxAttempts = Math.max(1, Math.min(5, maxAttempts));
        this.initialBackoffMs = Math.max(0L, Math.min(10000L, initialBackoffMs));
        this.maxBackoffMs = Math.max(this.initialBackoffMs, Math.min(30000L, maxBackoffMs));
        this.synchronousRetryEnabled = synchronousRetryEnabled;
    }

    @Transactional
    public WebhookCreatedResponse createEndpoint(UUID projectId, CreateWebhookRequest req) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found"));

        String normalizedUrl = signingService.validateAndNormalizeWebhookUrl(req.url());
        List<String> events = validateEvents(req.events());

        String rawSecret = signingService.generateSigningSecret();
        CryptoUtils.EncryptedPayload enc = signingService.encryptSecret(rawSecret);

        WebhookEndpoint ep = new WebhookEndpoint();
        ep.setProject(project);
        ep.setUrl(normalizedUrl);
        ep.setDescription(req.description() != null ? req.description().trim() : null);
        ep.setEvents(String.join(",", events));
        ep.setSecretPrefix(signingService.extractPrefix(rawSecret));
        ep.setSecretHash(CryptoUtils.sha256Hex(rawSecret));
        ep.setSecretCiphertext(enc.ciphertext());
        ep.setSecretIv(enc.iv());
        ep.setSecretAuthTag(enc.authTag());
        ep.setActive(true);
        ep.setCreatedAt(Instant.now());
        ep.setUpdatedAt(Instant.now());

        ep = endpointRepository.save(ep);
        log.info("Registered webhook endpoint {} for project {}", ep.getId(), projectId);

        return new WebhookCreatedResponse(
                ep.getId(),
                project.getId(),
                ep.getUrl(),
                ep.getDescription(),
                ep.getEventList(),
                ep.getSecretPrefix(),
                rawSecret,
                ep.isActive(),
                ep.getCreatedAt()
        );
    }

    @Transactional(readOnly = true)
    public List<WebhookEndpointResponse> listEndpoints(UUID projectId) {
        return endpointRepository.findAllByProjectIdOrderByCreatedAtDesc(projectId).stream()
                .map(this::toEndpointResponse)
                .toList();
    }

    @Transactional
    public WebhookEndpointResponse updateEndpoint(UUID projectId, UUID webhookId, UpdateWebhookRequest req) {
        WebhookEndpoint ep = loadOwnedEndpoint(projectId, webhookId);
        if (req.url() != null && !req.url().isBlank()) {
            ep.setUrl(signingService.validateAndNormalizeWebhookUrl(req.url()));
        }
        if (req.description() != null) {
            ep.setDescription(req.description().trim());
        }
        if (req.events() != null && !req.events().isEmpty()) {
            ep.setEvents(String.join(",", validateEvents(req.events())));
        }
        if (req.active() != null) {
            ep.setActive(req.active());
        }
        ep = endpointRepository.save(ep);
        return toEndpointResponse(ep);
    }

    @Transactional
    public WebhookCreatedResponse rotateSecret(UUID projectId, UUID webhookId) {
        WebhookEndpoint ep = loadOwnedEndpoint(projectId, webhookId);
        String newSecret = signingService.generateSigningSecret();
        CryptoUtils.EncryptedPayload enc = signingService.encryptSecret(newSecret);
        ep.setSecretPrefix(signingService.extractPrefix(newSecret));
        ep.setSecretHash(CryptoUtils.sha256Hex(newSecret));
        ep.setSecretCiphertext(enc.ciphertext());
        ep.setSecretIv(enc.iv());
        ep.setSecretAuthTag(enc.authTag());
        ep = endpointRepository.save(ep);
        log.info("Rotated HMAC secret for webhook endpoint {} in project {}", webhookId, projectId);
        return new WebhookCreatedResponse(
                ep.getId(),
                ep.getProject().getId(),
                ep.getUrl(),
                ep.getDescription(),
                ep.getEventList(),
                ep.getSecretPrefix(),
                newSecret,
                ep.isActive(),
                ep.getCreatedAt()
        );
    }

    @Transactional
    public void deleteEndpoint(UUID projectId, UUID webhookId) {
        WebhookEndpoint ep = loadOwnedEndpoint(projectId, webhookId);
        endpointRepository.delete(ep);
    }

    @Transactional(readOnly = true)
    public List<WebhookDeliveryResponse> listDeliveries(UUID projectId) {
        return deliveryRepository.findTop50ByProjectIdOrderByCreatedAtDesc(projectId).stream()
                .map(this::toDeliveryResponse)
                .toList();
    }

    @Transactional
    public List<WebhookDeliveryResponse> sendTestWebhook(UUID projectId, TestWebhookRequest req) {
        String eventType = (req != null && req.eventType() != null && !req.eventType().isBlank())
                ? req.eventType().trim()
                : "developer.webhook.test";
        if (!ALLOWED_EVENT_SET.contains(eventType)) {
            throw new BadRequestException("Unsupported eventType: " + eventType);
        }

        List<WebhookEndpoint> targets;
        if (req != null && req.webhookId() != null) {
            targets = List.of(loadOwnedEndpoint(projectId, req.webhookId()));
        } else {
            targets = endpointRepository.findAllByProjectIdAndActiveTrue(projectId);
        }

        if (targets.isEmpty()) {
            throw new BadRequestException("No active webhook endpoints configured for this project");
        }

        Map<String, Object> payloadData = new LinkedHashMap<>();
        payloadData.put("testPing", true);
        payloadData.put("projectId", projectId.toString());
        if (req != null && req.sampleData() != null) {
            payloadData.putAll(req.sampleData());
        } else {
            payloadData.put("message", "Signed UMD ID developer webhook test ping");
        }

        String requestedIdempotencyKey = (req != null && req.idempotencyKey() != null && !req.idempotencyKey().isBlank())
                ? req.idempotencyKey().trim()
                : null;
        List<WebhookDeliveryResponse> results = new ArrayList<>();
        for (WebhookEndpoint ep : targets) {
            String key = requestedIdempotencyKey != null
                    ? requestedIdempotencyKey
                    : "test_" + UUID.randomUUID().toString().replace("-", "");
            results.add(deliverToEndpoint(ep, eventType, payloadData, key));
        }
        return results;
    }

    /**
     * Best-effort non-fatal event dispatch for authentication, passkey, biometric, and recovery events.
     */
    @Transactional
    public void emitProjectEvent(UUID projectId, String eventType, Map<String, Object> data) {
        emitProjectEvent(projectId, eventType, data, null);
    }

    @Transactional
    public void emitProjectEvent(UUID projectId, String eventType, Map<String, Object> data, String idempotencyKey) {
        if (projectId == null || eventType == null) {
            return;
        }
        try {
            List<WebhookEndpoint> subscribed = endpointRepository.findAllByProjectIdAndActiveTrue(projectId)
                    .stream()
                    .filter(ep -> ep.subscribesTo(eventType))
                    .toList();
            if (subscribed.isEmpty()) {
                return;
            }
            Map<String, Object> safeData = data != null ? Map.copyOf(data) : Map.of();
            String baseKey = (idempotencyKey != null && !idempotencyKey.isBlank())
                    ? idempotencyKey.trim()
                    : ("evt_" + UUID.randomUUID().toString().replace("-", "").substring(0, 20));
            for (WebhookEndpoint ep : subscribed) {
                deliverToEndpoint(ep, eventType, safeData, baseKey);
            }
        } catch (Exception ex) {
            log.warn("Non-fatal webhook emit error for project={} event={}: {}", projectId, eventType, ex.getMessage());
        }
    }

    @Scheduled(fixedDelayString = "${app.webhooks.retry-poll-ms:30000}")
    @Transactional
    public int processPendingRetries() {
        List<WebhookDelivery> due = deliveryRepository
                .findTop50ByStatusAndNextRetryAtBeforeOrderByNextRetryAtAsc("RETRY_PENDING", Instant.now());
        int processed = 0;
        for (WebhookDelivery delivery : due) {
            WebhookEndpoint ep = delivery.getEndpoint();
            if (ep == null || !ep.isActive()) {
                delivery.setStatus("FAILED");
                delivery.setErrorMessage("Endpoint disabled or deleted before retry completed");
                delivery.setNextRetryAt(null);
                delivery.setExhaustedAt(Instant.now());
                deliveryRepository.save(delivery);
                processed++;
                continue;
            }
            attemptSingleDelivery(ep, delivery);
            processed++;
        }
        return processed;
    }

    @Transactional(readOnly = true)
    public SdkSnippetsResponse generateSdkSnippets(UUID projectId, String baseUrl) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found"));
        List<String> origins = originRepository.findAllByProjectId(projectId).stream()
                .map(ProjectOrigin::getOriginUrl)
                .toList();

        String cleanBase = (baseUrl != null && !baseUrl.isBlank()) ? baseUrl.replaceAll("/+$", "") : "http://localhost:8080/api/v1";
        String pid = project.getId().toString();

        String tsQuickstart = """
                import { UmdClient } from "@umd-id/sdk";

                const umd = new UmdClient({ baseUrl: "%s", projectId: "%s" });
                const passkeyAuth = await umd.loginWithPasskey("alice@company.uz");
                const faceAuth = await umd.loginWithFace({ email: "alice@company.uz", templateVector, livenessToken });
                """.formatted(cleanBase, pid).trim();

        String reactSnippet = """
                import { UmdProvider, PasskeySignInButton, useUmdAuth } from "@umd-id/sdk/react";

                export function LoginWidget() {
                  return (
                    <UmdProvider baseUrl="%s" projectId="%s">
                      <PasskeySignInButton onSuccess={(s) => console.log("Authenticated:", s.user.email)} />
                    </UmdProvider>
                  );
                }
                """.formatted(cleanBase, pid).trim();

        String verifierSnippet = """
                import { verifyWebhookSignature } from "@umd-id/sdk/webhooks";

                export async function handleUmdWebhook(rawBody: string, signatureHeader: string) {
                  const ok = verifyWebhookSignature({ payload: rawBody, signatureHeader, secret: process.env.UMD_WEBHOOK_SECRET! });
                  if (!ok) throw new Error("Invalid X-UMD-Signature HMAC");
                  return JSON.parse(rawBody);
                }
                """.trim();

        return new SdkSnippetsResponse(
                project.getId(),
                project.getName(),
                project.getIdentifier(),
                project.getEnvironment(),
                cleanBase,
                origins,
                "@umd-id/sdk",
                SUPPORTED_EVENTS,
                tsQuickstart,
                reactSnippet,
                verifierSnippet
        );
    }

    private WebhookDeliveryResponse deliverToEndpoint(
            WebhookEndpoint ep, String eventType, Map<String, Object> data, String idempotencyKey) {
        String effectiveKey = (idempotencyKey != null && !idempotencyKey.isBlank())
                ? idempotencyKey.trim()
                : ("idem_" + UUID.randomUUID().toString().replace("-", ""));

        Optional<WebhookDelivery> existingOpt = deliveryRepository.findByEndpointIdAndIdempotencyKey(ep.getId(), effectiveKey);
        if (existingOpt.isPresent()) {
            return toDeliveryResponse(existingOpt.get());
        }

        String eventId = effectiveKey.startsWith("evt_") ? effectiveKey : ("evt_" + UUID.randomUUID().toString().replace("-", "").substring(0, 20));
        Instant now = Instant.now();
        long epochSeconds = now.getEpochSecond();

        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("id", eventId);
        envelope.put("type", eventType);
        envelope.put("projectId", ep.getProject().getId().toString());
        envelope.put("createdAt", now.toString());
        envelope.put("data", data);

        String payloadJson;
        try {
            payloadJson = objectMapper.writeValueAsString(envelope);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to serialize webhook payload", e);
        }

        String rawSecret = signingService.decryptSecret(ep);
        String signatureHeader = signingService.buildSignatureHeader(rawSecret, payloadJson, epochSeconds);

        WebhookDelivery delivery = new WebhookDelivery();
        delivery.setEndpoint(ep);
        delivery.setProject(ep.getProject());
        delivery.setEventId(eventId);
        delivery.setIdempotencyKey(effectiveKey);
        delivery.setEventType(eventType);
        delivery.setPayloadJson(payloadJson);
        delivery.setSignatureHeader(signatureHeader);
        delivery.setAttemptCount(0);
        delivery.setMaxAttempts(maxAttempts);
        delivery.setStatus("PENDING");
        delivery.setCreatedAt(now);
        try {
            delivery = deliveryRepository.save(delivery);
        } catch (DataIntegrityViolationException dup) {
            return deliveryRepository.findByEndpointIdAndIdempotencyKey(ep.getId(), effectiveKey)
                    .map(this::toDeliveryResponse)
                    .orElseThrow(() -> dup);
        }

        while (delivery.getAttemptCount() < delivery.getMaxAttempts()) {
            boolean done = attemptSingleDelivery(ep, delivery);
            if (done) {
                break;
            }
            if (!synchronousRetryEnabled || delivery.getAttemptCount() >= delivery.getMaxAttempts()) {
                break;
            }
            long delayMs = computeBackoffMs(delivery.getAttemptCount());
            if (delayMs > 0) {
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        return toDeliveryResponse(delivery);
    }

    /**
     * Executes a single pinned-IP delivery attempt against the target webhook endpoint.
     *
     * @return {@code true} if delivery reached a terminal state (DELIVERED or non-retryable/exhausted FAILED),
     *         {@code false} if a transient error scheduled another retry attempt.
     */
    private boolean attemptSingleDelivery(WebhookEndpoint ep, WebhookDelivery delivery) {
        int attempt = delivery.getAttemptCount() + 1;
        delivery.setAttemptCount(attempt);
        long startMs = System.currentTimeMillis();

        ResolvedWebhookTarget target;
        try {
            target = signingService.resolveAndValidateTargetForDispatch(ep.getUrl());
        } catch (RuntimeException ssrfOrDnsEx) {
            long durationMs = Math.max(0, System.currentTimeMillis() - startMs);
            delivery.setStatus("FAILED");
            delivery.setHttpStatus(null);
            delivery.setDurationMs(durationMs);
            delivery.setErrorMessage(truncate(ssrfOrDnsEx.getMessage(), 350));
            delivery.setNextRetryAt(null);
            delivery.setExhaustedAt(Instant.now());
            ep.setLastDeliveryStatus(0);
            ep.setLastDeliveredAt(Instant.now());
            endpointRepository.save(ep);
            deliveryRepository.save(delivery);
            return true;
        }

        try {
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("Content-Type", "application/json");
            headers.put("User-Agent", "UMD-ID-Webhook/1.0");
            headers.put("X-UMD-Event", delivery.getEventType());
            headers.put("X-UMD-Event-ID", delivery.getEventId());
            headers.put("X-UMD-Idempotency-Key", delivery.getIdempotencyKey() != null ? delivery.getIdempotencyKey() : delivery.getEventId());
            headers.put("X-UMD-Delivery-Attempt", String.valueOf(attempt));
            headers.put("X-UMD-Signature", delivery.getSignatureHeader());

            PinnedWebhookHttpClient.Result response = pinnedHttpClient.post(
                    target.uri(),
                    target.pinnedAddress(),
                    delivery.getPayloadJson().getBytes(StandardCharsets.UTF_8),
                    headers,
                    CONNECT_TIMEOUT_MS,
                    READ_TIMEOUT_MS
            );
            long durationMs = Math.max(0, System.currentTimeMillis() - startMs);
            int code = response.statusCode();
            delivery.setHttpStatus(code);
            delivery.setResponseBody(truncate(response.body(), 500));
            delivery.setDurationMs(durationMs);
            delivery.setDeliveredAt(Instant.now());

            ep.setLastDeliveryStatus(code);
            ep.setLastDeliveredAt(Instant.now());
            endpointRepository.save(ep);

            if (code >= 200 && code < 300) {
                delivery.setStatus("DELIVERED");
                delivery.setErrorMessage(null);
                delivery.setNextRetryAt(null);
                delivery.setExhaustedAt(null);
                deliveryRepository.save(delivery);
                return true;
            }

            if (code >= 300 && code < 400) {
                delivery.setStatus("FAILED");
                delivery.setErrorMessage("HTTP redirect (" + code + ") disallowed by webhook SSRF policy");
                delivery.setNextRetryAt(null);
                delivery.setExhaustedAt(Instant.now());
                deliveryRepository.save(delivery);
                return true;
            }

            boolean retryableHttp = code == 408 || code == 429 || code >= 500;
            return handleFailedAttempt(delivery, "Downstream returned HTTP " + code, retryableHttp, attempt);
        } catch (Exception ex) {
            long durationMs = Math.max(0, System.currentTimeMillis() - startMs);
            delivery.setHttpStatus(null);
            delivery.setDurationMs(durationMs);
            ep.setLastDeliveryStatus(0);
            ep.setLastDeliveredAt(Instant.now());
            endpointRepository.save(ep);
            return handleFailedAttempt(delivery, ex.getClass().getSimpleName() + ": " + ex.getMessage(), true, attempt);
        }
    }

    private boolean handleFailedAttempt(WebhookDelivery delivery, String reason, boolean retryable, int attempt) {
        delivery.setErrorMessage(truncate(reason, 350));
        if (retryable && attempt < delivery.getMaxAttempts()) {
            long backoffMs = computeBackoffMs(attempt);
            delivery.setStatus("RETRY_PENDING");
            delivery.setNextRetryAt(Instant.now().plusMillis(backoffMs));
            deliveryRepository.save(delivery);
            return false;
        }
        delivery.setStatus("FAILED");
        delivery.setNextRetryAt(null);
        delivery.setExhaustedAt(Instant.now());
        deliveryRepository.save(delivery);
        return true;
    }

    private long computeBackoffMs(int completedAttempt) {
        long shift = Math.max(0, Math.min(10, completedAttempt - 1));
        return Math.min(maxBackoffMs, initialBackoffMs * (1L << shift));
    }

    private WebhookEndpoint loadOwnedEndpoint(UUID projectId, UUID webhookId) {
        WebhookEndpoint ep = endpointRepository.findById(webhookId)
                .orElseThrow(() -> new ResourceNotFoundException("Webhook endpoint not found"));
        if (!ep.getProject().getId().equals(projectId)) {
            throw new TenantAccessDeniedException("Webhook endpoint does not belong to specified project");
        }
        return ep;
    }

    private List<String> validateEvents(List<String> events) {
        List<String> normalized = events.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .distinct()
                .toList();
        if (normalized.isEmpty()) {
            throw new BadRequestException("At least one webhook event subscription is required");
        }
        for (String ev : normalized) {
            if (!ALLOWED_EVENT_SET.contains(ev)) {
                throw new BadRequestException("Unsupported webhook event '" + ev + "'. Supported: " + SUPPORTED_EVENTS);
            }
        }
        return normalized;
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    private WebhookEndpointResponse toEndpointResponse(WebhookEndpoint ep) {
        return new WebhookEndpointResponse(
                ep.getId(),
                ep.getProject().getId(),
                ep.getUrl(),
                ep.getDescription(),
                ep.getEventList(),
                ep.getSecretPrefix(),
                ep.isActive(),
                ep.getLastDeliveryStatus(),
                ep.getLastDeliveredAt(),
                ep.getCreatedAt(),
                ep.getUpdatedAt()
        );
    }

    private WebhookDeliveryResponse toDeliveryResponse(WebhookDelivery d) {
        return new WebhookDeliveryResponse(
                d.getId(),
                d.getEndpoint().getId(),
                d.getProject().getId(),
                d.getEventId(),
                d.getEventType(),
                d.getPayloadJson(),
                d.getSignatureHeader(),
                d.getStatus(),
                d.getHttpStatus(),
                d.getResponseBody(),
                d.getErrorMessage(),
                d.getAttemptCount(),
                d.getDurationMs(),
                d.getDeliveredAt(),
                d.getCreatedAt(),
                d.getIdempotencyKey(),
                d.getNextRetryAt(),
                d.getExhaustedAt()
        );
    }
}
