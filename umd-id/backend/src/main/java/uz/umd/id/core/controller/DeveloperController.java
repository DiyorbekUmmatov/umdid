package uz.umd.id.core.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.core.developer.WebhookDispatchService;
import uz.umd.id.core.developer.WebhookSigningService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.DeveloperDtos.*;
import uz.umd.id.security.SecurityUser;

import java.util.List;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/developer")
@Tag(name = "Developer Integration & Webhooks", description = "Phase 8 SDK code snippets, HMAC-SHA256 webhook registration, dispatch, and signature verification")
public class DeveloperController {

    private static final Set<String> READ_ROLES = Set.of(
            TenantAuthorizationService.ROLE_OWNER,
            TenantAuthorizationService.ROLE_ADMIN,
            TenantAuthorizationService.ROLE_DEVELOPER,
            TenantAuthorizationService.ROLE_SECURITY_MANAGER,
            TenantAuthorizationService.ROLE_AUDITOR
    );

    private static final Set<String> WRITE_ROLES = Set.of(
            TenantAuthorizationService.ROLE_OWNER,
            TenantAuthorizationService.ROLE_ADMIN,
            TenantAuthorizationService.ROLE_DEVELOPER
    );

    private final TenantAuthorizationService authService;
    private final WebhookDispatchService dispatchService;
    private final WebhookSigningService signingService;

    public DeveloperController(
            TenantAuthorizationService authService,
            WebhookDispatchService dispatchService,
            WebhookSigningService signingService) {
        this.authService = authService;
        this.dispatchService = dispatchService;
        this.signingService = signingService;
    }

    @GetMapping("/projects/{id}/webhooks")
    @Transactional(readOnly = true)
    @Operation(summary = "List registered webhook endpoints for a project")
    public ResponseEntity<ApiResponse<List<WebhookEndpointResponse>>> listWebhooks(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), READ_ROLES);
        return ResponseEntity.ok(ApiResponse.ok("Webhook endpoints retrieved", dispatchService.listEndpoints(id)));
    }

    @PostMapping("/projects/{id}/webhooks")
    @Transactional
    @Operation(summary = "Register a new HMAC-SHA256 signed webhook endpoint (secret returned ONCE)")
    public ResponseEntity<ApiResponse<WebhookCreatedResponse>> createWebhook(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody CreateWebhookRequest req) {
        authService.assertProjectAccess(id, principal.getId(), WRITE_ROLES);
        return ResponseEntity.ok(ApiResponse.ok("Webhook endpoint registered", dispatchService.createEndpoint(id, req)));
    }

    @PatchMapping("/projects/{id}/webhooks/{webhookId}")
    @Transactional
    @Operation(summary = "Update webhook URL, subscribed events, or active state")
    public ResponseEntity<ApiResponse<WebhookEndpointResponse>> updateWebhook(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID webhookId,
            @Valid @RequestBody UpdateWebhookRequest req) {
        authService.assertProjectAccess(id, principal.getId(), WRITE_ROLES);
        return ResponseEntity.ok(ApiResponse.ok("Webhook endpoint updated", dispatchService.updateEndpoint(id, webhookId, req)));
    }

    @PostMapping("/projects/{id}/webhooks/{webhookId}/rotate-secret")
    @Transactional
    @Operation(summary = "Rotate HMAC-SHA256 signing secret (returns new secret ONCE)")
    public ResponseEntity<ApiResponse<WebhookCreatedResponse>> rotateWebhookSecret(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID webhookId) {
        authService.assertProjectAccess(id, principal.getId(), WRITE_ROLES);
        return ResponseEntity.ok(ApiResponse.ok("Webhook signing secret rotated", dispatchService.rotateSecret(id, webhookId)));
    }

    @DeleteMapping("/projects/{id}/webhooks/{webhookId}")
    @Transactional
    @Operation(summary = "Delete a registered webhook endpoint")
    public ResponseEntity<ApiResponse<Void>> deleteWebhook(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID webhookId) {
        authService.assertProjectAccess(id, principal.getId(), WRITE_ROLES);
        dispatchService.deleteEndpoint(id, webhookId);
        return ResponseEntity.ok(ApiResponse.ok("Webhook endpoint removed", null));
    }

    @PostMapping("/projects/{id}/webhooks/test")
    @Operation(summary = "Dispatch signed HMAC-SHA256 test ping event to webhook endpoint(s)")
    public ResponseEntity<ApiResponse<List<WebhookDeliveryResponse>>> sendTestWebhook(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @RequestBody(required = false) TestWebhookRequest req) {
        authService.assertProjectAccess(id, principal.getId(), WRITE_ROLES);
        return ResponseEntity.ok(ApiResponse.ok("Signed test webhook dispatched", dispatchService.sendTestWebhook(id, req)));
    }

    @GetMapping("/projects/{id}/webhooks/deliveries")
    @Transactional(readOnly = true)
    @Operation(summary = "Retrieve recent webhook delivery audit logs and HMAC signature headers")
    public ResponseEntity<ApiResponse<List<WebhookDeliveryResponse>>> listDeliveries(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), READ_ROLES);
        return ResponseEntity.ok(ApiResponse.ok("Webhook deliveries retrieved", dispatchService.listDeliveries(id)));
    }

    @GetMapping("/sdk-snippets/{projectId}")
    @Transactional(readOnly = true)
    @Operation(summary = "Generate <10-line TypeScript SDK, React, and Webhook verifier snippets for project")
    public ResponseEntity<ApiResponse<SdkSnippetsResponse>> getSdkSnippets(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID projectId,
            HttpServletRequest httpRequest) {
        authService.assertProjectAccess(projectId, principal.getId(), READ_ROLES);
        String scheme = httpRequest.getScheme();
        String host = httpRequest.getServerName();
        int port = httpRequest.getServerPort();
        String origin = scheme + "://" + host + ((port == 80 || port == 443) ? "" : ":" + port);
        return ResponseEntity.ok(ApiResponse.ok("SDK quickstart snippets generated",
                dispatchService.generateSdkSnippets(projectId, origin + "/api/v1")));
    }

    @PostMapping("/webhooks/verify-signature")
    @Operation(summary = "Developer diagnostic utility to verify an X-UMD-Signature HMAC-SHA256 header")
    public ResponseEntity<ApiResponse<VerifySignatureResponse>> verifySignature(
            @AuthenticationPrincipal SecurityUser principal,
            @Valid @RequestBody VerifySignatureRequest req) {
        VerifySignatureResponse res = signingService.verifySignature(
                req.secret(), req.payload(), req.signatureHeader(), req.toleranceSeconds());
        return ResponseEntity.ok(ApiResponse.ok("Signature check completed", res));
    }
}
