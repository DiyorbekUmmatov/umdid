package uz.umd.id.biometric.pad.stream;

import jakarta.annotation.PreDestroy;
import jakarta.persistence.PersistenceException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.PadProvider;
import uz.umd.id.biometric.pad.PadProviderDescriptor;
import uz.umd.id.biometric.pad.PadProviderHealth;
import uz.umd.id.biometric.pad.PadProviderRegistry;
import uz.umd.id.biometric.pad.ml.SidecarNeuralPassivePadProvider;
import uz.umd.id.biometric.pad.passive.SignalPassivePadProvider;
import uz.umd.id.biometric.pad.stream.DistributedTenantLeaseService.LeaseSession;
import uz.umd.id.biometric.pad.stream.PassivePadOrchestrator.OrchestratedResult;
import uz.umd.id.biometric.pad.stream.Stage43PadChallengeAdapter.ConsumedStreamCeremony;
import uz.umd.id.biometric.pad.stream.Stage43PadChallengeAdapter.IssuedStreamCeremony;
import uz.umd.id.biometric.pad.stream.Stage43PadDtos.PassiveAssessmentDto;
import uz.umd.id.biometric.pad.stream.Stage43PadDtos.StartStreamChallengeRequest;
import uz.umd.id.biometric.pad.stream.Stage43PadDtos.StartStreamChallengeResponse;
import uz.umd.id.biometric.pad.stream.Stage43PadDtos.StreamEvaluateResponse;
import uz.umd.id.biometric.pad.stream.Stage43PadDtos.StreamVerificationDto;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.ApiKeyService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.core.tenant.TenantContext.TenantInfo;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.ProjectCredential;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.security.SecurityUtils;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * Stage 4.3 Additive REST API under {@code /api/v1/pad/stream/**}.
 * <p>
 * Security &amp; Policy Invariants:
 * <ul>
 *   <li>Requires authenticated {@link SecurityUser} JWT via frozen {@code WebSecurityConfig}.</li>
 *   <li>Enforces strict authoritative principal, project, organization, and API-key verification with zero dev/test silent fallbacks, plus active {@code UMD_PAD} module.</li>
 *   <li>Prohibits {@code multipart/form-data} (eliminating OS {@code /tmp} spill) and streams directly via {@code application/vnd.umd.stream-burst.v1} capped at 8,388,608 bytes (HTTP 413).</li>
 *   <li>Advisory only: {@code AuthService} is NOT injected; NEVER issues JWTs/sessions and keeps {@code allowFaceStandalone = false}.</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/pad/stream")
public class PadStreamController {

    private static final Logger log = LoggerFactory.getLogger(PadStreamController.class);
    public static final String CONTENT_TYPE_STREAM_BURST_V1 = "application/vnd.umd.stream-burst.v1";

    private final Stage43PadChallengeAdapter challengeAdapter;
    private final DistributedTenantLeaseService leaseService;
    private final PassivePadOrchestrator orchestrator;
    private final PadProviderRegistry providerRegistry;
    private final ModuleRegistryService moduleRegistryService;
    private final TenantAuthorizationService tenantAuthorizationService;
    private final ApiKeyService apiKeyService;
    private final UserRepository userRepository;
    private final ProjectRepository projectRepository;
    private final TransactionTemplate readOnlyTxTemplate;

    private final long maxCompressedPayloadBytes;
    private final long maxUploadReadTimeoutMs;
    private final long evalDeadlineMs;
    private final long heartbeatIntervalMs;
    private final String instanceId;
    private final ScheduledExecutorService heartbeatExecutor;

    public PadStreamController(
            Stage43PadChallengeAdapter challengeAdapter,
            DistributedTenantLeaseService leaseService,
            PassivePadOrchestrator orchestrator,
            PadProviderRegistry providerRegistry,
            ModuleRegistryService moduleRegistryService,
            TenantAuthorizationService tenantAuthorizationService,
            ApiKeyService apiKeyService,
            UserRepository userRepository,
            ProjectRepository projectRepository,
            PlatformTransactionManager transactionManager,
            @Value("${stage43.pad.stream.max-compressed-bytes:8388608}") long maxCompressedPayloadBytes,
            @Value("${stage43.pad.stream.upload-read-timeout-ms:8000}") long maxUploadReadTimeoutMs,
            @Value("${stage43.pad.stream.eval-deadline-ms:1500}") long evalDeadlineMs,
            @Value("${stage43.pad.lease.heartbeat-interval-ms:1000}") long heartbeatIntervalMs) {
        this.challengeAdapter = Objects.requireNonNull(challengeAdapter);
        this.leaseService = Objects.requireNonNull(leaseService);
        this.orchestrator = Objects.requireNonNull(orchestrator);
        this.providerRegistry = Objects.requireNonNull(providerRegistry);
        this.moduleRegistryService = Objects.requireNonNull(moduleRegistryService);
        this.tenantAuthorizationService = Objects.requireNonNull(tenantAuthorizationService);
        this.apiKeyService = Objects.requireNonNull(apiKeyService);
        this.userRepository = Objects.requireNonNull(userRepository);
        this.projectRepository = Objects.requireNonNull(projectRepository);
        TransactionTemplate txTemplate = new TransactionTemplate(Objects.requireNonNull(transactionManager));
        txTemplate.setReadOnly(true);
        txTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
        this.readOnlyTxTemplate = txTemplate;
        this.maxCompressedPayloadBytes = maxCompressedPayloadBytes;
        this.maxUploadReadTimeoutMs = maxUploadReadTimeoutMs;
        this.evalDeadlineMs = evalDeadlineMs;
        this.heartbeatIntervalMs = Math.max(100L, heartbeatIntervalMs);
        this.instanceId = resolveInstanceId();
        this.heartbeatExecutor = Executors.newScheduledThreadPool(2, runnable -> {
            Thread t = new Thread(runnable, "pad-lease-heartbeat");
            t.setDaemon(true);
            return t;
        });
    }

    @PreDestroy
    public void shutdown() {
        heartbeatExecutor.shutdownNow();
    }

    @PostMapping("/challenge/start")
    public ResponseEntity<ApiResponse<StartStreamChallengeResponse>> startChallenge(
            @RequestBody(required = false) StartStreamChallengeRequest request,
            HttpServletRequest httpRequest) {
        SecurityUser user = requireAuthenticatedUser();
        TenantInfo tenant = resolveAndAssertStrictTenant(httpRequest, user);
        moduleRegistryService.assertModuleActive(tenant.projectId(), ModuleRegistryService.MODULE_PAD);

        if (request == null || !request.consentGranted()) {
            throw new BadRequestException("Explicit consentGranted=true is required to initiate stream PAD");
        }
        if (request.mediaFormat() != null && !request.mediaFormat().isBlank()
                && !"VIDEO_FRAME_STREAM_MJPEG".equalsIgnoreCase(request.mediaFormat())
                && !"IMAGE_JPEG".equalsIgnoreCase(request.mediaFormat())) {
            throw new BadRequestException("Unsupported Stage 4.3 mediaFormat: " + request.mediaFormat());
        }

        String origin = resolveOrigin(httpRequest);
        String rpId = extractHostFromOrigin(origin);
        String sessionId = (request.sessionId() != null && !request.sessionId().isBlank())
                ? request.sessionId().trim()
                : UUID.randomUUID().toString();

        IssuedStreamCeremony issued = challengeAdapter.issueStreamChallenge(
                tenant.organizationId(),
                tenant.projectId(),
                user.getId(),
                user.getEmail(),
                origin,
                rpId,
                sessionId
        );

        StartStreamChallengeResponse body = new StartStreamChallengeResponse(
                issued.challengeReference(),
                issued.ceremonyId(),
                Stage43PadChallengeAdapter.CEREMONY_TYPE_PAD_STREAM,
                Stage43PadChallengeAdapter.SERVER_WINDOW_MS,
                maxCompressedPayloadBytes,
                PureJavaSof0JpegDecoder.MAX_WIDTH,
                PureJavaSof0JpegDecoder.MAX_HEIGHT,
                PureJavaSof0JpegDecoder.MIN_WIDTH,
                PureJavaSof0JpegDecoder.MIN_HEIGHT,
                StreamBurstContainerReader.MIN_FRAMES,
                StreamBurstContainerReader.MAX_FRAMES,
                List.of("VIDEO_FRAME_STREAM_MJPEG", "IMAGE_JPEG")
        );

        return ResponseEntity.ok(ApiResponse.ok("Stage 4.3 stream verification challenge issued", body));
    }

    @PostMapping("/evaluate")
    public ResponseEntity<ApiResponse<StreamEvaluateResponse>> evaluateStream(HttpServletRequest httpRequest) {
        SecurityUser user = requireAuthenticatedUser();
        TenantInfo tenant = resolveAndAssertStrictTenant(httpRequest, user);

        // Reject multipart/form-data immediately so servlet temp-disk spill cannot occur (Privacy AC-21)
        String contentType = httpRequest.getContentType();
        if (contentType == null || !contentType.toLowerCase().startsWith(CONTENT_TYPE_STREAM_BURST_V1)) {
            throw new BadRequestException(
                    "Unsupported Content-Type; multipart/form-data is prohibited and only "
                            + CONTENT_TYPE_STREAM_BURST_V1 + " is accepted");
        }

        long contentLength = httpRequest.getContentLengthLong();
        if (contentLength > maxCompressedPayloadBytes) {
            throw new PayloadTooLargeException(
                    "Content-Length " + contentLength + " exceeds maximum allowed stream size of "
                            + maxCompressedPayloadBytes + " bytes");
        }

        moduleRegistryService.assertModuleActive(tenant.projectId(), ModuleRegistryService.MODULE_PAD);

        String challengeRef = requireHeader(httpRequest, "X-UMD-Challenge-Reference");
        UUID ceremonyId = parseRequiredUuid(requireHeader(httpRequest, "X-UMD-Ceremony-Id"), "X-UMD-Ceremony-Id");
        String sessionId = requireHeader(httpRequest, "X-UMD-Session-Id");
        String consentHeader = requireHeader(httpRequest, "X-UMD-Consent-Granted");
        if (!"true".equalsIgnoreCase(consentHeader.trim())) {
            throw new BadRequestException("Explicit consent header X-UMD-Consent-Granted=true is required");
        }
        requireHeader(httpRequest, "X-UMD-Consent-Policy-Version");
        String originHeader = httpRequest.getHeader("Origin");

        // Step 2: Validate CEREMONY_PAD & atomically enforce PostgreSQL clock_timestamp() <= 10,000 ms BEFORE allocation/lease
        ConsumedStreamCeremony ceremony = challengeAdapter.verifyAndConsumeForEvaluate(
                challengeRef,
                ceremonyId,
                tenant.organizationId(),
                tenant.projectId(),
                user.getId(),
                sessionId,
                originHeader
        );

        // Step 3: Acquire distributed PostgreSQL tenant lease (<= 4 cluster-wide active leases per tenant)
        LeaseSession lease = leaseService.acquireLease(ceremony.tenantId(), instanceId);
        boolean leaseConsumedByStep7 = false;
        AtomicReference<Throwable> heartbeatError = new AtomicReference<>();
        Thread requestThread = Thread.currentThread();
        ScheduledFuture<?> heartbeatTask = null;

        try {
            heartbeatTask = heartbeatExecutor.scheduleAtFixedRate(() -> {
                try {
                    leaseService.renewLease(lease);
                } catch (Throwable ex) {
                    heartbeatError.compareAndSet(null, ex);
                    requestThread.interrupt();
                }
            }, heartbeatIntervalMs, heartbeatIntervalMs, TimeUnit.MILLISECONDS);

            long boundedUploadTimeoutMs = Math.min(maxUploadReadTimeoutMs, Math.max(1L, ceremony.remainingWindowMs()));
            InputStream bodyStream;
            try {
                bodyStream = httpRequest.getInputStream();
            } catch (IOException ioe) {
                throw new StreamDecodingException("Unable to open streaming request body: " + ioe.getMessage());
            }

            // Step 4-6: Bounded streaming decode (1+2 lookahead) + Classical DSP evaluation
            OrchestratedResult orchestrated;
            try {
                orchestrated = orchestrator.evaluateStreamingBurst(
                        ceremony.tenantId(),
                        ceremony.projectId(),
                        ceremony.userId(),
                        ceremony.ceremonyId(),
                        ceremony.sessionId(),
                        ceremony.challengeReference(),
                        ceremony.challengeReferenceHash(),
                        bodyStream,
                        maxCompressedPayloadBytes,
                        lease.fencingToken(),
                        ceremony.receivedAtDb(),
                        boundedUploadTimeoutMs,
                        evalDeadlineMs
                );
            } catch (RuntimeException ex) {
                if (heartbeatError.get() != null) {
                    throw new StaleLeaseFencingException(
                            "Lease heartbeat failed during stream evaluation: " + heartbeatError.get().getMessage());
                }
                throw ex;
            }

            if (heartbeatError.get() != null) {
                throw new StaleLeaseFencingException(
                        "Lease heartbeat failed during stream evaluation: " + heartbeatError.get().getMessage());
            }

            // Step 7: Atomic fenced CTE DB completion + lease consumption (throws StaleLeaseFencingException on 0 rows)
            leaseService.assertLocalFenceActive(lease);
            leaseService.completeCeremonyAndReleaseFenced(
                    lease,
                    ceremony.ceremonyId(),
                    ceremony.projectId(),
                    ceremony.userId(),
                    orchestrated.streamVerification().streamEvidenceId()
            );
            leaseConsumedByStep7 = true;

            StreamVerificationResult sv = orchestrated.streamVerification();
            PadAssessmentResult pa = orchestrated.passiveAssessment();
            PadAssessmentResult mlPa = orchestrated.mlPassiveAssessment();

            StreamVerificationDto svDto = new StreamVerificationDto(
                    sv.streamEvidenceId(),
                    sv.ceremonyId(),
                    sv.fencingToken(),
                    sv.providerId(),
                    sv.providerVersion(),
                    sv.integrityStatus(),
                    sv.frameCount(),
                    sv.verifiedFrameRateFps(),
                    sv.exactDuplicateCount(),
                    sv.maxTimestampGapMs(),
                    sv.minTimestampDeltaMs(),
                    sv.perceptualFrozenRatio(),
                    sv.detectedAnomalies(),
                    sv.serverReceiptTimestamp(),
                    sv.domainSeparator(),
                    sv.formatVersion(),
                    sv.keyVersion(),
                    Base64.getEncoder().encodeToString(sv.provenanceSignature())
            );

            PassiveAssessmentDto paDto = toPassiveAssessmentDto(pa);
            PassiveAssessmentDto mlPaDto = mlPa != null ? toPassiveAssessmentDto(mlPa) : null;

            StreamEvaluateResponse response = new StreamEvaluateResponse(
                    false, // policy invariant: allow_face_standalone = false
                    false, // never issues sessions or JWTs
                    true,  // strictly advisory
                    svDto,
                    paDto,
                    mlPaDto
            );
            return ResponseEntity.ok(ApiResponse.ok(
                    "Stream and passive PAD assessment completed (advisory only)", response));
        } finally {
            if (heartbeatTask != null) {
                heartbeatTask.cancel(false);
            }
            // Clear any interrupt flag triggered by background heartbeat before running DB release or returning to servlet pool
            Thread.interrupted();
            if (!leaseConsumedByStep7) {
                leaseService.releaseLeaseOnAbort(lease);
            }
        }
    }

    @GetMapping("/descriptors")
    public ResponseEntity<ApiResponse<List<PadProviderDescriptor>>> getDescriptors(HttpServletRequest httpRequest) {
        SecurityUser user = requireAuthenticatedUser();
        resolveAndAssertStrictTenant(httpRequest, user);
        return ResponseEntity.ok(ApiResponse.ok("Registered PAD provider descriptors", providerRegistry.listDescriptors()));
    }

    @GetMapping("/health")
    public ResponseEntity<ApiResponse<Map<String, Object>>> getHealth(HttpServletRequest httpRequest) {
        SecurityUser user = requireAuthenticatedUser();
        resolveAndAssertStrictTenant(httpRequest, user);
        PadProviderHealth passiveHealth = providerRegistry.getProvider(SignalPassivePadProvider.PROVIDER_ID)
                .map(PadProvider::checkHealth)
                .orElseGet(() -> new PadProviderHealth(
                        SignalPassivePadProvider.PROVIDER_ID,
                        PadProviderHealth.HealthState.UNAVAILABLE,
                        0L,
                        1.0d,
                        java.time.Instant.now(),
                        "Passive PAD provider not registered"));

        PadProviderHealth mlSidecarHealth = providerRegistry.getProvider(SidecarNeuralPassivePadProvider.PROVIDER_ID)
                .map(PadProvider::checkHealth)
                .orElseGet(() -> new PadProviderHealth(
                        SidecarNeuralPassivePadProvider.PROVIDER_ID,
                        PadProviderHealth.HealthState.UNAVAILABLE,
                        0L,
                        0.0d,
                        java.time.Instant.now(),
                        "Track B ML sidecar provider not registered"));

        Map<String, Object> status = new LinkedHashMap<>();
        status.put("passiveProvider", passiveHealth);
        status.put("neuralSidecarProvider", mlSidecarHealth);
        status.put("evaluatorActiveThreads", orchestrator.getActivePoolThreads());
        status.put("evaluatorQueueDepth", orchestrator.getPoolQueueDepth());
        return ResponseEntity.ok(ApiResponse.ok("Stage 4.3 stream PAD health", status));
    }

    private static PassiveAssessmentDto toPassiveAssessmentDto(PadAssessmentResult pa) {
        return new PassiveAssessmentDto(
                pa.assessmentId(),
                pa.providerId(),
                pa.providerVersion(),
                pa.algorithmVersion(),
                pa.status(),
                pa.rawScore(),
                pa.scoreSemantics(),
                pa.calibratedProbability(),
                pa.signalAvailability(),
                pa.qualityLimitations(),
                pa.domainSeparator(),
                pa.keyVersion(),
                pa.provenanceToken() != null ? Base64.getEncoder().encodeToString(pa.provenanceToken()) : null
        );
    }

    private SecurityUser requireAuthenticatedUser() {
        SecurityUser user = SecurityUtils.getCurrentUser();
        if (user == null || user.getId() == null) {
            throw new UnauthorizedException("Authenticated JWT principal is required");
        }
        return user;
    }

    private TenantInfo resolveAndAssertStrictTenant(HttpServletRequest request, SecurityUser user) {
        String rawApiKeyHeader = request.getHeader("X-API-Key");
        String rawProjectHeader = request.getHeader("X-Project-ID");

        boolean hasApiKeyHeader = rawApiKeyHeader != null;
        boolean hasProjectHeader = rawProjectHeader != null && !rawProjectHeader.isBlank();

        if (hasApiKeyHeader && rawApiKeyHeader.isBlank()) {
            throw new UnauthorizedException("Invalid or blank X-API-Key");
        }
        if (!hasApiKeyHeader && !hasProjectHeader) {
            throw new TenantAccessDeniedException(
                    "Explicit tenant provenance (verified X-API-Key or X-Project-ID) is required");
        }

        return executeFailClosedRead(() -> {
            UUID verifiedProjectId;
            UUID verifiedOrganizationId;
            String resolvedClientId = null;

            if (hasApiKeyHeader) {
                Optional<ProjectCredential> credentialOpt = apiKeyService.verifyApiKey(rawApiKeyHeader);
                if (credentialOpt.isEmpty()) {
                    throw new UnauthorizedException("Invalid or revoked X-API-Key");
                }
                ProjectCredential credential = credentialOpt.get();
                Project apiKeyProject = credential.getProject();
                if (apiKeyProject == null
                        || apiKeyProject.getId() == null
                        || apiKeyProject.getOrganization() == null
                        || apiKeyProject.getOrganization().getId() == null) {
                    throw new TenantAccessDeniedException("Verified API key lacks authoritative tenant/project binding");
                }
                verifiedProjectId = apiKeyProject.getId();
                verifiedOrganizationId = apiKeyProject.getOrganization().getId();
                resolvedClientId = credential.getClientId();

                if (hasProjectHeader) {
                    Project requestedProject = resolveProjectByHeader(rawProjectHeader.trim());
                    if (!verifiedProjectId.equals(requestedProject.getId())) {
                        throw new TenantAccessDeniedException(
                                "X-Project-ID conflicts with verified X-API-Key project binding");
                    }
                }
            } else {
                Project requestedProject = resolveProjectByHeader(rawProjectHeader.trim());
                verifiedProjectId = requestedProject.getId();
                verifiedOrganizationId = requestedProject.getOrganization().getId();
            }

            tenantAuthorizationService.assertProjectBelongsToOrganization(verifiedProjectId, verifiedOrganizationId);

            User authoritativeUser = userRepository.findByIdAndProjectId(user.getId(), verifiedProjectId)
                    .orElseThrow(() -> new TenantAccessDeniedException(
                            "Authenticated principal does not belong to requested project"));

            Project userProject = authoritativeUser.getProject();
            if (userProject == null
                    || !verifiedProjectId.equals(userProject.getId())
                    || userProject.getOrganization() == null
                    || !verifiedOrganizationId.equals(userProject.getOrganization().getId())) {
                throw new TenantAccessDeniedException(
                        "Authenticated principal organization binding mismatch");
            }

            TenantInfo filterCtx = TenantContext.get();
            if (filterCtx != null
                    && (!verifiedProjectId.equals(filterCtx.projectId())
                    || !verifiedOrganizationId.equals(filterCtx.organizationId()))) {
                throw new TenantAccessDeniedException("Resolved servlet tenant context mismatch");
            }

            Set<String> roles = filterCtx != null && filterCtx.roles() != null
                    ? filterCtx.roles()
                    : Collections.emptySet();
            if (resolvedClientId == null && filterCtx != null) {
                resolvedClientId = filterCtx.clientId();
            }
            return TenantInfo.of(
                    verifiedOrganizationId,
                    verifiedProjectId,
                    authoritativeUser.getId(),
                    roles,
                    resolvedClientId);
        });
    }

    private Project resolveProjectByHeader(String projectRef) {
        UUID parsedId = tryParseUuid(projectRef);
        Optional<Project> projectOpt = parsedId != null
                ? projectRepository.findById(parsedId)
                : projectRepository.findByIdentifier(projectRef);
        Project project = projectOpt.orElseThrow(() ->
                new TenantAccessDeniedException("Requested project is invalid or unauthorized"));
        if (project.getId() == null || project.getOrganization() == null || project.getOrganization().getId() == null) {
            throw new TenantAccessDeniedException("Requested project lacks authoritative organization binding");
        }
        return project;
    }

    private <T> T executeFailClosedRead(Supplier<T> work) {
        try {
            return readOnlyTxTemplate.execute(status -> work.get());
        } catch (DataAccessException | TransactionException | PersistenceException ex) {
            log.warn("Stage 4.3 authoritative tenant/API-key verification failed closed ({})",
                    ex.getClass().getSimpleName());
            throw new ProviderUnavailableException(
                    "Authoritative tenant or API-key verification unavailable; request rejected fail-closed",
                    ex);
        }
    }

    private static UUID tryParseUuid(String raw) {
        try {
            return UUID.fromString(raw);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static String requireHeader(HttpServletRequest req, String name) {
        String val = req.getHeader(name);
        if (val == null || val.isBlank()) {
            throw new BadRequestException("Missing required Stage 4.3 header: " + name);
        }
        return val.trim();
    }

    private static UUID parseRequiredUuid(String raw, String headerName) {
        try {
            return UUID.fromString(raw);
        } catch (IllegalArgumentException ex) {
            throw new BadRequestException("Malformed UUID in header " + headerName);
        }
    }

    private static String resolveOrigin(HttpServletRequest req) {
        String origin = req.getHeader("Origin");
        if (origin != null && !origin.isBlank()) {
            return origin.trim();
        }
        String host = req.getHeader("Host");
        String scheme = req.isSecure() ? "https" : "http";
        if (host != null && !host.isBlank()) {
            return scheme + "://" + host.trim();
        }
        return "http://localhost:3000";
    }

    private static String extractHostFromOrigin(String origin) {
        try {
            String host = URI.create(origin).getHost();
            return (host != null && !host.isBlank()) ? host : "localhost";
        } catch (Exception ex) {
            return "localhost";
        }
    }

    private static String resolveInstanceId() {
        try {
            return InetAddress.getLocalHost().getHostName() + "-" + ProcessHandle.current().pid();
        } catch (Exception ex) {
            return "pod-" + ProcessHandle.current().pid();
        }
    }
}
