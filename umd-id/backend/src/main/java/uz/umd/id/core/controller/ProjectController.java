package uz.umd.id.core.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.biometric.fusion.BiometricRiskFusionEngine;
import uz.umd.id.biometric.pad.ml.TrackBPadProperties;
import uz.umd.id.biometric.policy.StandaloneFaceActivationGuardService;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.ApiKeyService;
import uz.umd.id.core.tenant.ProjectAnalyticsService;
import uz.umd.id.core.tenant.ProjectOriginPolicyService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.TenantDtos.*;
import uz.umd.id.entity.*;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.repository.*;
import uz.umd.id.security.SecurityUser;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/projects")
@Tag(name = "Projects", description = "Project management, API credentials, modules, origins, and auth policies")
public class ProjectController {

    private final ProjectRepository projectRepository;
    private final OrganizationRepository organizationRepository;
    private final ProjectOriginRepository originRepository;
    private final AuthenticationPolicyRepository policyRepository;
    private final EnabledModuleRepository enabledModuleRepository;
    private final TenantAuthorizationService authService;
    private final ApiKeyService apiKeyService;
    private final ModuleRegistryService moduleRegistryService;
    private final StandaloneFaceActivationGuardService standaloneActivationGuard;
    private final BiometricRiskFusionEngine riskFusionEngine;
    private final TrackBPadProperties trackBPadProperties;
    private final ProjectAnalyticsService projectAnalyticsService;
    private ProjectOriginPolicyService originPolicyService;

    @Autowired(required = false)
    public void setOriginPolicyService(ProjectOriginPolicyService originPolicyService) {
        this.originPolicyService = originPolicyService;
    }

    @Autowired
    public ProjectController(
            ProjectRepository projectRepository,
            OrganizationRepository organizationRepository,
            ProjectOriginRepository originRepository,
            AuthenticationPolicyRepository policyRepository,
            EnabledModuleRepository enabledModuleRepository,
            TenantAuthorizationService authService,
            ApiKeyService apiKeyService,
            ModuleRegistryService moduleRegistryService,
            @Autowired(required = false) StandaloneFaceActivationGuardService standaloneActivationGuard,
            @Autowired(required = false) BiometricRiskFusionEngine riskFusionEngine,
            @Autowired(required = false) TrackBPadProperties trackBPadProperties,
            @Autowired(required = false) ProjectAnalyticsService projectAnalyticsService) {
        this.projectRepository = projectRepository;
        this.organizationRepository = organizationRepository;
        this.originRepository = originRepository;
        this.policyRepository = policyRepository;
        this.enabledModuleRepository = enabledModuleRepository;
        this.authService = authService;
        this.apiKeyService = apiKeyService;
        this.moduleRegistryService = moduleRegistryService;
        this.standaloneActivationGuard = standaloneActivationGuard;
        this.riskFusionEngine = riskFusionEngine;
        this.trackBPadProperties = trackBPadProperties;
        this.projectAnalyticsService = projectAnalyticsService;
    }

    public ProjectController(
            ProjectRepository projectRepository,
            OrganizationRepository organizationRepository,
            ProjectOriginRepository originRepository,
            AuthenticationPolicyRepository policyRepository,
            EnabledModuleRepository enabledModuleRepository,
            TenantAuthorizationService authService,
            ApiKeyService apiKeyService,
            ModuleRegistryService moduleRegistryService) {
        this(projectRepository, organizationRepository, originRepository, policyRepository,
                enabledModuleRepository, authService, apiKeyService, moduleRegistryService, null, null, null, null);
    }

    @PostMapping
    @Transactional
    @Operation(summary = "Create a new project under an organization")
    public ResponseEntity<ApiResponse<ProjectResponse>> createProject(
            @AuthenticationPrincipal SecurityUser principal,
            @Valid @RequestBody CreateProjectRequest req) {

        authService.assertOrganizationRole(req.organizationId(), principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));

        if (projectRepository.existsByIdentifier(req.identifier())) {
            throw new BadRequestException("A project with identifier '" + req.identifier() + "' already exists");
        }

        Organization org = organizationRepository.findById(req.organizationId())
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found"));

        Project project = new Project(org, req.name(), req.identifier(), req.environment());
        project = projectRepository.save(project);

        // Seed default enabled modules for project
        for (String mod : List.of(ModuleRegistryService.MODULE_PASSKEY, ModuleRegistryService.MODULE_FACE, ModuleRegistryService.MODULE_PAD, ModuleRegistryService.MODULE_SECURITY, ModuleRegistryService.MODULE_RECOVERY)) {
            EnabledModule em = new EnabledModule(project, mod, "1.0.0", true);
            enabledModuleRepository.save(em);
        }

        // Seed default policy
        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setProject(project);
        policy.setPolicyMode("STANDARD");
        policy.setRequireLiveness(true);
        policy.setAllowPasswordFallback(true);
        policy.setLockoutThreshold(5);
        policy.setSessionDurationMinutes(1440);
        policyRepository.save(policy);

        return ResponseEntity.ok(ApiResponse.ok("Project created", toResponse(project)));
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    @Operation(summary = "Get project details by ID")
    public ResponseEntity<ApiResponse<ProjectResponse>> getProject(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_DEVELOPER, TenantAuthorizationService.ROLE_SECURITY_MANAGER,
                TenantAuthorizationService.ROLE_AUDITOR
        ));
        Project project = projectRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found"));
        return ResponseEntity.ok(ApiResponse.ok("Project details", toResponse(project)));
    }

    @GetMapping("/organization/{orgId}")
    @Transactional(readOnly = true)
    @Operation(summary = "List all projects in an organization")
    public ResponseEntity<ApiResponse<List<ProjectResponse>>> listProjectsByOrg(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID orgId) {
        authService.assertOrganizationMember(orgId, principal.getId());
        List<ProjectResponse> projects = projectRepository.findAllByOrganizationId(orgId).stream()
                .map(this::toResponse)
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Projects list", projects));
    }

    // --- API Key Credentials ---
    @PostMapping("/{id}/credentials")
    @Operation(summary = "Create API key for project (raw secret returned ONCE)")
    public ResponseEntity<ApiResponse<ApiKeyCreatedResponse>> createApiKey(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody CreateApiKeyRequest req) {
        authService.assertProjectAccess(id, principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        ApiKeyCreatedResponse resp = apiKeyService.createApiKey(id, req.name());
        return ResponseEntity.ok(ApiResponse.ok("API key generated", resp));
    }

    @GetMapping("/{id}/credentials")
    @Operation(summary = "List API keys for project (prefix only)")
    public ResponseEntity<ApiResponse<List<ApiKeyResponse>>> listApiKeys(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_DEVELOPER, TenantAuthorizationService.ROLE_SECURITY_MANAGER,
                TenantAuthorizationService.ROLE_AUDITOR
        ));
        return ResponseEntity.ok(ApiResponse.ok("API keys", apiKeyService.listApiKeys(id)));
    }

    @DeleteMapping("/{id}/credentials/{credId}")
    @Operation(summary = "Revoke API key")
    public ResponseEntity<ApiResponse<Void>> revokeApiKey(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID credId) {
        authService.assertProjectAccess(id, principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        apiKeyService.revokeApiKey(credId, id);
        return ResponseEntity.ok(ApiResponse.ok("API key revoked", null));
    }

    @PostMapping("/{id}/credentials/{credId}/rotate")
    @Operation(summary = "Rotate API key (revokes old, returns new raw key once)")
    public ResponseEntity<ApiResponse<ApiKeyCreatedResponse>> rotateApiKey(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID credId,
            @RequestParam(required = false) String newKeyName) {
        authService.assertProjectAccess(id, principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        ApiKeyCreatedResponse resp = apiKeyService.rotateApiKey(credId, id, newKeyName);
        return ResponseEntity.ok(ApiResponse.ok("API key rotated", resp));
    }

    @PutMapping("/{id}")
    @Transactional
    @Operation(summary = "Update project name, environment, or status")
    public ResponseEntity<ApiResponse<ProjectResponse>> updateProject(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody UpdateProjectRequest req) {
        authService.assertProjectAccess(id, principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        Project project = projectRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found"));
        project.setName(req.name());
        if (req.environment() != null && !req.environment().isBlank()) {
            project.setEnvironment(req.environment().trim().toUpperCase());
        }
        if (req.status() != null && !req.status().isBlank()) {
            project.setStatus(req.status().trim().toUpperCase());
        }
        project = projectRepository.save(project);
        return ResponseEntity.ok(ApiResponse.ok("Project updated", toResponse(project)));
    }

    // --- Modules ---
    @GetMapping("/{id}/modules")
    @Transactional(readOnly = true)
    @Operation(summary = "Get module activations and dependency status for project")
    public ResponseEntity<ApiResponse<List<ModuleStatusResponse>>> getModules(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_DEVELOPER, TenantAuthorizationService.ROLE_SECURITY_MANAGER,
                TenantAuthorizationService.ROLE_AUDITOR
        ));
        return ResponseEntity.ok(ApiResponse.ok("Project modules",
                moduleRegistryService.getModuleStatusesWithDependencies(id)));
    }

    @PutMapping("/{id}/modules")
    @Transactional
    @Operation(summary = "Toggle module activation with real-time dependency checks")
    public ResponseEntity<ApiResponse<ModuleResponse>> toggleModule(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody ToggleModuleRequest req) {
        authService.assertProjectAccess(id, principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        EnabledModule m = moduleRegistryService.toggleModule(id, req.moduleName(), req.active(), req.configJson());
        return ResponseEntity.ok(ApiResponse.ok("Module status updated", new ModuleResponse(
                m.getId(), m.getProject().getId(), m.getModuleName(),
                m.getModuleVersion(), m.isActive(), m.getConfigJson(), m.getUpdatedAt()
        )));
    }

    // --- Policy ---
    @GetMapping("/{id}/policy")
    @Transactional(readOnly = true)
    @Operation(summary = "Get project authentication policy")
    public ResponseEntity<ApiResponse<PolicyResponse>> getPolicy(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_DEVELOPER, TenantAuthorizationService.ROLE_SECURITY_MANAGER,
                TenantAuthorizationService.ROLE_AUDITOR
        ));
        AuthenticationPolicy policy = policyRepository.findByProjectId(id)
                .orElseThrow(() -> new ResourceNotFoundException("Policy not configured for project"));
        return ResponseEntity.ok(ApiResponse.ok("Authentication policy", toPolicyResponse(policy)));
    }

    @PutMapping("/{id}/policy")
    @Transactional
    @Operation(summary = "Update project authentication policy")
    public ResponseEntity<ApiResponse<PolicyResponse>> updatePolicy(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody UpdatePolicyRequest req) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_SECURITY_MANAGER
        ));
        AuthenticationPolicy policy = policyRepository.findByProjectId(id)
                .orElseThrow(() -> new ResourceNotFoundException("Policy not found"));

        policy.setPolicyMode(req.policyMode());
        policy.setRequireLiveness(req.requireLiveness());
        policy.setAllowPasswordFallback(req.allowPasswordFallback());
        policy.setLockoutThreshold(req.lockoutThreshold());
        policy.setSessionDurationMinutes(req.sessionDurationMinutes());
        policy = policyRepository.save(policy);

        return ResponseEntity.ok(ApiResponse.ok("Authentication policy updated", toPolicyResponse(policy)));
    }

    @GetMapping("/{id}/policy/biometric")
    @Operation(summary = "Stage 4.5: Inspect project biometric & standalone activation gate policy")
    public ResponseEntity<ApiResponse<BiometricPolicyResponse>> getBiometricPolicy(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_DEVELOPER, TenantAuthorizationService.ROLE_SECURITY_MANAGER,
                TenantAuthorizationService.ROLE_AUDITOR
        ));
        if (standaloneActivationGuard == null) {
            throw new IllegalStateException("StandaloneFaceActivationGuardService not wired");
        }
        return ResponseEntity.ok(ApiResponse.ok("Biometric policy retrieved",
                standaloneActivationGuard.getBiometricPolicy(id)));
    }

    @PatchMapping("/{id}/policy")
    @Operation(summary = "Stage 4.5: Update biometric PAD/standalone policy under fail-closed activation guard")
    public ResponseEntity<ApiResponse<BiometricPolicyResponse>> patchBiometricPolicy(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @RequestBody BiometricPolicyUpdateRequest req,
            HttpServletRequest httpRequest) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_SECURITY_MANAGER
        ));
        if (standaloneActivationGuard == null) {
            throw new IllegalStateException("StandaloneFaceActivationGuardService not wired");
        }
        BiometricPolicyResponse updated = standaloneActivationGuard.updateBiometricPolicy(
                id, principal.getId(), req, riskFusionEngine, trackBPadProperties,
                httpRequest.getRemoteAddr(), httpRequest.getHeader(HttpHeaders.USER_AGENT));
        return ResponseEntity.ok(ApiResponse.ok("Biometric authentication policy updated", updated));
    }

    @PostMapping("/{id}/policy/evaluation-gate")
    @Operation(summary = "Stage 4.5: Register verified >= 30,000-comparison ISO/IEC 30107-3 statistical evaluation gate")
    public ResponseEntity<ApiResponse<EvaluationGateResponse>> registerEvaluationGate(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody EvaluationGateRegistrationRequest req) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_SECURITY_MANAGER
        ));
        if (standaloneActivationGuard == null) {
            throw new IllegalStateException("StandaloneFaceActivationGuardService not wired");
        }
        EvaluationGateResponse gate = standaloneActivationGuard.registerEvaluationGate(id, principal.getId(), req);
        return ResponseEntity.ok(ApiResponse.ok("Stage 4.5 statistical evaluation gate registered", gate));
    }

    // --- Origins ---
    @GetMapping("/{id}/origins")
    @Transactional(readOnly = true)
    @Operation(summary = "List allowed origins for project")
    public ResponseEntity<ApiResponse<List<OriginResponse>>> listOrigins(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_DEVELOPER, TenantAuthorizationService.ROLE_SECURITY_MANAGER,
                TenantAuthorizationService.ROLE_AUDITOR
        ));
        List<OriginResponse> origins = originRepository.findAllByProjectId(id).stream()
                .map(o -> new OriginResponse(o.getId(), o.getProject().getId(), o.getOriginUrl(), o.isWildcardAllowed(), o.getCreatedAt()))
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Allowed origins", origins));
    }

    @PostMapping("/{id}/origins")
    @Transactional
    @Operation(summary = "Add allowed origin for project")
    public ResponseEntity<ApiResponse<OriginResponse>> addOrigin(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody AddOriginRequest req) {
        authService.assertProjectAccess(id, principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        Project project = projectRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found"));

        String normalizedOrigin = originPolicyService != null
                ? originPolicyService.validateAndNormalizeForRegistration(req.originUrl(), req.isWildcardAllowed())
                : req.originUrl().trim();

        if (originRepository.existsByProjectIdAndOriginUrl(id, normalizedOrigin)) {
            throw new BadRequestException("Origin already registered for this project");
        }

        ProjectOrigin origin = new ProjectOrigin(project, normalizedOrigin, req.isWildcardAllowed());
        origin = originRepository.save(origin);

        return ResponseEntity.ok(ApiResponse.ok("Origin added",
                new OriginResponse(origin.getId(), project.getId(), origin.getOriginUrl(), origin.isWildcardAllowed(), origin.getCreatedAt())));
    }

    @DeleteMapping("/{id}/origins/{originId}")
    @Transactional
    @Operation(summary = "Remove an allowed origin from project allowlist")
    public ResponseEntity<ApiResponse<Void>> deleteOrigin(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID originId) {
        authService.assertProjectAccess(id, principal.getId(),
                Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        ProjectOrigin origin = originRepository.findById(originId)
                .orElseThrow(() -> new ResourceNotFoundException("Origin not found"));
        if (!origin.getProject().getId().equals(id)) {
            throw new BadRequestException("Origin does not belong to specified project");
        }
        originRepository.delete(origin);
        return ResponseEntity.ok(ApiResponse.ok("Origin removed", null));
    }

    // --- Phase 7 Analytics & Project Session Management ---
    @GetMapping("/{id}/analytics")
    @Operation(summary = "Get usage analytics, active sessions, and security history logs for project")
    public ResponseEntity<ApiResponse<ProjectAnalyticsResponse>> getProjectAnalytics(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_DEVELOPER, TenantAuthorizationService.ROLE_SECURITY_MANAGER,
                TenantAuthorizationService.ROLE_AUDITOR
        ));
        if (projectAnalyticsService == null) {
            throw new IllegalStateException("ProjectAnalyticsService not wired");
        }
        return ResponseEntity.ok(ApiResponse.ok("Project analytics loaded",
                projectAnalyticsService.getProjectAnalytics(id)));
    }

    @DeleteMapping("/{id}/sessions/{sessionId}")
    @Operation(summary = "Administratively revoke an active project session and bound refresh tokens")
    public ResponseEntity<ApiResponse<Void>> revokeProjectSession(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID sessionId) {
        authService.assertProjectAccess(id, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_SECURITY_MANAGER
        ));
        if (projectAnalyticsService == null) {
            throw new IllegalStateException("ProjectAnalyticsService not wired");
        }
        projectAnalyticsService.revokeProjectSession(id, sessionId);
        return ResponseEntity.ok(ApiResponse.ok("Project session revoked", null));
    }

    private ProjectResponse toResponse(Project p) {
        return new ProjectResponse(
                p.getId(), p.getOrganization().getId(), p.getName(), p.getIdentifier(),
                p.getEnvironment(), p.getStatus(), p.getCreatedAt(), p.getUpdatedAt()
        );
    }

    private PolicyResponse toPolicyResponse(AuthenticationPolicy p) {
        return new PolicyResponse(
                p.getId(), p.getProject().getId(), p.getPolicyMode(), p.isRequireLiveness(),
                p.isAllowPasswordFallback(), p.getLockoutThreshold(), p.getSessionDurationMinutes(),
                p.getUpdatedAt()
        );
    }
}
