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
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.TenantDtos.*;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.OrganizationMember;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.repository.OrganizationMemberRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.security.SecurityUser;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/organizations")
@Tag(name = "Organizations", description = "Multi-tenant organization management and member RBAC")
public class OrganizationController {

    private static final Set<String> INVITABLE_ROLES = Set.of(
            TenantAuthorizationService.ROLE_ADMIN,
            TenantAuthorizationService.ROLE_DEVELOPER,
            TenantAuthorizationService.ROLE_SECURITY_MANAGER,
            TenantAuthorizationService.ROLE_AUDITOR
    );

    private final OrganizationRepository organizationRepository;
    private final OrganizationMemberRepository memberRepository;
    private final UserRepository userRepository;
    private final TenantAuthorizationService authService;
    private final ProjectRepository projectRepository;
    private final StandaloneFaceActivationGuardService standaloneActivationGuard;
    private final BiometricRiskFusionEngine riskFusionEngine;
    private final TrackBPadProperties trackBPadProperties;

    @Autowired
    public OrganizationController(
            OrganizationRepository organizationRepository,
            OrganizationMemberRepository memberRepository,
            UserRepository userRepository,
            TenantAuthorizationService authService,
            @Autowired(required = false) ProjectRepository projectRepository,
            @Autowired(required = false) StandaloneFaceActivationGuardService standaloneActivationGuard,
            @Autowired(required = false) BiometricRiskFusionEngine riskFusionEngine,
            @Autowired(required = false) TrackBPadProperties trackBPadProperties) {
        this.organizationRepository = organizationRepository;
        this.memberRepository = memberRepository;
        this.userRepository = userRepository;
        this.authService = authService;
        this.projectRepository = projectRepository;
        this.standaloneActivationGuard = standaloneActivationGuard;
        this.riskFusionEngine = riskFusionEngine;
        this.trackBPadProperties = trackBPadProperties;
    }

    public OrganizationController(
            OrganizationRepository organizationRepository,
            OrganizationMemberRepository memberRepository,
            UserRepository userRepository,
            TenantAuthorizationService authService) {
        this(organizationRepository, memberRepository, userRepository, authService, null, null, null, null);
    }

    @GetMapping
    @Transactional(readOnly = true)
    @Operation(summary = "List all organizations the authenticated user belongs to")
    public ResponseEntity<ApiResponse<List<OrganizationSummaryResponse>>> listMyOrganizations(
            @AuthenticationPrincipal SecurityUser principal) {
        List<OrganizationSummaryResponse> orgs = memberRepository.findAllByUserId(principal.getId()).stream()
                .map(m -> {
                    Organization o = m.getOrganization();
                    int projCount = projectRepository != null ? projectRepository.findAllByOrganizationId(o.getId()).size() : 0;
                    int memCount = memberRepository.findAllByOrganizationId(o.getId()).size();
                    return new OrganizationSummaryResponse(
                            o.getId(), o.getName(), o.getSlug(), o.getBillingTier(), o.getStatus(),
                            m.getRole(), projCount, memCount, o.getCreatedAt(), o.getUpdatedAt()
                    );
                })
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Organizations list", orgs));
    }

    @PostMapping
    @Transactional
    @Operation(summary = "Create a new organization")
    public ResponseEntity<ApiResponse<OrganizationResponse>> createOrganization(
            @AuthenticationPrincipal SecurityUser principal,
            @Valid @RequestBody CreateOrganizationRequest req) {

        if (organizationRepository.existsBySlug(req.slug())) {
            throw new BadRequestException("An organization with slug '" + req.slug() + "' already exists");
        }

        User user = userRepository.findById(principal.getId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        Organization org = new Organization(req.name(), req.slug(), req.billingTier());
        org = organizationRepository.save(org);

        // Creator becomes OWNER
        OrganizationMember member = new OrganizationMember(org, user, TenantAuthorizationService.ROLE_OWNER);
        memberRepository.save(member);

        return ResponseEntity.ok(ApiResponse.ok("Organization created", toResponse(org)));
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    @Operation(summary = "Get organization by ID")
    public ResponseEntity<ApiResponse<OrganizationResponse>> getOrganization(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertOrganizationMember(id, principal.getId());
        Organization org = organizationRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found"));
        return ResponseEntity.ok(ApiResponse.ok("Organization details", toResponse(org)));
    }

    @PutMapping("/{id}")
    @Transactional
    @Operation(summary = "Update organization details")
    public ResponseEntity<ApiResponse<OrganizationResponse>> updateOrganization(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody UpdateOrganizationRequest req) {
        authService.assertOrganizationRole(id, principal.getId(), Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        Organization org = organizationRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found"));

        org.setName(req.name());
        if (req.billingTier() != null) org.setBillingTier(req.billingTier());
        if (req.status() != null) org.setStatus(req.status());
        org = organizationRepository.save(org);

        return ResponseEntity.ok(ApiResponse.ok("Organization updated", toResponse(org)));
    }

    @GetMapping("/{id}/members")
    @Transactional(readOnly = true)
    @Operation(summary = "List organization members")
    public ResponseEntity<ApiResponse<List<MemberResponse>>> listMembers(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id) {
        authService.assertOrganizationMember(id, principal.getId());
        List<MemberResponse> members = memberRepository.findAllByOrganizationId(id).stream()
                .map(this::toMemberResponse)
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Members list", members));
    }

    @PostMapping("/{id}/members")
    @Transactional
    @Operation(summary = "Add or invite a member to organization")
    public ResponseEntity<ApiResponse<MemberResponse>> addMember(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody AddMemberRequest req) {
        authService.assertOrganizationRole(id, principal.getId(), Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));

        Organization org = organizationRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found"));
        User targetUser = userRepository.findById(req.userId())
                .orElseThrow(() -> new ResourceNotFoundException("Target user not found"));

        if (memberRepository.existsByOrganizationIdAndUserId(id, req.userId())) {
            throw new BadRequestException("User is already a member of this organization");
        }

        OrganizationMember member = new OrganizationMember(org, targetUser, req.role());
        member = memberRepository.save(member);

        return ResponseEntity.ok(ApiResponse.ok("Member added", toMemberResponse(member)));
    }

    @PostMapping("/{id}/members/invite")
    @Transactional
    @Operation(summary = "Invite or add an existing UMD ID user to organization by email")
    public ResponseEntity<ApiResponse<MemberResponse>> inviteMemberByEmail(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @Valid @RequestBody InviteMemberRequest req) {
        authService.assertOrganizationRole(id, principal.getId(), Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        String normalizedRole = req.role().trim().toUpperCase(Locale.ROOT);
        if (!INVITABLE_ROLES.contains(normalizedRole)) {
            throw new BadRequestException("Invalid role '" + req.role() + "'. Allowed: " + INVITABLE_ROLES);
        }

        Organization org = organizationRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found"));
        String email = req.email().trim().toLowerCase(Locale.ROOT);
        User targetUser = userRepository.findByEmail(email)
                .orElseThrow(() -> new ResourceNotFoundException("No registered UMD ID account found with email: " + email));

        if (memberRepository.existsByOrganizationIdAndUserId(id, targetUser.getId())) {
            throw new BadRequestException("User is already a member of this organization");
        }

        OrganizationMember member = new OrganizationMember(org, targetUser, normalizedRole);
        member.setJoinedAt(Instant.now());
        member = memberRepository.save(member);

        return ResponseEntity.ok(ApiResponse.ok("Team member added via email invite", toMemberResponse(member)));
    }

    @PatchMapping("/{id}/members/{userId}")
    @Transactional
    @Operation(summary = "Update organization member RBAC role")
    public ResponseEntity<ApiResponse<MemberResponse>> updateMemberRole(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID userId,
            @Valid @RequestBody UpdateMemberRoleRequest req) {
        authService.assertOrganizationRole(id, principal.getId(), Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));
        String normalizedRole = req.role().trim().toUpperCase(Locale.ROOT);
        if (!INVITABLE_ROLES.contains(normalizedRole)) {
            throw new BadRequestException("Invalid role '" + req.role() + "'. Allowed: " + INVITABLE_ROLES);
        }

        OrganizationMember member = memberRepository.findByOrganizationIdAndUserId(id, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Member not found in organization"));
        if (TenantAuthorizationService.ROLE_OWNER.equals(member.getRole())) {
            throw new BadRequestException("Cannot change organization owner role");
        }

        member.setRole(normalizedRole);
        member = memberRepository.save(member);
        return ResponseEntity.ok(ApiResponse.ok("Member role updated", toMemberResponse(member)));
    }

    @DeleteMapping("/{id}/members/{userId}")
    @Transactional
    @Operation(summary = "Remove a member from organization")
    public ResponseEntity<ApiResponse<Void>> removeMember(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID id,
            @PathVariable UUID userId) {
        authService.assertOrganizationRole(id, principal.getId(), Set.of(TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN));

        OrganizationMember member = memberRepository.findByOrganizationIdAndUserId(id, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Member not found in organization"));

        if (TenantAuthorizationService.ROLE_OWNER.equals(member.getRole())) {
            throw new BadRequestException("Cannot remove organization owner");
        }

        memberRepository.delete(member);
        return ResponseEntity.ok(ApiResponse.ok("Member removed", null));
    }

    @PatchMapping("/{orgId}/projects/{projId}/policies")
    @Operation(summary = "Stage 4.5: Update project biometric policy via organization scope under standalone activation guard")
    public ResponseEntity<ApiResponse<BiometricPolicyResponse>> patchOrganizationProjectPolicy(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable UUID orgId,
            @PathVariable UUID projId,
            @RequestBody BiometricPolicyUpdateRequest req,
            HttpServletRequest httpRequest) {
        authService.assertProjectBelongsToOrganization(projId, orgId);
        authService.assertProjectAccess(projId, principal.getId(), Set.of(
                TenantAuthorizationService.ROLE_OWNER, TenantAuthorizationService.ROLE_ADMIN,
                TenantAuthorizationService.ROLE_SECURITY_MANAGER
        ));
        if (standaloneActivationGuard == null) {
            throw new IllegalStateException("StandaloneFaceActivationGuardService not wired");
        }
        BiometricPolicyResponse updated = standaloneActivationGuard.updateBiometricPolicy(
                projId, principal.getId(), req, riskFusionEngine, trackBPadProperties,
                httpRequest.getRemoteAddr(), httpRequest.getHeader(HttpHeaders.USER_AGENT));
        return ResponseEntity.ok(ApiResponse.ok("Organization project biometric policy updated", updated));
    }

    private OrganizationResponse toResponse(Organization org) {
        return new OrganizationResponse(
                org.getId(), org.getName(), org.getSlug(), org.getBillingTier(),
                org.getStatus(), org.getCreatedAt(), org.getUpdatedAt()
        );
    }

    private MemberResponse toMemberResponse(OrganizationMember m) {
        return new MemberResponse(
                m.getId(), m.getOrganization().getId(), m.getUser().getId(),
                m.getUser().getEmail(), m.getRole(), m.getInvitedAt(), m.getJoinedAt()
        );
    }
}
