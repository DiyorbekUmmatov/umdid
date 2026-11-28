package uz.umd.id.core.tenant;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.OrganizationMember;
import uz.umd.id.entity.Project;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.repository.OrganizationMemberRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;

import java.util.Set;
import java.util.UUID;

@Service
public class TenantAuthorizationService {

    private static final Logger log = LoggerFactory.getLogger(TenantAuthorizationService.class);

    public static final String ROLE_OWNER = "OWNER";
    public static final String ROLE_ADMIN = "ADMIN";
    public static final String ROLE_DEVELOPER = "DEVELOPER";
    public static final String ROLE_SECURITY_MANAGER = "SECURITY_MANAGER";
    public static final String ROLE_AUDITOR = "AUDITOR";

    private final OrganizationRepository organizationRepository;
    private final OrganizationMemberRepository memberRepository;
    private final ProjectRepository projectRepository;

    public TenantAuthorizationService(
            OrganizationRepository organizationRepository,
            OrganizationMemberRepository memberRepository,
            ProjectRepository projectRepository) {
        this.organizationRepository = organizationRepository;
        this.memberRepository = memberRepository;
        this.projectRepository = projectRepository;
    }

    @Transactional(readOnly = true)
    public OrganizationMember assertOrganizationMember(UUID organizationId, UUID userId) {
        return memberRepository.findByOrganizationIdAndUserId(organizationId, userId)
                .orElseThrow(() -> new TenantAccessDeniedException("User is not a member of organization: " + organizationId));
    }

    @Transactional(readOnly = true)
    public OrganizationMember assertOrganizationRole(UUID organizationId, UUID userId, Set<String> allowedRoles) {
        OrganizationMember member = assertOrganizationMember(organizationId, userId);
        String role = member.getRole();

        // OWNER always has full authorization
        if (ROLE_OWNER.equals(role)) {
            return member;
        }

        // ADMIN has administrative, developer, security, and audit privileges
        if (ROLE_ADMIN.equals(role) && (allowedRoles.contains(ROLE_ADMIN) || allowedRoles.contains(ROLE_DEVELOPER) || allowedRoles.contains(ROLE_SECURITY_MANAGER) || allowedRoles.contains(ROLE_AUDITOR))) {
            return member;
        }

        if (allowedRoles.contains(role)) {
            return member;
        }

        log.warn("Access denied: User {} has role {} but operation requires one of {}", userId, role, allowedRoles);
        throw new TenantAccessDeniedException("Insufficient organization permissions. Required: " + allowedRoles);
    }

    @Transactional(readOnly = true)
    public Project assertProjectBelongsToOrganization(UUID projectId, UUID organizationId) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));

        if (!project.getOrganization().getId().equals(organizationId)) {
            log.warn("Cross-tenant isolation violation: Project {} does not belong to Organization {}", projectId, organizationId);
            throw new TenantAccessDeniedException("Project does not belong to specified organization");
        }
        return project;
    }

    @Transactional(readOnly = true)
    public OrganizationMember assertProjectAccess(UUID projectId, UUID userId, Set<String> allowedRoles) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));

        UUID orgId = project.getOrganization().getId();
        return assertOrganizationRole(orgId, userId, allowedRoles);
    }
}
