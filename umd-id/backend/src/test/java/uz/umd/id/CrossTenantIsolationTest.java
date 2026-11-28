package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.OrganizationMember;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.repository.OrganizationMemberRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

class CrossTenantIsolationTest {

    private TenantAuthorizationService authService;
    private OrganizationRepository organizationRepository;
    private OrganizationMemberRepository memberRepository;
    private ProjectRepository projectRepository;

    private UUID tenantAOrgId;
    private UUID tenantBOrgId;
    private UUID tenantAProjectId;
    private UUID tenantBProjectId;
    private UUID userTenantA;
    private UUID userTenantB;

    @BeforeEach
    void setUp() {
        organizationRepository = Mockito.mock(OrganizationRepository.class);
        memberRepository = Mockito.mock(OrganizationMemberRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);

        authService = new TenantAuthorizationService(organizationRepository, memberRepository, projectRepository);

        tenantAOrgId = UUID.randomUUID();
        tenantBOrgId = UUID.randomUUID();
        tenantAProjectId = UUID.randomUUID();
        tenantBProjectId = UUID.randomUUID();
        userTenantA = UUID.randomUUID();
        userTenantB = UUID.randomUUID();

        Organization orgA = new Organization("Tenant A Corp", "tenant-a", "ENTERPRISE");
        orgA.setId(tenantAOrgId);

        Organization orgB = new Organization("Tenant B Corp", "tenant-b", "PRO");
        orgB.setId(tenantBOrgId);

        Project projA = new Project(orgA, "Project A", "proj-a", "PRODUCTION");
        projA.setId(tenantAProjectId);

        Project projB = new Project(orgB, "Project B", "proj-b", "PRODUCTION");
        projB.setId(tenantBProjectId);

        User uA = new User("admin@tenanta.com", null, "pwd");
        uA.setId(userTenantA);

        User uB = new User("admin@tenantb.com", null, "pwd");
        uB.setId(userTenantB);

        OrganizationMember memberA = new OrganizationMember(orgA, uA, TenantAuthorizationService.ROLE_OWNER);
        OrganizationMember memberB = new OrganizationMember(orgB, uB, TenantAuthorizationService.ROLE_DEVELOPER);

        when(projectRepository.findById(tenantAProjectId)).thenReturn(Optional.of(projA));
        when(projectRepository.findById(tenantBProjectId)).thenReturn(Optional.of(projB));

        when(memberRepository.findByOrganizationIdAndUserId(tenantAOrgId, userTenantA)).thenReturn(Optional.of(memberA));
        when(memberRepository.findByOrganizationIdAndUserId(tenantBOrgId, userTenantB)).thenReturn(Optional.of(memberB));

        // Cross-tenant queries return empty
        when(memberRepository.findByOrganizationIdAndUserId(tenantAOrgId, userTenantB)).thenReturn(Optional.empty());
        when(memberRepository.findByOrganizationIdAndUserId(tenantBOrgId, userTenantA)).thenReturn(Optional.empty());
    }

    @Test
    @DisplayName("User from Tenant B is strictly forbidden from accessing Tenant A's project")
    void testTenantBCannotAccessTenantAProject() {
        assertThrows(TenantAccessDeniedException.class, () -> {
            authService.assertProjectAccess(tenantAProjectId, userTenantB, Set.of(TenantAuthorizationService.ROLE_DEVELOPER));
        });
    }

    @Test
    @DisplayName("User from Tenant A is strictly forbidden from accessing Tenant B's organization")
    void testTenantACannotAccessTenantBOrganization() {
        assertThrows(TenantAccessDeniedException.class, () -> {
            authService.assertOrganizationMember(tenantBOrgId, userTenantA);
        });
    }

    @Test
    @DisplayName("Project belonging to Tenant A is rejected when asserted against Tenant B organization")
    void testProjectOrganizationMismatchThrowsException() {
        assertThrows(TenantAccessDeniedException.class, () -> {
            authService.assertProjectBelongsToOrganization(tenantAProjectId, tenantBOrgId);
        });
    }

    @Test
    @DisplayName("Legitimate tenant owner can access own project")
    void testTenantACanAccessOwnProject() {
        assertDoesNotThrow(() -> {
            authService.assertProjectAccess(tenantAProjectId, userTenantA, Set.of(TenantAuthorizationService.ROLE_OWNER));
        });
    }
}
