package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.OrganizationMember;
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

class OrganizationAuthorizationTest {

    private TenantAuthorizationService authService;
    private OrganizationMemberRepository memberRepository;

    private UUID orgId;
    private UUID ownerId;
    private UUID adminId;
    private UUID devId;
    private UUID auditorId;

    @BeforeEach
    void setUp() {
        OrganizationRepository organizationRepository = Mockito.mock(OrganizationRepository.class);
        memberRepository = Mockito.mock(OrganizationMemberRepository.class);
        ProjectRepository projectRepository = Mockito.mock(ProjectRepository.class);

        authService = new TenantAuthorizationService(organizationRepository, memberRepository, projectRepository);

        orgId = UUID.randomUUID();
        ownerId = UUID.randomUUID();
        adminId = UUID.randomUUID();
        devId = UUID.randomUUID();
        auditorId = UUID.randomUUID();

        Organization org = new Organization("Fintech UZ", "fintech-uz", "ENTERPRISE");
        org.setId(orgId);

        User uOwner = new User("owner@fintech.uz", null, "pwd");
        uOwner.setId(ownerId);
        User uAdmin = new User("admin@fintech.uz", null, "pwd");
        uAdmin.setId(adminId);
        User uDev = new User("dev@fintech.uz", null, "pwd");
        uDev.setId(devId);
        User uAuditor = new User("auditor@fintech.uz", null, "pwd");
        uAuditor.setId(auditorId);

        when(memberRepository.findByOrganizationIdAndUserId(orgId, ownerId))
                .thenReturn(Optional.of(new OrganizationMember(org, uOwner, TenantAuthorizationService.ROLE_OWNER)));
        when(memberRepository.findByOrganizationIdAndUserId(orgId, adminId))
                .thenReturn(Optional.of(new OrganizationMember(org, uAdmin, TenantAuthorizationService.ROLE_ADMIN)));
        when(memberRepository.findByOrganizationIdAndUserId(orgId, devId))
                .thenReturn(Optional.of(new OrganizationMember(org, uDev, TenantAuthorizationService.ROLE_DEVELOPER)));
        when(memberRepository.findByOrganizationIdAndUserId(orgId, auditorId))
                .thenReturn(Optional.of(new OrganizationMember(org, uAuditor, TenantAuthorizationService.ROLE_AUDITOR)));
    }

    @Test
    @DisplayName("OWNER has authorization across all roles")
    void testOwnerHasSuperuserAccess() {
        assertDoesNotThrow(() -> authService.assertOrganizationRole(orgId, ownerId, Set.of(TenantAuthorizationService.ROLE_OWNER)));
        assertDoesNotThrow(() -> authService.assertOrganizationRole(orgId, ownerId, Set.of(TenantAuthorizationService.ROLE_ADMIN)));
        assertDoesNotThrow(() -> authService.assertOrganizationRole(orgId, ownerId, Set.of(TenantAuthorizationService.ROLE_SECURITY_MANAGER)));
    }

    @Test
    @DisplayName("ADMIN has administrative and developer permissions but cannot claim OWNER-exclusive rights")
    void testAdminPermissions() {
        assertDoesNotThrow(() -> authService.assertOrganizationRole(orgId, adminId, Set.of(TenantAuthorizationService.ROLE_ADMIN)));
        assertDoesNotThrow(() -> authService.assertOrganizationRole(orgId, adminId, Set.of(TenantAuthorizationService.ROLE_DEVELOPER)));
        assertThrows(TenantAccessDeniedException.class, () ->
                authService.assertOrganizationRole(orgId, adminId, Set.of(TenantAuthorizationService.ROLE_OWNER)));
    }

    @Test
    @DisplayName("AUDITOR cannot perform actions requiring ADMIN or DEVELOPER roles")
    void testAuditorDeniedMutationOperations() {
        assertDoesNotThrow(() -> authService.assertOrganizationRole(orgId, auditorId, Set.of(TenantAuthorizationService.ROLE_AUDITOR)));
        assertThrows(TenantAccessDeniedException.class, () ->
                authService.assertOrganizationRole(orgId, auditorId, Set.of(TenantAuthorizationService.ROLE_DEVELOPER)));
        assertThrows(TenantAccessDeniedException.class, () ->
                authService.assertOrganizationRole(orgId, auditorId, Set.of(TenantAuthorizationService.ROLE_ADMIN)));
    }

    @Test
    @DisplayName("DEVELOPER cannot perform actions requiring ADMIN or OWNER roles")
    void testDeveloperDeniedAdminOperations() {
        assertThrows(TenantAccessDeniedException.class, () ->
                authService.assertOrganizationRole(orgId, devId, Set.of(TenantAuthorizationService.ROLE_ADMIN)));
    }
}
