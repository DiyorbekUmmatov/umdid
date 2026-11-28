package uz.umd.id;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.core.tenant.ApiKeyService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.dto.TenantDtos.ApiKeyCreatedResponse;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.OrganizationMember;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.repository.OrganizationMemberRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.CryptoUtils;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * TenantPostgresIntegrationTest
 * End-to-end integration test validating multi-tenant isolation,
 * API key lifecycle, and RBAC directly against real PostgreSQL 16.8.
 */
@SpringBootTest
class TenantPostgresIntegrationTest {

    @Autowired
    private OrganizationRepository organizationRepository;

    @Autowired
    private OrganizationMemberRepository memberRepository;

    @Autowired
    private ProjectRepository projectRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private ApiKeyService apiKeyService;

    @Autowired
    private TenantAuthorizationService authService;

    @Test
    @Transactional
    @DisplayName("Real PostgreSQL: Cross-tenant data isolation and API key persistence verified")
    void testRealPostgresTenantIsolationAndApiKeyPersistence() {
        // 1. Create Tenant Alpha
        Organization orgAlpha = new Organization("Alpha Corp", "alpha-" + UUID.randomUUID().toString().substring(0, 8), "ENTERPRISE");
        orgAlpha = organizationRepository.save(orgAlpha);

        Project projAlpha = new Project(orgAlpha, "Alpha Prod", "alpha-prod-" + UUID.randomUUID().toString().substring(0, 8), "DEVELOPMENT");
        projAlpha = projectRepository.save(projAlpha);

        User userAlpha = new User("admin@alpha.uz", null, "pwdHash123");
        userAlpha.setProject(projAlpha);
        userAlpha = userRepository.save(userAlpha);

        OrganizationMember memberAlpha = new OrganizationMember(orgAlpha, userAlpha, TenantAuthorizationService.ROLE_OWNER);
        memberRepository.save(memberAlpha);

        // 2. Create Tenant Beta
        Organization orgBeta = new Organization("Beta Corp", "beta-" + UUID.randomUUID().toString().substring(0, 8), "PRO");
        orgBeta = organizationRepository.save(orgBeta);

        Project projBeta = new Project(orgBeta, "Beta Prod", "beta-prod-" + UUID.randomUUID().toString().substring(0, 8), "DEVELOPMENT");
        projBeta = projectRepository.save(projBeta);

        User userBeta = new User("developer@beta.uz", null, "pwdHash456");
        userBeta.setProject(projBeta);
        userBeta = userRepository.save(userBeta);

        OrganizationMember memberBeta = new OrganizationMember(orgBeta, userBeta, TenantAuthorizationService.ROLE_DEVELOPER);
        memberRepository.save(memberBeta);

        // 3. Database Isolation: Project-scoped queries strictly partition data
        List<User> alphaUsers = userRepository.findAllByProjectId(projAlpha.getId());
        assertEquals(1, alphaUsers.size());
        assertEquals("admin@alpha.uz", alphaUsers.get(0).getEmail());

        List<User> betaUsers = userRepository.findAllByProjectId(projBeta.getId());
        assertEquals(1, betaUsers.size());
        assertEquals("developer@beta.uz", betaUsers.get(0).getEmail());

        // Alpha project query never returns Beta users
        assertFalse(userRepository.existsByProjectIdAndEmail(projAlpha.getId(), "developer@beta.uz"));

        final UUID finalAlphaProjId = projAlpha.getId();
        final UUID finalBetaUserId = userBeta.getId();
        final UUID finalAlphaUserId = userAlpha.getId();

        // 4. Authorization Service: Cross-tenant access is rejected with HTTP 403 / TenantAccessDeniedException
        assertThrows(TenantAccessDeniedException.class, () -> {
            authService.assertProjectAccess(finalAlphaProjId, finalBetaUserId, Set.of(TenantAuthorizationService.ROLE_DEVELOPER));
        });

        // Legitimate access succeeds
        assertDoesNotThrow(() -> {
            authService.assertProjectAccess(finalAlphaProjId, finalAlphaUserId, Set.of(TenantAuthorizationService.ROLE_OWNER));
        });

        // 5. API Key Lifecycle against real PostgreSQL
        ApiKeyCreatedResponse apiKey = apiKeyService.createApiKey(projAlpha.getId(), "Alpha Live API Key");
        assertNotNull(apiKey.rawSecretKey());
        assertTrue(apiKey.rawSecretKey().startsWith("umdid_live_"));

        // Verify SHA-256 hash was persisted, NOT raw key
        var verifiedOpt = apiKeyService.verifyApiKey(apiKey.rawSecretKey());
        assertTrue(verifiedOpt.isPresent());
        assertEquals(apiKey.keyPrefix(), verifiedOpt.get().getKeyPrefix());
        assertEquals(CryptoUtils.sha256Hex(apiKey.rawSecretKey()), verifiedOpt.get().getSecretKeyHash());

        // Revoke key
        apiKeyService.revokeApiKey(apiKey.id(), projAlpha.getId());
        assertTrue(apiKeyService.verifyApiKey(apiKey.rawSecretKey()).isEmpty(), "Revoked key must not authenticate in real DB");
    }
}
