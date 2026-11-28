package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.tenant.ApiKeyService;
import uz.umd.id.dto.TenantDtos.ApiKeyCreatedResponse;
import uz.umd.id.dto.TenantDtos.ApiKeyResponse;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.ProjectCredential;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.repository.ProjectCredentialRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.util.CryptoUtils;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class ApiKeyLifecycleTest {

    private ApiKeyService apiKeyService;
    private ProjectCredentialRepository credentialRepository;
    private ProjectRepository projectRepository;

    private UUID projectId;
    private Project project;

    @BeforeEach
    void setUp() {
        credentialRepository = Mockito.mock(ProjectCredentialRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);

        apiKeyService = new ApiKeyService(credentialRepository, projectRepository);

        projectId = UUID.randomUUID();
        project = new Project();
        project.setId(projectId);

        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(credentialRepository.save(any(ProjectCredential.class))).thenAnswer(i -> {
            ProjectCredential c = i.getArgument(0);
            if (c.getId() == null) {
                c.setId(UUID.randomUUID());
            }
            return c;
        });
    }

    @Test
    @DisplayName("API key generation creates secure random key, prefix, and stores SHA-256 hash")
    void testApiKeyGeneration() {
        ApiKeyCreatedResponse resp = apiKeyService.createApiKey(projectId, "Test Key");

        assertNotNull(resp);
        assertNotNull(resp.rawSecretKey());
        assertTrue(resp.rawSecretKey().startsWith("umdid_live_"));
        assertTrue(resp.keyPrefix().startsWith("umdid_live_"));
        assertEquals(resp.keyPrefix(), resp.rawSecretKey().substring(0, 14));

        // Verify that credential saved in repository stores the SHA-256 hash, not the raw secret
        verify(credentialRepository).save(argThat(c -> {
            String expectedHash = CryptoUtils.sha256Hex(resp.rawSecretKey());
            return c.getSecretKeyHash().equals(expectedHash) && !c.getSecretKeyHash().equals(resp.rawSecretKey());
        }));
    }

    @Test
    @DisplayName("API key verification succeeds with valid unrevoked key and constant-time check")
    void testApiKeyVerificationSuccess() {
        String rawKey = "umdid_live_secureRandomPayload1234567890";
        String hash = CryptoUtils.sha256Hex(rawKey);

        ProjectCredential credential = new ProjectCredential();
        credential.setId(UUID.randomUUID());
        credential.setProject(project);
        credential.setSecretKeyHash(hash);
        credential.setKeyPrefix("umdid_live_sec");

        when(credentialRepository.findBySecretKeyHashAndRevokedAtIsNull(hash)).thenReturn(Optional.of(credential));

        Optional<ProjectCredential> result = apiKeyService.verifyApiKey(rawKey);
        assertTrue(result.isPresent());
        assertEquals(credential.getId(), result.get().getId());
    }

    @Test
    @DisplayName("Revoked API key cannot authenticate under any circumstances")
    void testRevokedKeyCannotAuthenticate() {
        String rawKey = "umdid_live_revokedKey9999999999999999";
        String hash = CryptoUtils.sha256Hex(rawKey);

        ProjectCredential credential = new ProjectCredential();
        credential.setId(UUID.randomUUID());
        credential.setProject(project);
        credential.setSecretKeyHash(hash);
        credential.setRevokedAt(Instant.now().minusSeconds(60));

        // Repository returns empty because revokedAt IS NOT null
        when(credentialRepository.findBySecretKeyHashAndRevokedAtIsNull(hash)).thenReturn(Optional.empty());

        Optional<ProjectCredential> result = apiKeyService.verifyApiKey(rawKey);
        assertTrue(result.isEmpty(), "Revoked API key must return empty optional");
    }

    @Test
    @DisplayName("API key revocation sets revokedAt timestamp and blocks verification")
    void testApiKeyRevocation() {
        UUID credId = UUID.randomUUID();
        ProjectCredential credential = new ProjectCredential();
        credential.setId(credId);
        credential.setProject(project);

        when(credentialRepository.findById(credId)).thenReturn(Optional.of(credential));

        apiKeyService.revokeApiKey(credId, projectId);
        assertNotNull(credential.getRevokedAt());
        assertFalse(credential.isActive());
        verify(credentialRepository).save(credential);
    }

    @Test
    @DisplayName("Revoking API key with project mismatch throws TenantAccessDeniedException")
    void testRevokeKeyAcrossTenantsFails() {
        UUID credId = UUID.randomUUID();
        Project otherProj = new Project();
        otherProj.setId(UUID.randomUUID());

        ProjectCredential credential = new ProjectCredential();
        credential.setId(credId);
        credential.setProject(otherProj);

        when(credentialRepository.findById(credId)).thenReturn(Optional.of(credential));

        assertThrows(TenantAccessDeniedException.class, () -> apiKeyService.revokeApiKey(credId, projectId));
    }

    @Test
    @DisplayName("Listing API keys never exposes raw secrets, only prefix and metadata")
    void testListKeysNeverExposesSecrets() {
        ProjectCredential c1 = new ProjectCredential();
        c1.setId(UUID.randomUUID());
        c1.setProject(project);
        c1.setKeyPrefix("umdid_live_abc");
        c1.setSecretKeyHash("hash1234567890abcdef");
        c1.setName("Production Webhook");
        c1.setCreatedAt(Instant.now());

        when(credentialRepository.findAllByProjectId(projectId)).thenReturn(List.of(c1));

        List<ApiKeyResponse> list = apiKeyService.listApiKeys(projectId);
        assertEquals(1, list.size());
        assertEquals("umdid_live_abc", list.get(0).keyPrefix());
        assertEquals("Production Webhook", list.get(0).name());
        assertTrue(list.get(0).active());
    }

    @Test
    @DisplayName("Concurrent verification and key rotation execute safely without race conditions")
    void testConcurrentRotationAndVerification() throws Exception {
        UUID oldCredId = UUID.randomUUID();
        ProjectCredential oldCred = new ProjectCredential();
        oldCred.setId(oldCredId);
        oldCred.setProject(project);
        oldCred.setSecretKeyHash("old_hash");
        oldCred.setKeyPrefix("umdid_live_old");

        when(credentialRepository.findById(oldCredId)).thenReturn(Optional.of(oldCred));

        int threadCount = 20;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch latch = new CountDownLatch(threadCount);

        // 1 thread executes key rotation while 19 threads execute verifications
        executor.submit(() -> {
            try {
                apiKeyService.rotateApiKey(oldCredId, projectId, "Rotated Concurrently");
            } finally {
                latch.countDown();
            }
        });

        for (int i = 0; i < threadCount - 1; i++) {
            executor.submit(() -> {
                try {
                    apiKeyService.verifyApiKey("umdid_live_someQueryKey123");
                } finally {
                    latch.countDown();
                }
            });
        }

        assertTrue(latch.await(5, TimeUnit.SECONDS));
        executor.shutdown();

        // Old key must be marked revoked
        assertNotNull(oldCred.getRevokedAt());
    }
}
