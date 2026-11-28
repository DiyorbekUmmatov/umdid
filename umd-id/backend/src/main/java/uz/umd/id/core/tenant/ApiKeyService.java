package uz.umd.id.core.tenant;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.dto.TenantDtos.*;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.ProjectCredential;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.repository.ProjectCredentialRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.util.CryptoUtils;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class ApiKeyService {

    private static final Logger log = LoggerFactory.getLogger(ApiKeyService.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final String KEY_PREFIX = "umdid_live_";

    private final ProjectCredentialRepository credentialRepository;
    private final ProjectRepository projectRepository;

    public ApiKeyService(ProjectCredentialRepository credentialRepository, ProjectRepository projectRepository) {
        this.credentialRepository = credentialRepository;
        this.projectRepository = projectRepository;
    }

    @Transactional
    public ApiKeyCreatedResponse createApiKey(UUID projectId, String keyName) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));

        // 1. Generate 32 bytes cryptographically secure random secret
        byte[] randomBytes = new byte[32];
        SECURE_RANDOM.nextBytes(randomBytes);
        String secretComponent = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
        String rawSecretKey = KEY_PREFIX + secretComponent;

        // 2. Client ID
        byte[] clientIdBytes = new byte[8];
        SECURE_RANDOM.nextBytes(clientIdBytes);
        String clientId = "umd_client_" + Base64.getUrlEncoder().withoutPadding().encodeToString(clientIdBytes);

        // 3. Key prefix for identification (first 14 chars, e.g. umdid_live_xxxx)
        String prefix = rawSecretKey.substring(0, Math.min(14, rawSecretKey.length()));

        // 4. SHA-256 hash for secure at-rest storage
        String secretKeyHash = CryptoUtils.sha256Hex(rawSecretKey);

        ProjectCredential credential = new ProjectCredential();
        credential.setProject(project);
        credential.setClientId(clientId);
        credential.setSecretKeyHash(secretKeyHash);
        credential.setKeyPrefix(prefix);
        credential.setName(keyName != null && !keyName.isBlank() ? keyName : "API Key");
        credential.setCreatedAt(Instant.now());

        credentialRepository.save(credential);
        log.info("Created new API key for project {}, prefix: {}", projectId, prefix);

        // rawSecretKey is returned ONLY in this response
        return new ApiKeyCreatedResponse(
                credential.getId(),
                project.getId(),
                credential.getClientId(),
                credential.getKeyPrefix(),
                credential.getName(),
                credential.getCreatedAt(),
                rawSecretKey
        );
    }

    @Transactional(readOnly = true)
    public Optional<ProjectCredential> verifyApiKey(String rawApiKey) {
        if (rawApiKey == null || !rawApiKey.startsWith(KEY_PREFIX)) {
            return Optional.empty();
        }
        String computedHash = CryptoUtils.sha256Hex(rawApiKey.trim());
        Optional<ProjectCredential> credentialOpt = credentialRepository.findBySecretKeyHashAndRevokedAtIsNull(computedHash);
        if (credentialOpt.isEmpty()) {
            return Optional.empty();
        }
        ProjectCredential credential = credentialOpt.get();
        // Constant-time hash verification to defend against timing side-channel attacks
        if (!CryptoUtils.constantTimeEquals(computedHash, credential.getSecretKeyHash())) {
            log.warn("Constant-time hash comparison failed for API key prefix: {}", credential.getKeyPrefix());
            return Optional.empty();
        }
        if (credential.getRevokedAt() != null) {
            return Optional.empty();
        }
        return Optional.of(credential);
    }

    @Transactional
    public void revokeApiKey(UUID credentialId, UUID projectId) {
        ProjectCredential credential = credentialRepository.findById(credentialId)
                .orElseThrow(() -> new ResourceNotFoundException("API Key not found"));

        if (!credential.getProject().getId().equals(projectId)) {
            throw new TenantAccessDeniedException("Credential does not belong to specified project");
        }

        if (credential.getRevokedAt() != null) {
            log.warn("API Key {} already revoked", credentialId);
            return;
        }

        credential.setRevokedAt(Instant.now());
        credentialRepository.save(credential);
        log.info("Revoked API key: {} for project: {}", credentialId, projectId);
    }

    @Transactional
    public ApiKeyCreatedResponse rotateApiKey(UUID oldCredentialId, UUID projectId, String newKeyName) {
        revokeApiKey(oldCredentialId, projectId);
        return createApiKey(projectId, newKeyName != null ? newKeyName : "Rotated API Key");
    }

    @Transactional(readOnly = true)
    public List<ApiKeyResponse> listApiKeys(UUID projectId) {
        return credentialRepository.findAllByProjectId(projectId).stream()
                .map(c -> new ApiKeyResponse(
                        c.getId(),
                        c.getProject().getId(),
                        c.getClientId(),
                        c.getKeyPrefix(),
                        c.getName(),
                        c.getCreatedAt(),
                        c.getRevokedAt(),
                        c.isActive()
                ))
                .toList();
    }
}
