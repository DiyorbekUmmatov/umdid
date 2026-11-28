package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.PasskeyCredential;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PasskeyCredentialRepository extends JpaRepository<PasskeyCredential, UUID> {
    Optional<PasskeyCredential> findByCredentialId(String credentialId);
    List<PasskeyCredential> findAllByUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(UUID userId);
    long countByUserIdAndRevokedAtIsNull(UUID userId);

    // Project-scoped multi-tenant queries
    Optional<PasskeyCredential> findByProjectIdAndCredentialId(UUID projectId, String credentialId);
    List<PasskeyCredential> findAllByProjectIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(UUID projectId, UUID userId);
    Optional<PasskeyCredential> findByIdAndProjectId(UUID id, UUID projectId);
    long countByProjectIdAndUserIdAndRevokedAtIsNull(UUID projectId, UUID userId);
    long countByProjectIdAndRevokedAtIsNull(UUID projectId);
}
