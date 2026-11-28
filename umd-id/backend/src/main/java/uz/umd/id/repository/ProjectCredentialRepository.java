package uz.umd.id.repository;

import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.ProjectCredential;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ProjectCredentialRepository extends JpaRepository<ProjectCredential, UUID> {
    Optional<ProjectCredential> findByClientId(String clientId);
    Optional<ProjectCredential> findBySecretKeyHash(String secretKeyHash);
    @EntityGraph(attributePaths = {"project", "project.organization"})
    Optional<ProjectCredential> findBySecretKeyHashAndRevokedAtIsNull(String secretKeyHash);
    Optional<ProjectCredential> findByClientIdAndRevokedAtIsNull(String clientId);
    List<ProjectCredential> findAllByProjectIdAndRevokedAtIsNull(UUID projectId);
    List<ProjectCredential> findAllByProjectId(UUID projectId);
}
