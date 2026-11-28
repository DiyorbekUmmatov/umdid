package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.AuthSession;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface AuthSessionRepository extends JpaRepository<AuthSession, UUID> {
    Optional<AuthSession> findBySessionTokenHash(String tokenHash);
    List<AuthSession> findAllByUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(UUID userId);

    // Project-scoped multi-tenant queries
    Optional<AuthSession> findByProjectIdAndSessionTokenHash(UUID projectId, String tokenHash);
    List<AuthSession> findAllByProjectIdAndUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(UUID projectId, UUID userId);
    Optional<AuthSession> findByIdAndProjectId(UUID id, UUID projectId);
    List<AuthSession> findAllByTokenFamilyIdAndRevokedAtIsNull(UUID tokenFamilyId);
    long countByProjectIdAndRevokedAtIsNull(UUID projectId);
    List<AuthSession> findTop30ByProjectIdAndRevokedAtIsNullOrderByLastActiveAtDesc(UUID projectId);
}
