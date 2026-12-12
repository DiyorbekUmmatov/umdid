package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.FaceProfile;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface FaceProfileRepository extends JpaRepository<FaceProfile, UUID> {
    Optional<FaceProfile> findByUserIdAndRevokedAtIsNull(UUID userId);
    boolean existsByUserIdAndRevokedAtIsNull(UUID userId);

    // Project-scoped multi-tenant queries
    Optional<FaceProfile> findByProjectIdAndUserIdAndRevokedAtIsNull(UUID projectId, UUID userId);
    Optional<FaceProfile> findByIdAndProjectId(UUID id, UUID projectId);
    boolean existsByProjectIdAndUserIdAndRevokedAtIsNull(UUID projectId, UUID userId);
    long countByProjectIdAndRevokedAtIsNull(UUID projectId);

    /** Active profiles made by one engine: the people a 1:N face sign-in can recognise. */
    List<FaceProfile> findByProjectIdAndRevokedAtIsNullAndModelVersion(UUID projectId, String modelVersion);
}
