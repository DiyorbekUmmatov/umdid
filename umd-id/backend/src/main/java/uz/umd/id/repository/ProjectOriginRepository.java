package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.ProjectOrigin;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ProjectOriginRepository extends JpaRepository<ProjectOrigin, UUID> {
    List<ProjectOrigin> findAllByProjectId(UUID projectId);
    Optional<ProjectOrigin> findByProjectIdAndOriginUrl(UUID projectId, String originUrl);
    boolean existsByProjectIdAndOriginUrl(UUID projectId, String originUrl);
    void deleteByProjectIdAndOriginUrl(UUID projectId, String originUrl);
}
