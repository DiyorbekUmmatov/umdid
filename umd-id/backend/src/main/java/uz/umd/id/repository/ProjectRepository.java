package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.Project;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ProjectRepository extends JpaRepository<Project, UUID> {
    Optional<Project> findByIdentifier(String identifier);
    List<Project> findAllByOrganizationId(UUID organizationId);
    Optional<Project> findByIdAndOrganizationId(UUID id, UUID organizationId);
    boolean existsByIdentifier(String identifier);
}
