package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.EnabledModule;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface EnabledModuleRepository extends JpaRepository<EnabledModule, UUID> {
    Optional<EnabledModule> findByProjectIdAndModuleName(UUID projectId, String moduleName);
    List<EnabledModule> findAllByProjectIdAndActiveTrue(UUID projectId);
    List<EnabledModule> findAllByProjectId(UUID projectId);
    boolean existsByProjectIdAndModuleNameAndActiveTrue(UUID projectId, String moduleName);
}
