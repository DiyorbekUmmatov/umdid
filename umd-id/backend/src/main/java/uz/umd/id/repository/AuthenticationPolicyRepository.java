package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.AuthenticationPolicy;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface AuthenticationPolicyRepository extends JpaRepository<AuthenticationPolicy, UUID> {
    Optional<AuthenticationPolicy> findByProjectId(UUID projectId);
}
