package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.User;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends JpaRepository<User, UUID> {
    Optional<User> findByEmail(String email);
    Optional<User> findByPhoneNumber(String phoneNumber);
    boolean existsByEmail(String email);
    boolean existsByPhoneNumber(String phoneNumber);

    // Project-scoped multi-tenant queries
    Optional<User> findByProjectIdAndEmail(UUID projectId, String email);
    Optional<User> findByProjectIdAndPhoneNumber(UUID projectId, String phoneNumber);
    Optional<User> findByIdAndProjectId(UUID id, UUID projectId);
    boolean existsByProjectIdAndEmail(UUID projectId, String email);
    boolean existsByProjectIdAndPhoneNumber(UUID projectId, String phoneNumber);
    List<User> findAllByProjectId(UUID projectId);
    long countByProjectId(UUID projectId);
}
