package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.LoginHistory;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface LoginHistoryRepository extends JpaRepository<LoginHistory, UUID> {
    List<LoginHistory> findTop30ByUserIdOrderByCreatedAtDesc(UUID userId);
    Optional<LoginHistory> findFirstByUserIdAndSuccessTrueOrderByCreatedAtDesc(UUID userId);
    long countByUserIdAndSuccessFalseAndCreatedAtAfter(UUID userId, Instant after);
    long countByIpAddressAndSuccessFalseAndCreatedAtAfter(String ipAddress, Instant after);
    long countByEmailAttemptedAndSuccessFalseAndCreatedAtAfter(String emailAttempted, Instant after);
    boolean existsByUserIdAndSuccessTrue(UUID userId);
    long countByProjectIdAndCreatedAtAfter(UUID projectId, Instant after);
    long countByProjectIdAndSuccessTrueAndCreatedAtAfter(UUID projectId, Instant after);
    long countByProjectIdAndSuccessFalseAndCreatedAtAfter(UUID projectId, Instant after);
    List<LoginHistory> findTop30ByProjectIdOrderByCreatedAtDesc(UUID projectId);
}
