package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.RecoveryAttempt;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

@Repository
public interface RecoveryAttemptRepository extends JpaRepository<RecoveryAttempt, UUID> {

    long countByIpAddressAndSuccessFalseAndCreatedAtAfter(String ipAddress, Instant after);

    long countByEmailAttemptedAndSuccessFalseAndCreatedAtAfter(String emailAttempted, Instant after);

    long countByProjectIdAndIpAddressAndSuccessFalseAndCreatedAtAfter(UUID projectId, String ipAddress, Instant after);

    long countByProjectIdAndEmailAttemptedAndSuccessFalseAndCreatedAtAfter(UUID projectId, String emailAttempted, Instant after);

    long countByAttemptTypeInAndEmailAttemptedAndCreatedAtAfter(
            Collection<String> attemptTypes, String emailAttempted, Instant after);

    long countByAttemptTypeInAndIpAddressAndCreatedAtAfter(
            Collection<String> attemptTypes, String ipAddress, Instant after);

    long countByProjectIdAndAttemptTypeInAndEmailAttemptedAndCreatedAtAfter(
            UUID projectId, Collection<String> attemptTypes, String emailAttempted, Instant after);

    long countByProjectIdAndAttemptTypeInAndIpAddressAndCreatedAtAfter(
            UUID projectId, Collection<String> attemptTypes, String ipAddress, Instant after);

    long countByUserIdAndAttemptTypeAndCreatedAtAfter(UUID userId, String attemptType, Instant after);

    List<RecoveryAttempt> findTop30ByUserIdOrderByCreatedAtDesc(UUID userId);
}
