package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.SecurityEvent;

import java.util.List;
import java.util.UUID;

@Repository
public interface SecurityEventRepository extends JpaRepository<SecurityEvent, UUID> {
    List<SecurityEvent> findTop30ByUserIdOrderByCreatedAtDesc(UUID userId);
    long countByProjectIdAndCreatedAtAfter(UUID projectId, java.time.Instant after);
    long countByProjectIdAndSeverityInAndCreatedAtAfter(UUID projectId, List<String> severities, java.time.Instant after);
    List<SecurityEvent> findTop30ByProjectIdOrderByCreatedAtDesc(UUID projectId);
}
