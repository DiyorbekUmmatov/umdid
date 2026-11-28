package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.PadConsumedAssessment;

import java.time.Instant;
import java.util.UUID;

@Repository
public interface PadConsumedAssessmentRepository extends JpaRepository<PadConsumedAssessment, UUID> {

    /**
     * Atomically registers a PAD assessment consumption in PostgreSQL using an INSERT ON CONFLICT DO NOTHING.
     * Returns 1 if this instance successfully consumed the assessment, or 0 if it was already consumed
     * by any instance across the cluster (replay detected).
     */
    @Modifying(clearAutomatically = true)
    @Transactional
    @Query(value = "INSERT INTO pad_consumed_assessments (assessment_id, provider_id, tenant_id, project_id, consumed_at, expires_at) " +
                   "VALUES (:assessmentId, :providerId, :tenantId, :projectId, CURRENT_TIMESTAMP, :expiresAt) " +
                   "ON CONFLICT (assessment_id) DO NOTHING", nativeQuery = true)
    int insertIfUnconsumed(
            @Param("assessmentId") UUID assessmentId,
            @Param("providerId") String providerId,
            @Param("tenantId") UUID tenantId,
            @Param("projectId") UUID projectId,
            @Param("expiresAt") Instant expiresAt);
}
