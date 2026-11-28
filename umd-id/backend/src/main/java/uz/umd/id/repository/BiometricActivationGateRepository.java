package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import uz.umd.id.entity.BiometricActivationGate;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface BiometricActivationGateRepository extends JpaRepository<BiometricActivationGate, UUID> {

    Optional<BiometricActivationGate> findTopByProjectIdAndActiveTrueAndExpiresAtAfterOrderByEvaluatedAtDesc(
            UUID projectId,
            Instant now);

    boolean existsByProjectIdAndEvaluationRunId(UUID projectId, String evaluationRunId);

    boolean existsByPayloadDigestSha256(String payloadDigestSha256);

    @Modifying
    @Query("UPDATE BiometricActivationGate g SET g.active = false WHERE g.project.id = :projectId AND g.active = true")
    int deactivateAllForProject(@Param("projectId") UUID projectId);
}
