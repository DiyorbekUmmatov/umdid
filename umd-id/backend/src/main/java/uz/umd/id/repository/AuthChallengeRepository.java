package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.AuthChallenge;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface AuthChallengeRepository extends JpaRepository<AuthChallenge, UUID> {
    Optional<AuthChallenge> findFirstByChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(String challengeType, UUID userId);
    Optional<AuthChallenge> findFirstByChallengeTypeAndEmailAndUsedAtIsNullOrderByCreatedAtDesc(String challengeType, String email);
    Optional<AuthChallenge> findByChallenge(String challenge);

    // Project-scoped multi-tenant queries
    Optional<AuthChallenge> findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(UUID projectId, String challengeType, UUID userId);
    Optional<AuthChallenge> findFirstByProjectIdAndChallengeTypeAndEmailAndUsedAtIsNullOrderByCreatedAtDesc(UUID projectId, String challengeType, String email);
    Optional<AuthChallenge> findByProjectIdAndChallenge(UUID projectId, String challenge);

    /**
     * Atomically consumes a challenge in a single update statement.
     * Returns 1 if consumed successfully, or 0 if the challenge was already consumed or expired.
     */
    @Modifying
    @Query("UPDATE AuthChallenge c SET c.usedAt = :usedAt WHERE c.id = :id AND c.usedAt IS NULL AND c.expiresAt > :now")
    int consumeChallengeAtomically(@Param("id") UUID id, @Param("usedAt") Instant usedAt, @Param("now") Instant now);

    @Modifying
    @Query("UPDATE AuthChallenge c SET c.usedAt = :usedAt, c.consumptionContext = :context " +
           "WHERE c.id = :id AND c.project.id = :projectId AND c.usedAt IS NULL AND c.expiresAt > :now")
    int consumeChallengeAtomically(
            @Param("id") UUID id,
            @Param("projectId") UUID projectId,
            @Param("usedAt") Instant usedAt,
            @Param("now") Instant now,
            @Param("context") String context);

    /**
     * Autonomous atomic consumption in an independent transaction.
     * Uses PostgreSQL clock_timestamp() evaluated exactly once in a subquery:
     * - Captures single authoritative DB instant in (SELECT clock_timestamp() AS ts) t.
     * - Reuses exact captured t.ts for both used_at assignment and expires_at > t.ts validation.
     * - Preserves atomic single-use and unconsumed check (used_at IS NULL).
     * - Strictly enforces tenant, project, user, ceremony, session, origin, and rpId equality.
     */
    @Modifying
    @Query(value = """
        UPDATE auth_challenges c
        SET used_at = t.ts,
            consumption_context = :context
        FROM (SELECT clock_timestamp() AS ts) t
        WHERE c.id = :id
          AND c.project_id = :projectId
          AND c.tenant_id = :tenantId
          AND c.user_id = :userId
          AND c.challenge_type = :ceremonyType
          AND c.session_id = :sessionId
          AND c.origin = :origin
          AND c.rp_id = :rpId
          AND c.used_at IS NULL
          AND c.expires_at > t.ts
    """, nativeQuery = true)
    int consumeChallengeAutonomous(
            @Param("id") UUID id,
            @Param("tenantId") UUID tenantId,
            @Param("projectId") UUID projectId,
            @Param("userId") UUID userId,
            @Param("ceremonyType") String ceremonyType,
            @Param("sessionId") String sessionId,
            @Param("origin") String origin,
            @Param("rpId") String rpId,
            @Param("context") String context);

    /**
     * @deprecated Deprecated 7-parameter autonomous consumption is unsafe because it omits
     * mandatory origin and rpId validation. Disabled to prevent security context bypass.
     */
    @Deprecated(forRemoval = true)
    default int consumeChallengeAutonomous(
            UUID id, UUID tenantId, UUID projectId, UUID userId,
            String ceremonyType, String sessionId, String context) {
        throw new UnsupportedOperationException(
                "Deprecated 7-parameter consumeChallengeAutonomous is disabled to prevent security context bypass. " +
                "Use 9-parameter overload with explicit origin and rpId."
        );
    }
}
