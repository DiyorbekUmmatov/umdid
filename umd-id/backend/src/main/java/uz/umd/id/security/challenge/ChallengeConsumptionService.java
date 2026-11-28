package uz.umd.id.security.challenge;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.repository.AuthChallengeRepository;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * ChallengeConsumptionService
 *
 * Dedicated Spring service providing isolated, independent transactional consumption
 * for authentication and enrollment challenges.
 *
 * Key guarantees:
 * - Runs with Propagation.REQUIRES_NEW to isolate challenge consumption in a distinct
 *   physical transaction.
 * - Challenge state is committed to PostgreSQL immediately BEFORE downstream PAD or
 *   biometric inference begins.
 * - Subsequent exceptions (e.g., PAD spoof detection, template mismatch, policy rejects)
 *   do NOT roll back or restore the consumed challenge.
 * - Enforces atomic context predicates: challengeId, tenantId, projectId, userId,
 *   ceremonyType, sessionId, and unconsumed state.
 * - Utilizes PostgreSQL database clock (CURRENT_TIMESTAMP) as the authoritative time source.
 */
@Service
public class ChallengeConsumptionService {

    private static final Logger log = LoggerFactory.getLogger(ChallengeConsumptionService.class);

    private final AuthChallengeRepository challengeRepository;

    public ChallengeConsumptionService(AuthChallengeRepository challengeRepository) {
        this.challengeRepository = Objects.requireNonNull(challengeRepository, "challengeRepository must not be null");
    }

    /**
     * Atomically consumes a challenge in an autonomous, independent physical transaction.
     * Commits to the database immediately upon return, isolated from caller transaction rollbacks.
     *
     * @param challengeId   the primary key of the challenge record
     * @param tenantId      the tenant ID bound to the challenge context
     * @param projectId     the project ID bound to the challenge context
     * @param userId        the user ID bound to the challenge (or null for ceremonies before user identification)
     * @param ceremonyType  expected ceremony (e.g., FACE_AUTH, FACE_ENROLL)
     * @param sessionId     the session ID bound to the challenge
     * @param origin        the web origin bound to the challenge
     * @param rpId          the relying party identifier bound to the challenge
     * @param context       audit context string recorded with the consumption
     * @return the authoritative consumption timestamp
     * @throws BadRequestException if the challenge was already consumed, expired, or context mismatched
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Instant consumeInIndependentTransaction(
            UUID challengeId,
            UUID tenantId,
            UUID projectId,
            UUID userId,
            String ceremonyType,
            String sessionId,
            String origin,
            String rpId,
            String context) {

        Objects.requireNonNull(challengeId, "challengeId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(ceremonyType, "ceremonyType must not be null");
        Objects.requireNonNull(sessionId, "sessionId must not be null");
        Objects.requireNonNull(origin, "origin must not be null");
        Objects.requireNonNull(rpId, "rpId must not be null");

        log.debug("Consuming challenge {} autonomously for tenant={}, project={}, ceremony={}, origin={}, rpId={}",
                challengeId, tenantId, projectId, ceremonyType, origin, rpId);

        int updatedRows = challengeRepository.consumeChallengeAutonomous(
                challengeId,
                tenantId,
                projectId,
                userId,
                ceremonyType,
                sessionId,
                origin,
                rpId,
                context != null ? context : "AUTONOMOUS_CHALLENGE_CONSUMPTION"
        );

        if (updatedRows == 0) {
            log.warn("Autonomous challenge consumption failed for challenge {}: already consumed, expired, or context mismatch",
                    challengeId);
            throw new BadRequestException("Challenge expired or already consumed by a concurrent request");
        }

        Instant consumedAt = challengeRepository.findById(challengeId)
                .map(uz.umd.id.entity.AuthChallenge::getUsedAt)
                .orElseGet(Instant::now);

        log.info("Successfully consumed challenge {} in independent transaction (committed to DB at {})",
                challengeId, consumedAt);
        return consumedAt;
    }

    /**
     * @deprecated Deprecated 7-parameter consumption is unsafe because it omits mandatory
     * origin and rpId validation. Fails closed for all authentication ceremonies.
     */
    @Deprecated(forRemoval = true)
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Instant consumeInIndependentTransaction(
            UUID challengeId,
            UUID tenantId,
            UUID projectId,
            UUID userId,
            String ceremonyType,
            String sessionId,
            String context) {
        log.error("Security violation: Deprecated 7-parameter challenge consumption invoked without origin/rpId for ceremony {}", ceremonyType);
        throw new BadRequestException(
                "Deprecated 7-parameter challenge consumption is prohibited for authentication ceremonies. " +
                "Complete context including origin and rpId is strictly required."
        );
    }

    /**
     * Consumes a legacy challenge token in an independent physical transaction.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Instant consumeLegacyInIndependentTransaction(UUID challengeId, UUID projectId, String context) {
        Objects.requireNonNull(challengeId, "challengeId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");

        Instant now = Instant.now();
        int updatedRows = challengeRepository.consumeChallengeAtomically(
                challengeId,
                projectId,
                now,
                now,
                context != null ? context : "LEGACY_AUTONOMOUS_CONSUMPTION"
        );

        if (updatedRows == 0) {
            log.warn("Legacy autonomous challenge consumption failed for challenge {}", challengeId);
            throw new BadRequestException("Challenge already consumed or expired by a concurrent request");
        }

        log.info("Successfully consumed legacy challenge {} in independent transaction", challengeId);
        return now;
    }
}
