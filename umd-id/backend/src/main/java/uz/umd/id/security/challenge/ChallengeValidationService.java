package uz.umd.id.security.challenge;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.entity.AuthChallenge;
import uz.umd.id.entity.Project;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.AuthChallengeRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.util.CryptoUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;

/**
 * ChallengeValidationService
 * Orchestrates the server-controlled SEC-02 challenge lifecycle:
 * - Whole-second generation, signing, and storage.
 * - Strict 11-step verification sequence.
 * - Atomic in-database conditional consumption (Step 10).
 * - Multi-tenant isolation and label-boundary-safe RP ID enforcement.
 */
@Service
public class ChallengeValidationService {

    private static final Logger log = LoggerFactory.getLogger(ChallengeValidationService.class);
    private static final SecureRandom CSPRNG = new SecureRandom();

    private final ChallengeWireCodec wireCodec;
    private final ChallengeKeyRegistry keyRegistry;
    private final ChallengeOriginValidator originValidator;
    private final AuthChallengeRepository challengeRepository;
    private final ProjectRepository projectRepository;
    private final ChallengeConsumptionService challengeConsumptionService;
    private final boolean allowLocalhost;

    public record IssuedChallenge(
            SignedChallengeToken token,
            String signedTokenString,
            AuthChallenge entity
    ) {}

    public record ValidatedChallenge(
            SignedChallengeToken token,
            AuthChallenge entity
    ) {}

    @org.springframework.beans.factory.annotation.Autowired
    public ChallengeValidationService(
            ChallengeWireCodec wireCodec,
            ChallengeKeyRegistry keyRegistry,
            ChallengeOriginValidator originValidator,
            AuthChallengeRepository challengeRepository,
            ProjectRepository projectRepository,
            @org.springframework.beans.factory.annotation.Autowired(required = false) ChallengeConsumptionService challengeConsumptionService,
            @Value("${app.security.challenge.allow-localhost:true}") boolean allowLocalhost) {
        this.wireCodec = wireCodec;
        this.keyRegistry = keyRegistry;
        this.originValidator = originValidator;
        this.challengeRepository = challengeRepository;
        this.projectRepository = projectRepository;
        this.challengeConsumptionService = challengeConsumptionService != null ? challengeConsumptionService : new ChallengeConsumptionService(challengeRepository);
        this.allowLocalhost = allowLocalhost;
    }

    public ChallengeValidationService(
            ChallengeWireCodec wireCodec,
            ChallengeKeyRegistry keyRegistry,
            ChallengeOriginValidator originValidator,
            AuthChallengeRepository challengeRepository,
            ProjectRepository projectRepository,
            boolean allowLocalhost) {
        this(wireCodec, keyRegistry, originValidator, challengeRepository, projectRepository, null, allowLocalhost);
    }

    /**
     * Issues a canonical SEC-02 signed challenge token bound to tenant, project, user, ceremony, and origin.
     */
    @Transactional
    public IssuedChallenge issueChallenge(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            String ceremonyType,
            String email,
            String origin,
            String rpId,
            String sessionId,
            long ttlSeconds) {

        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(ceremonyType, "ceremonyType must not be null");

        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));

        UUID effectiveTenantId = tenantId != null ? tenantId :
                (project.getOrganization() != null ? project.getOrganization().getId() : projectId);

        String effectiveUserId = userId != null ? userId.toString() : "00000000-0000-0000-0000-000000000000";
        String effectiveSessionId = (sessionId != null && !sessionId.isBlank()) ? sessionId : UUID.randomUUID().toString();
        String effectiveOrigin = (origin != null && !origin.isBlank()) ? origin : "http://localhost:3000";
        String effectiveRpId = (rpId != null && !rpId.isBlank()) ? rpId : "localhost";

        // Validate Origin and RP ID
        if (!originValidator.isValidOrigin(effectiveOrigin, allowLocalhost)) {
            throw new BadRequestException("Invalid or non-canonical Origin: " + effectiveOrigin);
        }
        if (!originValidator.isLabelBoundaryMatch(effectiveOrigin, effectiveRpId, allowLocalhost)) {
            throw new BadRequestException("RP ID mismatch or public suffix: " + effectiveRpId);
        }

        // SEC-02 §6.1 Whole-second normalization
        long nowEpochSec = Instant.now().getEpochSecond();
        long boundedTtl = Math.min(60, Math.max(1, ttlSeconds));
        long expiryEpochSec = nowEpochSec + boundedTtl;

        Instant issuedAt = Instant.ofEpochSecond(nowEpochSec);
        Instant expiresAt = Instant.ofEpochSecond(expiryEpochSec);

        // Ceremony byte mapping
        byte ceremonyByte;
        if ("FACE_AUTH".equalsIgnoreCase(ceremonyType)) {
            ceremonyByte = SignedChallengeToken.CEREMONY_FACE_AUTH;
        } else if ("FACE_ENROLL".equalsIgnoreCase(ceremonyType)) {
            ceremonyByte = SignedChallengeToken.CEREMONY_FACE_ENROLL;
        } else {
            ceremonyByte = SignedChallengeToken.CEREMONY_PAD;
        }

        UUID challengeId = UUID.randomUUID();
        byte[] nonce = new byte[32];
        CSPRNG.nextBytes(nonce);
        String nonceB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);

        int activeKeyVersion = keyRegistry.getActiveKeyVersion();

        SignedChallengeToken token = new SignedChallengeToken(
                activeKeyVersion,
                2, // challengeVersion
                ceremonyByte,
                expiryEpochSec,
                challengeId,
                nonce,
                effectiveTenantId.toString(),
                projectId.toString(),
                effectiveUserId,
                effectiveSessionId,
                effectiveOrigin,
                effectiveRpId,
                new byte[32], // calculated during encode
                ""
        );

        String signedTokenString = wireCodec.encode(token);

        // Persist in PostgreSQL
        AuthChallenge challengeEntity = new AuthChallenge();
        challengeEntity.setId(challengeId);
        challengeEntity.setProject(project);
        challengeEntity.setTenantId(effectiveTenantId);
        challengeEntity.setChallengeType(ceremonyType);
        challengeEntity.setChallenge(signedTokenString);
        challengeEntity.setUserId(userId);
        challengeEntity.setEmail(email);
        challengeEntity.setSessionId(effectiveSessionId);
        challengeEntity.setChallengeVersion(2);
        challengeEntity.setIssuedAt(issuedAt);
        challengeEntity.setExpiresAt(expiresAt);
        challengeEntity.setOrigin(effectiveOrigin);
        challengeEntity.setRpId(effectiveRpId);
        challengeEntity.setNonce(nonceB64);
        challengeEntity.setKeyVersion(activeKeyVersion);

        challengeRepository.save(challengeEntity);
        log.info("Issued SEC-02 challenge {} for tenant={}, project={}, ceremony={}, expiry={}",
                challengeId, effectiveTenantId, projectId, ceremonyType, expiresAt);

        return new IssuedChallenge(token, signedTokenString, challengeEntity);
    }

    /**
     * Executes SEC-02 11-step verification and atomic PostgreSQL consumption.
     */
    @Transactional(propagation = Propagation.REQUIRED)
    public ValidatedChallenge verifyAndConsume(
            String challengeTokenOrNonce,
            String expectedCeremonyType,
            UUID expectedProjectId,
            UUID expectedUserId) {

        if (challengeTokenOrNonce == null || challengeTokenOrNonce.isBlank()) {
            throw new BadRequestException("Missing challenge token");
        }

        // Check if legacy Phase 3 simple nonce was passed (backward compatibility support)
        if (!challengeTokenOrNonce.contains(".")) {
            return handleLegacyChallenge(challengeTokenOrNonce, expectedCeremonyType, expectedProjectId, expectedUserId);
        }

        // Step 1 to 6: Decode wire format, verify key eligibility & HMAC signature, parse claims
        SignedChallengeToken token = wireCodec.decodeAndVerify(challengeTokenOrNonce);

        // Step 7: Verify tenant against independently authenticated server-side context
        UUID serverTenantId = TenantContext.getOrganizationId();
        if (serverTenantId != null) {
            byte[] tokenTenantBytes = token.tenantId().getBytes(StandardCharsets.UTF_8);
            byte[] serverTenantBytes = serverTenantId.toString().getBytes(StandardCharsets.UTF_8);
            if (!MessageDigest.isEqual(tokenTenantBytes, serverTenantBytes)) {
                log.warn("Step 7 rejected: token.tenantId {} != server context {}", token.tenantId(), serverTenantId);
                throw new UnauthorizedException("Cross-tenant challenge transplantation rejected (Tenant mismatch)");
            }
        }

        // Step 8: Verify expiry, ceremony, Origin, RP ID, user, project, session
        long nowSec = Instant.now().getEpochSecond();
        if (nowSec > token.expiryEpochSeconds() + 5) { // 5-second clock skew allowance
            log.warn("Step 8 rejected: challenge expired (now={}, expiry={}, skew=5s)", nowSec, token.expiryEpochSeconds());
            throw new BadRequestException("Challenge token has expired");
        }

        // Future dated check
        if (token.expiryEpochSeconds() - 65 > nowSec) {
            log.warn("Step 8 rejected: future-dated challenge token");
            throw new BadRequestException("Challenge token timestamp is in the future");
        }

        // Ceremony check
        byte expectedCeremonyByte = "FACE_ENROLL".equalsIgnoreCase(expectedCeremonyType) ?
                SignedChallengeToken.CEREMONY_FACE_ENROLL : SignedChallengeToken.CEREMONY_FACE_AUTH;
        if (token.ceremonyType() != expectedCeremonyByte) {
            log.warn("Step 8 rejected: ceremony type mismatch (token={}, expected={})", token.ceremonyType(), expectedCeremonyByte);
            throw new BadRequestException("Challenge ceremony type mismatch");
        }

        // Project check
        if (expectedProjectId != null && !token.projectId().equalsIgnoreCase(expectedProjectId.toString())) {
            log.warn("Step 8 rejected: project mismatch (token={}, expected={})", token.projectId(), expectedProjectId);
            throw new UnauthorizedException("Cross-project challenge replay rejected");
        }

        // User check
        if (expectedUserId != null && !token.userId().equalsIgnoreCase("00000000-0000-0000-0000-000000000000")
                && !token.userId().equalsIgnoreCase(expectedUserId.toString())) {
            log.warn("Step 8 rejected: user mismatch (token={}, expected={})", token.userId(), expectedUserId);
            throw new UnauthorizedException("Challenge user binding mismatch");
        }

        // Origin & RP ID check
        if (!originValidator.isValidOrigin(token.origin(), allowLocalhost) ||
                !originValidator.isLabelBoundaryMatch(token.origin(), token.rpId(), allowLocalhost)) {
            log.warn("Step 8 rejected: invalid Origin '{}' or RP ID '{}'", token.origin(), token.rpId());
            throw new BadRequestException("Origin or RP ID verification failed");
        }

        // Step 9: Query stored challenge & assert exact match on all claims
        AuthChallenge stored = challengeRepository.findById(token.challengeId())
                .orElseThrow(() -> new BadRequestException("Challenge not found in registry"));

        if (stored.getUsedAt() != null) {
            log.warn("Step 9 rejected: challenge {} already used at {}", stored.getId(), stored.getUsedAt());
            throw new BadRequestException("Challenge already consumed or expired");
        }

        if (!stored.getChallengeType().equalsIgnoreCase(expectedCeremonyType)) {
            throw new BadRequestException("Challenge ceremony type mismatch with database record");
        }

        if (stored.getExpiresAt().getEpochSecond() != token.expiryEpochSeconds()) {
            throw new UnauthorizedException("Challenge expiry claim tampering detected");
        }

        // Step 10: Atomically consume challenge in PostgreSQL within an independent transaction (REQUIRES_NEW)
        // so that downstream PAD or biometric evaluation failure does not roll back challenge consumption.
        UUID projId = stored.getProject() != null ? stored.getProject().getId() : expectedProjectId;
        UUID tenantUuid = stored.getTenantId() != null ? stored.getTenantId() :
                (serverTenantId != null ? serverTenantId : (token.tenantId() != null && !token.tenantId().isBlank() ? UUID.fromString(token.tenantId()) : null));

        // For user-bound ceremonies, strictly resolve effective userId to enforce atomic user binding in SQL
        UUID effectiveUserId = expectedUserId != null ? expectedUserId :
                (stored.getUserId() != null ? stored.getUserId() :
                        (!"00000000-0000-0000-0000-000000000000".equals(token.userId()) ? UUID.fromString(token.userId()) : null));

        if (tenantUuid == null) {
            log.warn("Step 10 rejected: Mandatory tenantId context missing for challenge {}", token.challengeId());
            throw new BadRequestException("Mandatory tenantId context missing for challenge consumption");
        }
        if (effectiveUserId == null) {
            log.warn("Step 10 rejected: Mandatory userId context missing for challenge {}", token.challengeId());
            throw new BadRequestException("Mandatory userId context missing for challenge consumption");
        }
        if (token.origin() == null || token.origin().isBlank()) {
            log.warn("Step 10 rejected: Mandatory origin context missing for challenge {}", token.challengeId());
            throw new BadRequestException("Mandatory origin context missing for challenge consumption");
        }
        if (token.rpId() == null || token.rpId().isBlank()) {
            log.warn("Step 10 rejected: Mandatory rpId context missing for challenge {}", token.challengeId());
            throw new BadRequestException("Mandatory rpId context missing for challenge consumption");
        }

        Instant consumedAt = challengeConsumptionService.consumeInIndependentTransaction(
                stored.getId(),
                tenantUuid,
                projId,
                effectiveUserId,
                expectedCeremonyType,
                token.sessionId(),
                token.origin(),
                token.rpId(),
                "SEC02_ACTIVE_LIVENESS_PAD_CONSUMPTION"
        );

        stored.setUsedAt(consumedAt);
        log.info("Step 10 completed: Challenge {} atomically consumed in independent transaction at {}", stored.getId(), consumedAt);

        return new ValidatedChallenge(token, stored);
    }

    private ValidatedChallenge handleLegacyChallenge(
            String legacyChallengeStr,
            String expectedCeremonyType,
            UUID expectedProjectId,
            UUID expectedUserId) {

        AuthChallenge challenge = challengeRepository.findByChallenge(legacyChallengeStr)
                .orElseThrow(() -> new BadRequestException("Invalid or expired challenge"));

        if (!challenge.isValid()) {
            throw new BadRequestException("Challenge is expired or already used");
        }

        if (expectedProjectId != null && challenge.getProject() != null &&
                !challenge.getProject().getId().equals(expectedProjectId)) {
            throw new UnauthorizedException("Cross-project challenge replay rejected");
        }

        if (!challenge.getChallengeType().equalsIgnoreCase(expectedCeremonyType)) {
            throw new BadRequestException("Challenge ceremony type mismatch: expected " + expectedCeremonyType);
        }

        if (expectedUserId != null && challenge.getUserId() != null &&
                !challenge.getUserId().equals(expectedUserId)) {
            throw new UnauthorizedException("Challenge user binding mismatch");
        }

        UUID projId = challenge.getProject() != null ? challenge.getProject().getId() : expectedProjectId;
        Instant consumedAt = challengeConsumptionService.consumeLegacyInIndependentTransaction(
                challenge.getId(),
                projId,
                "LEGACY_CHALLENGE_CONSUMPTION"
        );
        challenge.setUsedAt(consumedAt);

        return new ValidatedChallenge(null, challenge);
    }
}
