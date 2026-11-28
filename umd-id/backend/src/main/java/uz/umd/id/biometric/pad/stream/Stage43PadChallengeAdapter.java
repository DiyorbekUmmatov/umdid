package uz.umd.id.biometric.pad.stream;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import uz.umd.id.entity.AuthChallenge;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.AuthChallengeRepository;
import uz.umd.id.security.challenge.ChallengeConsumptionService;
import uz.umd.id.security.challenge.ChallengeKeyRegistry;
import uz.umd.id.security.challenge.ChallengeOriginValidator;
import uz.umd.id.security.challenge.ChallengeWireCodec;
import uz.umd.id.security.challenge.SignedChallengeToken;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Stage 4.3 Additive Adapter for {@link SignedChallengeToken#CEREMONY_PAD} ({@code 0x03}).
 * <p>
 * Preserves frozen Stage 4.2 {@code ChallengeValidationService} untouched while issuing 11s
 * SEC-02 wire tokens paired with exact {@code auth_challenges.id == ceremonyId} binding and
 * PostgreSQL {@code clock_timestamp()} 10,000 ms millisecond expiry enforcement in {@code pad_stream_ceremonies}.
 */
@Service
public class Stage43PadChallengeAdapter {

    public static final String CEREMONY_TYPE_PAD_STREAM = "PAD_STREAM";
    public static final long WIRE_TTL_SECONDS = 11L;
    public static final long SERVER_WINDOW_MS = 10_000L;

    private static final SecureRandom CSPRNG = new SecureRandom();
    private static final HexFormat LOWER_HEX = HexFormat.of();

    public record IssuedStreamCeremony(
            String challengeReference,
            UUID ceremonyId,
            String sessionId,
            Instant issuedAtDb,
            Instant expiresAtDb
    ) {
    }

    public record ConsumedStreamCeremony(
            UUID ceremonyId,
            UUID tenantId,
            UUID projectId,
            UUID userId,
            String sessionId,
            String challengeReference,
            String challengeReferenceHash,
            Instant issuedAtDb,
            Instant expiresAtDb,
            Instant receivedAtDb,
            long remainingWindowMs
    ) {
    }

    private final ChallengeKeyRegistry keyRegistry;
    private final ChallengeWireCodec wireCodec;
    private final ChallengeOriginValidator originValidator;
    private final AuthChallengeRepository challengeRepository;
    private final ChallengeConsumptionService challengeConsumptionService;
    private final NamedParameterJdbcTemplate jdbcTemplate;
    private final TransactionTemplate requiresNewTx;
    private final boolean allowLocalhost;

    public Stage43PadChallengeAdapter(
            ChallengeKeyRegistry keyRegistry,
            ChallengeWireCodec wireCodec,
            ChallengeOriginValidator originValidator,
            AuthChallengeRepository challengeRepository,
            ChallengeConsumptionService challengeConsumptionService,
            NamedParameterJdbcTemplate jdbcTemplate,
            PlatformTransactionManager transactionManager,
            @Value("${app.security.challenge.allow-localhost:true}") boolean allowLocalhost) {
        this.keyRegistry = Objects.requireNonNull(keyRegistry);
        this.wireCodec = Objects.requireNonNull(wireCodec);
        this.originValidator = Objects.requireNonNull(originValidator);
        this.challengeRepository = Objects.requireNonNull(challengeRepository);
        this.challengeConsumptionService = Objects.requireNonNull(challengeConsumptionService);
        this.jdbcTemplate = Objects.requireNonNull(jdbcTemplate);
        TransactionTemplate tt = new TransactionTemplate(Objects.requireNonNull(transactionManager));
        tt.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.requiresNewTx = tt;
        this.allowLocalhost = allowLocalhost;
    }

    /**
     * Issues a new CEREMONY_PAD token (SEC-02 wire TTL = 11s) and persists both the exact-ID
     * {@code auth_challenges} row and the PostgreSQL {@code clock_timestamp()} 10,000 ms
     * ceremony row in {@code pad_stream_ceremonies}.
     */
    @Transactional
    public IssuedStreamCeremony issueStreamChallenge(
            UUID tenantId,
            UUID projectId,
            UUID userId,
            String email,
            String origin,
            String rpId,
            String sessionId) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(userId, "userId must not be null");

        String effectiveSessionId = (sessionId != null && !sessionId.isBlank())
                ? sessionId.trim()
                : UUID.randomUUID().toString();
        String effectiveOrigin = (origin != null && !origin.isBlank()) ? origin.trim() : "http://localhost:3000";
        String effectiveRpId = (rpId != null && !rpId.isBlank()) ? rpId.trim() : "localhost";

        if (!originValidator.isValidOrigin(effectiveOrigin, allowLocalhost)) {
            throw new BadRequestException("Invalid or non-canonical Origin: " + effectiveOrigin);
        }
        if (!originValidator.isLabelBoundaryMatch(effectiveOrigin, effectiveRpId, allowLocalhost)) {
            throw new BadRequestException("RP ID mismatch or public suffix: " + effectiveRpId);
        }

        long nowEpochSec = Instant.now().getEpochSecond();
        long expiryEpochSec = nowEpochSec + WIRE_TTL_SECONDS;
        Instant issuedAt = Instant.ofEpochSecond(nowEpochSec);
        Instant expiresAt = Instant.ofEpochSecond(expiryEpochSec);

        UUID ceremonyId = UUID.randomUUID();
        byte[] nonce = new byte[32];
        CSPRNG.nextBytes(nonce);
        String nonceB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);
        int activeKeyVersion = keyRegistry.getActiveKeyVersion();

        SignedChallengeToken token = new SignedChallengeToken(
                activeKeyVersion,
                2,
                SignedChallengeToken.CEREMONY_PAD,
                expiryEpochSec,
                ceremonyId,
                nonce,
                tenantId.toString(),
                projectId.toString(),
                userId.toString(),
                effectiveSessionId,
                effectiveOrigin,
                effectiveRpId,
                new byte[32],
                ""
        );
        String signedTokenString = wireCodec.encode(token);

        jdbcTemplate.update(
                """
                INSERT INTO auth_challenges (
                    id, project_id, tenant_id, challenge_type, challenge, user_id, email,
                    session_id, challenge_version, issued_at, expires_at, origin, rp_id, nonce, key_version
                ) VALUES (
                    :id, :projectId, :tenantId, :challengeType, :challenge, :userId, :email,
                    :sessionId, 2, :issuedAt, :expiresAt, :origin, :rpId, :nonce, :keyVersion
                )
                """,
                new MapSqlParameterSource()
                        .addValue("id", ceremonyId)
                        .addValue("projectId", projectId)
                        .addValue("tenantId", tenantId)
                        .addValue("challengeType", CEREMONY_TYPE_PAD_STREAM)
                        .addValue("challenge", signedTokenString)
                        .addValue("userId", userId)
                        .addValue("email", email)
                        .addValue("sessionId", effectiveSessionId)
                        .addValue("issuedAt", OffsetDateTime.ofInstant(issuedAt, ZoneOffset.UTC))
                        .addValue("expiresAt", OffsetDateTime.ofInstant(expiresAt, ZoneOffset.UTC))
                        .addValue("origin", effectiveOrigin)
                        .addValue("rpId", effectiveRpId)
                        .addValue("nonce", nonceB64)
                        .addValue("keyVersion", activeKeyVersion)
        );

        MapSqlParameterSource params = new MapSqlParameterSource()
                .addValue("challengeId", ceremonyId)
                .addValue("tenantId", tenantId)
                .addValue("projectId", projectId)
                .addValue("userId", userId);

        List<Instant[]> timestamps = jdbcTemplate.query(
                """
                WITH now_ts AS (SELECT clock_timestamp() AS ts)
                INSERT INTO pad_stream_ceremonies (
                    challenge_id, tenant_id, project_id, user_id, issued_at_db, expires_at_db
                )
                SELECT :challengeId, :tenantId, :projectId, :userId,
                       now_ts.ts, now_ts.ts + INTERVAL '10000 milliseconds'
                FROM now_ts
                RETURNING issued_at_db, expires_at_db
                """,
                params,
                (rs, rowNum) -> new Instant[]{
                        rs.getObject("issued_at_db", OffsetDateTime.class).toInstant(),
                        rs.getObject("expires_at_db", OffsetDateTime.class).toInstant()
                });

        Instant[] pair = timestamps.get(0);
        return new IssuedStreamCeremony(
                signedTokenString,
                ceremonyId,
                effectiveSessionId,
                pair[0],
                pair[1]
        );
    }

    /**
     * Validates a {@code CEREMONY_PAD} token (HMAC, tenant, project, user, session, origin, RP ID),
     * atomically consumes the Stage 4.2 {@code auth_challenges} row via {@code REQUIRES_NEW},
     * and atomically checks &amp; stamps {@code received_at_db = clock_timestamp()} inside
     * {@code pad_stream_ceremonies} under strict 10,000 ms DB bounds.
     */
    public ConsumedStreamCeremony verifyAndConsumeForEvaluate(
            String challengeReference,
            UUID expectedCeremonyId,
            UUID expectedTenantId,
            UUID expectedProjectId,
            UUID expectedUserId,
            String expectedSessionId,
            String requestOriginHeader) {
        if (challengeReference == null || challengeReference.isBlank() || !challengeReference.contains(".")) {
            throw new BadRequestException("Missing or malformed X-UMD-Challenge-Reference token");
        }
        Objects.requireNonNull(expectedTenantId, "expectedTenantId must not be null");
        Objects.requireNonNull(expectedProjectId, "expectedProjectId must not be null");
        Objects.requireNonNull(expectedUserId, "expectedUserId must not be null");
        if (expectedSessionId == null || expectedSessionId.isBlank()) {
            throw new BadRequestException("Missing X-UMD-Session-Id header");
        }

        SignedChallengeToken token;
        try {
            token = wireCodec.decodeAndVerify(challengeReference);
        } catch (UnauthorizedException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new UnauthorizedException("Invalid or unauthenticated CEREMONY_PAD token");
        }

        if (token.ceremonyType() != SignedChallengeToken.CEREMONY_PAD) {
            throw new BadRequestException("Challenge ceremony type mismatch: expected CEREMONY_PAD");
        }
        if (expectedCeremonyId != null && !token.challengeId().equals(expectedCeremonyId)) {
            throw new BadRequestException("Ceremony ID header does not match challenge token");
        }
        if (!constantTimeEqualsUtf8(token.tenantId(), expectedTenantId.toString())) {
            throw new TenantAccessDeniedException("Cross-tenant CEREMONY_PAD token rejected");
        }
        if (!constantTimeEqualsUtf8(token.projectId(), expectedProjectId.toString())) {
            throw new TenantAccessDeniedException("Cross-project CEREMONY_PAD token rejected");
        }
        if (!constantTimeEqualsUtf8(token.userId(), expectedUserId.toString())) {
            throw new UnauthorizedException("CEREMONY_PAD user binding mismatch");
        }
        if (!constantTimeEqualsUtf8(token.sessionId(), expectedSessionId)) {
            throw new UnauthorizedException("CEREMONY_PAD session binding mismatch");
        }

        if (!originValidator.isValidOrigin(token.origin(), allowLocalhost)
                || !originValidator.isLabelBoundaryMatch(token.origin(), token.rpId(), allowLocalhost)) {
            throw new BadRequestException("Challenge origin/RP ID policy check failed");
        }
        if (requestOriginHeader != null && !requestOriginHeader.isBlank()
                && !constantTimeEqualsUtf8(token.origin(), requestOriginHeader.trim())) {
            throw new UnauthorizedException("Request Origin header does not match bound challenge Origin");
        }

        long nowSec = Instant.now().getEpochSecond();
        if (nowSec > token.expiryEpochSeconds() + 2L) {
            throw new UnauthorizedException("CEREMONY_PAD token outer expiry exceeded");
        }

        AuthChallenge stored = challengeRepository.findById(token.challengeId())
                .orElseThrow(() -> new UnauthorizedException("CEREMONY_PAD challenge not found"));
        if (stored.getUsedAt() != null) {
            throw new UnauthorizedException("CEREMONY_PAD challenge already consumed");
        }
        if (!CEREMONY_TYPE_PAD_STREAM.equalsIgnoreCase(stored.getChallengeType())) {
            throw new BadRequestException("Stored challenge type mismatch: expected PAD_STREAM");
        }
        if (stored.getExpiresAt().getEpochSecond() != token.expiryEpochSeconds()) {
            throw new UnauthorizedException("Challenge expiry tampering detected");
        }

        // Autonomous REQUIRES_NEW challenge consumption (remains consumed even if downstream fails)
        challengeConsumptionService.consumeInIndependentTransaction(
                token.challengeId(),
                expectedTenantId,
                expectedProjectId,
                expectedUserId,
                CEREMONY_TYPE_PAD_STREAM,
                expectedSessionId,
                token.origin(),
                token.rpId(),
                "stage43_stream_evaluate"
        );

        // Enforce sub-second 10,000 ms PostgreSQL clock_timestamp() receipt window atomically in REQUIRES_NEW
        Instant[] timing = requiresNewTx.execute(status -> {
            MapSqlParameterSource params = new MapSqlParameterSource()
                    .addValue("challengeId", token.challengeId())
                    .addValue("tenantId", expectedTenantId)
                    .addValue("projectId", expectedProjectId)
                    .addValue("userId", expectedUserId);

            List<Instant[]> rows = jdbcTemplate.query(
                    """
                    UPDATE pad_stream_ceremonies
                    SET received_at_db = clock_timestamp()
                    WHERE challenge_id = :challengeId
                      AND tenant_id = :tenantId
                      AND project_id = :projectId
                      AND user_id = :userId
                      AND received_at_db IS NULL
                      AND completed_at_db IS NULL
                      AND expires_at_db >= clock_timestamp()
                    RETURNING issued_at_db, expires_at_db, received_at_db
                    """,
                    params,
                    (rs, rowNum) -> new Instant[]{
                            rs.getObject("issued_at_db", OffsetDateTime.class).toInstant(),
                            rs.getObject("expires_at_db", OffsetDateTime.class).toInstant(),
                            rs.getObject("received_at_db", OffsetDateTime.class).toInstant()
                    });
            return rows.isEmpty() ? null : rows.get(0);
        });

        if (timing == null) {
            throw new UnauthorizedException(
                    "Stream ceremony expired (> 10,000 ms DB window) or already initiated");
        }

        Instant issuedAtDb = timing[0];
        Instant expiresAtDb = timing[1];
        Instant receivedAtDb = timing[2];
        long remainingMs = Math.max(1L, Duration.between(receivedAtDb, expiresAtDb).toMillis());

        return new ConsumedStreamCeremony(
                token.challengeId(),
                expectedTenantId,
                expectedProjectId,
                expectedUserId,
                expectedSessionId,
                challengeReference,
                sha256Hex(challengeReference),
                issuedAtDb,
                expiresAtDb,
                receivedAtDb,
                remainingMs
        );
    }

    private static boolean constantTimeEqualsUtf8(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    public static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return LOWER_HEX.formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", ex);
        }
    }
}
