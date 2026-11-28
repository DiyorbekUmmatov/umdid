package uz.umd.id.biometric.pad.stream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry.StreamEvidenceSigningPayloadV2;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Authoritative downstream Stage 4.3 stream provenance verifier and at-most-once atomic consumer
 * (Gate 0 F17, F19, F20, F22).
 * <p>
 * Security &amp; correctness invariants:
 * <ul>
 *   <li>Enforces Format V2 ({@code UMD-ID-STREAM-VERIFICATION-V2}, 20 canonical tokens) exclusively
 *       with {@code allowStreamFormatV1 = false}.</li>
 *   <li>Validates constant-time HMAC signature against authenticated server context
 *       {@code (tenantId, projectId, userId, ceremonyId)} BEFORE executing any PostgreSQL write.</li>
 *   <li>Derives {@code :verifiedFencingToken} (>= 1L) strictly from the cryptographically verified payload —
 *       never from any unsigned caller override parameter.</li>
 *   <li>Executes one atomic single-statement PostgreSQL CTE updating {@code pad_stream_ceremonies} and inserting
 *       into {@code stream_consumed_evidence} inside {@code TransactionTemplate(REQUIRES_NEW)}, forcing rollback
 *       if {@code insertedRows != 1} (30,000 ms TTL &amp; same-user ceremony supersession guard).</li>
 * </ul>
 */
@Service
public class StreamProvenanceService {

    private static final Logger log = LoggerFactory.getLogger(StreamProvenanceService.class);

    public record DownstreamVerificationRequest(
            UUID streamEvidenceId,
            UUID authTenantId,
            UUID authProjectId,
            UUID authUserId,
            UUID ceremonyId,
            String sessionId,
            String challengeReferenceHash,
            String providerId,
            String providerVersion,
            StreamIntegrityStatus integrityStatus,
            double verifiedFrameRateFps,
            int exactDuplicateCount,
            long maxTimestampGapMs,
            long minTimestampDeltaMs,
            double perceptualFrozenRatio,
            Instant serverReceiptTimestamp,
            long fencingToken,
            int formatVersion,
            String domainSeparator,
            int keyVersion,
            byte[] provenanceSignature
    ) {
        public DownstreamVerificationRequest {
            provenanceSignature = provenanceSignature != null ? provenanceSignature.clone() : new byte[0];
        }

        @Override
        public byte[] provenanceSignature() {
            return provenanceSignature.clone();
        }
    }

    public record ConsumedEvidenceReceipt(
            UUID streamEvidenceId,
            UUID ceremonyId,
            UUID tenantId,
            UUID projectId,
            long verifiedFencingToken,
            Instant consumedAt
    ) {
    }

    private final PadProvenanceKeyRegistry keyRegistry;
    private final Stage43DedicatedDbExecutor dedicatedDb;
    private final boolean allowStreamFormatV1;
    private final long downstreamEvidenceTtlMs;
    private final long statementTimeoutMs;

    @Autowired
    public StreamProvenanceService(
            PadProvenanceKeyRegistry keyRegistry,
            Stage43DedicatedDbExecutor dedicatedDb,
            @Value("${stage43.pad.stream.allow-stream-format-v1:false}") boolean allowStreamFormatV1,
            @Value("${stage43.pad.stream.downstream-evidence-ttl-ms:30000}") long downstreamEvidenceTtlMs,
            @Value("${stage43.pad.lease.statement-timeout-ms:500}") long statementTimeoutMs) {
        this.keyRegistry = Objects.requireNonNull(keyRegistry);
        this.dedicatedDb = Objects.requireNonNull(dedicatedDb);
        this.allowStreamFormatV1 = allowStreamFormatV1;
        this.downstreamEvidenceTtlMs = Math.max(1_000L, downstreamEvidenceTtlMs);
        this.statementTimeoutMs = Math.max(50L, statementTimeoutMs);
    }

    /**
     * Verifies HMAC provenance of Format V2 stream verification evidence against server-authenticated
     * context and consumes it atomically at-most-once in PostgreSQL.
     */
    public ConsumedEvidenceReceipt verifyAndConsumeStreamEvidence(DownstreamVerificationRequest request) {
        if (request == null) {
            throw new StreamReplayOrStaleException("Downstream stream evidence request must not be null");
        }
        if (allowStreamFormatV1) {
            throw new IllegalStateException("Track A downstream policy forbids allowStreamFormatV1=true");
        }
        if (request.formatVersion() != PadProvenanceKeyRegistry.STREAM_FORMAT_VERSION_V2
                || !PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_STREAM_V2.equals(request.domainSeparator())) {
            throw new StreamReplayOrStaleException(
                    "Downstream verification requires Format V2 (UMD-ID-STREAM-VERIFICATION-V2); downgraded or unknown format rejected");
        }
        if (request.fencingToken() < 1L) {
            throw new StreamReplayOrStaleException("fencingToken must be strictly positive (>= 1)");
        }
        if (request.authTenantId() == null || request.authProjectId() == null
                || request.authUserId() == null || request.ceremonyId() == null
                || request.streamEvidenceId() == null || request.integrityStatus() == null) {
            throw new StreamReplayOrStaleException("Missing required identity or stream evidence identifiers");
        }

        // Build typed V2 claims using server-authenticated tenant/project/user identity BEFORE DB access.
        StreamEvidenceSigningPayloadV2 signedClaims;
        try {
            signedClaims = new StreamEvidenceSigningPayloadV2(
                    request.streamEvidenceId(),
                    request.authTenantId(),
                    request.authProjectId(),
                    request.authUserId(),
                    request.ceremonyId(),
                    request.sessionId(),
                    request.challengeReferenceHash(),
                    request.providerId(),
                    request.providerVersion(),
                    request.integrityStatus().ordinal(),
                    request.verifiedFrameRateFps(),
                    request.exactDuplicateCount(),
                    request.maxTimestampGapMs(),
                    request.minTimestampDeltaMs(),
                    request.perceptualFrozenRatio(),
                    request.serverReceiptTimestamp(),
                    request.fencingToken()
            );
        } catch (IllegalArgumentException ex) {
            throw new StreamReplayOrStaleException("Invalid canonical stream evidence fields: " + ex.getMessage());
        }

        boolean hmacValid = keyRegistry.verifyStreamVerificationSignatureV2(
                signedClaims, request.provenanceSignature(), request.keyVersion());
        if (!hmacValid) {
            throw new StreamReplayOrStaleException(
                    "Stream evidence Format V2 cryptographic signature invalid, key revoked, or identity mismatch");
        }

        if (request.integrityStatus() != StreamIntegrityStatus.STREAM_VERIFIED) {
            throw new StreamReplayOrStaleException(
                    "Stream integrity status is not STREAM_VERIFIED: " + request.integrityStatus());
        }

        // Extract authoritative fencing token strictly from verified Format V2 payload
        final long verifiedFencingToken = signedClaims.fencingToken();
        final NamedParameterJdbcTemplate jdbc = dedicatedDb.jdbcTemplate();

        try {
            return dedicatedDb.executeRequiresNew(status -> {
                jdbc.queryForObject(
                        "SELECT set_config('statement_timeout', :timeoutMs, true)",
                        new MapSqlParameterSource("timeoutMs", String.valueOf(statementTimeoutMs)),
                        String.class);

                MapSqlParameterSource params = new MapSqlParameterSource()
                        .addValue("ceremonyId", signedClaims.ceremonyId())
                        .addValue("tenantId", signedClaims.tenantId())
                        .addValue("projectId", signedClaims.projectId())
                        .addValue("userId", signedClaims.userId())
                        .addValue("streamEvidenceId", signedClaims.streamEvidenceId())
                        .addValue("verifiedFencingToken", verifiedFencingToken)
                        .addValue("ttlInterval", downstreamEvidenceTtlMs + " milliseconds")
                        .addValue("providerId", signedClaims.providerId())
                        .addValue("challengeReferenceHash", signedClaims.challengeReferenceHash())
                        .addValue("integrityStatus", request.integrityStatus().name());

                int insertedRows = jdbc.update(
                        """
                        WITH accepted_ceremony AS (
                            UPDATE pad_stream_ceremonies c
                            SET used_for_downstream_at_db = clock_timestamp()
                            WHERE c.challenge_id = :ceremonyId
                              AND c.tenant_id = :tenantId
                              AND c.project_id = :projectId
                              AND c.user_id = :userId
                              AND c.stream_evidence_id = :streamEvidenceId
                              AND c.completion_fencing_token = :verifiedFencingToken
                              AND c.completed_at_db IS NOT NULL
                              AND c.used_for_downstream_at_db IS NULL
                              AND c.completed_at_db + CAST(:ttlInterval AS interval) >= clock_timestamp()
                              AND NOT EXISTS (
                                  SELECT 1
                                  FROM pad_stream_ceremonies newer
                                  WHERE newer.tenant_id = c.tenant_id
                                    AND newer.user_id = c.user_id
                                    AND (
                                        newer.completion_fencing_token > c.completion_fencing_token
                                        OR newer.issued_at_db > c.issued_at_db
                                    )
                              )
                            RETURNING c.challenge_id, c.tenant_id, c.project_id,
                                      c.stream_evidence_id, c.completion_fencing_token
                        )
                        INSERT INTO stream_consumed_evidence (
                            stream_evidence_id,
                            provider_id,
                            tenant_id,
                            project_id,
                            challenge_reference_hash,
                            integrity_status,
                            fencing_token,
                            consumed_at,
                            expires_at
                        )
                        SELECT
                            ac.stream_evidence_id,
                            :providerId,
                            ac.tenant_id,
                            ac.project_id,
                            :challengeReferenceHash,
                            :integrityStatus,
                            ac.completion_fencing_token,
                            clock_timestamp(),
                            clock_timestamp() + CAST(:ttlInterval AS interval)
                        FROM accepted_ceremony ac
                        ON CONFLICT (stream_evidence_id) DO NOTHING
                        """,
                        params);

                if (insertedRows != 1) {
                    status.setRollbackOnly();
                    throw new StreamReplayOrStaleException(
                            "Downstream stream evidence rejected (replay, stale fencingToken="
                                    + verifiedFencingToken + ", superseded user ceremony, or > "
                                    + downstreamEvidenceTtlMs + " ms TTL)");
                }

                return new ConsumedEvidenceReceipt(
                        signedClaims.streamEvidenceId(),
                        signedClaims.ceremonyId(),
                        signedClaims.tenantId(),
                        signedClaims.projectId(),
                        verifiedFencingToken,
                        Instant.now()
                );
            });
        } catch (StreamReplayOrStaleException staleOrReplay) {
            throw staleOrReplay;
        } catch (DataAccessException | TransactionException ex) {
            log.warn("Downstream evidence consumption failed closed on PostgreSQL error: {}", ex.getMessage());
            throw new ProviderUnavailableException("Stream evidence ledger unavailable", ex);
        }
    }
}
