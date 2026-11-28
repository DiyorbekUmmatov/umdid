package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * Authoritative PostgreSQL millisecond ceremony timing & fenced downstream consumption ledger for Stage 4.3.
 */
@Entity
@Table(name = "pad_stream_ceremonies")
public class PadStreamCeremony {

    @Id
    @Column(name = "challenge_id", nullable = false, updatable = false)
    private UUID challengeId;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "issued_at_db", nullable = false, updatable = false)
    private Instant issuedAtDb;

    @Column(name = "expires_at_db", nullable = false)
    private Instant expiresAtDb;

    @Column(name = "received_at_db")
    private Instant receivedAtDb;

    @Column(name = "stream_evidence_id")
    private UUID streamEvidenceId;

    @Column(name = "completion_fencing_token")
    private Long completionFencingToken;

    @Column(name = "completed_at_db")
    private Instant completedAtDb;

    @Column(name = "used_for_downstream_at_db")
    private Instant usedForDownstreamAtDb;

    public PadStreamCeremony() {}

    public UUID getChallengeId() { return challengeId; }
    public void setChallengeId(UUID challengeId) { this.challengeId = challengeId; }

    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }

    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }

    public UUID getUserId() { return userId; }
    public void setUserId(UUID userId) { this.userId = userId; }

    public Instant getIssuedAtDb() { return issuedAtDb; }
    public void setIssuedAtDb(Instant issuedAtDb) { this.issuedAtDb = issuedAtDb; }

    public Instant getExpiresAtDb() { return expiresAtDb; }
    public void setExpiresAtDb(Instant expiresAtDb) { this.expiresAtDb = expiresAtDb; }

    public Instant getReceivedAtDb() { return receivedAtDb; }
    public void setReceivedAtDb(Instant receivedAtDb) { this.receivedAtDb = receivedAtDb; }

    public UUID getStreamEvidenceId() { return streamEvidenceId; }
    public void setStreamEvidenceId(UUID streamEvidenceId) { this.streamEvidenceId = streamEvidenceId; }

    public Long getCompletionFencingToken() { return completionFencingToken; }
    public void setCompletionFencingToken(Long completionFencingToken) { this.completionFencingToken = completionFencingToken; }

    public Instant getCompletedAtDb() { return completedAtDb; }
    public void setCompletedAtDb(Instant completedAtDb) { this.completedAtDb = completedAtDb; }

    public Instant getUsedForDownstreamAtDb() { return usedForDownstreamAtDb; }
    public void setUsedForDownstreamAtDb(Instant usedForDownstreamAtDb) { this.usedForDownstreamAtDb = usedForDownstreamAtDb; }
}
