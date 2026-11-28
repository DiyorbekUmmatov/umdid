package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * Authoritative distributed PostgreSQL single-use consumption record for Stage 4.3 signed stream evidence.
 */
@Entity
@Table(name = "stream_consumed_evidence")
public class StreamConsumedEvidence {

    @Id
    @Column(name = "stream_evidence_id", nullable = false, updatable = false)
    private UUID streamEvidenceId;

    @Column(name = "provider_id", nullable = false, length = 128)
    private String providerId;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "challenge_reference_hash", nullable = false, length = 64)
    private String challengeReferenceHash;

    @Column(name = "integrity_status", nullable = false, length = 40)
    private String integrityStatus;

    @Column(name = "fencing_token", nullable = false)
    private long fencingToken;

    @Column(name = "consumed_at", nullable = false, updatable = false)
    private Instant consumedAt = Instant.now();

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    public StreamConsumedEvidence() {}

    public UUID getStreamEvidenceId() { return streamEvidenceId; }
    public void setStreamEvidenceId(UUID streamEvidenceId) { this.streamEvidenceId = streamEvidenceId; }

    public String getProviderId() { return providerId; }
    public void setProviderId(String providerId) { this.providerId = providerId; }

    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }

    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }

    public String getChallengeReferenceHash() { return challengeReferenceHash; }
    public void setChallengeReferenceHash(String challengeReferenceHash) { this.challengeReferenceHash = challengeReferenceHash; }

    public String getIntegrityStatus() { return integrityStatus; }
    public void setIntegrityStatus(String integrityStatus) { this.integrityStatus = integrityStatus; }

    public long getFencingToken() { return fencingToken; }
    public void setFencingToken(long fencingToken) { this.fencingToken = fencingToken; }

    public Instant getConsumedAt() { return consumedAt; }
    public void setConsumedAt(Instant consumedAt) { this.consumedAt = consumedAt; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
}
