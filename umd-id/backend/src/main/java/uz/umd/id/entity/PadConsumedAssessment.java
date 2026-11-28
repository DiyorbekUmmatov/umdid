package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * PadConsumedAssessment
 * Authoritative distributed PostgreSQL single-use consumption record.
 * Prevents cross-instance and post-restart replay of PAD assessment results.
 */
@Entity
@Table(name = "pad_consumed_assessments")
public class PadConsumedAssessment {

    @Id
    @Column(name = "assessment_id", nullable = false)
    private UUID assessmentId;

    @Column(name = "provider_id", nullable = false, length = 128)
    private String providerId;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "project_id", nullable = false)
    private UUID projectId;

    @Column(name = "consumed_at", nullable = false, updatable = false)
    private Instant consumedAt = Instant.now();

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    public PadConsumedAssessment() {}

    public PadConsumedAssessment(UUID assessmentId, String providerId, UUID tenantId, UUID projectId, Instant expiresAt) {
        this.assessmentId = assessmentId;
        this.providerId = providerId;
        this.tenantId = tenantId;
        this.projectId = projectId;
        this.expiresAt = expiresAt;
        this.consumedAt = Instant.now();
    }

    public UUID getAssessmentId() { return assessmentId; }
    public void setAssessmentId(UUID assessmentId) { this.assessmentId = assessmentId; }

    public String getProviderId() { return providerId; }
    public void setProviderId(String providerId) { this.providerId = providerId; }

    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }

    public UUID getProjectId() { return projectId; }
    public void setProjectId(UUID projectId) { this.projectId = projectId; }

    public Instant getConsumedAt() { return consumedAt; }
    public void setConsumedAt(Instant consumedAt) { this.consumedAt = consumedAt; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
}
