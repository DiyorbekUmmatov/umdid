package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "face_profiles")
public class FaceProfile {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false, unique = true)
    private User user;

    @Column(name = "encrypted_template", nullable = false)
    private byte[] encryptedTemplate;

    @Column(name = "encryption_iv", nullable = false)
    private byte[] encryptionIv;

    @Column(name = "encryption_tag")
    private byte[] encryptionTag;

    @Column(name = "key_version", nullable = false)
    private int keyVersion = 1;

    @Column(name = "model_version", nullable = false)
    private String modelVersion;

    @Column(name = "template_dimensions", nullable = false)
    private int templateDimensions = 128;

    @Column(name = "liveness_verified", nullable = false)
    private boolean livenessVerified = true;

    @Column(name = "enrollment_quality_score", nullable = false)
    private double enrollmentQualityScore = 0.95;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "sanitized_at")
    private Instant sanitizedAt;

    @Column(name = "deletion_reason")
    private String deletionReason;

    @Column(name = "share_generation_id")
    private UUID shareGenerationId;

    @Column(name = "kms_wrapped_share_a")
    private byte[] kmsWrappedShareA;

    @Column(name = "kms_key_alias", length = 128)
    private String kmsKeyAlias;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public FaceProfile() {}

    @PreUpdate
    public void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }

    public byte[] getEncryptedTemplate() { return encryptedTemplate; }
    public void setEncryptedTemplate(byte[] encryptedTemplate) { this.encryptedTemplate = encryptedTemplate; }

    public byte[] getEncryptionIv() { return encryptionIv; }
    public void setEncryptionIv(byte[] encryptionIv) { this.encryptionIv = encryptionIv; }

    public byte[] getEncryptionTag() { return encryptionTag; }
    public void setEncryptionTag(byte[] encryptionTag) { this.encryptionTag = encryptionTag; }

    public int getKeyVersion() { return keyVersion; }
    public void setKeyVersion(int keyVersion) { this.keyVersion = keyVersion; }

    public String getModelVersion() { return modelVersion; }
    public void setModelVersion(String modelVersion) { this.modelVersion = modelVersion; }

    public int getTemplateDimensions() { return templateDimensions; }
    public void setTemplateDimensions(int templateDimensions) { this.templateDimensions = templateDimensions; }

    public boolean isLivenessVerified() { return livenessVerified; }
    public void setLivenessVerified(boolean livenessVerified) { this.livenessVerified = livenessVerified; }

    public double getEnrollmentQualityScore() { return enrollmentQualityScore; }
    public void setEnrollmentQualityScore(double enrollmentQualityScore) { this.enrollmentQualityScore = enrollmentQualityScore; }

    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }

    public Instant getSanitizedAt() { return sanitizedAt; }
    public void setSanitizedAt(Instant sanitizedAt) { this.sanitizedAt = sanitizedAt; }

    public String getDeletionReason() { return deletionReason; }
    public void setDeletionReason(String deletionReason) { this.deletionReason = deletionReason; }

    public UUID getShareGenerationId() { return shareGenerationId; }
    public void setShareGenerationId(UUID shareGenerationId) { this.shareGenerationId = shareGenerationId; }

    public byte[] getKmsWrappedShareA() { return kmsWrappedShareA; }
    public void setKmsWrappedShareA(byte[] kmsWrappedShareA) { this.kmsWrappedShareA = kmsWrappedShareA; }

    public String getKmsKeyAlias() { return kmsKeyAlias; }
    public void setKmsKeyAlias(String kmsKeyAlias) { this.kmsKeyAlias = kmsKeyAlias; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
