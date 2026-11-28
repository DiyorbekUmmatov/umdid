package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * Stage 4.5 statistical evaluation attestation gate (minimum 30,000 comparisons,
 * ISO/IEC 19795 &amp; 30107-3 APCER/BPCER bounds, disjoint subject corpus).
 */
@Entity
@Table(name = "biometric_activation_gates")
public class BiometricActivationGate {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(name = "model_version", nullable = false, length = 120)
    private String modelVersion;

    @Column(name = "calibration_version", nullable = false, length = 120)
    private String calibrationVersion;

    @Column(name = "calibration_origin", nullable = false, length = 120)
    private String calibrationOrigin;

    @Column(name = "model_artifact_sha256", nullable = false, length = 64)
    private String modelArtifactSha256;

    @Column(name = "report_sha256", nullable = false, length = 64)
    private String reportSha256;

    @Column(name = "total_comparisons", nullable = false)
    private int totalComparisons;

    @Column(name = "bona_fide_count", nullable = false)
    private int bonaFideCount;

    @Column(name = "attack_count", nullable = false)
    private int attackCount;

    @Column(name = "apcer", nullable = false)
    private double apcer;

    @Column(name = "bpcer", nullable = false)
    private double bpcer;

    @Column(name = "apcer_ci_upper", nullable = false)
    private double apcerCiUpper;

    @Column(name = "dataset_disjoint_verified", nullable = false)
    private boolean datasetDisjointVerified;

    @Column(name = "registered_by", nullable = false)
    private UUID registeredBy;

    @Column(name = "evaluated_at", nullable = false)
    private Instant evaluatedAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "active", nullable = false)
    private boolean active = true;

    @Column(name = "evaluation_run_id", length = 120)
    private String evaluationRunId;

    @Column(name = "dataset_identity", length = 160)
    private String datasetIdentity;

    @Column(name = "authority_key_id", length = 120)
    private String authorityKeyId;

    @Column(name = "attestation_signature", columnDefinition = "TEXT")
    private String attestationSignature;

    @Column(name = "payload_digest_sha256", length = 64)
    private String payloadDigestSha256;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public BiometricActivationGate() {}

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public String getModelVersion() { return modelVersion; }
    public void setModelVersion(String modelVersion) { this.modelVersion = modelVersion; }

    public String getCalibrationVersion() { return calibrationVersion; }
    public void setCalibrationVersion(String calibrationVersion) { this.calibrationVersion = calibrationVersion; }

    public String getCalibrationOrigin() { return calibrationOrigin; }
    public void setCalibrationOrigin(String calibrationOrigin) { this.calibrationOrigin = calibrationOrigin; }

    public String getModelArtifactSha256() { return modelArtifactSha256; }
    public void setModelArtifactSha256(String modelArtifactSha256) { this.modelArtifactSha256 = modelArtifactSha256; }

    public String getReportSha256() { return reportSha256; }
    public void setReportSha256(String reportSha256) { this.reportSha256 = reportSha256; }

    public int getTotalComparisons() { return totalComparisons; }
    public void setTotalComparisons(int totalComparisons) { this.totalComparisons = totalComparisons; }

    public int getBonaFideCount() { return bonaFideCount; }
    public void setBonaFideCount(int bonaFideCount) { this.bonaFideCount = bonaFideCount; }

    public int getAttackCount() { return attackCount; }
    public void setAttackCount(int attackCount) { this.attackCount = attackCount; }

    public double getApcer() { return apcer; }
    public void setApcer(double apcer) { this.apcer = apcer; }

    public double getBpcer() { return bpcer; }
    public void setBpcer(double bpcer) { this.bpcer = bpcer; }

    public double getApcerCiUpper() { return apcerCiUpper; }
    public void setApcerCiUpper(double apcerCiUpper) { this.apcerCiUpper = apcerCiUpper; }

    public boolean isDatasetDisjointVerified() { return datasetDisjointVerified; }
    public void setDatasetDisjointVerified(boolean datasetDisjointVerified) { this.datasetDisjointVerified = datasetDisjointVerified; }

    public UUID getRegisteredBy() { return registeredBy; }
    public void setRegisteredBy(UUID registeredBy) { this.registeredBy = registeredBy; }

    public Instant getEvaluatedAt() { return evaluatedAt; }
    public void setEvaluatedAt(Instant evaluatedAt) { this.evaluatedAt = evaluatedAt; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }

    public String getEvaluationRunId() { return evaluationRunId; }
    public void setEvaluationRunId(String evaluationRunId) { this.evaluationRunId = evaluationRunId; }

    public String getDatasetIdentity() { return datasetIdentity; }
    public void setDatasetIdentity(String datasetIdentity) { this.datasetIdentity = datasetIdentity; }

    public String getAuthorityKeyId() { return authorityKeyId; }
    public void setAuthorityKeyId(String authorityKeyId) { this.authorityKeyId = authorityKeyId; }

    public String getAttestationSignature() { return attestationSignature; }
    public void setAttestationSignature(String attestationSignature) { this.attestationSignature = attestationSignature; }

    public String getPayloadDigestSha256() { return payloadDigestSha256; }
    public void setPayloadDigestSha256(String payloadDigestSha256) { this.payloadDigestSha256 = payloadDigestSha256; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
