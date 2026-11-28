package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "authentication_policies", uniqueConstraints = {
        @UniqueConstraint(name = "uq_project_policy", columnNames = {"project_id"})
})
public class AuthenticationPolicy {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @OneToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false, unique = true)
    private Project project;

    @Column(name = "policy_mode", nullable = false, length = 50)
    private String policyMode = "STANDARD"; // STANDARD, ADVANCED, HIGH_SECURITY

    @Column(name = "require_liveness", nullable = false)
    private boolean requireLiveness = true;

    @Column(name = "allow_password_fallback", nullable = false)
    private boolean allowPasswordFallback = true;

    @Column(name = "lockout_threshold", nullable = false)
    private int lockoutThreshold = 5;

    @Column(name = "session_duration_minutes", nullable = false)
    private int sessionDurationMinutes = 1440;

    @Column(name = "user_verification_requirement", nullable = false, length = 30)
    private String userVerificationRequirement = "preferred"; // required, preferred, discouraged

    @Column(name = "attestation_preference", nullable = false, length = 30)
    private String attestationPreference = "none"; // none, indirect, direct, enterprise

    @Column(name = "authenticator_attachment", nullable = false, length = 30)
    private String authenticatorAttachment = "platform"; // platform, cross-platform, all

    @Column(name = "face_match_threshold", nullable = false)
    private double faceMatchThreshold = 0.72;

    @Column(name = "face_confidence_policy", nullable = false, length = 30)
    private String faceConfidencePolicy = "STANDARD"; // STANDARD, HIGH_ASSURANCE

    @Column(name = "allow_face_standalone", nullable = false)
    private boolean allowFaceStandalone = false;

    @Column(name = "face_anti_spoofing_mode", nullable = false, length = 30)
    private String faceAntiSpoofingMode = "CHALLENGE_RESPONSE";

    @Column(name = "pad_min_liveness_score", nullable = false)
    private double padMinLivenessScore = 0.80;

    @Column(name = "pad_action_count", nullable = false)
    private int padActionCount = 2;

    @Column(name = "risk_stepup_lower_threshold", nullable = false)
    private double riskStepupLowerThreshold = 0.80;

    @Column(name = "risk_high_assurance_threshold", nullable = false)
    private double riskHighAssuranceThreshold = 0.999;

    @Column(name = "risk_mahalanobis_ood_threshold", nullable = false)
    private double riskMahalanobisOodThreshold = 3.50;

    @Column(name = "standalone_risk_disclaimer_accepted", nullable = false)
    private boolean standaloneRiskDisclaimerAccepted = false;

    @Column(name = "standalone_disclaimer_version", length = 40)
    private String standaloneDisclaimerVersion;

    @Column(name = "standalone_activated_at")
    private Instant standaloneActivatedAt;

    @Column(name = "standalone_activated_by")
    private UUID standaloneActivatedBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public AuthenticationPolicy() {}

    public AuthenticationPolicy(Project project, String policyMode, boolean requireLiveness, boolean allowPasswordFallback) {
        this.project = project;
        this.policyMode = policyMode != null ? policyMode : "STANDARD";
        this.requireLiveness = requireLiveness;
        this.allowPasswordFallback = allowPasswordFallback;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    @PreUpdate
    public void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public String getPolicyMode() { return policyMode; }
    public void setPolicyMode(String policyMode) { this.policyMode = policyMode; }

    public boolean isRequireLiveness() { return requireLiveness; }
    public void setRequireLiveness(boolean requireLiveness) { this.requireLiveness = requireLiveness; }

    public boolean isAllowPasswordFallback() { return allowPasswordFallback; }
    public void setAllowPasswordFallback(boolean allowPasswordFallback) { this.allowPasswordFallback = allowPasswordFallback; }

    public int getLockoutThreshold() { return lockoutThreshold; }
    public void setLockoutThreshold(int lockoutThreshold) { this.lockoutThreshold = lockoutThreshold; }

    public int getSessionDurationMinutes() { return sessionDurationMinutes; }
    public void setSessionDurationMinutes(int sessionDurationMinutes) { this.sessionDurationMinutes = sessionDurationMinutes; }

    public String getUserVerificationRequirement() { return userVerificationRequirement; }
    public void setUserVerificationRequirement(String userVerificationRequirement) { this.userVerificationRequirement = userVerificationRequirement; }

    public String getAttestationPreference() { return attestationPreference; }
    public void setAttestationPreference(String attestationPreference) { this.attestationPreference = attestationPreference; }

    public String getAuthenticatorAttachment() { return authenticatorAttachment; }
    public void setAuthenticatorAttachment(String authenticatorAttachment) { this.authenticatorAttachment = authenticatorAttachment; }

    public double getFaceMatchThreshold() { return faceMatchThreshold; }
    public void setFaceMatchThreshold(double faceMatchThreshold) { this.faceMatchThreshold = faceMatchThreshold; }

    public String getFaceConfidencePolicy() { return faceConfidencePolicy; }
    public void setFaceConfidencePolicy(String faceConfidencePolicy) { this.faceConfidencePolicy = faceConfidencePolicy; }

    public boolean isAllowFaceStandalone() { return allowFaceStandalone; }
    public void setAllowFaceStandalone(boolean allowFaceStandalone) { this.allowFaceStandalone = allowFaceStandalone; }

    public String getFaceAntiSpoofingMode() { return faceAntiSpoofingMode; }
    public void setFaceAntiSpoofingMode(String faceAntiSpoofingMode) { this.faceAntiSpoofingMode = faceAntiSpoofingMode; }

    public double getPadMinLivenessScore() { return padMinLivenessScore; }
    public void setPadMinLivenessScore(double padMinLivenessScore) { this.padMinLivenessScore = padMinLivenessScore; }

    public int getPadActionCount() { return padActionCount; }
    public void setPadActionCount(int padActionCount) { this.padActionCount = padActionCount; }

    public double getRiskStepupLowerThreshold() { return riskStepupLowerThreshold; }
    public void setRiskStepupLowerThreshold(double riskStepupLowerThreshold) { this.riskStepupLowerThreshold = riskStepupLowerThreshold; }

    public double getRiskHighAssuranceThreshold() { return riskHighAssuranceThreshold; }
    public void setRiskHighAssuranceThreshold(double riskHighAssuranceThreshold) { this.riskHighAssuranceThreshold = riskHighAssuranceThreshold; }

    public double getRiskMahalanobisOodThreshold() { return riskMahalanobisOodThreshold; }
    public void setRiskMahalanobisOodThreshold(double riskMahalanobisOodThreshold) { this.riskMahalanobisOodThreshold = riskMahalanobisOodThreshold; }

    public boolean isStandaloneRiskDisclaimerAccepted() { return standaloneRiskDisclaimerAccepted; }
    public void setStandaloneRiskDisclaimerAccepted(boolean standaloneRiskDisclaimerAccepted) { this.standaloneRiskDisclaimerAccepted = standaloneRiskDisclaimerAccepted; }

    public String getStandaloneDisclaimerVersion() { return standaloneDisclaimerVersion; }
    public void setStandaloneDisclaimerVersion(String standaloneDisclaimerVersion) { this.standaloneDisclaimerVersion = standaloneDisclaimerVersion; }

    public Instant getStandaloneActivatedAt() { return standaloneActivatedAt; }
    public void setStandaloneActivatedAt(Instant standaloneActivatedAt) { this.standaloneActivatedAt = standaloneActivatedAt; }

    public UUID getStandaloneActivatedBy() { return standaloneActivatedBy; }
    public void setStandaloneActivatedBy(UUID standaloneActivatedBy) { this.standaloneActivatedBy = standaloneActivatedBy; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
