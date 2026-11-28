package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "face_verification_logs")
public class FaceVerificationLog {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id")
    private User user;

    @Column(name = "email_attempted")
    private String emailAttempted;

    @Column(name = "match_score", nullable = false)
    private double matchScore;

    @Column(name = "threshold_applied", nullable = false)
    private double thresholdApplied;

    @Column(name = "raw_score")
    private Double rawScore;

    @Column(name = "confidence_level")
    private String confidenceLevel;

    @Column(name = "decision_outcome")
    private String decisionOutcome;

    @Column(name = "pad_score")
    private Double padScore;

    @Column(name = "pad_outcome", length = 40)
    private String padOutcome;

    @Column(name = "risk_fusion_posterior")
    private Double riskFusionPosterior;

    @Column(name = "risk_mahalanobis_distance")
    private Double riskMahalanobisDistance;

    @Column(name = "risk_decision", length = 40)
    private String riskDecision;

    @Column(name = "stream_evidence_id")
    private UUID streamEvidenceId;

    @Column(name = "ceremony_transaction_token", length = 128)
    private String ceremonyTransactionToken;

    @Column(name = "liveness_passed", nullable = false)
    private boolean livenessPassed;

    @Column(name = "verified_success", nullable = false)
    private boolean verifiedSuccess;

    @Column(name = "failure_reason")
    private String failureReason;

    @Column(name = "ip_address")
    private String ipAddress;

    @Column(name = "user_agent", columnDefinition = "TEXT")
    private String userAgent;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public FaceVerificationLog() {}

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }

    public String getEmailAttempted() { return emailAttempted; }
    public void setEmailAttempted(String emailAttempted) { this.emailAttempted = emailAttempted; }

    public double getMatchScore() { return matchScore; }
    public void setMatchScore(double matchScore) { this.matchScore = matchScore; }

    public double getThresholdApplied() { return thresholdApplied; }
    public void setThresholdApplied(double thresholdApplied) { this.thresholdApplied = thresholdApplied; }

    public Double getRawScore() { return rawScore; }
    public void setRawScore(Double rawScore) { this.rawScore = rawScore; }

    public String getConfidenceLevel() { return confidenceLevel; }
    public void setConfidenceLevel(String confidenceLevel) { this.confidenceLevel = confidenceLevel; }

    public String getDecisionOutcome() { return decisionOutcome; }
    public void setDecisionOutcome(String decisionOutcome) { this.decisionOutcome = decisionOutcome; }

    public Double getPadScore() { return padScore; }
    public void setPadScore(Double padScore) { this.padScore = padScore; }

    public String getPadOutcome() { return padOutcome; }
    public void setPadOutcome(String padOutcome) { this.padOutcome = padOutcome; }

    public Double getRiskFusionPosterior() { return riskFusionPosterior; }
    public void setRiskFusionPosterior(Double riskFusionPosterior) { this.riskFusionPosterior = riskFusionPosterior; }

    public Double getRiskMahalanobisDistance() { return riskMahalanobisDistance; }
    public void setRiskMahalanobisDistance(Double riskMahalanobisDistance) { this.riskMahalanobisDistance = riskMahalanobisDistance; }

    public String getRiskDecision() { return riskDecision; }
    public void setRiskDecision(String riskDecision) { this.riskDecision = riskDecision; }

    public UUID getStreamEvidenceId() { return streamEvidenceId; }
    public void setStreamEvidenceId(UUID streamEvidenceId) { this.streamEvidenceId = streamEvidenceId; }

    public String getCeremonyTransactionToken() { return ceremonyTransactionToken; }
    public void setCeremonyTransactionToken(String ceremonyTransactionToken) { this.ceremonyTransactionToken = ceremonyTransactionToken; }

    public boolean isLivenessPassed() { return livenessPassed; }
    public void setLivenessPassed(boolean livenessPassed) { this.livenessPassed = livenessPassed; }

    public boolean isVerifiedSuccess() { return verifiedSuccess; }
    public void setVerifiedSuccess(boolean verifiedSuccess) { this.verifiedSuccess = verifiedSuccess; }

    public String getFailureReason() { return failureReason; }
    public void setFailureReason(String failureReason) { this.failureReason = failureReason; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
