package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_transactions")
public class AuthTransaction {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id")
    private User user;

    @Column(name = "transaction_token", nullable = false, unique = true)
    private String transactionToken;

    @Column(nullable = false, length = 50)
    private String state = "AUTHENTICATION_PENDING";

    @Column(name = "required_policy", nullable = false, length = 50)
    private String requiredPolicy = "STANDARD";

    @Column(name = "factor1_completed", nullable = false)
    private boolean factor1Completed = false;

    @Column(name = "factor2_completed", nullable = false)
    private boolean factor2Completed = false;

    @Column(name = "metadata_json", columnDefinition = "TEXT")
    private String metadataJson;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public AuthTransaction() {}

    public AuthTransaction(Project project, User user, String transactionToken, String requiredPolicy, Instant expiresAt) {
        this.project = project;
        this.user = user;
        this.transactionToken = transactionToken;
        this.requiredPolicy = requiredPolicy != null ? requiredPolicy : "STANDARD";
        this.state = "AUTHENTICATION_PENDING";
        this.expiresAt = expiresAt;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }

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

    public String getTransactionToken() { return transactionToken; }
    public void setTransactionToken(String transactionToken) { this.transactionToken = transactionToken; }

    public String getState() { return state; }
    public void setState(String state) { this.state = state; }

    public String getRequiredPolicy() { return requiredPolicy; }
    public void setRequiredPolicy(String requiredPolicy) { this.requiredPolicy = requiredPolicy; }

    public boolean isFactor1Completed() { return factor1Completed; }
    public void setFactor1Completed(boolean factor1Completed) { this.factor1Completed = factor1Completed; }

    public boolean isFactor2Completed() { return factor2Completed; }
    public void setFactor2Completed(boolean factor2Completed) { this.factor2Completed = factor2Completed; }

    public String getMetadataJson() { return metadataJson; }
    public void setMetadataJson(String metadataJson) { this.metadataJson = metadataJson; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
