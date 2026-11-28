package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "recovery_codes")
public class RecoveryCode {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "batch_id", nullable = false)
    private UUID batchId;

    @Column(name = "batch_version", nullable = false)
    private int batchVersion = 1;

    @Column(name = "code_hash", nullable = false, unique = true)
    private String codeHash;

    @Column(name = "code_hint", length = 16)
    private String codeHint;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "used_ip", length = 100)
    private String usedIp;

    @Column(name = "used_user_agent", columnDefinition = "TEXT")
    private String usedUserAgent;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "revoked_reason")
    private String revokedReason;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public RecoveryCode() {}

    public boolean isAvailable() {
        return usedAt == null && revokedAt == null;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }

    public UUID getBatchId() { return batchId; }
    public void setBatchId(UUID batchId) { this.batchId = batchId; }

    public int getBatchVersion() { return batchVersion; }
    public void setBatchVersion(int batchVersion) { this.batchVersion = batchVersion; }

    public String getCodeHash() { return codeHash; }
    public void setCodeHash(String codeHash) { this.codeHash = codeHash; }

    public String getCodeHint() { return codeHint; }
    public void setCodeHint(String codeHint) { this.codeHint = codeHint; }

    public Instant getUsedAt() { return usedAt; }
    public void setUsedAt(Instant usedAt) { this.usedAt = usedAt; }

    public String getUsedIp() { return usedIp; }
    public void setUsedIp(String usedIp) { this.usedIp = usedIp; }

    public String getUsedUserAgent() { return usedUserAgent; }
    public void setUsedUserAgent(String usedUserAgent) { this.usedUserAgent = usedUserAgent; }

    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }

    public String getRevokedReason() { return revokedReason; }
    public void setRevokedReason(String revokedReason) { this.revokedReason = revokedReason; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
