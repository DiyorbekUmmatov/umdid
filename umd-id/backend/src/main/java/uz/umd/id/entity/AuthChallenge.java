package uz.umd.id.entity;

import jakarta.persistence.*;
import org.springframework.data.domain.Persistable;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_challenges")
public class AuthChallenge implements Persistable<UUID> {

    @Id
    private UUID id = UUID.randomUUID();

    @Transient
    private boolean persistNew = true;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(name = "challenge_type", nullable = false)
    private String challengeType;

    @Column(nullable = false, length = 2048)
    private String challenge;

    @Column(name = "tenant_id")
    private UUID tenantId;

    @Column(name = "session_id", length = 64)
    private String sessionId;

    @Column(name = "challenge_version", nullable = false)
    private int challengeVersion = 2;

    @Column(name = "issued_at", nullable = false)
    private Instant issuedAt = Instant.now();

    @Column(length = 255)
    private String origin;

    @Column(name = "rp_id", length = 255)
    private String rpId;

    @Column(length = 64)
    private String nonce;

    @Column(name = "consumption_context", length = 500)
    private String consumptionContext;

    @Column(name = "key_version", nullable = false)
    private int keyVersion = 1;

    @Column(name = "user_id")
    private UUID userId;

    @Column
    private String email;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public AuthChallenge() {}

    public AuthChallenge(Project project, String challengeType, String challenge, UUID userId, String email, Instant expiresAt) {
        this.project = project;
        this.challengeType = challengeType;
        this.challenge = challenge;
        this.userId = userId;
        this.email = email;
        this.expiresAt = expiresAt;
        this.createdAt = Instant.now();
    }

    public AuthChallenge(String challengeType, String challenge, UUID userId, String email, Instant expiresAt) {
        this(null, challengeType, challenge, userId, email, expiresAt);
    }

    public boolean isValid() {
        return usedAt == null && expiresAt.isAfter(Instant.now());
    }

    @Override
    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = (id != null ? id : UUID.randomUUID()); }

    @Override
    @Transient
    public boolean isNew() { return persistNew; }

    @PostPersist
    @PostLoad
    void markNotNew() { this.persistNew = false; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public String getChallengeType() { return challengeType; }
    public void setChallengeType(String challengeType) { this.challengeType = challengeType; }

    public String getChallenge() { return challenge; }
    public void setChallenge(String challenge) { this.challenge = challenge; }

    public UUID getUserId() { return userId; }
    public void setUserId(UUID userId) { this.userId = userId; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Instant getUsedAt() { return usedAt; }
    public void setUsedAt(Instant usedAt) { this.usedAt = usedAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }

    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }

    public int getChallengeVersion() { return challengeVersion; }
    public void setChallengeVersion(int challengeVersion) { this.challengeVersion = challengeVersion; }

    public Instant getIssuedAt() { return issuedAt; }
    public void setIssuedAt(Instant issuedAt) { this.issuedAt = issuedAt; }

    public String getOrigin() { return origin; }
    public void setOrigin(String origin) { this.origin = origin; }

    public String getRpId() { return rpId; }
    public void setRpId(String rpId) { this.rpId = rpId; }

    public String getNonce() { return nonce; }
    public void setNonce(String nonce) { this.nonce = nonce; }

    public String getConsumptionContext() { return consumptionContext; }
    public void setConsumptionContext(String consumptionContext) { this.consumptionContext = consumptionContext; }

    public int getKeyVersion() { return keyVersion; }
    public void setKeyVersion(int keyVersion) { this.keyVersion = keyVersion; }
}
