package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "recovery_ceremonies")
public class RecoveryCeremony {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "ceremony_token_hash", nullable = false, unique = true)
    private String ceremonyTokenHash;

    @Column(name = "ceremony_type", nullable = false, length = 64)
    private String ceremonyType;

    @Column(nullable = false, length = 50)
    private String state = "AUTHORIZED";

    @Column(name = "policy_mode_snapshot", nullable = false, length = 50)
    private String policyModeSnapshot;

    @Column(name = "verification_method", nullable = false, length = 50)
    private String verificationMethod;

    @Column(name = "device_fingerprint")
    private String deviceFingerprint;

    @Column(name = "device_name", length = 150)
    private String deviceName;

    @Column(name = "new_passkey_id")
    private UUID newPasskeyId;

    @Column(name = "revoked_passkey_ids", columnDefinition = "TEXT")
    private String revokedPasskeyIds;

    @Column(name = "sessions_invalidated", nullable = false)
    private boolean sessionsInvalidated = false;

    @Column(name = "invalidated_session_count", nullable = false)
    private int invalidatedSessionCount = 0;

    @Column(name = "ip_address", length = 100)
    private String ipAddress;

    @Column(name = "user_agent", columnDefinition = "TEXT")
    private String userAgent;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "completed_at")
    private Instant completedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public RecoveryCeremony() {}

    public boolean isOpen() {
        return ("AUTHORIZED".equals(state) || "PASSKEY_ENROLLMENT_REQUIRED".equals(state))
                && completedAt == null
                && expiresAt.isAfter(Instant.now());
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public User getUser() { return user; }
    public void setUser(User user) { this.user = user; }

    public String getCeremonyTokenHash() { return ceremonyTokenHash; }
    public void setCeremonyTokenHash(String ceremonyTokenHash) { this.ceremonyTokenHash = ceremonyTokenHash; }

    public String getCeremonyType() { return ceremonyType; }
    public void setCeremonyType(String ceremonyType) { this.ceremonyType = ceremonyType; }

    public String getState() { return state; }
    public void setState(String state) { this.state = state; }

    public String getPolicyModeSnapshot() { return policyModeSnapshot; }
    public void setPolicyModeSnapshot(String policyModeSnapshot) { this.policyModeSnapshot = policyModeSnapshot; }

    public String getVerificationMethod() { return verificationMethod; }
    public void setVerificationMethod(String verificationMethod) { this.verificationMethod = verificationMethod; }

    public String getDeviceFingerprint() { return deviceFingerprint; }
    public void setDeviceFingerprint(String deviceFingerprint) { this.deviceFingerprint = deviceFingerprint; }

    public String getDeviceName() { return deviceName; }
    public void setDeviceName(String deviceName) { this.deviceName = deviceName; }

    public UUID getNewPasskeyId() { return newPasskeyId; }
    public void setNewPasskeyId(UUID newPasskeyId) { this.newPasskeyId = newPasskeyId; }

    public String getRevokedPasskeyIds() { return revokedPasskeyIds; }
    public void setRevokedPasskeyIds(String revokedPasskeyIds) { this.revokedPasskeyIds = revokedPasskeyIds; }

    public boolean isSessionsInvalidated() { return sessionsInvalidated; }
    public void setSessionsInvalidated(boolean sessionsInvalidated) { this.sessionsInvalidated = sessionsInvalidated; }

    public int getInvalidatedSessionCount() { return invalidatedSessionCount; }
    public void setInvalidatedSessionCount(int invalidatedSessionCount) { this.invalidatedSessionCount = invalidatedSessionCount; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Instant getCompletedAt() { return completedAt; }
    public void setCompletedAt(Instant completedAt) { this.completedAt = completedAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
