package uz.umd.id.entity;

import jakarta.persistence.*;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

@Entity
@Table(name = "webhook_endpoints")
public class WebhookEndpoint {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(nullable = false, length = 500)
    private String url;

    @Column(length = 255)
    private String description;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String events;

    @Column(name = "secret_prefix", nullable = false, length = 32)
    private String secretPrefix;

    @Column(name = "secret_hash", nullable = false, length = 255)
    private String secretHash;

    @Column(name = "secret_ciphertext", nullable = false)
    private byte[] secretCiphertext;

    @Column(name = "secret_iv", nullable = false)
    private byte[] secretIv;

    @Column(name = "secret_auth_tag", nullable = false)
    private byte[] secretAuthTag;

    @Column(nullable = false)
    private boolean active = true;

    @Column(name = "last_delivery_status")
    private Integer lastDeliveryStatus;

    @Column(name = "last_delivered_at")
    private Instant lastDeliveredAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public WebhookEndpoint() {}

    @PreUpdate
    public void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public List<String> getEventList() {
        if (events == null || events.isBlank()) {
            return List.of();
        }
        return Arrays.stream(events.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    public boolean subscribesTo(String eventType) {
        if (!active || eventType == null) {
            return false;
        }
        List<String> list = getEventList();
        return list.contains("*") || list.contains(eventType);
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public String getEvents() { return events; }
    public void setEvents(String events) { this.events = events; }

    public String getSecretPrefix() { return secretPrefix; }
    public void setSecretPrefix(String secretPrefix) { this.secretPrefix = secretPrefix; }

    public String getSecretHash() { return secretHash; }
    public void setSecretHash(String secretHash) { this.secretHash = secretHash; }

    public byte[] getSecretCiphertext() { return secretCiphertext; }
    public void setSecretCiphertext(byte[] secretCiphertext) { this.secretCiphertext = secretCiphertext; }

    public byte[] getSecretIv() { return secretIv; }
    public void setSecretIv(byte[] secretIv) { this.secretIv = secretIv; }

    public byte[] getSecretAuthTag() { return secretAuthTag; }
    public void setSecretAuthTag(byte[] secretAuthTag) { this.secretAuthTag = secretAuthTag; }

    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }

    public Integer getLastDeliveryStatus() { return lastDeliveryStatus; }
    public void setLastDeliveryStatus(Integer lastDeliveryStatus) { this.lastDeliveryStatus = lastDeliveryStatus; }

    public Instant getLastDeliveredAt() { return lastDeliveredAt; }
    public void setLastDeliveredAt(Instant lastDeliveredAt) { this.lastDeliveredAt = lastDeliveredAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
