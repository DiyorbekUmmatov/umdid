package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "project_origins")
public class ProjectOrigin {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(name = "origin_url", nullable = false)
    private String originUrl;

    @Column(name = "is_wildcard_allowed", nullable = false)
    private boolean wildcardAllowed = false;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public ProjectOrigin() {}

    public ProjectOrigin(Project project, String originUrl, boolean wildcardAllowed) {
        this.project = project;
        this.originUrl = originUrl;
        this.wildcardAllowed = wildcardAllowed;
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public Project getProject() { return project; }
    public void setProject(Project project) { this.project = project; }

    public String getOriginUrl() { return originUrl; }
    public void setOriginUrl(String originUrl) { this.originUrl = originUrl; }

    public boolean isWildcardAllowed() { return wildcardAllowed; }
    public void setWildcardAllowed(boolean wildcardAllowed) { this.wildcardAllowed = wildcardAllowed; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
