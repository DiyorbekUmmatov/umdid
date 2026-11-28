package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "enabled_modules", uniqueConstraints = {
        @UniqueConstraint(name = "uq_project_module", columnNames = {"project_id", "module_name"})
})
public class EnabledModule {

    @Id
    @GeneratedValue(strategy = GenerationType.AUTO)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(name = "module_name", nullable = false, length = 50)
    private String moduleName;

    @Column(name = "module_version", nullable = false, length = 30)
    private String moduleVersion = "1.0.0";

    @Column(name = "is_active", nullable = false)
    private boolean active = true;

    @Column(name = "config_json", columnDefinition = "TEXT")
    private String configJson;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public EnabledModule() {}

    public EnabledModule(Project project, String moduleName, String moduleVersion, boolean active) {
        this.project = project;
        this.moduleName = moduleName;
        this.moduleVersion = moduleVersion != null ? moduleVersion : "1.0.0";
        this.active = active;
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

    public String getModuleName() { return moduleName; }
    public void setModuleName(String moduleName) { this.moduleName = moduleName; }

    public String getModuleVersion() { return moduleVersion; }
    public void setModuleVersion(String moduleVersion) { this.moduleVersion = moduleVersion; }

    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }

    public String getConfigJson() { return configJson; }
    public void setConfigJson(String configJson) { this.configJson = configJson; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
