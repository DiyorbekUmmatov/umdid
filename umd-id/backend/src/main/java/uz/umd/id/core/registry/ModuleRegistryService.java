package uz.umd.id.core.registry;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.dto.TenantDtos.ModuleStatusResponse;
import uz.umd.id.entity.EnabledModule;
import uz.umd.id.entity.Project;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ModuleNotActivatedException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.ProjectRepository;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Service
public class ModuleRegistryService {

    private static final Logger log = LoggerFactory.getLogger(ModuleRegistryService.class);

    public static final String MODULE_PASSKEY = "UMD_PASSKEY";
    public static final String MODULE_FACE = "UMD_FACE";
    public static final String MODULE_PAD = "UMD_PAD";
    public static final String MODULE_SECURITY = "UMD_SECURITY";
    public static final String MODULE_RECOVERY = "UMD_RECOVERY";

    private static final Set<String> VALID_MODULES = Set.of(
            MODULE_PASSKEY, MODULE_FACE, MODULE_PAD, MODULE_SECURITY, MODULE_RECOVERY
    );

    private final EnabledModuleRepository moduleRepository;
    private final ProjectRepository projectRepository;

    public ModuleRegistryService(EnabledModuleRepository moduleRepository, ProjectRepository projectRepository) {
        this.moduleRepository = moduleRepository;
        this.projectRepository = projectRepository;
    }

    @Transactional(readOnly = true)
    public boolean isModuleActive(UUID projectId, String moduleName) {
        return moduleRepository.existsByProjectIdAndModuleNameAndActiveTrue(projectId, moduleName);
    }

    @Transactional(readOnly = true)
    public void assertModuleActive(UUID projectId, String moduleName) {
        if (!isModuleActive(projectId, moduleName)) {
            log.warn("Access blocked: module '{}' is not activated for project {}", moduleName, projectId);
            throw new ModuleNotActivatedException(moduleName);
        }
    }

    @Transactional
    public EnabledModule toggleModule(UUID projectId, String moduleName, boolean active, String configJson) {
        if (!VALID_MODULES.contains(moduleName)) {
            throw new BadRequestException("Unknown module name: " + moduleName + ". Valid: " + VALID_MODULES);
        }

        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));

        // Guard: Modules not yet certified for production (UMD_FACE and UMD_PAD) cannot be enabled for production environments in Phase 1
        if (active && "PRODUCTION".equalsIgnoreCase(project.getEnvironment())) {
            if (MODULE_FACE.equals(moduleName) || MODULE_PAD.equals(moduleName)) {
                throw new BadRequestException("Module '" + moduleName + "' is currently in development/evaluation mode and cannot be enabled for PRODUCTION environment until Phase 4 biometric certification.");
            }
        }

        Optional<EnabledModule> existing = moduleRepository.findByProjectIdAndModuleName(projectId, moduleName);
        EnabledModule module;
        if (existing.isPresent()) {
            module = existing.get();
            module.setActive(active);
            if (configJson != null) {
                module.setConfigJson(configJson);
            }
        } else {
            module = new EnabledModule(project, moduleName, "1.0.0", active);
            module.setConfigJson(configJson);
        }

        // Dependency validation: UMD_FACE requires UMD_PAD
        if (MODULE_FACE.equals(moduleName) && active) {
            boolean padActive = moduleRepository.existsByProjectIdAndModuleNameAndActiveTrue(projectId, MODULE_PAD);
            if (!padActive) {
                log.info("Auto-enabling prerequisite module UMD_PAD for project {}", projectId);
                EnabledModule pad = moduleRepository.findByProjectIdAndModuleName(projectId, MODULE_PAD)
                        .orElse(new EnabledModule(project, MODULE_PAD, "1.0.0", true));
                pad.setActive(true);
                moduleRepository.save(pad);
            }
        }

        // Dependency cascade: disabling UMD_PAD automatically disables UMD_FACE so Face never stays active without PAD
        if (MODULE_PAD.equals(moduleName) && !active) {
            moduleRepository.findByProjectIdAndModuleName(projectId, MODULE_FACE).ifPresent(face -> {
                if (face.isActive()) {
                    log.info("Auto-disabling dependent module UMD_FACE because prerequisite UMD_PAD was turned off for project {}", projectId);
                    face.setActive(false);
                    moduleRepository.save(face);
                }
            });
        }

        log.info("Module {} for project {} toggled to active={}", moduleName, projectId, active);
        return moduleRepository.save(module);
    }

    @Transactional(readOnly = true)
    public List<EnabledModule> getActiveModules(UUID projectId) {
        return moduleRepository.findAllByProjectIdAndActiveTrue(projectId);
    }

    @Transactional(readOnly = true)
    public List<EnabledModule> getAllModules(UUID projectId) {
        return moduleRepository.findAllByProjectId(projectId);
    }

    @Transactional(readOnly = true)
    public List<ModuleStatusResponse> getModuleStatusesWithDependencies(UUID projectId) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));
        boolean isProd = "PRODUCTION".equalsIgnoreCase(project.getEnvironment());
        List<EnabledModule> existing = moduleRepository.findAllByProjectId(projectId);

        List<String> canonicalOrder = List.of(MODULE_PASSKEY, MODULE_SECURITY, MODULE_RECOVERY, MODULE_PAD, MODULE_FACE);
        return canonicalOrder.stream()
                .map(name -> {
                    EnabledModule m = existing.stream()
                            .filter(em -> name.equals(em.getModuleName()))
                            .findFirst()
                            .orElse(null);
                    boolean active = m != null && m.isActive();
                    return new ModuleStatusResponse(
                            m != null ? m.getId() : null,
                            projectId,
                            name,
                            m != null ? m.getModuleVersion() : "1.0.0",
                            active,
                            m != null ? m.getConfigJson() : null,
                            m != null ? m.getUpdatedAt() : project.getUpdatedAt(),
                            dependsOn(name),
                            requiredBy(name),
                            isProd && (MODULE_FACE.equals(name) || MODULE_PAD.equals(name)),
                            dependencyNote(name, isProd)
                    );
                })
                .toList();
    }

    private static List<String> dependsOn(String moduleName) {
        if (MODULE_FACE.equals(moduleName)) {
            return List.of(MODULE_PAD);
        }
        return List.of();
    }

    private static List<String> requiredBy(String moduleName) {
        if (MODULE_PAD.equals(moduleName)) {
            return List.of(MODULE_FACE);
        }
        return List.of();
    }

    private static String dependencyNote(String moduleName, boolean isProd) {
        return switch (moduleName) {
            case MODULE_FACE -> isProd
                    ? "Depends on UMD_PAD. Blocked in PRODUCTION until standalone evaluation gate activation."
                    : "Depends on UMD_PAD (enabling UMD_FACE automatically activates UMD_PAD).";
            case MODULE_PAD -> isProd
                    ? "Required by UMD_FACE. Production activation restricted to certified gate."
                    : "Required by UMD_FACE; disabling automatically turns off UMD_FACE.";
            case MODULE_PASSKEY -> "Core FIDO2/WebAuthn hardware passkey engine; required for HIGH_SECURITY step-up and recovery.";
            case MODULE_SECURITY -> "Phase 5 Explainable Risk Engine, Device Trust Lifecycle, and Token Family reuse defense.";
            case MODULE_RECOVERY -> "Phase 6 CSPRNG single-use backup codes & policy-guarded passkey replacement recovery.";
            default -> "";
        };
    }
}
