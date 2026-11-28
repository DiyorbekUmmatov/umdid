package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.entity.EnabledModule;
import uz.umd.id.entity.Project;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ModuleNotActivatedException;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.ProjectRepository;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class ModuleActivationTest {

    private ModuleRegistryService moduleRegistryService;
    private EnabledModuleRepository moduleRepository;
    private ProjectRepository projectRepository;

    private UUID projectId;
    private Project project;

    @BeforeEach
    void setUp() {
        moduleRepository = Mockito.mock(EnabledModuleRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);

        moduleRegistryService = new ModuleRegistryService(moduleRepository, projectRepository);

        projectId = UUID.randomUUID();
        project = new Project();
        project.setId(projectId);
        project.setEnvironment("DEVELOPMENT");

        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(moduleRepository.save(any(EnabledModule.class))).thenAnswer(i -> i.getArgument(0));
    }

    @Test
    @DisplayName("Asserting disabled module throws ModuleNotActivatedException (HTTP 403)")
    void testAssertDisabledModuleThrowsException() {
        when(moduleRepository.existsByProjectIdAndModuleNameAndActiveTrue(projectId, ModuleRegistryService.MODULE_PASSKEY))
                .thenReturn(false);

        ModuleNotActivatedException ex = assertThrows(ModuleNotActivatedException.class, () -> {
            moduleRegistryService.assertModuleActive(projectId, ModuleRegistryService.MODULE_PASSKEY);
        });

        assertEquals(ModuleRegistryService.MODULE_PASSKEY, ex.getModuleName());
    }

    @Test
    @DisplayName("Asserting enabled module succeeds cleanly")
    void testAssertEnabledModuleSucceeds() {
        when(moduleRepository.existsByProjectIdAndModuleNameAndActiveTrue(projectId, ModuleRegistryService.MODULE_PASSKEY))
                .thenReturn(true);

        assertDoesNotThrow(() -> {
            moduleRegistryService.assertModuleActive(projectId, ModuleRegistryService.MODULE_PASSKEY);
        });
    }

    @Test
    @DisplayName("Activating UMD_FACE auto-enables prerequisite module UMD_PAD in development")
    void testActivatingFaceEnablesPAD() {
        when(moduleRepository.findByProjectIdAndModuleName(projectId, ModuleRegistryService.MODULE_FACE))
                .thenReturn(Optional.empty());
        when(moduleRepository.findByProjectIdAndModuleName(projectId, ModuleRegistryService.MODULE_PAD))
                .thenReturn(Optional.empty());
        when(moduleRepository.existsByProjectIdAndModuleNameAndActiveTrue(projectId, ModuleRegistryService.MODULE_PAD))
                .thenReturn(false);

        moduleRegistryService.toggleModule(projectId, ModuleRegistryService.MODULE_FACE, true, null);

        // Verify UMD_PAD was auto-saved as active
        verify(moduleRepository).save(argThat(m ->
                ModuleRegistryService.MODULE_PAD.equals(m.getModuleName()) && m.isActive()
        ));
    }

    @Test
    @DisplayName("Uncertified biometric modules cannot be enabled for PRODUCTION environments in Phase 1")
    void testProductionEnvironmentRejectsUncertifiedBiometrics() {
        project.setEnvironment("PRODUCTION");

        BadRequestException exFace = assertThrows(BadRequestException.class, () -> {
            moduleRegistryService.toggleModule(projectId, ModuleRegistryService.MODULE_FACE, true, null);
        });
        assertTrue(exFace.getMessage().contains("cannot be enabled for PRODUCTION"));

        BadRequestException exPad = assertThrows(BadRequestException.class, () -> {
            moduleRegistryService.toggleModule(projectId, ModuleRegistryService.MODULE_PAD, true, null);
        });
        assertTrue(exPad.getMessage().contains("cannot be enabled for PRODUCTION"));
    }
}
