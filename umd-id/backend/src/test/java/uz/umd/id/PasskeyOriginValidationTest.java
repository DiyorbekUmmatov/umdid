package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.ProjectOrigin;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.passkey.PasskeyService;
import uz.umd.id.repository.ProjectOriginRepository;
import uz.umd.id.repository.ProjectRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

class PasskeyOriginValidationTest {

    private PasskeyService passkeyService;
    private ProjectOriginRepository projectOriginRepository;
    private ProjectRepository projectRepository;
    private final UUID projectId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        projectOriginRepository = Mockito.mock(ProjectOriginRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);

        Project project = new Project();
        project.setId(projectId);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));

        passkeyService = new PasskeyService(
                null,
                null,
                null,
                null,
                null,
                projectRepository,
                projectOriginRepository,
                null,
                null,
                null,
                "umd.uz",
                "UMD ID",
                "https://auth.umd.uz"
        );
    }

    @Test
    @DisplayName("Should accept exact configured origin")
    void testExactAllowedOrigin() {
        ProjectOrigin po = new ProjectOrigin(null, "https://app.umd.uz", false);
        when(projectOriginRepository.findAllByProjectId(projectId)).thenReturn(List.of(po));

        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectId, "https://app.umd.uz"));
    }

    @Test
    @DisplayName("Should accept wildcard subdomain origin if wildcardAllowed is true")
    void testWildcardAllowedOrigin() {
        ProjectOrigin po = new ProjectOrigin(null, "https://*.umd.uz", true);
        when(projectOriginRepository.findAllByProjectId(projectId)).thenReturn(List.of(po));

        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectId, "https://tenant1.umd.uz"));
        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectId, "https://dashboard.umd.uz"));
    }

    @Test
    @DisplayName("Should reject unauthorized spoofed origin")
    void testRejectUnauthorizedOrigin() {
        ProjectOrigin po = new ProjectOrigin(null, "https://app.umd.uz", false);
        when(projectOriginRepository.findAllByProjectId(projectId)).thenReturn(List.of(po));

        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectId, "https://evil-phishing-site.com"));
        assertTrue(ex.getMessage().contains("not authorized") || ex.getMessage().contains("does not match relying party ID scope"));
    }

    @Test
    @DisplayName("Should reject null or empty origin")
    void testRejectNullOrEmptyOrigin() {
        assertThrows(UnauthorizedException.class, () -> passkeyService.validateOrigin(projectId, null));
        assertThrows(UnauthorizedException.class, () -> passkeyService.validateOrigin(projectId, "   "));
    }

    @Test
    @DisplayName("Should allow localhost origins in development when no origins configured")
    void testDevelopmentLocalhostFallback() {
        when(projectOriginRepository.findAllByProjectId(projectId)).thenReturn(List.of());

        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectId, "http://localhost:3000"));
        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectId, "http://127.0.0.1:3000"));
        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectId, "https://auth.umd.uz"));

        assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectId, "https://unauthorized-domain.com"));
    }
}
