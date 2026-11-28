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

class PasskeyOriginSecurityTest {

    private PasskeyService passkeyService;
    private ProjectOriginRepository projectOriginRepository;
    private ProjectRepository projectRepository;

    private final UUID projectA = UUID.randomUUID();
    private final UUID projectB = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        projectOriginRepository = Mockito.mock(ProjectOriginRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);

        Project pA = new Project();
        pA.setId(projectA);
        when(projectRepository.findById(projectA)).thenReturn(Optional.of(pA));

        Project pB = new Project();
        pB.setId(projectB);
        when(projectRepository.findById(projectB)).thenReturn(Optional.of(pB));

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
                "UMD ID Platform",
                "https://auth.umd.uz"
        );
    }

    @Test
    @DisplayName("Should enforce HTTPS and reject insecure HTTP origin for production domains")
    void testRejectInsecureHttpOrigin() {
        ProjectOrigin po = new ProjectOrigin(null, "http://app.umd.uz", false);
        when(projectOriginRepository.findAllByProjectId(projectA)).thenReturn(List.of(po));

        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectA, "http://app.umd.uz"));
        assertTrue(ex.getMessage().contains("HTTPS is strictly required"));
    }

    @Test
    @DisplayName("Should enforce port matching when port is specified in allowed origin")
    void testPortMatching() {
        ProjectOrigin po = new ProjectOrigin(null, "https://app.umd.uz:8443", false);
        when(projectOriginRepository.findAllByProjectId(projectA)).thenReturn(List.of(po));

        // Exact port matches
        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectA, "https://app.umd.uz:8443"));

        // Different port rejected
        assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectA, "https://app.umd.uz:9443"));

        // Default port (443) rejected when origin explicitly requires 8443
        assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectA, "https://app.umd.uz"));
    }

    @Test
    @DisplayName("Should prevent suffix-spoofing attacks against wildcard origins")
    void testPreventSuffixSpoofing() {
        ProjectOrigin po = new ProjectOrigin(null, "https://*.umd.uz", true);
        when(projectOriginRepository.findAllByProjectId(projectA)).thenReturn(List.of(po));

        // Legitimate subdomains allowed
        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectA, "https://auth.umd.uz"));
        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectA, "https://tenant1.umd.uz"));
        assertDoesNotThrow(() -> passkeyService.validateOrigin(projectA, "https://sub.portal.umd.uz"));

        // Suffix spoofing: evil-umd.uz ends with umd.uz but is not a subdomain!
        assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectA, "https://evil-umd.uz"));

        // Attacker prefix spoofing
        assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectA, "https://attackerumd.uz"));

        // Attacker subdomain suffix spoofing
        assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectA, "https://umd.uz.attacker.com"));
    }

    @Test
    @DisplayName("Should enforce W3C RP ID domain relationship (origin host must equal or be subdomain of RP ID)")
    void testEnforceRpIdRelationship() {
        ProjectOrigin po = new ProjectOrigin(null, "https://malicious-site.com", false);
        when(projectOriginRepository.findAllByProjectId(projectA)).thenReturn(List.of(po));

        // RP ID is "umd.uz". Origin host "malicious-site.com" is outside RP ID scope.
        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOriginAndRpId(projectA, "https://malicious-site.com", "umd.uz"));
        assertTrue(ex.getMessage().contains("does not match relying party ID scope"));
    }

    @Test
    @DisplayName("Should reject dangerous TLD or single-label wildcards (*.uz, *.com)")
    void testRejectDangerousTldWildcards() {
        ProjectOrigin po = new ProjectOrigin(null, "https://*.uz", true);
        when(projectOriginRepository.findAllByProjectId(projectA)).thenReturn(List.of(po));

        // Even if someone configured *.uz, it must be ignored as an unsafe root wildcard
        assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectA, "https://arbitrary-site.uz"));
    }

    @Test
    @DisplayName("Should enforce strict cross-project isolation (Project A origin cannot authorize Project B)")
    void testCrossProjectOriginIsolation() {
        // Project A has app-a.umd.uz
        ProjectOrigin poA = new ProjectOrigin(null, "https://app-a.umd.uz", false);
        when(projectOriginRepository.findAllByProjectId(projectA)).thenReturn(List.of(poA));

        // Project B has app-b.umd.uz
        ProjectOrigin poB = new ProjectOrigin(null, "https://app-b.umd.uz", false);
        when(projectOriginRepository.findAllByProjectId(projectB)).thenReturn(List.of(poB));

        // Authenticating for Project B using Project A's origin must be rejected
        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                passkeyService.validateOrigin(projectB, "https://app-a.umd.uz"));
        assertTrue(ex.getMessage().contains("not authorized for this project"));
    }
}
