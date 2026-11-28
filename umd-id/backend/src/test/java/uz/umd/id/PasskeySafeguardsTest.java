package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.PasskeyCredential;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.SecurityEvent;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.passkey.PasskeyService;
import uz.umd.id.repository.*;

import java.util.Collections;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class PasskeySafeguardsTest {

    private PasskeyService passkeyService;
    private PasskeyCredentialRepository passkeyRepository;
    private UserRepository userRepository;
    private SecurityEventRepository securityEventRepository;
    private ProjectRepository projectRepository;
    private AuthenticationPolicyRepository policyRepository;
    private FaceProfileRepository faceProfileRepository;

    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private final UUID passkeyId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        passkeyRepository = Mockito.mock(PasskeyCredentialRepository.class);
        userRepository = Mockito.mock(UserRepository.class);
        securityEventRepository = Mockito.mock(SecurityEventRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);
        policyRepository = Mockito.mock(AuthenticationPolicyRepository.class);
        faceProfileRepository = Mockito.mock(FaceProfileRepository.class);

        Project project = new Project();
        project.setId(projectId);
        when(projectRepository.findById(any())).thenReturn(Optional.of(project));
        when(projectRepository.findAll()).thenReturn(Collections.singletonList(project));

        passkeyService = new PasskeyService(
                null,
                passkeyRepository,
                userRepository,
                null,
                securityEventRepository,
                projectRepository,
                null,
                policyRepository,
                faceProfileRepository,
                null,
                "localhost",
                "UMD ID Platform",
                "http://localhost:3000"
        );
    }

    @Test
    @DisplayName("Should prevent revoking sole passkey when password fallback is disabled even if face profile exists")
    void testPreventRevokingSolePasskeyWithoutFallbackEvenWithFace() {
        User user = new User("user@umd.uz", "+998901234567", null); // No password
        user.setId(userId);

        PasskeyCredential passkey = new PasskeyCredential();
        passkey.setId(passkeyId);
        passkey.setUser(user);
        passkey.setDeviceLabel("MacBook Touch ID");

        when(passkeyRepository.findById(passkeyId)).thenReturn(Optional.of(passkey));
        when(passkeyRepository.countByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(1L);
        // Face profile exists, but uncertified for recovery in Phase 2
        when(faceProfileRepository.existsByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(true);

        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setAllowPasswordFallback(false);
        when(policyRepository.findByProjectId(any())).thenReturn(Optional.of(policy));

        BadRequestException ex = assertThrows(BadRequestException.class, () ->
                passkeyService.revokePasskey(userId, passkeyId, "Lost device", "127.0.0.1", "Chrome"));

        assertTrue(ex.getMessage().contains("Cannot revoke the only enrolled passkey"));
        assertTrue(ex.getMessage().contains("Uncertified biometric profile does not qualify as trusted recovery"));
        verify(passkeyRepository, never()).save(any());
    }

    @Test
    @DisplayName("Should prevent revoking sole passkey when password fallback is disabled and no face enrolled")
    void testPreventRevokingSolePasskeyWithoutFallback() {
        User user = new User("user@umd.uz", "+998901234567", null); // No password
        user.setId(userId);

        PasskeyCredential passkey = new PasskeyCredential();
        passkey.setId(passkeyId);
        passkey.setUser(user);
        passkey.setDeviceLabel("MacBook Touch ID");

        when(passkeyRepository.findById(passkeyId)).thenReturn(Optional.of(passkey));
        when(passkeyRepository.countByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(1L);
        when(faceProfileRepository.existsByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(false);

        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setAllowPasswordFallback(false);
        when(policyRepository.findByProjectId(any())).thenReturn(Optional.of(policy));

        BadRequestException ex = assertThrows(BadRequestException.class, () ->
                passkeyService.revokePasskey(userId, passkeyId, "Lost device", "127.0.0.1", "Chrome"));

        assertTrue(ex.getMessage().contains("Cannot revoke the only enrolled passkey"));
        verify(passkeyRepository, never()).save(any());
    }

    @Test
    @DisplayName("Should allow revoking passkey when user has another passkey enrolled")
    void testAllowRevokingPasskeyWhenAnotherPasskeyExists() {
        User user = new User("user@umd.uz", "+998901234567", null);
        user.setId(userId);

        PasskeyCredential passkey = new PasskeyCredential();
        passkey.setId(passkeyId);
        passkey.setUser(user);
        passkey.setDeviceLabel("YubiKey 5C");

        when(passkeyRepository.findById(passkeyId)).thenReturn(Optional.of(passkey));
        // 2 active passkeys, so remaining after revoking 1 will be 1
        when(passkeyRepository.countByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(2L);
        when(faceProfileRepository.existsByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(false);

        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setAllowPasswordFallback(false);
        when(policyRepository.findByProjectId(any())).thenReturn(Optional.of(policy));

        assertDoesNotThrow(() ->
                passkeyService.revokePasskey(userId, passkeyId, "Replaced key", "192.168.1.10", "Firefox"));

        assertNotNull(passkey.getRevokedAt());
        verify(passkeyRepository).save(passkey);

        ArgumentCaptor<SecurityEvent> eventCaptor = ArgumentCaptor.forClass(SecurityEvent.class);
        verify(securityEventRepository).save(eventCaptor.capture());
        SecurityEvent event = eventCaptor.getValue();
        assertEquals("PASSKEY_REVOKED", event.getEventType());
        assertEquals("HIGH", event.getSeverity());
        assertTrue(event.getDescription().contains("YubiKey 5C"));
        assertTrue(event.getDescription().contains("Replaced key"));
    }

    @Test
    @DisplayName("Should allow revoking sole passkey when password fallback is allowed")
    void testAllowRevokingSolePasskeyWhenPasswordFallbackAllowed() {
        User user = new User("user@umd.uz", "+998901234567", "$2a$12$securehash");
        user.setId(userId);

        PasskeyCredential passkey = new PasskeyCredential();
        passkey.setId(passkeyId);
        passkey.setUser(user);
        passkey.setDeviceLabel("Windows Hello");

        when(passkeyRepository.findById(passkeyId)).thenReturn(Optional.of(passkey));
        when(passkeyRepository.countByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(1L);
        when(faceProfileRepository.existsByProjectIdAndUserIdAndRevokedAtIsNull(any(), eq(userId))).thenReturn(false);

        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setAllowPasswordFallback(true);
        when(policyRepository.findByProjectId(any())).thenReturn(Optional.of(policy));

        assertDoesNotThrow(() ->
                passkeyService.revokePasskey(userId, passkeyId, "Hardware upgrade", "10.0.0.1", "Edge"));

        assertNotNull(passkey.getRevokedAt());
        verify(passkeyRepository).save(passkey);
    }

    @Test
    @DisplayName("Should reject revoking passkey belonging to another user")
    void testRejectRevokingOtherUserPasskey() {
        UUID otherUserId = UUID.randomUUID();
        User otherUser = new User("other@umd.uz", "+998909999999", "hash");
        otherUser.setId(otherUserId);

        PasskeyCredential passkey = new PasskeyCredential();
        passkey.setId(passkeyId);
        passkey.setUser(otherUser);

        when(passkeyRepository.findById(passkeyId)).thenReturn(Optional.of(passkey));

        assertThrows(UnauthorizedException.class, () ->
                passkeyService.revokePasskey(userId, passkeyId, "Unauthorized attempt", "10.0.0.1", "Curl"));
    }
}
