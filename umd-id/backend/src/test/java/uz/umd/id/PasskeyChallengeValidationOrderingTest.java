package uz.umd.id;

import com.webauthn4j.WebAuthnManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.PasskeyDtos.RegistrationResponsePayload;
import uz.umd.id.dto.PasskeyDtos.RegistrationVerifyRequest;
import uz.umd.id.entity.AuthChallenge;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.ProjectOrigin;
import uz.umd.id.entity.User;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.passkey.PasskeyService;
import uz.umd.id.repository.*;

import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class PasskeyChallengeValidationOrderingTest {

    private PasskeyService passkeyService;
    private AuthChallengeRepository challengeRepository;
    private ProjectOriginRepository projectOriginRepository;

    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private Project testProject;
    private User testUser;

    @BeforeEach
    void setUp() {
        WebAuthnManager webAuthnManager = Mockito.mock(WebAuthnManager.class);
        PasskeyCredentialRepository passkeyRepository = Mockito.mock(PasskeyCredentialRepository.class);
        UserRepository userRepository = Mockito.mock(UserRepository.class);
        challengeRepository = Mockito.mock(AuthChallengeRepository.class);
        SecurityEventRepository securityEventRepository = Mockito.mock(SecurityEventRepository.class);
        ProjectRepository projectRepository = Mockito.mock(ProjectRepository.class);
        projectOriginRepository = Mockito.mock(ProjectOriginRepository.class);
        AuthenticationPolicyRepository policyRepository = Mockito.mock(AuthenticationPolicyRepository.class);
        FaceProfileRepository faceProfileRepository = Mockito.mock(FaceProfileRepository.class);
        ModuleRegistryService moduleRegistryService = Mockito.mock(ModuleRegistryService.class);

        testProject = new Project();
        testProject.setId(projectId);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(testProject));
        when(projectRepository.findAll()).thenReturn(List.of(testProject));

        testUser = new User("order-test@umd.uz", "+998901234567", "hash");
        testUser.setId(userId);
        testUser.setProject(testProject);
        when(userRepository.findById(userId)).thenReturn(Optional.of(testUser));

        // Allowed origins for this project
        ProjectOrigin allowedOrigin = new ProjectOrigin(testProject, "https://app.umd.uz", false);
        when(projectOriginRepository.findAllByProjectId(projectId)).thenReturn(List.of(allowedOrigin));

        passkeyService = new PasskeyService(
                webAuthnManager,
                passkeyRepository,
                userRepository,
                challengeRepository,
                securityEventRepository,
                projectRepository,
                projectOriginRepository,
                policyRepository,
                faceProfileRepository,
                moduleRegistryService,
                "app.umd.uz",
                "UMD ID Platform",
                "https://app.umd.uz"
        );
    }

    @Test
    @DisplayName("Ordering: Origin rejection occurs BEFORE atomic challenge consumption")
    void testOriginValidationFailsBeforeChallengeConsumed() {
        AuthChallenge challenge = new AuthChallenge(testProject, "WEBAUTHN_REG", "validNonce", userId, "user@umd.uz", Instant.now().plusSeconds(300));
        when(challengeRepository.findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(eq(projectId), eq("WEBAUTHN_REG"), eq(userId)))
                .thenReturn(Optional.of(challenge));

        // Client presents an unauthorized origin: https://evil-site.com
        String badClientDataJson = Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"type\":\"webauthn.create\",\"challenge\":\"validNonce\",\"origin\":\"https://evil-site.com\"}".getBytes()
        );

        RegistrationVerifyRequest request = new RegistrationVerifyRequest(
                "cred-id",
                "cred-raw-id",
                new RegistrationResponsePayload(badClientDataJson, "attObjBase64", List.of("internal")),
                "public-key",
                "My Key"
        );

        assertThrows(UnauthorizedException.class, () ->
                passkeyService.verifyAndSaveRegistration(userId, request));

        // CRITICAL CHECK: Challenge must NOT have been consumed!
        verify(challengeRepository, never()).consumeChallengeAtomically(any(), any(), any());
        assertNull(challenge.getUsedAt(), "Challenge usedAt must remain null so valid attempts are not burned");
    }

    @Test
    @DisplayName("Ordering: User binding mismatch fails BEFORE atomic challenge consumption")
    void testUserBindingMismatchFailsBeforeChallengeConsumed() {
        UUID differentUserId = UUID.randomUUID();
        AuthChallenge challenge = new AuthChallenge(testProject, "WEBAUTHN_REG", "validNonce", differentUserId, "different@umd.uz", Instant.now().plusSeconds(300));
        when(challengeRepository.findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(eq(projectId), eq("WEBAUTHN_REG"), eq(userId)))
                .thenReturn(Optional.of(challenge));

        String clientDataJson = Base64.getUrlEncoder().withoutPadding().encodeToString(
                "{\"type\":\"webauthn.create\",\"challenge\":\"validNonce\",\"origin\":\"https://app.umd.uz\"}".getBytes()
        );

        RegistrationVerifyRequest request = new RegistrationVerifyRequest(
                "cred-id", "cred-raw-id",
                new RegistrationResponsePayload(clientDataJson, "attObj", List.of("internal")),
                "public-key", "My Key"
        );

        assertThrows(UnauthorizedException.class, () ->
                passkeyService.verifyAndSaveRegistration(userId, request));

        // Challenge was NOT consumed
        verify(challengeRepository, never()).consumeChallengeAtomically(any(), any(), any());
    }
}
