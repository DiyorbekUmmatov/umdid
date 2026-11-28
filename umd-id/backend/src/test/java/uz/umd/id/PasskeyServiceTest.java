package uz.umd.id;

import com.webauthn4j.WebAuthnManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.PasskeyDtos.*;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.passkey.PasskeyService;
import uz.umd.id.repository.*;

import java.util.Collections;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

class PasskeyServiceTest {

    private PasskeyService passkeyService;
    private PasskeyCredentialRepository passkeyRepository;
    private UserRepository userRepository;
    private AuthChallengeRepository challengeRepository;
    private SecurityEventRepository securityEventRepository;
    private ProjectRepository projectRepository;
    private ProjectOriginRepository projectOriginRepository;
    private AuthenticationPolicyRepository policyRepository;
    private FaceProfileRepository faceProfileRepository;
    private ModuleRegistryService moduleRegistryService;

    @BeforeEach
    void setUp() {
        WebAuthnManager webAuthnManager = WebAuthnManager.createNonStrictWebAuthnManager();
        passkeyRepository = Mockito.mock(PasskeyCredentialRepository.class);
        userRepository = Mockito.mock(UserRepository.class);
        challengeRepository = Mockito.mock(AuthChallengeRepository.class);
        securityEventRepository = Mockito.mock(SecurityEventRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);
        projectOriginRepository = Mockito.mock(ProjectOriginRepository.class);
        policyRepository = Mockito.mock(AuthenticationPolicyRepository.class);
        faceProfileRepository = Mockito.mock(FaceProfileRepository.class);
        moduleRegistryService = Mockito.mock(ModuleRegistryService.class);

        Project defaultProj = new Project();
        defaultProj.setId(UUID.fromString("00000000-0000-0000-0000-000000000002"));
        when(projectRepository.findById(any())).thenReturn(Optional.of(defaultProj));
        when(projectRepository.findAll()).thenReturn(Collections.singletonList(defaultProj));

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
                "localhost",
                "UMD ID Platform",
                "http://localhost:3000"
        );
    }

    @Test
    @DisplayName("Generate registration options generates valid WebAuthn payload")
    void testGenerateRegistrationOptions() {
        UUID userId = UUID.randomUUID();
        User user = new User("user@umd.uz", "+998901234567", "hashed_pwd");
        user.setId(userId);

        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(passkeyRepository.findAllByUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(userId)).thenReturn(Collections.emptyList());

        RegistrationOptionsResponse options = passkeyService.generateRegistrationOptions(userId);
        assertNotNull(options);
        assertNotNull(options.challenge());
        assertEquals("localhost", options.rp().id());
        assertEquals("user@umd.uz", options.user().name());
        assertFalse(options.pubKeyCredParams().isEmpty());
    }

    @Test
    @DisplayName("Generate login options generates valid challenge")
    void testGenerateLoginOptions() {
        LoginOptionsResponse options = passkeyService.generateLoginOptions("user@umd.uz");
        assertNotNull(options);
        assertNotNull(options.challenge());
        assertEquals("localhost", options.rpId());
    }
}
