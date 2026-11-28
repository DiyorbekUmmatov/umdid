package uz.umd.id;

import com.webauthn4j.WebAuthnManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.PasskeyDtos.RegistrationOptionsResponse;
import uz.umd.id.entity.AuthenticationPolicy;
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

class PasskeyUserVerificationPolicyTest {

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

    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        WebAuthnManager webAuthnManager = Mockito.mock(WebAuthnManager.class);
        passkeyRepository = Mockito.mock(PasskeyCredentialRepository.class);
        userRepository = Mockito.mock(UserRepository.class);
        challengeRepository = Mockito.mock(AuthChallengeRepository.class);
        securityEventRepository = Mockito.mock(SecurityEventRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);
        projectOriginRepository = Mockito.mock(ProjectOriginRepository.class);
        policyRepository = Mockito.mock(AuthenticationPolicyRepository.class);
        faceProfileRepository = Mockito.mock(FaceProfileRepository.class);
        moduleRegistryService = Mockito.mock(ModuleRegistryService.class);

        Project project = new Project();
        project.setId(projectId);
        when(projectRepository.findById(any())).thenReturn(Optional.of(project));
        when(projectRepository.findAll()).thenReturn(Collections.singletonList(project));

        User user = new User("uv-test@umd.uz", "+998901234567", "hashed_pwd");
        user.setId(userId);
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));
        when(passkeyRepository.findAllByUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(userId)).thenReturn(Collections.emptyList());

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
    @DisplayName("Registration options should reflect policy UV = required")
    void testRegistrationOptionsUvRequired() {
        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setUserVerificationRequirement("required");
        policy.setAttestationPreference("direct");
        policy.setAuthenticatorAttachment("platform");
        when(policyRepository.findByProjectId(any())).thenReturn(Optional.of(policy));

        RegistrationOptionsResponse options = passkeyService.generateRegistrationOptions(userId);
        assertNotNull(options);
        assertEquals("required", options.authenticatorSelection().userVerification());
        assertEquals("direct", options.attestation());
        assertEquals("platform", options.authenticatorSelection().authenticatorAttachment());
    }

    @Test
    @DisplayName("Registration options should reflect policy UV = discouraged")
    void testRegistrationOptionsUvDiscouraged() {
        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setUserVerificationRequirement("discouraged");
        when(policyRepository.findByProjectId(any())).thenReturn(Optional.of(policy));

        RegistrationOptionsResponse options = passkeyService.generateRegistrationOptions(userId);
        assertNotNull(options);
        assertEquals("discouraged", options.authenticatorSelection().userVerification());
    }

    @Test
    @DisplayName("Default UV requirement is preferred when no policy configured")
    void testRegistrationOptionsDefaultPreferred() {
        when(policyRepository.findByProjectId(any())).thenReturn(Optional.empty());

        RegistrationOptionsResponse options = passkeyService.generateRegistrationOptions(userId);
        assertNotNull(options);
        assertEquals("preferred", options.authenticatorSelection().userVerification());
    }
}
