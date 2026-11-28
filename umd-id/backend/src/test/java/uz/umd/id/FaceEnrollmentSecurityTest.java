package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import uz.umd.id.biometric.BiometricEngineAdapter;
import uz.umd.id.biometric.BiometricKeyProvider;
import uz.umd.id.biometric.FaceBiometricService;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.FaceDtos.FaceEnrollmentCompleteRequest;
import uz.umd.id.dto.FaceDtos.FaceEnrollmentStartRequest;
import uz.umd.id.dto.FaceDtos.FaceEnrollmentStartResponse;
import uz.umd.id.entity.*;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;

import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class FaceEnrollmentSecurityTest {

    private FaceBiometricService faceService;
    private BiometricEngineAdapter engineAdapter;
    private FaceProfileRepository faceProfileRepository;
    private FaceVerificationLogRepository faceVerificationLogRepository;
    private AuthChallengeRepository challengeRepository;
    private ConsentRecordRepository consentRepository;
    private UserRepository userRepository;
    private SecurityEventRepository securityEventRepository;
    private ProjectRepository projectRepository;
    private AuthenticationPolicyRepository policyRepository;
    private BiometricKeyProvider keyProvider;
    private ModuleRegistryService moduleRegistryService;

    private final UUID projectId = UUID.randomUUID();
    private final UUID otherProjectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        engineAdapter = Mockito.mock(BiometricEngineAdapter.class);
        faceProfileRepository = Mockito.mock(FaceProfileRepository.class);
        faceVerificationLogRepository = Mockito.mock(FaceVerificationLogRepository.class);
        challengeRepository = Mockito.mock(AuthChallengeRepository.class);
        consentRepository = Mockito.mock(ConsentRecordRepository.class);
        userRepository = Mockito.mock(UserRepository.class);
        securityEventRepository = Mockito.mock(SecurityEventRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);
        policyRepository = Mockito.mock(AuthenticationPolicyRepository.class);
        keyProvider = Mockito.mock(BiometricKeyProvider.class);
        moduleRegistryService = Mockito.mock(ModuleRegistryService.class);

        Project project = new Project();
        project.setId(projectId);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.findAll()).thenReturn(List.of(project));

        User user = new User("face-user@umd.uz", "+998901234567", "hash");
        user.setId(userId);
        user.setProject(project);
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

        when(keyProvider.getActiveKeyVersion()).thenReturn(1);
        when(keyProvider.getKeyBytes(1)).thenReturn(new byte[32]); // 256-bit AES key

        faceService = new FaceBiometricService(
                engineAdapter,
                faceProfileRepository,
                faceVerificationLogRepository,
                challengeRepository,
                consentRepository,
                userRepository,
                securityEventRepository,
                projectRepository,
                policyRepository,
                keyProvider,
                moduleRegistryService,
                "v1.2-facenet-512"
        );
    }

    @Test
    @DisplayName("Enrollment start: Must require explicit user consent")
    void testConsentRequiredToStartEnrollment() {
        FaceEnrollmentStartRequest noConsentReq = new FaceEnrollmentStartRequest("v1.0", false);
        assertThrows(BadRequestException.class, () -> faceService.startEnrollment(userId, noConsentReq));
    }

    @Test
    @DisplayName("Enrollment start: Records biometric consent with timestamp and policy version")
    void testRecordsBiometricConsent() {
        FaceEnrollmentStartRequest req = new FaceEnrollmentStartRequest("v1.0", true);
        FaceEnrollmentStartResponse resp = faceService.startEnrollment(userId, req);

        assertNotNull(resp);
        assertNotNull(resp.challenge());
        assertEquals("v1.2-facenet-512", resp.modelVersion());

        ArgumentCaptor<ConsentRecord> captor = ArgumentCaptor.forClass(ConsentRecord.class);
        verify(consentRepository).save(captor.capture());
        ConsentRecord saved = captor.getValue();
        assertEquals("BIOMETRIC_FACE_PROCESSING", saved.getConsentType());
        assertEquals("v1.0", saved.getPolicyVersion());
        assertTrue(saved.isGranted());
    }

    @Test
    @DisplayName("Enrollment completion: Rejects cross-project challenge replay")
    void testRejectCrossProjectChallengeReplay() {
        Project otherProj = new Project();
        otherProj.setId(otherProjectId);

        AuthChallenge challenge = new AuthChallenge(otherProj, "FACE_ENROLL", "nonce123", userId, "user@umd.uz", Instant.now().plusSeconds(180));
        when(challengeRepository.findByChallenge("nonce123")).thenReturn(Optional.of(challenge));

        FaceEnrollmentCompleteRequest req = new FaceEnrollmentCompleteRequest("nonce123", List.of(0.1, 0.2), true, 0.95, "v1.0");

        assertThrows(UnauthorizedException.class, () -> faceService.completeEnrollment(userId, req));
    }

    @Test
    @DisplayName("Enrollment completion: Encrypts template with active key version and prevents duplicates")
    void testCompletesEnrollmentWithEncryptionAndRevokesPrevious() {
        Project project = new Project();
        project.setId(projectId);

        AuthChallenge challenge = new AuthChallenge(project, "FACE_ENROLL", "validNonce", userId, "user@umd.uz", Instant.now().plusSeconds(180));
        when(challengeRepository.findByChallenge("validNonce")).thenReturn(Optional.of(challenge));
        when(challengeRepository.consumeChallengeAtomically(any(), any(), any())).thenReturn(1);

        ConsentRecord consent = new ConsentRecord(new User(), "BIOMETRIC_FACE_PROCESSING", "v1.0", true, "127.0.0.1", "Web Client");
        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), eq("BIOMETRIC_FACE_PROCESSING")))
                .thenReturn(Optional.of(consent));

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.sin(i * 0.1));

        when(engineAdapter.evaluateEnrollment(any(), eq(true), anyDouble()))
                .thenReturn(new BiometricEngineAdapter.EnrollmentResult(true, 0.96, "v1.2-facenet-512", 128, null));

        // Existing active profile exists
        FaceProfile oldProfile = new FaceProfile();
        oldProfile.setUser(new User());
        when(faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Optional.of(oldProfile));

        FaceEnrollmentCompleteRequest req = new FaceEnrollmentCompleteRequest("validNonce", vector, true, 0.95, "v1.0");
        faceService.completeEnrollment(userId, req);

        // Previous profile must have been revoked
        assertNotNull(oldProfile.getRevokedAt(), "Previous active profile must be revoked to prevent duplicate enrollment");

        // New profile must be saved with active key version = 1 and encrypted bytes
        ArgumentCaptor<FaceProfile> captor = ArgumentCaptor.forClass(FaceProfile.class);
        verify(faceProfileRepository, atLeastOnce()).save(captor.capture());
        FaceProfile newProfile = captor.getValue();
        assertEquals(1, newProfile.getKeyVersion());
        assertNotNull(newProfile.getEncryptedTemplate());
        assertNotNull(newProfile.getEncryptionIv());
        assertEquals(128, newProfile.getTemplateDimensions());
    }
}
