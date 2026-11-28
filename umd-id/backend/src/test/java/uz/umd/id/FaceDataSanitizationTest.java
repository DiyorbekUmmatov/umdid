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
import uz.umd.id.entity.*;
import uz.umd.id.repository.*;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class FaceDataSanitizationTest {

    private FaceBiometricService faceService;
    private FaceProfileRepository faceProfileRepository;
    private ConsentRecordRepository consentRepository;
    private UserRepository userRepository;
    private SecurityEventRepository securityEventRepository;
    private ProjectRepository projectRepository;

    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private User testUser;
    private Project testProject;

    @BeforeEach
    void setUp() {
        BiometricEngineAdapter engineAdapter = Mockito.mock(BiometricEngineAdapter.class);
        faceProfileRepository = Mockito.mock(FaceProfileRepository.class);
        FaceVerificationLogRepository faceVerificationLogRepository = Mockito.mock(FaceVerificationLogRepository.class);
        AuthChallengeRepository challengeRepository = Mockito.mock(AuthChallengeRepository.class);
        consentRepository = Mockito.mock(ConsentRecordRepository.class);
        userRepository = Mockito.mock(UserRepository.class);
        securityEventRepository = Mockito.mock(SecurityEventRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);
        AuthenticationPolicyRepository policyRepository = Mockito.mock(AuthenticationPolicyRepository.class);
        BiometricKeyProvider keyProvider = Mockito.mock(BiometricKeyProvider.class);
        ModuleRegistryService moduleRegistryService = Mockito.mock(ModuleRegistryService.class);

        testProject = new Project();
        testProject.setId(projectId);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(testProject));
        when(projectRepository.findAll()).thenReturn(List.of(testProject));

        testUser = new User("sanitized@umd.uz", "+998901234567", "hash");
        testUser.setId(userId);
        testUser.setProject(testProject);
        when(userRepository.findById(userId)).thenReturn(Optional.of(testUser));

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
    @DisplayName("Data Sanitization: Deletion zeroes out encrypted template bytes and revokes consent")
    void testBiometricTemplateSanitizationAndConsentRevocation() {
        byte[] ciphertext = new byte[]{1, 2, 3, 4, 5, 6, 7, 8};
        byte[] iv = new byte[]{9, 10, 11, 12};
        byte[] tag = new byte[]{13, 14, 15, 16};

        FaceProfile profile = new FaceProfile();
        profile.setId(UUID.randomUUID());
        profile.setUser(testUser);
        profile.setProject(testProject);
        profile.setEncryptedTemplate(ciphertext);
        profile.setEncryptionIv(iv);
        profile.setEncryptionTag(tag);

        when(faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Optional.of(profile));

        ConsentRecord activeConsent = new ConsentRecord(testUser, "BIOMETRIC_FACE_PROCESSING", "v1.0", true, "127.0.0.1", "Web Client");
        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), eq("BIOMETRIC_FACE_PROCESSING")))
                .thenReturn(Optional.of(activeConsent));

        // Execute deletion
        faceService.deleteFaceProfile(userId);

        // Verify template byte arrays are zeroed out (cryptographic memory & storage wipe)
        for (byte b : profile.getEncryptedTemplate()) {
            assertEquals(0, b, "Encrypted template byte must be zeroed");
        }
        for (byte b : profile.getEncryptionIv()) {
            assertEquals(0, b, "Encryption IV byte must be zeroed");
        }
        for (byte b : profile.getEncryptionTag()) {
            assertEquals(0, b, "Encryption tag byte must be zeroed");
        }

        // Verify timestamps and reasons
        assertNotNull(profile.getRevokedAt());
        assertNotNull(profile.getSanitizedAt());
        assertTrue(profile.getDeletionReason().contains("GDPR Article 17"));

        // Verify consent is revoked
        assertNotNull(activeConsent.getRevokedAt());
        verify(consentRepository).save(activeConsent);

        // Verify security audit event logged
        ArgumentCaptor<SecurityEvent> eventCaptor = ArgumentCaptor.forClass(SecurityEvent.class);
        verify(securityEventRepository).save(eventCaptor.capture());
        SecurityEvent event = eventCaptor.getValue();
        assertEquals("BIOMETRIC_PROFILE_DELETED", event.getEventType());
        assertEquals("HIGH", event.getSeverity());
    }
}
