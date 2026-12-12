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
import uz.umd.id.dto.FaceDtos.FaceVerificationCompleteRequest;
import uz.umd.id.entity.*;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;
import uz.umd.id.util.CryptoUtils;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class FaceVerificationThresholdTest {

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
    private final UUID userId = UUID.randomUUID();
    private final byte[] aesKey = new byte[32];
    private User testUser;
    private Project testProject;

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

        testProject = new Project();
        testProject.setId(projectId);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(testProject));
        when(projectRepository.findAll()).thenReturn(List.of(testProject));

        testUser = new User("alice@umd.uz", "+998901234567", "hash");
        testUser.setId(userId);
        testUser.setProject(testProject);
        when(userRepository.findById(userId)).thenReturn(Optional.of(testUser));

        when(keyProvider.getActiveKeyVersion()).thenReturn(1);
        when(keyProvider.getKeyBytes(1)).thenReturn(aesKey);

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

    private FaceProfile createMockEnrolledProfile() {
        double[] vector = new double[128];
        for (int i = 0; i < 128; i++) vector[i] = Math.sin(i * 0.1);

        ByteBuffer bb = ByteBuffer.allocate(128 * 8);
        for (double v : vector) bb.putDouble(v);
        CryptoUtils.EncryptedPayload encrypted = CryptoUtils.encryptAesGcm(bb.array(), aesKey);

        FaceProfile profile = new FaceProfile();
        profile.setId(UUID.randomUUID());
        profile.setUser(testUser);
        profile.setProject(testProject);
        profile.setEncryptedTemplate(encrypted.ciphertext());
        profile.setEncryptionIv(encrypted.iv());
        profile.setEncryptionTag(encrypted.authTag());
        profile.setKeyVersion(1);
        profile.setTemplateDimensions(128);
        return profile;
    }

    @Test
    @DisplayName("Verification: Lockout user account after 5 consecutive failed verification attempts")
    void testAccountLockoutAfterFiveFailures() {
        AuthChallenge challenge = new AuthChallenge(testProject, "FACE_AUTH", "authNonce", userId, "alice@umd.uz", Instant.now().plusSeconds(120));
        when(challengeRepository.findByChallenge("authNonce")).thenReturn(Optional.of(challenge));
        when(challengeRepository.consumeChallengeAtomically(any(), any(), any())).thenReturn(1);

        FaceProfile profile = createMockEnrolledProfile();
        when(faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Optional.of(profile));

        // Biometric engine rejects match
        when(engineAdapter.verify(any(), any(), anyDouble(), any(), anyBoolean()))
                .thenReturn(new BiometricEngineAdapter.VerificationResult(
                        false, 0.42, true, "Features do not match", "REJECTED", "REJECTED_LOW_SCORE"));

        testUser.setFailedLoginAttempts(4); // 4 previous failures, this will be 5th

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(0.0);

        FaceVerificationCompleteRequest req = new FaceVerificationCompleteRequest("authNonce", "alice@umd.uz", vector, true, "fp123");

        assertThrows(UnauthorizedException.class, () ->
                faceService.verifyAuthentication(req, "127.0.0.1", "Chrome"));

        assertEquals(5, testUser.getFailedLoginAttempts());
        assertNotNull(testUser.getLockedUntil(), "User must be locked after 5 consecutive failures");
        assertTrue(testUser.getLockedUntil().isAfter(Instant.now()));
    }

    @Test
    @DisplayName("Verification: Account temporarily locked prevents verification attempt")
    void testLockedAccountRejectedImmediately() {
        AuthChallenge challenge = new AuthChallenge(testProject, "FACE_AUTH", "authNonce", userId, "alice@umd.uz", Instant.now().plusSeconds(120));
        when(challengeRepository.findByChallenge("authNonce")).thenReturn(Optional.of(challenge));

        testUser.setLockedUntil(Instant.now().plusSeconds(600)); // locked for 10 more minutes

        FaceVerificationCompleteRequest req = new FaceVerificationCompleteRequest("authNonce", "alice@umd.uz", List.of(0.1), true, "fp123");

        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                faceService.verifyAuthentication(req, "127.0.0.1", "Chrome"));
        assertTrue(ex.getMessage().contains("temporarily locked"));
    }

    @Test
    @DisplayName("Verification: Successful match resets failed login counter and clears lock")
    void testSuccessfulMatchResetsCounter() {
        AuthChallenge challenge = new AuthChallenge(testProject, "FACE_AUTH", "authNonce", userId, "alice@umd.uz", Instant.now().plusSeconds(120));
        when(challengeRepository.findByChallenge("authNonce")).thenReturn(Optional.of(challenge));
        when(challengeRepository.consumeChallengeAtomically(any(), any(), any())).thenReturn(1);

        FaceProfile profile = createMockEnrolledProfile();
        when(faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Optional.of(profile));

        // Policy allows standalone face
        AuthenticationPolicy policy = new AuthenticationPolicy(testProject, "STANDARD", true, true);
        policy.setAllowFaceStandalone(true);
        when(policyRepository.findByProjectId(projectId)).thenReturn(Optional.of(policy));

        // Biometric engine accepts match
        when(engineAdapter.verify(any(), any(), anyDouble(), any(), anyBoolean()))
                .thenReturn(new BiometricEngineAdapter.VerificationResult(
                        true, 0.94, true, null, "HIGH", "ACCEPTED"));

        testUser.setFailedLoginAttempts(3);

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.sin(i * 0.1));

        FaceVerificationCompleteRequest req = new FaceVerificationCompleteRequest("authNonce", "alice@umd.uz", vector, true, "fp123");
        User verified = faceService.verifyAuthentication(req, "127.0.0.1", "Chrome");

        assertNotNull(verified);
        assertEquals(0, testUser.getFailedLoginAttempts(), "Successful login must reset failed attempts counter");
        assertNull(testUser.getLockedUntil());
    }

    @Test
    @DisplayName("Verification: Disallow standalone face login when allowFaceStandalone is false (Phase 3 safeguard)")
    void testDisallowStandaloneFaceWhenDisabled() {
        AuthChallenge challenge = new AuthChallenge(testProject, "FACE_AUTH", "authNonce", userId, "alice@umd.uz", Instant.now().plusSeconds(120));
        when(challengeRepository.findByChallenge("authNonce")).thenReturn(Optional.of(challenge));
        when(challengeRepository.consumeChallengeAtomically(any(), any(), any())).thenReturn(1);

        FaceProfile profile = createMockEnrolledProfile();
        when(faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Optional.of(profile));

        // Policy: allowFaceStandalone is FALSE (default)
        AuthenticationPolicy policy = new AuthenticationPolicy(testProject, "STANDARD", true, true);
        policy.setAllowFaceStandalone(false);
        when(policyRepository.findByProjectId(projectId)).thenReturn(Optional.of(policy));

        when(engineAdapter.verify(any(), any(), anyDouble(), any(), anyBoolean()))
                .thenReturn(new BiometricEngineAdapter.VerificationResult(
                        true, 0.95, true, null, "HIGH", "ACCEPTED"));

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.sin(i * 0.1));

        FaceVerificationCompleteRequest req = new FaceVerificationCompleteRequest("authNonce", "alice@umd.uz", vector, true, "fp123");

        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                faceService.verifyAuthentication(req, "127.0.0.1", "Chrome"));
        assertTrue(ex.getMessage().contains("Standalone face authentication is currently disabled"));
    }
}
