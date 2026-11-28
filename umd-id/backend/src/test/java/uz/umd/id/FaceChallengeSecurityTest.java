package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.biometric.BiometricEngineAdapter;
import uz.umd.id.biometric.BiometricKeyProvider;
import uz.umd.id.biometric.FaceBiometricService;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.FaceDtos.FaceEnrollmentCompleteRequest;
import uz.umd.id.dto.FaceDtos.FaceVerificationCompleteRequest;
import uz.umd.id.entity.AuthChallenge;
import uz.umd.id.entity.ConsentRecord;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class FaceChallengeSecurityTest {

    private FaceBiometricService faceService;
    private AuthChallengeRepository challengeRepository;
    private ConsentRecordRepository consentRepository;
    private UserRepository userRepository;
    private FaceProfileRepository faceProfileRepository;

    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private User testUser;
    private Project testProject;

    @BeforeEach
    void setUp() {
        BiometricEngineAdapter engineAdapter = Mockito.mock(BiometricEngineAdapter.class);
        faceProfileRepository = Mockito.mock(FaceProfileRepository.class);
        FaceVerificationLogRepository faceVerificationLogRepository = Mockito.mock(FaceVerificationLogRepository.class);
        challengeRepository = Mockito.mock(AuthChallengeRepository.class);
        consentRepository = Mockito.mock(ConsentRecordRepository.class);
        userRepository = Mockito.mock(UserRepository.class);
        SecurityEventRepository securityEventRepository = Mockito.mock(SecurityEventRepository.class);
        ProjectRepository projectRepository = Mockito.mock(ProjectRepository.class);
        AuthenticationPolicyRepository policyRepository = Mockito.mock(AuthenticationPolicyRepository.class);
        BiometricKeyProvider keyProvider = Mockito.mock(BiometricKeyProvider.class);
        ModuleRegistryService moduleRegistryService = Mockito.mock(ModuleRegistryService.class);

        testProject = new Project();
        testProject.setId(projectId);
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(testProject));
        when(projectRepository.findAll()).thenReturn(List.of(testProject));

        testUser = new User("challenge@umd.uz", "+998901234567", "hash");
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
    @DisplayName("Challenge ordering: Missing consent fails BEFORE challenge is consumed")
    void testMissingConsentFailsBeforeChallengeConsumption() {
        AuthChallenge challenge = new AuthChallenge(testProject, "FACE_ENROLL", "nonce1", userId, "user@umd.uz", Instant.now().plusSeconds(180));
        when(challengeRepository.findByChallenge("nonce1")).thenReturn(Optional.of(challenge));

        // No active consent exists
        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), any()))
                .thenReturn(Optional.empty());

        FaceEnrollmentCompleteRequest req = new FaceEnrollmentCompleteRequest("nonce1", List.of(0.1, 0.2), true, 0.95, "v1.0");

        assertThrows(BadRequestException.class, () -> faceService.completeEnrollment(userId, req));

        // Verify challenge was NOT consumed
        verify(challengeRepository, never()).consumeChallengeAtomically(any(), any(), any());
    }

    @Test
    @DisplayName("Challenge ordering: Ceremony type mismatch fails BEFORE challenge is consumed")
    void testCeremonyTypeMismatchFailsBeforeChallengeConsumption() {
        // Challenge is AUTH type, but presented for ENROLL ceremony
        AuthChallenge challenge = new AuthChallenge(testProject, "FACE_AUTH", "nonce2", userId, "user@umd.uz", Instant.now().plusSeconds(180));
        when(challengeRepository.findByChallenge("nonce2")).thenReturn(Optional.of(challenge));

        FaceEnrollmentCompleteRequest req = new FaceEnrollmentCompleteRequest("nonce2", List.of(0.1, 0.2), true, 0.95, "v1.0");

        assertThrows(BadRequestException.class, () -> faceService.completeEnrollment(userId, req));

        // Verify challenge was NOT consumed
        verify(challengeRepository, never()).consumeChallengeAtomically(any(), any(), any());
    }

    @Test
    @DisplayName("Challenge concurrency: Atomic single-use consumption rejects concurrent duplicate attempts")
    void testConcurrentAtomicFaceChallengeConsumption() throws InterruptedException {
        UUID challengeId = UUID.randomUUID();
        AuthChallenge challenge = new AuthChallenge(testProject, "FACE_ENROLL", "atomicNonce", userId, "user@umd.uz", Instant.now().plusSeconds(180));
        challenge.setId(challengeId);
        when(challengeRepository.findByChallenge("atomicNonce")).thenReturn(Optional.of(challenge));

        ConsentRecord consent = new ConsentRecord(testUser, "BIOMETRIC_FACE_PROCESSING", "v1.0", true, "127.0.0.1", "Web Client");
        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), eq("BIOMETRIC_FACE_PROCESSING")))
                .thenReturn(Optional.of(consent));

        AtomicInteger consumedCounter = new AtomicInteger(0);
        when(challengeRepository.consumeChallengeAtomically(eq(challengeId), any(), any()))
                .thenAnswer(inv -> consumedCounter.incrementAndGet() == 1 ? 1 : 0);

        int threads = 8;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threads);

        AtomicInteger failureCount = new AtomicInteger(0);

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.sin(i * 0.1));
        FaceEnrollmentCompleteRequest req = new FaceEnrollmentCompleteRequest("atomicNonce", vector, true, 0.95, "v1.0");

        for (int i = 0; i < threads; i++) {
            executor.submit(() -> {
                try {
                    startLatch.await();
                    faceService.completeEnrollment(userId, req);
                } catch (BadRequestException ex) {
                    if (ex.getMessage().contains("already consumed") || ex.getMessage().contains("expired")) {
                        failureCount.incrementAndGet();
                    }
                } catch (Exception ignored) {
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        assertTrue(doneLatch.await(5, TimeUnit.SECONDS));
        executor.shutdown();

        // Exactly 7 of 8 threads were blocked by atomic consumption
        assertEquals(7, failureCount.get(), "7 out of 8 concurrent requests must be rejected as already consumed");
    }
}
