package uz.umd.id;

import com.webauthn4j.WebAuthnManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.PasskeyDtos.RegistrationVerifyRequest;
import uz.umd.id.dto.PasskeyDtos.RegistrationResponsePayload;
import uz.umd.id.entity.AuthChallenge;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.passkey.PasskeyService;
import uz.umd.id.repository.*;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

class PasskeyChallengeSecurityTest {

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
    private final UUID otherProjectId = UUID.randomUUID();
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
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(projectRepository.findAll()).thenReturn(Collections.singletonList(project));

        User user = new User("challenge-test@umd.uz", "+998901234567", "hash");
        user.setId(userId);
        user.setProject(project);
        when(userRepository.findById(userId)).thenReturn(Optional.of(user));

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
    @DisplayName("Should enforce atomic single-use consumption under concurrent requests")
    void testConcurrentAtomicChallengeConsumption() throws InterruptedException {
        UUID challengeId = UUID.randomUUID();
        Project project = new Project();
        project.setId(projectId);

        AuthChallenge challenge = new AuthChallenge(project, "WEBAUTHN_REG", "randomChallengeNonce", userId, "user@umd.uz", Instant.now().plusSeconds(300));
        challenge.setId(challengeId);

        when(challengeRepository.findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(eq(projectId), eq("WEBAUTHN_REG"), eq(userId)))
                .thenReturn(Optional.of(challenge));

        // Mock atomic consumption: exactly ONE caller gets 1, subsequent callers get 0 (already consumed)
        AtomicInteger consumedCounter = new AtomicInteger(0);
        when(challengeRepository.consumeChallengeAtomically(eq(challengeId), any(), any()))
                .thenAnswer(inv -> consumedCounter.incrementAndGet() == 1 ? 1 : 0);

        int threads = 10;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threads);

        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger failureCount = new AtomicInteger(0);

        RegistrationVerifyRequest request = new RegistrationVerifyRequest(
                "cred-id",
                "cred-raw-id",
                new RegistrationResponsePayload(
                        Base64.getUrlEncoder().withoutPadding().encodeToString("{\"type\":\"webauthn.create\",\"challenge\":\"randomChallengeNonce\",\"origin\":\"http://localhost:3000\"}".getBytes()),
                        Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{0x01}),
                        List.of("internal")
                ),
                "public-key",
                "My Key"
        );

        for (int i = 0; i < threads; i++) {
            executor.submit(() -> {
                try {
                    startLatch.await();
                    passkeyService.verifyAndSaveRegistration(userId, request);
                    successCount.incrementAndGet();
                } catch (BadRequestException ex) {
                    if (ex.getMessage().contains("consumed") || ex.getMessage().contains("expired")) {
                        failureCount.incrementAndGet();
                    }
                } catch (Exception ignored) {
                    // Other exceptions (e.g. parser) after challenge consumption don't invalidate atomic check
                    successCount.incrementAndGet();
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        assertTrue(doneLatch.await(5, TimeUnit.SECONDS));
        executor.shutdown();

        // Exactly 1 thread was allowed to consume the challenge; the other 9 were blocked
        assertEquals(9, failureCount.get(), "All 9 concurrent replay requests must be atomically rejected");
    }

    @Test
    @DisplayName("Should reject expired challenges")
    void testRejectExpiredChallenge() {
        AuthChallenge challenge = new AuthChallenge("WEBAUTHN_REG", "nonce", userId, "user@umd.uz", Instant.now().minusSeconds(10));
        when(challengeRepository.findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(any(), eq("WEBAUTHN_REG"), eq(userId)))
                .thenReturn(Optional.of(challenge));

        RegistrationVerifyRequest request = new RegistrationVerifyRequest("id", "rawId",
                new RegistrationResponsePayload("clientData", "attObj", null), "public-key", "label");

        BadRequestException ex = assertThrows(BadRequestException.class, () ->
                passkeyService.verifyAndSaveRegistration(userId, request));
        assertTrue(ex.getMessage().contains("expired or already consumed"));
    }

    @Test
    @DisplayName("Should reject cross-project challenge replay attempt")
    void testRejectCrossProjectChallengeReplay() {
        Project otherProj = new Project();
        otherProj.setId(otherProjectId);

        // Challenge was created under otherProjectId
        AuthChallenge challenge = new AuthChallenge(otherProj, "WEBAUTHN_REG", "nonce", userId, "user@umd.uz", Instant.now().plusSeconds(300));
        when(challengeRepository.findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(eq(projectId), eq("WEBAUTHN_REG"), eq(userId)))
                .thenReturn(Optional.of(challenge));

        RegistrationVerifyRequest request = new RegistrationVerifyRequest("id", "rawId",
                new RegistrationResponsePayload("clientData", "attObj", null), "public-key", "label");

        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                passkeyService.verifyAndSaveRegistration(userId, request));
        assertTrue(ex.getMessage().contains("Cross-project challenge replay rejected"));
    }
}
