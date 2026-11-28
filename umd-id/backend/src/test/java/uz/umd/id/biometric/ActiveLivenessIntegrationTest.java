package uz.umd.id.biometric;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import uz.umd.id.biometric.pad.*;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.FaceDtos.*;
import uz.umd.id.entity.*;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;
import uz.umd.id.security.challenge.*;
import uz.umd.id.util.CryptoUtils;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class ActiveLivenessIntegrationTest {

    private FaceBiometricService faceBiometricService;
    private ChallengeValidationService challengeValidationService;
    private ChallengeWireCodec wireCodec;
    private ChallengeKeyRegistry keyRegistry;
    private ChallengeOriginValidator originValidator;
    private ActiveGesturePadProvider activeGesturePadProvider;
    private PadProviderRegistry padRegistry;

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

    private final UUID tenantId = UUID.randomUUID();
    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private final byte[] aesKey = new byte[32];
    private Project testProject;
    private User testUser;
    private final Map<UUID, AuthChallenge> challengeStore = new HashMap<>();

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

        // SEC-02 Real components
        keyRegistry = new ChallengeKeyRegistry();
        wireCodec = new ChallengeWireCodec(keyRegistry);
        originValidator = new ChallengeOriginValidator();
        challengeValidationService = new ChallengeValidationService(
                wireCodec, keyRegistry, originValidator, challengeRepository, projectRepository, true
        );

        // Stage 4.2 PAD Provider
        activeGesturePadProvider = new ActiveGesturePadProvider();
        padRegistry = new PadProviderRegistry(List.of(activeGesturePadProvider));

        // Setup test Project & Organization
        Organization org = new Organization();
        org.setId(tenantId);
        org.setName("Tenant Org");

        testProject = new Project();
        testProject.setId(projectId);
        testProject.setName("Default Project");
        testProject.setOrganization(org);

        testUser = new User("test-active-liveness@umd.uz", "+998901234567", "hash");
        testUser.setId(userId);
        testUser.setProject(testProject);

        when(projectRepository.findById(projectId)).thenReturn(Optional.of(testProject));
        when(projectRepository.findAll()).thenReturn(List.of(testProject));
        when(userRepository.findById(userId)).thenReturn(Optional.of(testUser));
        when(userRepository.findByEmail(testUser.getEmail())).thenReturn(Optional.of(testUser));

        when(keyProvider.getActiveKeyVersion()).thenReturn(1);
        when(keyProvider.getKeyBytes(1)).thenReturn(aesKey);

        // Mock DB challenge persistence & atomic consumption in-memory
        challengeStore.clear();
        when(challengeRepository.save(any(AuthChallenge.class))).thenAnswer(inv -> {
            AuthChallenge c = inv.getArgument(0);
            if (c.getId() == null) c.setId(UUID.randomUUID());
            challengeStore.put(c.getId(), c);
            return c;
        });
        when(challengeRepository.findById(any(UUID.class))).thenAnswer(inv -> {
            UUID id = inv.getArgument(0);
            return Optional.ofNullable(challengeStore.get(id));
        });
        when(challengeRepository.consumeChallengeAtomically(any(UUID.class), any(UUID.class), any(Instant.class), any(Instant.class), anyString()))
                .thenAnswer(inv -> {
                    UUID id = inv.getArgument(0);
                    AuthChallenge c = challengeStore.get(id);
                    if (c != null && c.getUsedAt() == null) {
                        c.setUsedAt(Instant.now());
                        return 1;
                    }
                    return 0;
                });
        when(challengeRepository.consumeChallengeAutonomous(any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenAnswer(inv -> {
                    UUID id = inv.getArgument(0);
                    AuthChallenge c = challengeStore.get(id);
                    if (c != null && c.getUsedAt() == null) {
                        c.setUsedAt(Instant.now());
                        return 1;
                    }
                    return 0;
                });
        when(challengeRepository.consumeChallengeAutonomous(any(), any(), any(), any(), any(), any(), any()))
                .thenAnswer(inv -> {
                    UUID id = inv.getArgument(0);
                    AuthChallenge c = challengeStore.get(id);
                    if (c != null && c.getUsedAt() == null) {
                        c.setUsedAt(Instant.now());
                        return 1;
                    }
                    return 0;
                });

        faceBiometricService = new FaceBiometricService(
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
                "v1.2-facenet-512",
                challengeValidationService,
                padRegistry,
                activeGesturePadProvider
        );

        TenantContext.setOrganizationId(tenantId);
        TenantContext.setProjectId(projectId);
    }

    @org.junit.jupiter.api.AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private FaceProfile createEnrolledProfile() {
        double[] vector = new double[128];
        for (int i = 0; i < 128; i++) vector[i] = Math.cos(i * 0.1);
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
        profile.setModelVersion("v1.2-facenet-512");
        return profile;
    }

    @Test
    @DisplayName("Stage 4.2 Lifecycle: Start enrollment returns SEC-02 signed challenge and required gestures")
    void testEnrollmentStartIssuesSignedChallenge() {
        FaceEnrollmentStartRequest req = new FaceEnrollmentStartRequest("v1.0", true);
        FaceEnrollmentStartResponse resp = faceBiometricService.startEnrollment(userId, req);

        assertNotNull(resp);
        assertNotNull(resp.challenge());
        assertTrue(resp.challenge().contains("."), "Challenge must be a canonical SEC-02 dot-separated signed token");
        assertNotNull(resp.requiredGestures());
        assertEquals(2, resp.requiredGestures().size());
        assertTrue(resp.instructions().contains("Perform the following gestures"));
    }

    @Test
    @DisplayName("Stage 4.2 Security: Client bypass attempt (livenessPassed=true with null payload) rejected")
    void testClientLivenessBypassRejected() {
        // Start enrollment to get valid token
        FaceEnrollmentStartRequest startReq = new FaceEnrollmentStartRequest("v1.0", true);
        FaceEnrollmentStartResponse startResp = faceBiometricService.startEnrollment(userId, startReq);

        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), eq("BIOMETRIC_FACE_PROCESSING")))
                .thenReturn(Optional.of(new ConsentRecord(testUser, "BIOMETRIC_FACE_PROCESSING", "v1.0", true, "127.0.0.1", "Browser")));

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.sin(i * 0.1));

        // Client attempts to pass boolean livenessPassed = true without activeGesturePayload
        FaceEnrollmentCompleteRequest bypassReq = new FaceEnrollmentCompleteRequest(
                startResp.challenge(), vector, true, 0.95, "v1.0", null
        );

        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                faceBiometricService.completeEnrollment(userId, bypassReq));

        assertTrue(ex.getMessage().contains("Active gesture presentation data is required"));
    }

    @Test
    @DisplayName("Stage 4.2 Lifecycle: Complete enrollment with compliant gesture payload succeeds")
    void testEnrollmentCompleteWithActiveGesturePayloadSucceeds() {
        FaceEnrollmentStartRequest startReq = new FaceEnrollmentStartRequest("v1.0", true);
        FaceEnrollmentStartResponse startResp = faceBiometricService.startEnrollment(userId, startReq);

        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), eq("BIOMETRIC_FACE_PROCESSING")))
                .thenReturn(Optional.of(new ConsentRecord(testUser, "BIOMETRIC_FACE_PROCESSING", "v1.0", true, "127.0.0.1", "Browser")));

        when(engineAdapter.evaluateEnrollment(any(), anyBoolean(), anyDouble()))
                .thenReturn(new BiometricEngineAdapter.EnrollmentResult(true, 0.95, "v1.2-facenet-512", 128, null));

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.sin(i * 0.1));

        List<ActiveGesturePrompt> expected = activeGesturePadProvider.getExpectedPrompts(startResp.challenge());
        ActiveGestureAction a1 = new ActiveGestureAction(expected.get(0), 400L, 0.95, Map.of());
        ActiveGestureAction a2 = new ActiveGestureAction(expected.get(1), 1200L, 0.92, Map.of());
        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(a1, a2), 1500L, "sig");

        FaceEnrollmentCompleteRequest completeReq = new FaceEnrollmentCompleteRequest(
                startResp.challenge(), vector, false, 0.95, "v1.0", payload // client livenessPassed=false is overridden by server
        );

        faceBiometricService.completeEnrollment(userId, completeReq);

        ArgumentCaptor<FaceProfile> captor = ArgumentCaptor.forClass(FaceProfile.class);
        verify(faceProfileRepository).save(captor.capture());
        FaceProfile saved = captor.getValue();
        assertTrue(saved.isLivenessVerified(), "Server must verify liveness through PAD provider");
        assertEquals(1, saved.getKeyVersion());
    }

    @Test
    @DisplayName("Replay Attack: Submitting the same challenge twice is rejected on second attempt")
    void testChallengeReplayRejected() {
        FaceEnrollmentStartRequest startReq = new FaceEnrollmentStartRequest("v1.0", true);
        FaceEnrollmentStartResponse startResp = faceBiometricService.startEnrollment(userId, startReq);

        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), eq("BIOMETRIC_FACE_PROCESSING")))
                .thenReturn(Optional.of(new ConsentRecord(testUser, "BIOMETRIC_FACE_PROCESSING", "v1.0", true, "127.0.0.1", "Browser")));

        when(engineAdapter.evaluateEnrollment(any(), anyBoolean(), anyDouble()))
                .thenReturn(new BiometricEngineAdapter.EnrollmentResult(true, 0.95, "v1.2-facenet-512", 128, null));

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.sin(i * 0.1));

        List<ActiveGesturePrompt> expected = activeGesturePadProvider.getExpectedPrompts(startResp.challenge());
        ActiveGestureAction a1 = new ActiveGestureAction(expected.get(0), 400L, 0.95, Map.of());
        ActiveGestureAction a2 = new ActiveGestureAction(expected.get(1), 1200L, 0.92, Map.of());
        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(a1, a2), 1500L, "sig");

        FaceEnrollmentCompleteRequest completeReq = new FaceEnrollmentCompleteRequest(
                startResp.challenge(), vector, true, 0.95, "v1.0", payload
        );

        // First attempt succeeds
        faceBiometricService.completeEnrollment(userId, completeReq);

        // Second attempt with identical challenge fails
        assertThrows(BadRequestException.class, () ->
                faceBiometricService.completeEnrollment(userId, completeReq));
    }

    @Test
    @DisplayName("Cross-Tenant Isolation: Challenge generated for Tenant A is rejected when presented under Tenant B")
    void testCrossTenantChallengeTransplantationRejected() {
        FaceEnrollmentStartRequest startReq = new FaceEnrollmentStartRequest("v1.0", true);
        FaceEnrollmentStartResponse startResp = faceBiometricService.startEnrollment(userId, startReq);

        // Switch Tenant Context to Tenant B
        UUID foreignTenantId = UUID.randomUUID();
        TenantContext.setOrganizationId(foreignTenantId);

        when(consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(eq(userId), eq("BIOMETRIC_FACE_PROCESSING")))
                .thenReturn(Optional.of(new ConsentRecord(testUser, "BIOMETRIC_FACE_PROCESSING", "v1.0", true, "127.0.0.1", "Browser")));

        List<Double> vector = List.of(0.1, 0.2);
        FaceEnrollmentCompleteRequest req = new FaceEnrollmentCompleteRequest(
                startResp.challenge(), vector, true, 0.95, "v1.0", null
        );

        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                faceBiometricService.completeEnrollment(userId, req));

        assertTrue(ex.getMessage().contains("Cross-tenant challenge transplantation rejected"));
    }

    @Test
    @DisplayName("Safeguard Invariant: allow_face_standalone = false strictly enforced in verification")
    void testAllowFaceStandaloneFalseStrictlyEnforced() {
        when(faceProfileRepository.existsByUserIdAndRevokedAtIsNull(userId)).thenReturn(true);

        FaceVerificationStartRequest startReq = new FaceVerificationStartRequest(testUser.getEmail());
        FaceVerificationStartResponse startResp = faceBiometricService.startVerification(startReq);

        FaceProfile profile = createEnrolledProfile();
        when(faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)).thenReturn(Optional.of(profile));

        // Engine returns matched=true, livenessVerified=true
        when(engineAdapter.verify(any(), any(), anyDouble(), any(), anyBoolean()))
                .thenReturn(new BiometricEngineAdapter.VerificationResult(true, 0.92, true, "1:1 match", "MATCHED_HIGH_CONFIDENCE", null));

        // Policy has allow_face_standalone = false
        AuthenticationPolicy strictPolicy = new AuthenticationPolicy();
        strictPolicy.setAllowFaceStandalone(false);
        strictPolicy.setFaceMatchThreshold(0.72);
        when(policyRepository.findByProjectId(projectId)).thenReturn(Optional.of(strictPolicy));

        List<ActiveGesturePrompt> expected = activeGesturePadProvider.getExpectedPrompts(startResp.challenge());
        ActiveGestureAction a1 = new ActiveGestureAction(expected.get(0), 400L, 0.95, Map.of());
        ActiveGestureAction a2 = new ActiveGestureAction(expected.get(1), 1200L, 0.92, Map.of());
        ActiveGesturePayload payload = new ActiveGesturePayload(List.of(a1, a2), 1500L, "sig");

        List<Double> vector = new ArrayList<>();
        for (int i = 0; i < 128; i++) vector.add(Math.cos(i * 0.1));

        FaceVerificationCompleteRequest verifyReq = new FaceVerificationCompleteRequest(
                startResp.challenge(), testUser.getEmail(), vector, true, "device-1", payload
        );

        // Verification MUST be rejected because allow_face_standalone is false!
        UnauthorizedException ex = assertThrows(UnauthorizedException.class, () ->
                faceBiometricService.verifyAuthentication(verifyReq, "127.0.0.1", "Browser"));

        assertTrue(ex.getMessage().contains("Standalone face authentication is currently disabled"));
    }
}
