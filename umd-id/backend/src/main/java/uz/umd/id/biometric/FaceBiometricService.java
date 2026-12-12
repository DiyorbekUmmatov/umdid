package uz.umd.id.biometric;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.biometric.broker.BiometricKeyBrokerContract.DekReleaseRequest;
import uz.umd.id.biometric.broker.BiometricKeyBrokerContract.DualSplitDekBundle;
import uz.umd.id.biometric.broker.BiometricKeyBrokerService;
import uz.umd.id.biometric.fusion.BiometricRiskFusionEngine;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskDecision;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskFusionAssessment;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskFusionInput;
import uz.umd.id.biometric.pad.*;
import uz.umd.id.biometric.pad.ml.TrackBPadProperties;
import uz.umd.id.biometric.pad.stream.StreamProvenanceService;
import uz.umd.id.biometric.pad.stream.StreamProvenanceService.ConsumedEvidenceReceipt;
import uz.umd.id.biometric.pad.stream.StreamProvenanceService.DownstreamVerificationRequest;
import uz.umd.id.biometric.policy.StandaloneFaceActivationGuardService;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.statemachine.AuthTransactionService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.FaceDtos.*;
import uz.umd.id.entity.*;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.BiometricException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;
import uz.umd.id.security.challenge.ChallengeValidationService;
import uz.umd.id.util.CryptoUtils;

import java.nio.ByteBuffer;
import java.nio.DoubleBuffer;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

@Service
public class FaceBiometricService {

    private static final Logger log = LoggerFactory.getLogger(FaceBiometricService.class);
    private static final String CHALLENGE_TYPE_ENROLL = "FACE_ENROLL";
    private static final String CHALLENGE_TYPE_AUTH = "FACE_AUTH";
    private static final String CONSENT_BIOMETRIC = "BIOMETRIC_FACE_PROCESSING";
    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    private final BiometricEngineAdapter engineAdapter;
    private final FaceProfileRepository faceProfileRepository;
    private final FaceVerificationLogRepository faceVerificationLogRepository;
    private final AuthChallengeRepository challengeRepository;
    private final ConsentRecordRepository consentRepository;
    private final UserRepository userRepository;
    private final SecurityEventRepository securityEventRepository;
    private final ProjectRepository projectRepository;
    private final AuthenticationPolicyRepository policyRepository;
    private final BiometricKeyProvider keyProvider;
    private final ModuleRegistryService moduleRegistryService;
    private final String modelVersion;
    private final ChallengeValidationService challengeValidationService;
    private final PadProviderRegistry padProviderRegistry;
    private final ActiveGesturePadProvider activeGesturePadProvider;
    private final uz.umd.id.security.challenge.ChallengeConsumptionService challengeConsumptionService;
    private final StreamProvenanceService streamProvenanceService;
    private final BiometricRiskFusionEngine riskFusionEngine;
    private final BiometricKeyBrokerService keyBrokerService;
    private final AuthTransactionService authTransactionService;
    private final PadProvenanceKeyRegistry padProvenanceKeyRegistry;
    private final StandaloneFaceActivationGuardService standaloneActivationGuard;
    private final TrackBPadProperties trackBPadProperties;
    private static final SecureRandom BROKER_NONCE_RNG = new SecureRandom();

    /** Frame-based engine with multi-pose 3D liveness. Optional so unit tests can omit it. */
    private uz.umd.id.biometric.faceservice.FaceServiceClient faceServiceClient;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setFaceServiceClient(uz.umd.id.biometric.faceservice.FaceServiceClient faceServiceClient) {
        this.faceServiceClient = faceServiceClient;
    }

    private boolean faceServiceEnabled() {
        return faceServiceClient != null && faceServiceClient.isEnabled();
    }

    @org.springframework.beans.factory.annotation.Autowired
    public FaceBiometricService(
            BiometricEngineAdapter engineAdapter,
            FaceProfileRepository faceProfileRepository,
            FaceVerificationLogRepository faceVerificationLogRepository,
            AuthChallengeRepository challengeRepository,
            ConsentRecordRepository consentRepository,
            UserRepository userRepository,
            SecurityEventRepository securityEventRepository,
            ProjectRepository projectRepository,
            AuthenticationPolicyRepository policyRepository,
            BiometricKeyProvider keyProvider,
            ModuleRegistryService moduleRegistryService,
            @Value("${app.biometric.model-version:v1.2-facenet-512}") String modelVersion,
            @org.springframework.beans.factory.annotation.Autowired(required = false) ChallengeValidationService challengeValidationService,
            @org.springframework.beans.factory.annotation.Autowired(required = false) PadProviderRegistry padProviderRegistry,
            @org.springframework.beans.factory.annotation.Autowired(required = false) ActiveGesturePadProvider activeGesturePadProvider,
            @org.springframework.beans.factory.annotation.Autowired(required = false) uz.umd.id.security.challenge.ChallengeConsumptionService challengeConsumptionService,
            @org.springframework.beans.factory.annotation.Autowired(required = false) StreamProvenanceService streamProvenanceService,
            @org.springframework.beans.factory.annotation.Autowired(required = false) BiometricRiskFusionEngine riskFusionEngine,
            @org.springframework.beans.factory.annotation.Autowired(required = false) BiometricKeyBrokerService keyBrokerService,
            @org.springframework.beans.factory.annotation.Autowired(required = false) AuthTransactionService authTransactionService,
            @org.springframework.beans.factory.annotation.Autowired(required = false) PadProvenanceKeyRegistry padProvenanceKeyRegistry,
            @org.springframework.beans.factory.annotation.Autowired(required = false) StandaloneFaceActivationGuardService standaloneActivationGuard,
            @org.springframework.beans.factory.annotation.Autowired(required = false) TrackBPadProperties trackBPadProperties) {
        this.engineAdapter = engineAdapter;
        this.faceProfileRepository = faceProfileRepository;
        this.faceVerificationLogRepository = faceVerificationLogRepository;
        this.challengeRepository = challengeRepository;
        this.consentRepository = consentRepository;
        this.userRepository = userRepository;
        this.securityEventRepository = securityEventRepository;
        this.projectRepository = projectRepository;
        this.policyRepository = policyRepository;
        this.keyProvider = keyProvider;
        this.moduleRegistryService = moduleRegistryService;
        this.modelVersion = modelVersion;
        this.challengeValidationService = challengeValidationService;
        this.padProviderRegistry = padProviderRegistry;
        this.activeGesturePadProvider = activeGesturePadProvider;
        this.challengeConsumptionService = challengeConsumptionService;
        this.streamProvenanceService = streamProvenanceService;
        this.riskFusionEngine = riskFusionEngine;
        this.keyBrokerService = keyBrokerService;
        this.authTransactionService = authTransactionService;
        this.padProvenanceKeyRegistry = padProvenanceKeyRegistry;
        this.standaloneActivationGuard = standaloneActivationGuard;
        this.trackBPadProperties = trackBPadProperties;
    }

    public FaceBiometricService(
            BiometricEngineAdapter engineAdapter,
            FaceProfileRepository faceProfileRepository,
            FaceVerificationLogRepository faceVerificationLogRepository,
            AuthChallengeRepository challengeRepository,
            ConsentRecordRepository consentRepository,
            UserRepository userRepository,
            SecurityEventRepository securityEventRepository,
            ProjectRepository projectRepository,
            AuthenticationPolicyRepository policyRepository,
            BiometricKeyProvider keyProvider,
            ModuleRegistryService moduleRegistryService,
            String modelVersion,
            ChallengeValidationService challengeValidationService,
            PadProviderRegistry padProviderRegistry,
            ActiveGesturePadProvider activeGesturePadProvider,
            uz.umd.id.security.challenge.ChallengeConsumptionService challengeConsumptionService,
            StreamProvenanceService streamProvenanceService,
            BiometricRiskFusionEngine riskFusionEngine,
            BiometricKeyBrokerService keyBrokerService,
            AuthTransactionService authTransactionService,
            PadProvenanceKeyRegistry padProvenanceKeyRegistry) {
        this(engineAdapter, faceProfileRepository, faceVerificationLogRepository, challengeRepository,
                consentRepository, userRepository, securityEventRepository, projectRepository,
                policyRepository, keyProvider, moduleRegistryService, modelVersion,
                challengeValidationService, padProviderRegistry, activeGesturePadProvider, challengeConsumptionService,
                streamProvenanceService, riskFusionEngine, keyBrokerService, authTransactionService,
                padProvenanceKeyRegistry, null, null);
    }

    public FaceBiometricService(
            BiometricEngineAdapter engineAdapter,
            FaceProfileRepository faceProfileRepository,
            FaceVerificationLogRepository faceVerificationLogRepository,
            AuthChallengeRepository challengeRepository,
            ConsentRecordRepository consentRepository,
            UserRepository userRepository,
            SecurityEventRepository securityEventRepository,
            ProjectRepository projectRepository,
            AuthenticationPolicyRepository policyRepository,
            BiometricKeyProvider keyProvider,
            ModuleRegistryService moduleRegistryService,
            String modelVersion,
            ChallengeValidationService challengeValidationService,
            PadProviderRegistry padProviderRegistry,
            ActiveGesturePadProvider activeGesturePadProvider,
            uz.umd.id.security.challenge.ChallengeConsumptionService challengeConsumptionService) {
        this(engineAdapter, faceProfileRepository, faceVerificationLogRepository, challengeRepository,
                consentRepository, userRepository, securityEventRepository, projectRepository,
                policyRepository, keyProvider, moduleRegistryService, modelVersion,
                challengeValidationService, padProviderRegistry, activeGesturePadProvider, challengeConsumptionService,
                null, null, null, null, null);
    }

    public FaceBiometricService(
            BiometricEngineAdapter engineAdapter,
            FaceProfileRepository faceProfileRepository,
            FaceVerificationLogRepository faceVerificationLogRepository,
            AuthChallengeRepository challengeRepository,
            ConsentRecordRepository consentRepository,
            UserRepository userRepository,
            SecurityEventRepository securityEventRepository,
            ProjectRepository projectRepository,
            AuthenticationPolicyRepository policyRepository,
            BiometricKeyProvider keyProvider,
            ModuleRegistryService moduleRegistryService,
            String modelVersion,
            ChallengeValidationService challengeValidationService,
            PadProviderRegistry padProviderRegistry,
            ActiveGesturePadProvider activeGesturePadProvider) {
        this(engineAdapter, faceProfileRepository, faceVerificationLogRepository, challengeRepository,
                consentRepository, userRepository, securityEventRepository, projectRepository,
                policyRepository, keyProvider, moduleRegistryService, modelVersion,
                challengeValidationService, padProviderRegistry, activeGesturePadProvider, null,
                null, null, null, null, null);
    }

    public FaceBiometricService(
            BiometricEngineAdapter engineAdapter,
            FaceProfileRepository faceProfileRepository,
            FaceVerificationLogRepository faceVerificationLogRepository,
            AuthChallengeRepository challengeRepository,
            ConsentRecordRepository consentRepository,
            UserRepository userRepository,
            SecurityEventRepository securityEventRepository,
            ProjectRepository projectRepository,
            AuthenticationPolicyRepository policyRepository,
            BiometricKeyProvider keyProvider,
            ModuleRegistryService moduleRegistryService,
            String modelVersion) {
        this(engineAdapter, faceProfileRepository, faceVerificationLogRepository, challengeRepository,
                consentRepository, userRepository, securityEventRepository, projectRepository,
                policyRepository, keyProvider, moduleRegistryService, modelVersion,
                null, null, null, null, null, null, null, null, null);
    }

    private Project resolveCurrentProject() {
        UUID projectId = TenantContext.getProjectId();
        if (projectId == null) {
            projectId = DEFAULT_PROJECT_ID;
        }
        return projectRepository.findById(projectId)
                .orElseGet(() -> projectRepository.findAll().stream().findFirst()
                        .orElseThrow(() -> new ResourceNotFoundException("No project found")));
    }

    /** The project of the current request (tenant context), as face sign-in sees it. */
    public Project currentProject() {
        return resolveCurrentProject();
    }

    /**
     * The decrypted face-service templates of an enrolled profile, for loading a 1:N gallery.
     * Each release of a broker-held key is a ceremony of its own, so it is audited and single-use.
     */
    public List<double[]> decryptServiceTemplates(Project project, FaceProfile profile) {
        byte[] key = resolveTemplateDecryptionKey(project, profile.getUser(), profile, UUID.randomUUID(), null);
        byte[] plain;
        try {
            plain = CryptoUtils.decryptAesGcm(profile.getEncryptedTemplate(), profile.getEncryptionIv(),
                    profile.getEncryptionTag(), key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        return uz.umd.id.biometric.faceservice.FaceServiceClient.unpack(bytesToVector(plain));
    }

    @Transactional
    public FaceEnrollmentStartResponse startEnrollment(UUID userId, FaceEnrollmentStartRequest request) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (!request.consentGranted()) {
            throw new BadRequestException("Explicit biometric data processing consent is required to enroll face credentials");
        }

        // Record or refresh GDPR biometric consent
        String policyVer = request.policyVersion() != null ? request.policyVersion() : "v1.0";
        ConsentRecord consent = new ConsentRecord(user, CONSENT_BIOMETRIC, policyVer, true, "127.0.0.1", "Web Client");
        consent.setProject(project);
        consentRepository.save(consent);

        long ttlSeconds = 180;
        String challengeToken;
        List<String> requiredGestures;

        if (challengeValidationService != null) {
            UUID tenantId = project.getOrganization() != null ? project.getOrganization().getId() : project.getId();
            var issued = challengeValidationService.issueChallenge(
                    tenantId,
                    project.getId(),
                    userId,
                    CHALLENGE_TYPE_ENROLL,
                    user.getEmail(),
                    "http://localhost:3000",
                    "localhost",
                    UUID.randomUUID().toString(),
                    ttlSeconds
            );
            challengeToken = issued.signedTokenString();
            List<ActiveGesturePrompt> prompts = (activeGesturePadProvider != null) ?
                    activeGesturePadProvider.getExpectedPrompts(challengeToken) :
                    List.of(ActiveGesturePrompt.BLINK, ActiveGesturePrompt.TURN_LEFT);
            requiredGestures = prompts.stream().map(Enum::name).toList();
        } else {
            challengeToken = CryptoUtils.generateSecureToken(32);
            AuthChallenge authChallenge = new AuthChallenge(
                    CHALLENGE_TYPE_ENROLL,
                    challengeToken,
                    userId,
                    user.getEmail(),
                    Instant.now().plusSeconds(ttlSeconds)
            );
            authChallenge.setProject(project);
            challengeRepository.save(authChallenge);
            requiredGestures = List.of("BLINK", "TURN_LEFT");
        }

        if (faceServiceEnabled()) {
            var poses = faceServiceClient.challenge("full");
            return new FaceEnrollmentStartResponse(
                    challengeToken,
                    "Follow the head movements shown on screen.",
                    Math.min(ttlSeconds, poses.expiresIn()),
                    uz.umd.id.biometric.faceservice.FaceServiceClient.EMBEDDING_MODEL,
                    poses.steps(),
                    poses.id(),
                    poses.steps());
        }

        String gestureInstructions = "Perform the following gestures: " + String.join(" -> ", requiredGestures) +
                ". Center face inside the oval, ensure good lighting, and look directly at camera.";

        return new FaceEnrollmentStartResponse(
                challengeToken,
                gestureInstructions,
                ttlSeconds,
                modelVersion,
                requiredGestures
        );
    }

    @Transactional
    public void completeEnrollment(UUID userId, FaceEnrollmentCompleteRequest request) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        // 1. Fetch challenge and perform strict pre-consumption validation
        AuthChallenge challenge;
        Instant now = Instant.now();
        if (challengeValidationService != null && request.challenge() != null && request.challenge().contains(".")) {
            // Verify active consent exists
            boolean hasConsent = consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(userId, CONSENT_BIOMETRIC)
                    .map(ConsentRecord::isGranted)
                    .orElse(false);
            if (!hasConsent) {
                throw new BadRequestException("Missing active biometric consent");
            }

            requireCaptureData(request.frameBased(), request.templateVector());

            var validated = challengeValidationService.verifyAndConsume(
                    request.challenge(),
                    CHALLENGE_TYPE_ENROLL,
                    project.getId(),
                    userId
            );
            challenge = validated.entity();
        } else {
            challenge = challengeRepository.findByChallenge(request.challenge())
                    .orElseThrow(() -> new BadRequestException("Invalid or expired enrollment challenge"));

            if (!challenge.isValid()) {
                throw new BadRequestException("Enrollment challenge is expired or already used");
            }

            // Project boundary check
            if (challenge.getProject() != null && !challenge.getProject().getId().equals(project.getId())) {
                throw new UnauthorizedException("Cross-project challenge replay rejected");
            }

            // Ceremony type and user binding check
            if (!CHALLENGE_TYPE_ENROLL.equals(challenge.getChallengeType())) {
                throw new BadRequestException("Challenge ceremony type mismatch: expected enrollment challenge");
            }
            if (challenge.getUserId() != null && !challenge.getUserId().equals(userId)) {
                throw new UnauthorizedException("Challenge user binding mismatch");
            }

            // Verify active consent exists
            boolean hasConsent = consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(userId, CONSENT_BIOMETRIC)
                    .map(ConsentRecord::isGranted)
                    .orElse(false);
            if (!hasConsent) {
                throw new BadRequestException("Missing active biometric consent");
            }

            requireCaptureData(request.frameBased(), request.templateVector());

            // Atomic single-use challenge consumption
            if (challengeConsumptionService != null) {
                challengeConsumptionService.consumeLegacyInIndependentTransaction(challenge.getId(), project.getId(), "LEGACY_ENROLL_CONSUMPTION");
            } else {
                int consumed = challengeRepository.consumeChallengeAtomically(challenge.getId(), now, now);
                if (consumed == 0) {
                    log.warn("Enrollment challenge {} already consumed by concurrent request", challenge.getId());
                    throw new BadRequestException("Enrollment challenge already consumed or expired by a concurrent request");
                }
            }
            challenge.setUsedAt(now);
        }

        boolean serverLivenessPassed;
        double[] vector;
        BiometricEngineAdapter.EnrollmentResult eval;
        if (request.frameBased()) {
            // 2+3. Frames analysed by the face service: detection, multi-pose 3D liveness,
            // anti-spoofing texture model and SFace templates from several head angles.
            var capture = faceServiceClient.enroll(request.poseChallengeId(), request.frames());
            rejectUnlessLive(capture);
            if (!"OK".equals(capture.outcome()) || capture.templates().isEmpty()) {
                throw new BiometricException("Enrollment rejected by face service: " + capture.outcome());
            }
            serverLivenessPassed = true;
            vector = uz.umd.id.biometric.faceservice.FaceServiceClient.pack(capture.templates());
            eval = new BiometricEngineAdapter.EnrollmentResult(
                    true,
                    capture.checks().path("texture").asDouble(1.0),
                    uz.umd.id.biometric.faceservice.FaceServiceClient.EMBEDDING_MODEL,
                    uz.umd.id.biometric.faceservice.FaceServiceClient.EMBEDDING_DIM,
                    null);
        } else {
            // 2. Active Liveness PAD Evaluation: server-evaluated (client livenessPassed ignored)
            serverLivenessPassed = evaluateActiveLiveness(
                    request.challenge(),
                    request.activeGesturePayload(),
                    project.getId(),
                    userId,
                    CHALLENGE_TYPE_ENROLL
            );

            // 3. Biometric engine validation
            vector = toDoubleArray(request.templateVector());
            eval = engineAdapter.evaluateEnrollment(vector, serverLivenessPassed, request.qualityScore());
            if (!eval.accepted()) {
                throw new BiometricException("Enrollment rejected by biometric engine: " + eval.rejectionReason());
            }
        }

        // 4. Encrypt template using Dual-Split DEK Broker when active (fallback to legacy KeyProvider in Phase 3 tests)
        UUID tenantId = project.getOrganization() != null ? project.getOrganization().getId() : project.getId();
        byte[] rawBytes = vectorToBytes(vector);
        int activeKeyVersion = keyProvider.getActiveKeyVersion();
        CryptoUtils.EncryptedPayload encrypted;
        UUID shareGenerationId = null;
        byte[] kmsWrappedShareA = null;
        String kmsKeyAlias = null;

        if (keyBrokerService != null) {
            DualSplitDekBundle dekBundle = keyBrokerService.provisionDualSplitDek(tenantId, project.getId(), userId);
            try {
                encrypted = CryptoUtils.encryptAesGcm(rawBytes, dekBundle.effectiveDek());
                shareGenerationId = dekBundle.shareGenerationId();
                kmsWrappedShareA = dekBundle.kmsWrappedShareA();
                kmsKeyAlias = dekBundle.kmsKeyAlias();
            } finally {
                dekBundle.zeroizeEffectiveDek();
                Arrays.fill(rawBytes, (byte) 0);
            }
        } else {
            byte[] encryptionKey = keyProvider.getKeyBytes(activeKeyVersion);
            try {
                encrypted = CryptoUtils.encryptAesGcm(rawBytes, encryptionKey);
            } finally {
                Arrays.fill(encryptionKey, (byte) 0);
                Arrays.fill(rawBytes, (byte) 0);
            }
        }

        // 5. Revoke & cryptographically erase any prior active face profile generation (disjoint re-enrollment)
        faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId).ifPresent(existing -> {
            if (keyBrokerService != null && existing.getShareGenerationId() != null) {
                keyBrokerService.eraseAndLockTombstone(
                        tenantId, project.getId(), userId, existing.getShareGenerationId(), "RE_ENROLLMENT_SUPERSEDED");
            }
            existing.setRevokedAt(now);
            faceProfileRepository.save(existing);
        });

        FaceProfile profile = new FaceProfile();
        profile.setProject(project);
        profile.setUser(user);
        profile.setEncryptedTemplate(encrypted.ciphertext());
        profile.setEncryptionIv(encrypted.iv());
        profile.setEncryptionTag(encrypted.authTag());
        profile.setModelVersion(eval.modelVersion());
        profile.setTemplateDimensions(eval.dimensions());
        profile.setLivenessVerified(serverLivenessPassed);
        profile.setEnrollmentQualityScore(eval.qualityScore());
        profile.setKeyVersion(activeKeyVersion);
        profile.setShareGenerationId(shareGenerationId);
        profile.setKmsWrappedShareA(kmsWrappedShareA);
        profile.setKmsKeyAlias(kmsKeyAlias);
        faceProfileRepository.save(profile);

        // 6. Security event audit
        SecurityEvent event = new SecurityEvent(
                user,
                "FACE_ENROLLED",
                "New facial biometric profile enrolled (Model: " + eval.modelVersion() + ", KeyVer: " + activeKeyVersion + ")",
                "LOW",
                "127.0.0.1",
                "Web Client"
        );
        event.setProject(project);
        securityEventRepository.save(event);

        log.info("Face profile successfully enrolled for user: {}, dimensions: {}, keyVersion: {}",
                user.getEmail(), eval.dimensions(), activeKeyVersion);
    }

    @Transactional
    public FaceVerificationStartResponse startVerification(FaceVerificationStartRequest request) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);

        String email = request.email().trim().toLowerCase();
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new UnauthorizedException("Invalid credentials"));

        if (!faceProfileRepository.existsByUserIdAndRevokedAtIsNull(user.getId())) {
            throw new BadRequestException("No enrolled face biometric credential found for this user");
        }

        long ttlSeconds = 120;
        String challengeToken;
        List<String> requiredGestures;

        if (challengeValidationService != null) {
            UUID tenantId = project.getOrganization() != null ? project.getOrganization().getId() : project.getId();
            var issued = challengeValidationService.issueChallenge(
                    tenantId,
                    project.getId(),
                    user.getId(),
                    CHALLENGE_TYPE_AUTH,
                    user.getEmail(),
                    "http://localhost:3000",
                    "localhost",
                    UUID.randomUUID().toString(),
                    ttlSeconds
            );
            challengeToken = issued.signedTokenString();
            List<ActiveGesturePrompt> prompts = (activeGesturePadProvider != null) ?
                    activeGesturePadProvider.getExpectedPrompts(challengeToken) :
                    List.of(ActiveGesturePrompt.BLINK, ActiveGesturePrompt.TURN_LEFT);
            requiredGestures = prompts.stream().map(Enum::name).toList();
        } else {
            challengeToken = CryptoUtils.generateSecureToken(32);
            AuthChallenge authChallenge = new AuthChallenge(
                    CHALLENGE_TYPE_AUTH,
                    challengeToken,
                    user.getId(),
                    user.getEmail(),
                    Instant.now().plusSeconds(ttlSeconds)
            );
            authChallenge.setProject(project);
            challengeRepository.save(authChallenge);
            requiredGestures = List.of("BLINK", "TURN_LEFT");
        }

        if (faceServiceEnabled()) {
            var poses = faceServiceClient.challenge("quick");
            return new FaceVerificationStartResponse(
                    challengeToken, "Follow the head movements shown on screen.",
                    Math.min(ttlSeconds, poses.expiresIn()), poses.steps(), poses.id(), poses.steps());
        }

        String promptText = "Perform gestures: " + String.join(" -> ", requiredGestures);

        return new FaceVerificationStartResponse(challengeToken, promptText, ttlSeconds, requiredGestures);
    }

    @Transactional
    public User verifyAuthentication(FaceVerificationCompleteRequest request, String ipAddress, String userAgent) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);

        // 1. Fetch challenge and perform strict pre-consumption validation
        AuthChallenge challenge;
        Instant now = Instant.now();
        User user;
        if (challengeValidationService != null && request.challenge() != null && request.challenge().contains(".")) {
            var validated = challengeValidationService.verifyAndConsume(
                    request.challenge(),
                    CHALLENGE_TYPE_AUTH,
                    project.getId(),
                    null
            );
            challenge = validated.entity();
            user = userRepository.findById(challenge.getUserId())
                    .orElseThrow(() -> new UnauthorizedException("User not found"));

            if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
                throw new UnauthorizedException("Account is temporarily locked due to multiple failed verification attempts. Please try again later or use password.");
            }
        } else {
            challenge = challengeRepository.findByChallenge(request.challenge())
                    .orElseThrow(() -> new UnauthorizedException("Invalid face verification challenge"));

            if (!challenge.isValid()) {
                throw new UnauthorizedException("Face verification challenge expired or already consumed");
            }

            // Project boundary check
            if (challenge.getProject() != null && !challenge.getProject().getId().equals(project.getId())) {
                throw new UnauthorizedException("Cross-project challenge replay rejected");
            }

            // Ceremony type check
            if (!CHALLENGE_TYPE_AUTH.equals(challenge.getChallengeType())) {
                throw new UnauthorizedException("Challenge ceremony type mismatch: expected authentication challenge");
            }

            user = userRepository.findById(challenge.getUserId())
                    .orElseThrow(() -> new UnauthorizedException("User not found"));

            // User account lockout check
            if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
                throw new UnauthorizedException("Account is temporarily locked due to multiple failed verification attempts. Please try again later or use password.");
            }

            // Atomic single-use challenge consumption
            if (challengeConsumptionService != null) {
                challengeConsumptionService.consumeLegacyInIndependentTransaction(challenge.getId(), project.getId(), "LEGACY_AUTH_CONSUMPTION");
            } else {
                int consumed = challengeRepository.consumeChallengeAtomically(challenge.getId(), now, now);
                if (consumed == 0) {
                    log.warn("Challenge {} already consumed by concurrent request", challenge.getId());
                    throw new BadRequestException("Face verification challenge expired or already consumed by a concurrent request");
                }
            }
            challenge.setUsedAt(now);
        }

        FaceProfile enrolledProfile = faceProfileRepository.findByUserIdAndRevokedAtIsNull(user.getId())
                .orElseThrow(() -> new BadRequestException("No enrolled face profile exists for user"));

        requireCaptureData(request.frameBased(), request.templateVector());

        // 2. Active Liveness PAD Evaluation: server-evaluated (client livenessPassed ignored).
        // Frame-based captures are judged by the face service further down.
        boolean serverLivenessPassed = request.frameBased() || evaluateActiveLiveness(
                request.challenge(),
                request.activeGesturePayload(),
                project.getId(),
                user.getId(),
                CHALLENGE_TYPE_AUTH
        );

        // Resolve project policy thresholds and settings
        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        double threshold = (policy != null) ? policy.getFaceMatchThreshold() : 0.72;
        String confidencePolicy = (policy != null && policy.getFaceConfidencePolicy() != null)
                ? policy.getFaceConfidencePolicy() : "STANDARD";
        boolean allowStandalone = (policy != null) && policy.isAllowFaceStandalone();
        boolean runtimeStandaloneAllowed = allowStandalone
                && (standaloneActivationGuard == null
                || standaloneActivationGuard.isRuntimeStandaloneEligible(
                        project.getId(), policy, riskFusionEngine, trackBPadProperties));

        // Phase 3 security safeguard: disallow standalone face login in production policies
        if (!allowStandalone) {
            log.warn("Standalone face authentication attempted for user {} while allowFaceStandalone is false", user.getEmail());
        }

        // 3. Decrypt enrolled template using Dual-Split DEK Key Broker if provisioned, or legacy KeyProvider
        byte[] decryptionKey = resolveTemplateDecryptionKey(
                project, user, enrolledProfile, challenge.getId(), null);
        byte[] decryptedBytes;
        try {
            decryptedBytes = CryptoUtils.decryptAesGcm(
                    enrolledProfile.getEncryptedTemplate(),
                    enrolledProfile.getEncryptionIv(),
                    enrolledProfile.getEncryptionTag(),
                    decryptionKey
            );
        } finally {
            Arrays.fill(decryptionKey, (byte) 0);
        }
        double[] enrolledVector = bytesToVector(decryptedBytes);

        // 4. Biometric 1:1 verification
        BiometricEngineAdapter.VerificationResult result;
        boolean faceServicePad = false;
        if (request.frameBased()) {
            if (!uz.umd.id.biometric.faceservice.FaceServiceClient.EMBEDDING_MODEL.equals(enrolledProfile.getModelVersion())) {
                throw uz.umd.id.exception.FaceCaptureException.reenrollRequired();
            }
            var capture = faceServiceClient.verify(request.poseChallengeId(), request.frames(),
                    uz.umd.id.biometric.faceservice.FaceServiceClient.unpack(enrolledVector));
            if ("RETRY".equals(capture.outcome())) {
                throw uz.umd.id.exception.FaceCaptureException.retry(capture.reason(), capture.step());
            }
            boolean live = capture.live();
            boolean matched = live && "MATCH".equals(capture.outcome());
            double score = capture.score() != null ? capture.score() : 0.0;
            if (capture.threshold() != null) {
                threshold = capture.threshold();
            }
            result = new BiometricEngineAdapter.VerificationResult(
                    matched,
                    score,
                    live,
                    matched ? null : (live ? "Face does not match the enrolled profile"
                            : "Liveness check failed: the capture looks like a photo, a screen or a mask"),
                    matched ? "HIGH" : "LOW",
                    matched ? "MATCH" : (live ? "NO_MATCH" : "PAD_REJECTED"));
            faceServicePad = live;
        } else {
            double[] capturedVector = toDoubleArray(request.templateVector());
            result = engineAdapter.verify(
                    capturedVector, enrolledVector, threshold, confidencePolicy, serverLivenessPassed);
        }

        // 5. Audit log in face_verification_logs
        FaceVerificationLog auditLog = new FaceVerificationLog();
        auditLog.setProject(project);
        auditLog.setUser(user);
        auditLog.setEmailAttempted(user.getEmail());
        auditLog.setMatchScore(result.matchScore());
        auditLog.setRawScore(result.matchScore());
        auditLog.setThresholdApplied(threshold);
        auditLog.setConfidenceLevel(result.confidenceLevel());
        auditLog.setDecisionOutcome(result.decisionOutcome());
        auditLog.setLivenessPassed(result.livenessVerified());
        auditLog.setVerifiedSuccess(result.matched());
        auditLog.setFailureReason(result.failureReason());
        auditLog.setIpAddress(ipAddress);
        auditLog.setUserAgent(userAgent);
        faceVerificationLogRepository.save(auditLog);

        if (!result.matched()) {
            int failed = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(failed);
            if (failed >= 5) {
                user.setLockedUntil(Instant.now().plusSeconds(900)); // Lock for 15 mins
                log.warn("Account {} locked for 15 minutes due to 5 consecutive failed biometric attempts", user.getEmail());
            }
            userRepository.save(user);

            SecurityEvent failureEvent = new SecurityEvent(
                    user,
                    "FACE_AUTH_FAILED",
                    "Face verification failed: " + result.decisionOutcome() + " (Score: " + String.format(Locale.ROOT, "%.3f", result.matchScore()) + ")",
                    "MEDIUM",
                    ipAddress,
                    userAgent
            );
            failureEvent.setProject(project);
            securityEventRepository.save(failureEvent);

            throw new UnauthorizedException("Biometric verification failed: " + (result.failureReason() != null ? result.failureReason() : "Features do not match"));
        }

        // Standalone production safeguard: If policy strictly disallows standalone face login
        if (!allowStandalone) {
            log.warn("Phase 3 Safeguard: Standalone face authentication rejected for user {} because allowFaceStandalone is false in policy", user.getEmail());
            throw new UnauthorizedException("Standalone face authentication is currently disabled for this project. Sign in with a passkey, or ask an administrator to allow face sign-in.");
        }
        if (!runtimeStandaloneAllowed && !faceServicePad) {
            log.warn("Stage 4.5 Safeguard: Standalone face authentication blocked for user {} because empirical gate/calibration prerequisites are missing", user.getEmail());
            throw new UnauthorizedException("Standalone face authentication is blocked until Stage 4.5 statistical evaluation gate (>= 30,000 comparisons), Track B ML PAD, and empirical calibration are active.");
        }
        if (!faceServicePad && policy != null && "HYBRID".equalsIgnoreCase(policy.getFaceAntiSpoofingMode())) {
            throw new UnauthorizedException("HYBRID standalone mode requires Stage 4.4/4.5 risk-evaluate flow with signed passive ML & stream provenance");
        }

        // Success: Reset failed attempts counter
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        SecurityEvent successEvent = new SecurityEvent(
                user,
                "FACE_AUTH_SUCCESS",
                "Face verification succeeded (Confidence: " + result.confidenceLevel() + ", Score: " + String.format(Locale.ROOT, "%.3f", result.matchScore()) + ")",
                "LOW",
                ipAddress,
                userAgent
        );
        successEvent.setProject(project);
        securityEventRepository.save(successEvent);

        return user;
    }

    /**
     * With the face service enabled only camera frames are accepted: a template computed in
     * the browser can be forged and says nothing about whether a live person was present.
     */
    private void requireCaptureData(boolean frameBased, List<Double> templateVector) {
        if (frameBased) {
            if (!faceServiceEnabled()) {
                throw new BadRequestException("Frame-based face capture is not available: face service is not configured");
            }
            return;
        }
        if (faceServiceEnabled()) {
            throw new BadRequestException("Client-computed face templates are not accepted. Capture camera frames instead.");
        }
        if (templateVector == null || templateVector.isEmpty()) {
            throw new BadRequestException("Missing biometric template data");
        }
    }

    private static void rejectUnlessLive(uz.umd.id.biometric.faceservice.FaceServiceClient.CaptureResult capture) {
        if ("RETRY".equals(capture.outcome())) {
            throw uz.umd.id.exception.FaceCaptureException.retry(capture.reason(), capture.step());
        }
        if ("LIVENESS_FAILED".equals(capture.outcome())) {
            throw uz.umd.id.exception.FaceCaptureException.livenessFailed();
        }
    }

    private boolean evaluateActiveLiveness(
            String challengeToken,
            ActiveGesturePayload activeGesturePayload,
            UUID projectId,
            UUID userId,
            String ceremonyType) {

        if (activeGesturePadProvider != null) {
            if (activeGesturePayload == null) {
                // If it is a SEC-02 signed token, active gesture payload is mandatory!
                if (challengeToken != null && challengeToken.contains(".")) {
                    throw new UnauthorizedException("Active gesture presentation data is required for liveness verification");
                }
                // Legacy test fallback
                return true;
            }

            try {
                com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
                byte[] payloadBytes = mapper.writeValueAsBytes(activeGesturePayload);
                PresentationPayload presPayload = new PresentationPayload(
                        MediaFormat.GESTURE_ACTION_SEQUENCE,
                        payloadBytes
                );

                PadAssessmentRequest padRequest = new PadAssessmentRequest(
                        UUID.randomUUID(),
                        TenantContext.getOrganizationId() != null ? TenantContext.getOrganizationId() : projectId,
                        projectId,
                        userId,
                        UUID.randomUUID(),
                        UUID.randomUUID().toString(),
                        Instant.now(),
                        challengeToken,
                        new ConsentAssertion(true, "v1.0", Instant.now()),
                        EvaluationMode.SYNCHRONOUS_INLINE,
                        presPayload
                );

                PadAssessmentResult padResult = activeGesturePadProvider.evaluate(padRequest);
                if (padResult.status() != PadStatus.BONA_FIDE) {
                    log.warn("Active gesture PAD failed: status={}, failureCategory={}, score={}",
                            padResult.status(), padResult.failureCategory(), padResult.score());
                    throw new UnauthorizedException("Presentation attack detected or active liveness failed: " + padResult.failureCategory());
                }

                // Stage 4.2 Remediation B: Cryptographic provenance verification
                if (!activeGesturePadProvider.verifyProvenance(padRequest, padResult)) {
                    log.error("PAD assessment provenance signature verification failed for challenge {}", challengeToken);
                    throw new UnauthorizedException("Tampered or forged PAD assessment detected (Provenance verification failed)");
                }
                return true;
            } catch (UnauthorizedException ue) {
                throw ue;
            } catch (Exception e) {
                log.error("Failed to execute active gesture PAD evaluation", e);
                throw new UnauthorizedException("Active gesture liveness evaluation failed: " + e.getMessage());
            }
        }

        return true;
    }

    @Transactional
    public FaceVerificationResultDto testVerificationPlayground(
            UUID userId,
            List<Double> capturedVectorList,
            Double customThreshold,
            String confidencePolicy,
            boolean livenessPassed) {

        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);

        FaceProfile enrolledProfile = faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)
                .orElseThrow(() -> new BadRequestException("No active enrolled face profile found. Please complete enrollment first."));

        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        double threshold = (customThreshold != null && customThreshold > 0.0)
                ? customThreshold
                : ((policy != null) ? policy.getFaceMatchThreshold() : 0.72);
        String policyMode = (confidencePolicy != null && !confidencePolicy.isBlank())
                ? confidencePolicy
                : ((policy != null && policy.getFaceConfidencePolicy() != null) ? policy.getFaceConfidencePolicy() : "STANDARD");

        double[] enrolledVector = decryptProfileVector(project, enrolledProfile.getUser(), enrolledProfile);
        double[] capturedVector = toDoubleArray(capturedVectorList);

        BiometricEngineAdapter.VerificationResult result = engineAdapter.verify(
                capturedVector, enrolledVector, threshold, policyMode, livenessPassed);

        return new FaceVerificationResultDto(
                result.matched(),
                result.matchScore(),
                threshold,
                result.confidenceLevel(),
                result.decisionOutcome(),
                result.livenessVerified(),
                result.failureReason() != null ? result.failureReason() : "Biometric identity verified successfully (1:1 match)"
        );
    }

    /**
     * Stage 4.5 Developer Playground risk fusion, Mahalanobis OOD, and presentation attack simulation
     * inspector. Strictly advisory: never consumes challenges or issues authentication sessions.
     */
    @Transactional(readOnly = true)
    public FacePlaygroundRiskInspectResponse inspectRiskPlayground(
            UUID userId,
            FacePlaygroundRiskInspectRequest request) {
        if (request == null || request.templateVector() == null || request.templateVector().isEmpty()) {
            throw new BadRequestException("Missing biometric templateVector in playground risk inspect request");
        }
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);

        FaceProfile enrolledProfile = faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)
                .orElseThrow(() -> new BadRequestException("No active enrolled face profile found. Please complete enrollment first."));
        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        double threshold = (request.customThreshold() != null && request.customThreshold() > 0.0)
                ? request.customThreshold()
                : ((policy != null) ? policy.getFaceMatchThreshold() : 0.72d);
        String policyMode = (request.confidencePolicy() != null && !request.confidencePolicy().isBlank())
                ? request.confidencePolicy()
                : ((policy != null && policy.getFaceConfidencePolicy() != null) ? policy.getFaceConfidencePolicy() : "STANDARD");

        double[] enrolledVector = decryptProfileVector(project, enrolledProfile.getUser(), enrolledProfile);
        double[] capturedVector = toDoubleArray(request.templateVector());
        BiometricEngineAdapter.VerificationResult matchResult = engineAdapter.verify(
                capturedVector, enrolledVector, threshold, policyMode, request.livenessPassed());

        String simMode = request.simulationMode() != null
                ? request.simulationMode().trim().toUpperCase(Locale.ROOT)
                : "GENUINE_HIGH";

        PadStatus simStatus = PadStatus.BONA_FIDE;
        Double simCalProb = 0.96d;
        double simRaw = 3.1d;
        Double simFlow = 0.88d;
        if ("OOD_SPOOF".equals(simMode)) {
            simStatus = PadStatus.ATTACK_DETECTED;
            simCalProb = 0.08d;
            simRaw = -2.4d;
            simFlow = 0.15d;
        } else if ("BORDERLINE".equals(simMode)) {
            simStatus = PadStatus.BONA_FIDE;
            simCalProb = 0.83d;
            simRaw = 1.6d;
            simFlow = 0.72d;
        } else if ("MISSING_ML".equals(simMode)) {
            simCalProb = null;
            simFlow = 0.82d;
        }

        PadAssessmentResult simMlPad = (simCalProb == null) ? null : new PadAssessmentResult(
                UUID.randomUUID(), "playground-sim-ml", "1.0.0", "spatiotemporal-sim", "sim-v1",
                simStatus, simRaw, ScoreSemantics.HIGHER_IS_BONA_FIDE, simCalProb,
                SignalAvailability.COMPLETE, List.of(), FailureReasonCategory.NONE, Instant.now(),
                Map.of("simulationMode", simMode), new byte[0]);

        BiometricRiskFusionEngine fusion = (riskFusionEngine != null) ? riskFusionEngine : new BiometricRiskFusionEngine();
        RiskFusionAssessment assessment = fusion.evaluateRisk(new RiskFusionInput(
                matchResult.matchScore(),
                simMlPad,
                null,
                simFlow,
                request.livenessPassed(),
                null,
                policy
        ));

        boolean allowStandalone = policy != null && policy.isAllowFaceStandalone();
        boolean gateVerified = standaloneActivationGuard != null
                && standaloneActivationGuard.findValidActiveGate(project.getId()).isPresent();

        return new FacePlaygroundRiskInspectResponse(
                matchResult.matched(),
                matchResult.matchScore(),
                threshold,
                matchResult.confidenceLevel(),
                assessment.decision().name(),
                request.livenessPassed(),
                simMlPad != null ? simStatus.name() : "MISSING_ML_SIGNAL",
                simCalProb,
                simFlow,
                assessment.jointPosteriorProbability(),
                assessment.mahalanobisDistance(),
                assessment.reasonCode(),
                assessment.missingSignalsObserved(),
                assessment.outOfDistribution(),
                allowStandalone,
                assessment.calibrationOrigin(),
                gateVerified,
                false,
                true,
                assessment.reasonMessage()
        );
    }

    @Transactional(readOnly = true)
    public FaceGateReadinessResponse getPlaygroundGateReadiness(UUID userId) {
        Project project = resolveCurrentProject();
        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        BiometricRiskFusionEngine fusion = (riskFusionEngine != null) ? riskFusionEngine : new BiometricRiskFusionEngine();
        var gateOpt = (standaloneActivationGuard != null)
                ? standaloneActivationGuard.findValidActiveGate(project.getId())
                : java.util.Optional.<uz.umd.id.entity.BiometricActivationGate>empty();
        boolean runtimeEligible = policy != null && standaloneActivationGuard != null
                && standaloneActivationGuard.isRuntimeStandaloneEligible(project.getId(), policy, fusion, trackBPadProperties);
        int actionCount = policy != null
                ? Math.max(2, Math.min(ActiveGesturePrompt.values().length, policy.getPadActionCount()))
                : 2;
        List<String> gestures = Arrays.stream(ActiveGesturePrompt.values())
                .limit(actionCount)
                .map(Enum::name)
                .toList();
        return new FaceGateReadinessResponse(
                policy != null && policy.isAllowFaceStandalone(),
                policy != null ? policy.getFaceAntiSpoofingMode() : "CHALLENGE_RESPONSE",
                policy != null ? policy.getPadMinLivenessScore() : 0.80d,
                policy != null ? policy.getPadActionCount() : 2,
                policy != null ? policy.getFaceConfidencePolicy() : "STANDARD",
                fusion.getParameters().calibrationOrigin(),
                trackBPadProperties != null && trackBPadProperties.isEnabled(),
                gateOpt.isPresent(),
                gateOpt.map(uz.umd.id.entity.BiometricActivationGate::getTotalComparisons).orElse(null),
                runtimeEligible,
                gestures
        );
    }

    private double[] decryptProfileVector(Project project, User user, FaceProfile profile) {
        byte[] key = resolveTemplateDecryptionKey(project, user, profile, UUID.randomUUID(), null);
        try {
            byte[] decryptedBytes = CryptoUtils.decryptAesGcm(
                    profile.getEncryptedTemplate(),
                    profile.getEncryptionIv(),
                    profile.getEncryptionTag(),
                    key
            );
            try {
                return bytesToVector(decryptedBytes);
            } finally {
                Arrays.fill(decryptedBytes, (byte) 0);
            }
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    @Transactional(readOnly = true)
    public FaceStatusResponse getStatus(UUID userId) {
        Project project = resolveCurrentProject();
        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        double configuredThreshold = (policy != null) ? policy.getFaceMatchThreshold() : 0.72;
        String confidencePolicy = (policy != null && policy.getFaceConfidencePolicy() != null) ? policy.getFaceConfidencePolicy() : "STANDARD";
        boolean allowStandalone = (policy != null) && policy.isAllowFaceStandalone();

        var profileOpt = (userId != null) ? faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId) : java.util.Optional.<FaceProfile>empty();
        var engineStatus = engineAdapter.getStatus();
        boolean depthEngine = faceServiceEnabled();
        String engineMode = depthEngine ? "FACE_SERVICE_3D" : engineStatus.mode();
        String engineModel = depthEngine
                ? uz.umd.id.biometric.faceservice.FaceServiceClient.EMBEDDING_MODEL
                : engineStatus.modelVersion();

        if (profileOpt.isEmpty()) {
            return new FaceStatusResponse(
                    false,
                    engineModel,
                    engineMode,
                    null,
                    0.0,
                    engineStatus.livenessSupported(),
                    "v1.0",
                    null,
                    configuredThreshold,
                    confidencePolicy,
                    allowStandalone
            );
        }

        FaceProfile profile = profileOpt.get();
        return new FaceStatusResponse(
                true,
                profile.getModelVersion(),
                engineMode,
                profile.getCreatedAt(),
                profile.getEnrollmentQualityScore(),
                profile.isLivenessVerified(),
                "v1.0",
                profile.getSanitizedAt(),
                configuredThreshold,
                confidencePolicy,
                allowStandalone
        );
    }

    @Transactional
    public void deleteFaceProfile(UUID userId) {
        Project project = resolveCurrentProject();
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        FaceProfile profile = faceProfileRepository.findByUserIdAndRevokedAtIsNull(userId)
                .orElseThrow(() -> new ResourceNotFoundException("No active face profile found to delete"));

        Instant now = Instant.now();

        // 0. Stage 4.4 SEC-01 Erasure: Lock WORM tombstone + permanent BKCS revocation FIRST
        UUID tenantId = project.getOrganization() != null ? project.getOrganization().getId() : project.getId();
        if (keyBrokerService != null && profile.getShareGenerationId() != null) {
            keyBrokerService.eraseAndLockTombstone(
                    tenantId, project.getId(), userId, profile.getShareGenerationId(),
                    "User requested biometric data deletion (GDPR Article 17 Right to Erasure)");
        }

        // 1. Cryptographic sanitization: overwrite biometric template bytes and KMS shares with zeros
        if (profile.getEncryptedTemplate() != null) {
            Arrays.fill(profile.getEncryptedTemplate(), (byte) 0);
        }
        if (profile.getEncryptionIv() != null) {
            Arrays.fill(profile.getEncryptionIv(), (byte) 0);
        }
        if (profile.getEncryptionTag() != null) {
            Arrays.fill(profile.getEncryptionTag(), (byte) 0);
        }
        if (profile.getKmsWrappedShareA() != null) {
            Arrays.fill(profile.getKmsWrappedShareA(), (byte) 0);
        }

        profile.setRevokedAt(now);
        profile.setSanitizedAt(now);
        profile.setDeletionReason("User requested biometric data deletion (GDPR Article 17 Right to Erasure)");
        faceProfileRepository.save(profile);

        // 2. Revoke active biometric consent
        consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(userId, CONSENT_BIOMETRIC)
                .ifPresent(consent -> {
                    consent.setRevokedAt(now);
                    consentRepository.save(consent);
                });

        // 3. Immutable audit event
        SecurityEvent event = new SecurityEvent(
                user,
                "BIOMETRIC_PROFILE_DELETED",
                "User biometric face template permanently erased and sanitized from system (GDPR Art 17)",
                "HIGH",
                "127.0.0.1",
                "Web Client"
        );
        event.setProject(project);
        securityEventRepository.save(event);

        log.info("Biometric profile sanitized and permanently deleted for user: {}", user.getEmail());
    }

    @Transactional
    public void revokeFaceProfile(UUID userId) {
        deleteFaceProfile(userId);
    }

    @Transactional
    public User verifyFaceAndAuthenticate(FaceVerificationCompleteRequest request, String ipAddress, String userAgent) {
        return verifyAuthentication(request, ipAddress, userAgent);
    }

    /**
     * Stage 4.4 Multi-Modal Joint Risk Fusion &amp; Stream Provenance Verification.
     * Enforces single-use SEC-02 challenge consumption, Stage 4.3 stream CTE consumption,
     * Dual-Split DEK key broker verification, Stage 4.2 ML PAD provenance verification,
     * Mahalanobis OOD gating, missing-signal routing, and {@code STEP_UP_PASSKEY_PENDING} transitions.
     */
    @Transactional
    public FaceRiskEvaluateResponse evaluateRiskVerification(
            FaceRiskEvaluateRequest request,
            String ipAddress,
            String userAgent) {
        return evaluateRiskVerificationWithPrincipal(request, ipAddress, userAgent).response();
    }

    @Transactional
    public RiskEvaluationExecution evaluateRiskVerificationWithPrincipal(
            FaceRiskEvaluateRequest request,
            String ipAddress,
            String userAgent) {
        if (request == null || request.templateVector() == null || request.templateVector().isEmpty()) {
            throw new BadRequestException("Missing challenge or biometric vector in risk evaluation request");
        }
        Project project = resolveCurrentProject();
        UUID tenantId = project.getOrganization() != null ? project.getOrganization().getId() : project.getId();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);

        Instant now = Instant.now();
        AuthChallenge challenge;
        if (challengeValidationService != null && request.challenge() != null && request.challenge().contains(".")) {
            var validated = challengeValidationService.verifyAndConsume(
                    request.challenge(), CHALLENGE_TYPE_AUTH, project.getId(), null);
            challenge = validated.entity();
        } else {
            challenge = challengeRepository.findByChallenge(request.challenge())
                    .orElseThrow(() -> new UnauthorizedException("Invalid face verification challenge"));
            if (!challenge.isValid()) {
                throw new UnauthorizedException("Face verification challenge expired or already consumed");
            }
            if (challenge.getProject() != null && !challenge.getProject().getId().equals(project.getId())) {
                throw new UnauthorizedException("Cross-project challenge replay rejected");
            }
            if (!CHALLENGE_TYPE_AUTH.equals(challenge.getChallengeType())) {
                throw new UnauthorizedException("Challenge ceremony type mismatch");
            }
            if (challengeConsumptionService != null) {
                challengeConsumptionService.consumeLegacyInIndependentTransaction(
                        challenge.getId(), project.getId(), "STAGE44_RISK_AUTH_CONSUMPTION");
            } else {
                int consumed = challengeRepository.consumeChallengeAtomically(challenge.getId(), now, now);
                if (consumed == 0) {
                    throw new BadRequestException("Face verification challenge already consumed");
                }
            }
        }

        User user = userRepository.findById(challenge.getUserId())
                .orElseThrow(() -> new UnauthorizedException("User not found"));
        if (user.getProject() != null && !user.getProject().getId().equals(project.getId())) {
            throw new UnauthorizedException("Challenge principal does not belong to resolved project");
        }
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            throw new UnauthorizedException("Account is temporarily locked");
        }

        if (request.transactionToken() != null && !request.transactionToken().isBlank() && authTransactionService != null) {
            var existingTxn = authTransactionService.getValidTransaction(request.transactionToken());
            if (!existingTxn.getProject().getId().equals(project.getId())) {
                throw new UnauthorizedException("Authentication transaction project mismatch");
            }
            if (existingTxn.getUser() != null && !existingTxn.getUser().getId().equals(user.getId())) {
                throw new UnauthorizedException("Authentication transaction user mismatch");
            }
        }

        // Verify optional Stage 4.3 Stream Evidence BEFORE unlocking biometric key share
        UUID consumedStreamEvidenceId = null;
        DownstreamVerificationRequest streamReq = null;
        if (request.streamEvidence() != null) {
            if (streamProvenanceService == null) {
                throw new IllegalStateException("StreamProvenanceService required to validate streamEvidence");
            }
            Stage44StreamEvidenceDto se = request.streamEvidence();
            byte[] sigBytes = se.provenanceSignatureBase64() != null
                    ? Base64.getDecoder().decode(se.provenanceSignatureBase64())
                    : new byte[0];
            streamReq = new DownstreamVerificationRequest(
                    se.streamEvidenceId(),
                    tenantId,
                    project.getId(),
                    user.getId(),
                    se.ceremonyId(),
                    se.sessionId(),
                    se.challengeReferenceHash(),
                    se.providerId(),
                    se.providerVersion(),
                    se.integrityStatus(),
                    se.verifiedFrameRateFps(),
                    se.exactDuplicateCount(),
                    se.maxTimestampGapMs(),
                    se.minTimestampDeltaMs(),
                    se.perceptualFrozenRatio(),
                    se.serverReceiptTimestamp(),
                    se.fencingToken(),
                    se.formatVersion(),
                    se.domainSeparator(),
                    se.keyVersion(),
                    sigBytes
            );
            ConsumedEvidenceReceipt receipt = streamProvenanceService.verifyAndConsumeStreamEvidence(streamReq);
            consumedStreamEvidenceId = receipt.streamEvidenceId();
        }

        // Verify active liveness ceremony & optional signed Stage 4.3 Track B ML PAD provenance
        boolean serverLivenessPassed = evaluateActiveLiveness(
                request.challenge(), request.activeGesturePayload(), project.getId(), user.getId(), CHALLENGE_TYPE_AUTH);

        PadAssessmentResult verifiedMlPad = verifySignedPassiveMlEvidence(
                request.passiveMlEvidence(), tenantId, project.getId(), user.getId());

        FaceProfile enrolledProfile = faceProfileRepository.findByUserIdAndRevokedAtIsNull(user.getId())
                .orElseThrow(() -> new BadRequestException("No active enrolled face profile exists for user"));

        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        double threshold = policy != null ? policy.getFaceMatchThreshold() : 0.72d;
        String confidencePolicy = (policy != null && policy.getFaceConfidencePolicy() != null)
                ? policy.getFaceConfidencePolicy() : "STANDARD";

        // Release DEK from BiometricKeyBroker (enforces permanent revocation & WORM check FIRST)
        byte[] decryptionKey = resolveTemplateDecryptionKey(
                project, user, enrolledProfile, challenge.getId(), request.ackNonce());
        double[] enrolledVector;
        try {
            byte[] decryptedBytes = CryptoUtils.decryptAesGcm(
                    enrolledProfile.getEncryptedTemplate(),
                    enrolledProfile.getEncryptionIv(),
                    enrolledProfile.getEncryptionTag(),
                    decryptionKey);
            try {
                enrolledVector = bytesToVector(decryptedBytes);
            } finally {
                Arrays.fill(decryptedBytes, (byte) 0);
            }
        } finally {
            Arrays.fill(decryptionKey, (byte) 0);
        }

        double[] capturedVector = toDoubleArray(request.templateVector());
        BiometricEngineAdapter.VerificationResult matchResult = engineAdapter.verify(
                capturedVector, enrolledVector, threshold, confidencePolicy, serverLivenessPassed);

        Double effectiveFlowScore = (streamReq != null) ? request.opticalFlowNormalizedScore() : null;
        BiometricRiskFusionEngine fusion = (riskFusionEngine != null) ? riskFusionEngine : new BiometricRiskFusionEngine();
        RiskFusionAssessment assessment = fusion.evaluateRisk(new RiskFusionInput(
                matchResult.matchScore(),
                verifiedMlPad,
                null,
                effectiveFlowScore,
                serverLivenessPassed,
                streamReq,
                policy
        ));

        boolean allowStandalone = policy != null && policy.isAllowFaceStandalone();
        boolean runtimeStandaloneEligible = allowStandalone
                && (standaloneActivationGuard == null
                || standaloneActivationGuard.isRuntimeStandaloneEligible(
                        project.getId(), policy, fusion, trackBPadProperties));

        if (assessment.decision() == RiskDecision.AUTHORIZED_HIGH_ASSURANCE && !runtimeStandaloneEligible) {
            assessment = new RiskFusionAssessment(
                    RiskDecision.STEP_UP_REQUIRED,
                    false,
                    assessment.jointPosteriorProbability(),
                    assessment.mahalanobisDistance(),
                    "STANDALONE_PREREQUISITES_UNVERIFIED",
                    "Standalone face login requires verified Stage 4.5 statistical gate, Track B ML PAD, and empirical calibration; Passkey step-up mandatory",
                    assessment.fusionModelVersion(),
                    assessment.calibrationOrigin(),
                    assessment.missingSignalsObserved(),
                    assessment.outOfDistribution()
            );
        }

        // Transition AuthTransaction into STEP_UP_PASSKEY_PENDING / FAILED as governed by Fusion Engine
        String txnState = null;
        if (request.transactionToken() != null && !request.transactionToken().isBlank() && authTransactionService != null) {
            if (assessment.decision() == RiskDecision.STEP_UP_REQUIRED) {
                var txn = authTransactionService.initiatePasskeyStepUp(
                        request.transactionToken(), assessment.reasonCode());
                txnState = txn.getState();
            } else if (assessment.decision() == RiskDecision.REJECTED) {
                var txn = authTransactionService.transitionTo(
                        request.transactionToken(), AuthTransactionService.STATE_FAILED);
                txnState = txn.getState();
            } else if (assessment.decision() == RiskDecision.AUTHORIZED_HIGH_ASSURANCE) {
                var txn = authTransactionService.completeFactor1(request.transactionToken());
                txnState = txn.getState();
            }
        }

        FaceVerificationLog auditLog = new FaceVerificationLog();
        auditLog.setProject(project);
        auditLog.setUser(user);
        auditLog.setEmailAttempted(user.getEmail());
        auditLog.setMatchScore(matchResult.matchScore());
        auditLog.setRawScore(matchResult.matchScore());
        auditLog.setThresholdApplied(threshold);
        auditLog.setConfidenceLevel(matchResult.confidenceLevel());
        auditLog.setDecisionOutcome(assessment.decision().name());
        auditLog.setLivenessPassed(serverLivenessPassed);
        auditLog.setVerifiedSuccess(assessment.decision() == RiskDecision.AUTHORIZED_HIGH_ASSURANCE);
        auditLog.setFailureReason(assessment.decision() == RiskDecision.REJECTED ? assessment.reasonMessage() : null);
        auditLog.setPadScore(verifiedMlPad != null ? verifiedMlPad.calibratedProbability() : null);
        auditLog.setPadOutcome(verifiedMlPad != null ? verifiedMlPad.status().name() : null);
        auditLog.setRiskFusionPosterior(assessment.jointPosteriorProbability());
        auditLog.setRiskMahalanobisDistance(assessment.mahalanobisDistance());
        auditLog.setRiskDecision(assessment.decision().name());
        auditLog.setStreamEvidenceId(consumedStreamEvidenceId);
        auditLog.setCeremonyTransactionToken(request.transactionToken());
        auditLog.setIpAddress(ipAddress);
        auditLog.setUserAgent(userAgent);
        faceVerificationLogRepository.save(auditLog);

        if (assessment.decision() == RiskDecision.REJECTED) {
            int failed = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(failed);
            if (failed >= 5) {
                user.setLockedUntil(Instant.now().plusSeconds(900));
            }
            userRepository.save(user);
            SecurityEvent ev = new SecurityEvent(
                    user, "FACE_RISK_REJECTED", assessment.reasonCode() + ": " + assessment.reasonMessage(),
                    "MEDIUM", ipAddress, userAgent);
            ev.setProject(project);
            securityEventRepository.save(ev);
        } else if (assessment.decision() == RiskDecision.STEP_UP_REQUIRED) {
            SecurityEvent ev = new SecurityEvent(
                    user, "FACE_RISK_STEP_UP_REQUIRED", assessment.reasonCode() + ": " + assessment.reasonMessage(),
                    "INFO", ipAddress, userAgent);
            ev.setProject(project);
            securityEventRepository.save(ev);
        } else {
            user.setFailedLoginAttempts(0);
            user.setLockedUntil(null);
            userRepository.save(user);
            SecurityEvent ev = new SecurityEvent(
                    user, "FACE_STANDALONE_AUTH_AUTHORIZED",
                    "Stage 4.5 high-assurance standalone face verification authorized (posterior="
                            + String.format(Locale.ROOT, "%.5f", assessment.jointPosteriorProbability()) + ")",
                    "INFO", ipAddress, userAgent);
            ev.setProject(project);
            securityEventRepository.save(ev);
        }

        FaceRiskEvaluateResponse resp = new FaceRiskEvaluateResponse(
                assessment.decision().name(),
                assessment.decision() == RiskDecision.STEP_UP_REQUIRED,
                allowStandalone && runtimeStandaloneEligible,
                false,
                request.transactionToken(),
                txnState,
                matchResult.matchScore(),
                assessment.jointPosteriorProbability(),
                assessment.mahalanobisDistance(),
                assessment.reasonCode(),
                assessment.reasonMessage(),
                assessment.missingSignalsObserved(),
                assessment.outOfDistribution(),
                consumedStreamEvidenceId
        );
        return new RiskEvaluationExecution(
                resp,
                assessment.decision() == RiskDecision.AUTHORIZED_HIGH_ASSURANCE && runtimeStandaloneEligible ? user : null
        );
    }

    public record RiskEvaluationExecution(
            FaceRiskEvaluateResponse response,
            User standaloneAuthorizedUser
    ) {}

    private byte[] resolveTemplateDecryptionKey(
            Project project,
            User user,
            FaceProfile profile,
            UUID challengeId,
            String explicitAckNonce) {
        if (profile.getShareGenerationId() != null && keyBrokerService != null) {
            UUID tenantId = project.getOrganization() != null ? project.getOrganization().getId() : project.getId();
            String nonce = (explicitAckNonce != null && !explicitAckNonce.isBlank())
                    ? explicitAckNonce.trim()
                    : generateHex256Nonce();
            byte[] dek = keyBrokerService.releaseDecryptionDek(new DekReleaseRequest(
                    tenantId,
                    project.getId(),
                    user.getId(),
                    profile.getShareGenerationId(),
                    "face-ceremony-" + challengeId,
                    challengeId,
                    nonce,
                    Instant.now(),
                    "us-east-1",
                    profile.getKmsWrappedShareA()
            ));
            return dek;
        }
        int keyVer = profile.getKeyVersion() > 0 ? profile.getKeyVersion() : 1;
        return keyProvider.getKeyBytes(keyVer);
    }

    private PadAssessmentResult verifySignedPassiveMlEvidence(
            Stage44PassiveMlEvidenceDto dto,
            UUID tenantId,
            UUID projectId,
            UUID userId) {
        if (dto == null) {
            return null;
        }
        if (padProvenanceKeyRegistry == null) {
            throw new IllegalStateException("PadProvenanceKeyRegistry required to verify Track B provenance");
        }
        if (PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V1.equalsIgnoreCase(dto.domainSeparator())) {
            throw new UnauthorizedException("Format V1 passive ML provenance rejected (downgrade protection)");
        }
        if (dto.assessmentId() == null || dto.status() == null || dto.evaluationTimestamp() == null) {
            throw new UnauthorizedException("Malformed Track B passive PAD provenance metadata");
        }
        byte[] sig = dto.provenanceSignatureBase64() != null
                ? Base64.getDecoder().decode(dto.provenanceSignatureBase64())
                : null;
        PadAssessmentResult result = new PadAssessmentResult(
                dto.assessmentId(),
                dto.providerId(),
                dto.providerVersion(),
                dto.algorithmVersion(),
                dto.modelVersion(),
                dto.status(),
                dto.rawScore(),
                dto.scoreSemantics(),
                dto.calibratedProbability(),
                SignalAvailability.COMPLETE,
                List.of(),
                FailureReasonCategory.NONE,
                dto.evaluationTimestamp(),
                Map.of(
                        "keyVersion", String.valueOf(dto.keyVersion()),
                        "calibrationVersion", dto.calibrationVersion() != null ? dto.calibrationVersion() : "uncalibrated",
                        "domainSeparator", dto.domainSeparator() != null ? dto.domainSeparator() : PadProvenanceKeyRegistry.DOMAIN_SEPARATOR_V2,
                        "formatVersion", "2"
                ),
                sig
        );
        try (PresentationPayload provenancePayload = new PresentationPayload(
                MediaFormat.VIDEO_FRAME_STREAM_MJPEG, new byte[0])) {
            PadAssessmentRequest expectedReq = new PadAssessmentRequest(
                    UUID.randomUUID(),
                    tenantId,
                    projectId,
                    userId,
                    dto.ceremonyId(),
                    dto.sessionId(),
                    dto.evaluationTimestamp(),
                    dto.challengeReference(),
                    new ConsentAssertion(true, "v1.0", Instant.now()),
                    EvaluationMode.ASYNCHRONOUS_BURST,
                    provenancePayload
            );
            if (!padProvenanceKeyRegistry.verifyProvenance(expectedReq, result)) {
                throw new UnauthorizedException("Invalid or tampered Track B passive PAD provenance signature");
            }
        }
        return result;
    }

    private static String generateHex256Nonce() {
        byte[] raw = new byte[32];
        BROKER_NONCE_RNG.nextBytes(raw);
        return HexFormat.of().formatHex(raw);
    }

    private byte[] vectorToBytes(double[] vector) {
        ByteBuffer bb = ByteBuffer.allocate(vector.length * 8);
        for (double v : vector) {
            bb.putDouble(v);
        }
        return bb.array();
    }

    private double[] bytesToVector(byte[] bytes) {
        DoubleBuffer db = ByteBuffer.wrap(bytes).asDoubleBuffer();
        double[] vector = new double[db.remaining()];
        db.get(vector);
        return vector;
    }

    private double[] toDoubleArray(List<Double> list) {
        double[] arr = new double[list.size()];
        for (int i = 0; i < list.size(); i++) {
            arr[i] = list.get(i);
        }
        return arr;
    }
}
