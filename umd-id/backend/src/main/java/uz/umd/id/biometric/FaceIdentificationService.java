package uz.umd.id.biometric;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.biometric.faceservice.FaceServiceClient;
import uz.umd.id.biometric.faceservice.FaceServiceClient.IdentifyResult;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.FaceDtos.FaceIdentifyCompleteRequest;
import uz.umd.id.dto.FaceDtos.FaceIdentifyStartResponse;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.FaceProfile;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.SecurityEvent;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.FaceCaptureException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.AuthenticationPolicyRepository;
import uz.umd.id.repository.FaceProfileRepository;
import uz.umd.id.repository.SecurityEventRepository;
import uz.umd.id.repository.UserRepository;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.Deque;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Sign-in without an email: the face service searches the project's enrolled faces (1:N)
 * and the backend opens a session for the account it finds.
 *
 * <p>A search among many people errs more often than a check against one account, so the
 * face service applies a stricter threshold plus a margin over the runner-up, and this
 * flow is only offered where the project allows signing in with the face alone. Templates
 * are decrypted only to load the face service's in-memory gallery, which is reloaded
 * whenever the set of enrolled profiles changes.
 */
@Service
public class FaceIdentificationService {

    private static final Logger log = LoggerFactory.getLogger(FaceIdentificationService.class);

    /** Unrecognised attempts allowed per client address within {@link #WINDOW}. */
    static final int MAX_FAILURES = 10;
    static final Duration WINDOW = Duration.ofMinutes(15);

    private final FaceBiometricService faceService;
    private final FaceServiceClient client;
    private final FaceProfileRepository profiles;
    private final UserRepository users;
    private final AuthenticationPolicyRepository policies;
    private final ModuleRegistryService modules;
    private final SecurityEventRepository events;
    private final Clock clock;
    private final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();

    @org.springframework.beans.factory.annotation.Autowired
    public FaceIdentificationService(FaceBiometricService faceService, FaceServiceClient client,
                                     FaceProfileRepository profiles, UserRepository users,
                                     AuthenticationPolicyRepository policies, ModuleRegistryService modules,
                                     SecurityEventRepository events) {
        this(faceService, client, profiles, users, policies, modules, events, Clock.systemUTC());
    }

    FaceIdentificationService(FaceBiometricService faceService, FaceServiceClient client,
                              FaceProfileRepository profiles, UserRepository users,
                              AuthenticationPolicyRepository policies, ModuleRegistryService modules,
                              SecurityEventRepository events, Clock clock) {
        this.faceService = faceService;
        this.client = client;
        this.profiles = profiles;
        this.users = users;
        this.policies = policies;
        this.modules = modules;
        this.events = events;
        this.clock = clock;
    }

    public FaceIdentifyStartResponse start(String clientAddress) {
        allowedProject();
        checkRateLimit(clientAddress);
        var poses = client.challenge("quick");
        return new FaceIdentifyStartResponse(poses.id(), poses.steps(), poses.expiresIn());
    }

    /** Finds the account behind a live face, or throws a {@link FaceCaptureException}. */
    @Transactional(noRollbackFor = {FaceCaptureException.class, UnauthorizedException.class})
    public User identify(FaceIdentifyCompleteRequest request, String clientAddress, String userAgent) {
        Project project = allowedProject();
        checkRateLimit(clientAddress);
        if (request == null || request.poseChallengeId() == null || request.poseChallengeId().isBlank()
                || request.frames() == null || request.frames().isEmpty()) {
            throw new BadRequestException("A pose challenge id and camera frames are required");
        }

        List<FaceProfile> enrolled = profiles.findByProjectIdAndRevokedAtIsNullAndModelVersion(
                project.getId(), FaceServiceClient.EMBEDDING_MODEL);
        if (enrolled.isEmpty()) {
            recordFailure(clientAddress);
            throw FaceCaptureException.notRecognized();
        }
        String gallery = "project-" + project.getId();
        String revision = revision(enrolled);

        Optional<IdentifyResult> answer = client.identify(gallery, revision, request.poseChallengeId(), request.frames());
        if (answer.isEmpty()) {
            // Missing after a face-service restart, or stale after an enrollment: the
            // challenge was not spent, so the same capture is sent again once reloaded.
            load(project, gallery, revision, enrolled);
            answer = client.identify(gallery, revision, request.poseChallengeId(), request.frames());
        }
        IdentifyResult result = answer.orElseThrow(FaceCaptureException::unavailable);

        if ("RETRY".equals(result.outcome())) {
            throw FaceCaptureException.retry(result.reason(), result.step());
        }
        if ("LIVENESS_FAILED".equals(result.outcome())) {
            recordFailure(clientAddress);
            events.save(new SecurityEvent(project, null, "FACE_IDENTIFY_SPOOF_SUSPECTED",
                    "Face sign-in without email rejected by the liveness check", "HIGH",
                    clientAddress, userAgent));
            throw FaceCaptureException.livenessFailed();
        }
        if (!result.matched()) {
            recordFailure(clientAddress);
            events.save(new SecurityEvent(project, null, "FACE_IDENTIFY_FAILED",
                    "Face sign-in without email: " + result.outcome(), "MEDIUM", clientAddress, userAgent));
            throw FaceCaptureException.notRecognized();
        }

        User user = users.findById(UUID.fromString(result.personId()))
                .orElseThrow(FaceCaptureException::notRecognized);
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(clock.instant())) {
            throw new UnauthorizedException("Account is temporarily locked");
        }
        events.save(new SecurityEvent(project, user, "FACE_IDENTIFY_SUCCESS",
                "Signed in by face without email (score " + result.score() + ")", "LOW", clientAddress, userAgent));
        failures.remove(key(clientAddress));
        return user;
    }

    private Project allowedProject() {
        Project project = faceService.currentProject();
        modules.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_FACE);
        if (!client.isEnabled()) {
            throw FaceCaptureException.unavailable();
        }
        AuthenticationPolicy policy = policies.findByProjectId(project.getId()).orElse(null);
        if (policy == null || !policy.isAllowFaceStandalone()) {
            throw FaceCaptureException.signInDisabled();
        }
        return project;
    }

    private void load(Project project, String gallery, String revision, List<FaceProfile> enrolled) {
        Map<String, List<double[]>> people = new LinkedHashMap<>();
        for (FaceProfile profile : enrolled) {
            try {
                people.put(profile.getUser().getId().toString(), faceService.decryptServiceTemplates(project, profile));
            } catch (RuntimeException e) {
                // One unreadable profile must not lock everyone else out.
                log.error("Face profile {} skipped while loading the gallery: {}", profile.getId(), e.getMessage());
            }
        }
        client.replaceGallery(gallery, revision, people);
        log.info("Loaded face gallery {} with {} people", gallery, people.size());
    }

    /** Changes whenever a profile is added, replaced or revoked. */
    static String revision(List<FaceProfile> enrolled) {
        StringBuilder text = new StringBuilder();
        enrolled.stream()
                .sorted(Comparator.comparing(p -> p.getId().toString()))
                .forEach(p -> text.append(p.getId()).append('@').append(p.getUpdatedAt()).append(';'));
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(text.toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private void checkRateLimit(String clientAddress) {
        Deque<Instant> recent = failures.get(key(clientAddress));
        if (recent == null) {
            return;
        }
        synchronized (recent) {
            prune(recent);
            if (recent.size() >= MAX_FAILURES) {
                throw FaceCaptureException.tooManyAttempts();
            }
        }
    }

    private void recordFailure(String clientAddress) {
        Deque<Instant> recent = failures.computeIfAbsent(key(clientAddress), k -> new ArrayDeque<>());
        synchronized (recent) {
            prune(recent);
            recent.addLast(clock.instant());
        }
    }

    private void prune(Deque<Instant> recent) {
        Instant cutoff = clock.instant().minus(WINDOW);
        while (!recent.isEmpty() && recent.peekFirst().isBefore(cutoff)) {
            recent.removeFirst();
        }
    }

    private static String key(String clientAddress) {
        return clientAddress == null ? "unknown" : clientAddress;
    }
}
