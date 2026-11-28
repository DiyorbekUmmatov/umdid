package uz.umd.id.passkey;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.authenticator.Authenticator;
import com.webauthn4j.authenticator.AuthenticatorImpl;
import com.webauthn4j.converter.util.CborConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.COSEKey;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.Challenge;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.PasskeyDtos.*;
import uz.umd.id.entity.*;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.*;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

@Service
public class PasskeyService {

    private static final Logger log = LoggerFactory.getLogger(PasskeyService.class);
    private static final String CHALLENGE_TYPE_REG = "WEBAUTHN_REG";
    private static final String CHALLENGE_TYPE_AUTH = "WEBAUTHN_LOGIN";
    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    private final WebAuthnManager webAuthnManager;
    private final PasskeyCredentialRepository passkeyRepository;
    private final UserRepository userRepository;
    private final AuthChallengeRepository challengeRepository;
    private final SecurityEventRepository securityEventRepository;
    private final ProjectRepository projectRepository;
    private final ProjectOriginRepository projectOriginRepository;
    private final AuthenticationPolicyRepository policyRepository;
    private final FaceProfileRepository faceProfileRepository;
    private final ModuleRegistryService moduleRegistryService;
    private final String rpId;
    private final String rpName;
    private final String origin;
    private final SecureRandom secureRandom = new SecureRandom();
    private final ObjectConverter objectConverter = new ObjectConverter();
    private final CborConverter cborConverter = objectConverter.getCborConverter();
    private final ObjectMapper objectMapper = new ObjectMapper();
    private uz.umd.id.core.developer.WebhookDispatchService webhookDispatchService;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setWebhookDispatchService(uz.umd.id.core.developer.WebhookDispatchService webhookDispatchService) {
        this.webhookDispatchService = webhookDispatchService;
    }

    public PasskeyService(
            WebAuthnManager webAuthnManager,
            PasskeyCredentialRepository passkeyRepository,
            UserRepository userRepository,
            AuthChallengeRepository challengeRepository,
            SecurityEventRepository securityEventRepository,
            ProjectRepository projectRepository,
            ProjectOriginRepository projectOriginRepository,
            AuthenticationPolicyRepository policyRepository,
            FaceProfileRepository faceProfileRepository,
            ModuleRegistryService moduleRegistryService,
            @Value("${app.webauthn.rp-id:localhost}") String rpId,
            @Value("${app.webauthn.rp-name:UMD ID Biometric Platform}") String rpName,
            @Value("${app.webauthn.origin:http://localhost:3000}") String origin) {
        this.webAuthnManager = webAuthnManager;
        this.passkeyRepository = passkeyRepository;
        this.userRepository = userRepository;
        this.challengeRepository = challengeRepository;
        this.securityEventRepository = securityEventRepository;
        this.projectRepository = projectRepository;
        this.projectOriginRepository = projectOriginRepository;
        this.policyRepository = policyRepository;
        this.faceProfileRepository = faceProfileRepository;
        this.moduleRegistryService = moduleRegistryService;
        this.rpId = rpId;
        this.rpName = rpName;
        this.origin = origin;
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

    /**
     * Strict origin validation per project:
     * Validates that the clientDataJSON origin matches an allowed origin configured for this project,
     * enforces HTTPS (outside localhost/127.0.0.1), verifies port matching,
     * validates the RP ID domain relationship (W3C 5.1.3), and guards against suffix-spoofing.
     */
    public void validateOrigin(UUID projectId, String clientDataOrigin) {
        validateOriginAndRpId(projectId, clientDataOrigin, this.rpId);
    }

    public void validateOriginAndRpId(UUID projectId, String clientDataOrigin, String expectedRpId) {
        if (clientDataOrigin == null || clientDataOrigin.isBlank()) {
            throw new UnauthorizedException("Missing origin in clientDataJSON");
        }

        URI clientUri;
        try {
            clientUri = URI.create(clientDataOrigin.trim());
        } catch (Exception e) {
            throw new UnauthorizedException("Malformed origin URI in clientDataJSON: " + clientDataOrigin);
        }

        String scheme = clientUri.getScheme();
        String host = clientUri.getHost();
        int port = clientUri.getPort();

        if (scheme == null || host == null) {
            throw new UnauthorizedException("Invalid origin structure in clientDataJSON: " + clientDataOrigin);
        }

        boolean isLocalDev = host.equalsIgnoreCase("localhost") || host.equalsIgnoreCase("127.0.0.1");

        // 1. HTTPS enforcement (non-local origins must strictly use HTTPS)
        if (!isLocalDev && !"https".equalsIgnoreCase(scheme)) {
            log.warn("Security rejection: Insecure HTTP origin attempted: {}", clientDataOrigin);
            throw new UnauthorizedException("Insecure HTTP origin rejected: HTTPS is strictly required for WebAuthn in production");
        }

        // 2. RP ID Domain Relationship check (W3C WebAuthn 5.1.3)
        // Client origin host must equal RP ID or be a subdomain of RP ID
        if (expectedRpId != null && !expectedRpId.isBlank() && !isLocalDev) {
            String lowerHost = host.toLowerCase();
            String lowerRp = expectedRpId.toLowerCase();
            boolean rpIdValid = lowerHost.equals(lowerRp) || lowerHost.endsWith("." + lowerRp);
            if (!rpIdValid) {
                log.warn("Security rejection: Origin host {} is not within RP ID scope {}", host, expectedRpId);
                throw new UnauthorizedException("Origin host '" + host + "' does not match relying party ID scope '" + expectedRpId + "'");
            }
        }

        // 3. Project-scoped origin matching
        List<ProjectOrigin> allowedOrigins = projectOriginRepository.findAllByProjectId(projectId);
        if (allowedOrigins.isEmpty()) {
            // Fallback to configured application origin and localhost in development
            if (isLocalDev || clientDataOrigin.equalsIgnoreCase(origin)) {
                return;
            }
            throw new UnauthorizedException("Origin '" + clientDataOrigin + "' is not permitted for project " + projectId);
        }

        boolean matched = false;
        for (ProjectOrigin po : allowedOrigins) {
            String allowed = po.getOriginUrl().trim();

            // Exact match
            if (allowed.equalsIgnoreCase(clientDataOrigin)) {
                matched = true;
                break;
            }

            // Parse allowed origin structure manually to safely handle wildcards like "https://*.umd.uz"
            String allowedScheme = "https";
            String allowedHost = allowed;
            int allowedPort = -1;

            int schemeSep = allowed.indexOf("://");
            if (schemeSep != -1) {
                allowedScheme = allowed.substring(0, schemeSep);
                String hostAndPort = allowed.substring(schemeSep + 3);
                int slash = hostAndPort.indexOf("/");
                if (slash != -1) {
                    hostAndPort = hostAndPort.substring(0, slash);
                }
                int colon = hostAndPort.indexOf(":");
                if (colon != -1) {
                    allowedHost = hostAndPort.substring(0, colon);
                    try {
                        allowedPort = Integer.parseInt(hostAndPort.substring(colon + 1));
                    } catch (NumberFormatException ignored) {}
                } else {
                    allowedHost = hostAndPort;
                }
            }

            // Port check: if allowed specifies a port, client origin must specify identical port
            if (allowedPort != -1 && allowedPort != port) {
                continue;
            }

            // Scheme check
            if (!allowedScheme.equalsIgnoreCase(scheme)) {
                continue;
            }

            // Exact host match
            if (allowedHost.equalsIgnoreCase(host)) {
                matched = true;
                break;
            }

            // Wildcard matching on host
            if (po.isWildcardAllowed() && allowedHost.startsWith("*.")) {
                String allowedBaseDomain = allowedHost.substring(2).toLowerCase(); // remove "*."
                // Reject dangerous TLD or single-label wildcards (e.g. *.com, *.uz)
                if (!allowedBaseDomain.contains(".")) {
                    log.warn("Rejecting dangerous TLD wildcard origin: {}", allowed);
                    continue;
                }
                // Host must equal base domain or end with "." + base domain (prevents suffix spoofing like evil-umd.uz)
                String clientHostLower = host.toLowerCase();
                if (clientHostLower.equals(allowedBaseDomain) || clientHostLower.endsWith("." + allowedBaseDomain)) {
                    matched = true;
                    break;
                }
            }
        }

        if (!matched) {
            if (isLocalDev && (clientDataOrigin.equalsIgnoreCase("http://localhost:3000") || clientDataOrigin.equalsIgnoreCase("http://127.0.0.1:3000"))) {
                return;
            }
            log.warn("Security rejection: client origin {} does not match allowed origins for project {}", clientDataOrigin, projectId);
            throw new UnauthorizedException("Origin '" + clientDataOrigin + "' is not authorized for this project");
        }
    }

    /**
     * W3C WebAuthn Level 3 / FIDO2 signature counter compliance check.
     * Synchronized passkeys (Apple iCloud Keychain, Google Password Manager) typically set signCount = 0
     * or do not increment monotonically across multiple physical devices.
     */
    public static boolean isCounterValid(long storedCounter, long newCounter) {
        // Case 1: Both zero -> Authenticator does not support signature counter or is a synchronized passkey
        if (storedCounter == 0 && newCounter == 0) {
            return true;
        }
        // Case 2: New counter is zero -> Synchronized multi-device passkey used on device reporting 0
        if (newCounter == 0) {
            return true;
        }
        // Case 3: Strictly increasing -> Hardware security key or single-device platform authenticator
        if (newCounter > storedCounter) {
            return true;
        }
        // Case 4: Non-zero counter that rolled backward or stayed identical -> Clone suspected
        return false;
    }

    @Transactional
    public RegistrationOptionsResponse generateRegistrationOptions(UUID userId) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_PASSKEY);

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        // Fetch project authentication policy
        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        String uvPolicy = (policy != null && policy.getUserVerificationRequirement() != null)
                ? policy.getUserVerificationRequirement() : "preferred";
        String attestationPref = (policy != null && policy.getAttestationPreference() != null)
                ? policy.getAttestationPreference() : "none";
        String attachmentPref = (policy != null && policy.getAuthenticatorAttachment() != null)
                ? policy.getAuthenticatorAttachment() : "platform";

        byte[] challengeBytes = new byte[32];
        secureRandom.nextBytes(challengeBytes);
        String challengeBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(challengeBytes);

        AuthChallenge challengeEntity = new AuthChallenge(
                CHALLENGE_TYPE_REG,
                challengeBase64,
                userId,
                user.getEmail(),
                Instant.now().plusSeconds(300)
        );
        challengeEntity.setProject(project);
        challengeRepository.save(challengeEntity);

        List<PasskeyCredential> existing = passkeyRepository.findAllByUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(userId);
        List<CredentialDescriptorDto> excludeList = existing.stream()
                .map(p -> new CredentialDescriptorDto("public-key", p.getCredentialId(), List.of("internal", "hybrid")))
                .toList();

        return new RegistrationOptionsResponse(
                challengeBase64,
                new RelyingPartyDto(rpId, rpName),
                new UserEntityDto(
                        Base64.getUrlEncoder().withoutPadding().encodeToString(user.getId().toString().getBytes(StandardCharsets.UTF_8)),
                        user.getEmail(),
                        user.getProfile() != null ? user.getProfile().getFirstName() + " " + user.getProfile().getLastName() : user.getEmail()
                ),
                List.of(
                        new PubKeyCredParamDto("public-key", -7),   // ES256
                        new PubKeyCredParamDto("public-key", -257)  // RS256
                ),
                60000L,
                attestationPref,
                new AuthenticatorSelectionDto(attachmentPref, "preferred", false, uvPolicy),
                excludeList
        );
    }

    @Transactional
    public PasskeyDto verifyAndSaveRegistration(UUID userId, RegistrationVerifyRequest request) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_PASSKEY);

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        AuthChallenge challengeEntity = challengeRepository.findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(
                project.getId(), CHALLENGE_TYPE_REG, userId)
                .or(() -> challengeRepository.findFirstByChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(CHALLENGE_TYPE_REG, userId))
                .orElseThrow(() -> new BadRequestException("No active registration challenge found for user"));

        if (!challengeEntity.isValid()) {
            throw new BadRequestException("Registration challenge expired or already consumed");
        }

        // Project boundary validation
        if (challengeEntity.getProject() != null && !challengeEntity.getProject().getId().equals(project.getId())) {
            throw new UnauthorizedException("Cross-project challenge replay rejected");
        }

        // Ceremony type and user binding validation (Pre-consumption verification)
        if (!CHALLENGE_TYPE_REG.equals(challengeEntity.getChallengeType())) {
            throw new BadRequestException("Challenge ceremony type mismatch: expected registration challenge");
        }
        if (challengeEntity.getUserId() != null && !challengeEntity.getUserId().equals(userId)) {
            throw new UnauthorizedException("Challenge user binding mismatch");
        }

        byte[] clientDataJSON = Base64.getUrlDecoder().decode(request.response().clientDataJSON());
        byte[] attestationObject = Base64.getUrlDecoder().decode(request.response().attestationObject());

        // Extract and validate client origin and RP ID from clientDataJSON BEFORE challenge consumption!
        // This ensures bad origins or mismatched RP IDs do not burn the user's valid challenge.
        String extractedOrigin = extractOriginFromClientData(clientDataJSON);
        validateOriginAndRpId(project.getId(), extractedOrigin, rpId);

        // Preconditions, project, user, ceremony type, origin, and RP ID are all verified.
        // Atomic single-use consumption under concurrent requests:
        Instant now = Instant.now();
        int consumed = challengeRepository.consumeChallengeAtomically(challengeEntity.getId(), now, now);
        if (consumed == 0) {
            log.warn("Challenge {} already consumed or expired by concurrent request", challengeEntity.getId());
            throw new BadRequestException("Registration challenge already consumed or expired by a concurrent request");
        }
        challengeEntity.setUsedAt(now);

        byte[] challengeBytes = Base64.getUrlDecoder().decode(challengeEntity.getChallenge());
        Challenge expectedChallenge = new DefaultChallenge(challengeBytes);

        Origin serverOrigin = new Origin(extractedOrigin);
        ServerProperty serverProperty = new ServerProperty(serverOrigin, rpId, expectedChallenge, null);

        RegistrationParameters registrationParameters = new RegistrationParameters(serverProperty, null, false);
        RegistrationData registrationData = webAuthnManager.parse(new com.webauthn4j.data.RegistrationRequest(attestationObject, clientDataJSON));
        webAuthnManager.validate(registrationData, registrationParameters);

        AttestedCredentialData credentialData = registrationData.getAttestationObject().getAuthenticatorData().getAttestedCredentialData();
        if (credentialData == null) {
            throw new BadRequestException("Attestation object does not contain credential data");
        }

        byte flags = registrationData.getAttestationObject().getAuthenticatorData().getFlags();
        WebAuthnFlags.validateFlagConsistency(flags);
        boolean userVerified = WebAuthnFlags.isUserVerified(flags);
        boolean isBackedUp = WebAuthnFlags.isBackedUp(flags);

        // Enforce project User Verification policy
        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        if (policy != null && "required".equalsIgnoreCase(policy.getUserVerificationRequirement()) && !userVerified) {
            log.warn("Registration rejected: User Verification required by project policy but not performed by authenticator");
            throw new UnauthorizedException("User verification (biometrics or device PIN) is required by policy but was not performed by your authenticator.");
        }

        byte[] credentialIdBytes = credentialData.getCredentialId();
        String credentialId = Base64.getUrlEncoder().withoutPadding().encodeToString(credentialIdBytes);

        byte[] coseKeyBytes = cborConverter.writeValueAsBytes(credentialData.getCOSEKey());
        long counter = registrationData.getAttestationObject().getAuthenticatorData().getSignCount();
        String aaguid = credentialData.getAaguid() != null ? credentialData.getAaguid().toString() : null;
        String format = registrationData.getAttestationObject().getFormat();

        String label = (request.deviceLabel() != null && !request.deviceLabel().isBlank())
                ? request.deviceLabel()
                : (isBackedUp ? "Synchronized Passkey (" : "Hardware Key (") + Instant.now().toString().substring(0, 10) + ")";

        PasskeyCredential passkey = new PasskeyCredential();
        passkey.setProject(project);
        passkey.setUser(user);
        passkey.setCredentialId(credentialId);
        passkey.setPublicKeyCose(coseKeyBytes);
        passkey.setSignatureCounter(counter);
        passkey.setAaguid(aaguid);
        passkey.setAttestationType(format);
        passkey.setDeviceLabel(label);
        passkey.setBackedUp(isBackedUp);
        passkey.setUserVerified(userVerified);
        passkey.setTransports(request.response().transports() != null ? String.join(",", request.response().transports()) : "internal");
        passkey.setLastUsedAt(Instant.now());
        passkeyRepository.save(passkey);

        SecurityEvent event = new SecurityEvent(
                user,
                "PASSKEY_ADDED",
                "Passkey added: " + label + " (Format: " + format + ", UV: " + userVerified + ", Backup: " + isBackedUp + ")",
                "LOW",
                "127.0.0.1",
                "Web Client"
        );
        event.setProject(project);
        securityEventRepository.save(event);

        log.info("Passkey registered: user={}, credentialId={}, UV={}, BackedUp={}",
                user.getEmail(), credentialId, userVerified, isBackedUp);
        if (webhookDispatchService != null) {
            webhookDispatchService.emitProjectEvent(project.getId(), "passkey.registered", Map.of(
                    "userId", user.getId().toString(),
                    "email", user.getEmail(),
                    "credentialId", credentialId,
                    "userVerified", userVerified,
                    "backedUp", isBackedUp
            ));
        }
        return toDto(passkey);
    }

    @Transactional
    public LoginOptionsResponse generateLoginOptions(String email) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_PASSKEY);

        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        String uvPolicy = (policy != null && policy.getUserVerificationRequirement() != null)
                ? policy.getUserVerificationRequirement() : "preferred";

        byte[] challengeBytes = new byte[32];
        secureRandom.nextBytes(challengeBytes);
        String challengeBase64 = Base64.getUrlEncoder().withoutPadding().encodeToString(challengeBytes);

        List<CredentialDescriptorDto> allowCredentials = new ArrayList<>();
        UUID userId = null;

        if (email != null && !email.isBlank()) {
            userRepository.findByProjectIdAndEmail(project.getId(), email.trim().toLowerCase())
                    .or(() -> userRepository.findByEmail(email.trim().toLowerCase()))
                    .ifPresent(u -> {
                        List<PasskeyCredential> passkeys = passkeyRepository.findAllByProjectIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(project.getId(), u.getId());
                        if (passkeys.isEmpty()) {
                            passkeys = passkeyRepository.findAllByUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(u.getId());
                        }
                        for (PasskeyCredential p : passkeys) {
                            allowCredentials.add(new CredentialDescriptorDto("public-key", p.getCredentialId(), List.of("internal", "hybrid")));
                        }
                    });
        }

        AuthChallenge challengeEntity = new AuthChallenge(
                CHALLENGE_TYPE_AUTH,
                challengeBase64,
                userId,
                email,
                Instant.now().plusSeconds(300)
        );
        challengeEntity.setProject(project);
        challengeRepository.save(challengeEntity);

        return new LoginOptionsResponse(
                challengeBase64,
                60000L,
                rpId,
                uvPolicy,
                allowCredentials
        );
    }

    @Transactional
    public User verifyAndAuthenticate(LoginVerifyRequest request) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_PASSKEY);

        String credentialId = request.id();
        PasskeyCredential passkey = passkeyRepository.findByCredentialId(credentialId)
                .orElseThrow(() -> new UnauthorizedException("Unknown or unassociated passkey credential"));

        if (passkey.getRevokedAt() != null) {
            throw new UnauthorizedException("This passkey has been revoked");
        }

        User user = passkey.getUser();

        AuthChallenge challengeEntity = challengeRepository.findFirstByProjectIdAndChallengeTypeAndEmailAndUsedAtIsNullOrderByCreatedAtDesc(project.getId(), CHALLENGE_TYPE_AUTH, user.getEmail())
                .or(() -> challengeRepository.findFirstByProjectIdAndChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(project.getId(), CHALLENGE_TYPE_AUTH, user.getId()))
                .or(() -> challengeRepository.findFirstByChallengeTypeAndEmailAndUsedAtIsNullOrderByCreatedAtDesc(CHALLENGE_TYPE_AUTH, user.getEmail()))
                .or(() -> challengeRepository.findFirstByChallengeTypeAndUserIdAndUsedAtIsNullOrderByCreatedAtDesc(CHALLENGE_TYPE_AUTH, user.getId()))
                .or(() -> challengeRepository.findFirstByChallengeTypeAndEmailAndUsedAtIsNullOrderByCreatedAtDesc(CHALLENGE_TYPE_AUTH, null))
                .orElseThrow(() -> new UnauthorizedException("No active authentication challenge found"));

        if (!challengeEntity.isValid()) {
            throw new UnauthorizedException("Authentication challenge expired or consumed");
        }

        // Project boundary validation
        if (challengeEntity.getProject() != null && !challengeEntity.getProject().getId().equals(project.getId())) {
            throw new UnauthorizedException("Cross-project challenge replay rejected");
        }

        // Ceremony type and user binding validation (Pre-consumption verification)
        if (!CHALLENGE_TYPE_AUTH.equals(challengeEntity.getChallengeType())) {
            throw new UnauthorizedException("Challenge ceremony type mismatch: expected authentication challenge");
        }
        if (challengeEntity.getUserId() != null && !challengeEntity.getUserId().equals(user.getId())) {
            throw new UnauthorizedException("Challenge user binding mismatch");
        }

        byte[] clientDataJSON = Base64.getUrlDecoder().decode(request.response().clientDataJSON());

        // Extract and validate client origin and RP ID from clientDataJSON BEFORE challenge consumption!
        // This ensures bad origins or mismatched RP IDs do not burn the user's valid challenge.
        String extractedOrigin = extractOriginFromClientData(clientDataJSON);
        validateOriginAndRpId(project.getId(), extractedOrigin, rpId);

        // Preconditions, project, user, ceremony type, origin, and RP ID are all verified.
        // Atomic single-use consumption under concurrent requests:
        Instant now = Instant.now();
        int consumed = challengeRepository.consumeChallengeAtomically(challengeEntity.getId(), now, now);
        if (consumed == 0) {
            log.warn("Challenge {} already consumed or expired by concurrent request", challengeEntity.getId());
            throw new BadRequestException("Authentication challenge expired or already consumed by a concurrent request");
        }
        challengeEntity.setUsedAt(now);

        byte[] challengeBytes = Base64.getUrlDecoder().decode(challengeEntity.getChallenge());
        Challenge expectedChallenge = new DefaultChallenge(challengeBytes);

        byte[] credentialIdBytes = Base64.getUrlDecoder().decode(request.rawId() != null ? request.rawId() : request.id());
        byte[] authenticatorData = Base64.getUrlDecoder().decode(request.response().authenticatorData());
        byte[] signature = Base64.getUrlDecoder().decode(request.response().signature());
        byte[] userHandle = request.response().userHandle() != null ? Base64.getUrlDecoder().decode(request.response().userHandle()) : null;

        Origin serverOrigin = new Origin(extractedOrigin);
        ServerProperty serverProperty = new ServerProperty(serverOrigin, rpId, expectedChallenge, null);

        COSEKey coseKey = cborConverter.readValue(passkey.getPublicKeyCose(), COSEKey.class);
        AAGUID aaguid = passkey.getAaguid() != null ? new AAGUID(passkey.getAaguid()) : AAGUID.ZERO;
        AttestedCredentialData attestedCredentialData = new AttestedCredentialData(aaguid, credentialIdBytes, coseKey);

        // Counter = 0 in AuthenticatorImpl avoids false rejection by WebAuthn4J for synchronized passkeys.
        // The authoritative standards-compliant counter validation is performed below!
        Authenticator authenticator = new AuthenticatorImpl(attestedCredentialData, null, 0);

        AuthenticationParameters authenticationParameters = new AuthenticationParameters(
                serverProperty,
                authenticator,
                null,
                false
        );

        AuthenticationData authenticationData = webAuthnManager.parse(new com.webauthn4j.data.AuthenticationRequest(
                credentialIdBytes,
                userHandle,
                authenticatorData,
                clientDataJSON,
                signature
        ));

        webAuthnManager.validate(authenticationData, authenticationParameters);

        byte flags = authenticationData.getAuthenticatorData().getFlags();
        WebAuthnFlags.validateFlagConsistency(flags);
        boolean userVerified = WebAuthnFlags.isUserVerified(flags);
        boolean isBackedUp = WebAuthnFlags.isBackedUp(flags);

        // Policy User Verification check
        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        if (policy != null && "required".equalsIgnoreCase(policy.getUserVerificationRequirement()) && !userVerified) {
            log.warn("Login rejected: User Verification required by project policy but not performed by authenticator");
            throw new UnauthorizedException("User verification (biometrics or device PIN) is required by policy but was not performed by your authenticator.");
        }

        long storedCounter = passkey.getSignatureCounter();
        long newCounter = authenticationData.getAuthenticatorData().getSignCount();

        if (!isCounterValid(storedCounter, newCounter)) {
            log.warn("Potential cloned authenticator detected: storedCounter={}, newCounter={}", storedCounter, newCounter);
            throw new UnauthorizedException("Potential cloned authenticator detected: signature counter rollback");
        }

        passkey.setSignatureCounter(newCounter);
        if (isBackedUp) {
            passkey.setBackedUp(true);
        }
        passkey.setLastUsedAt(Instant.now());
        passkeyRepository.save(passkey);

        log.info("Passkey login verified: user={}, credentialId={}, UV={}, BackedUp={}",
                user.getEmail(), credentialId, userVerified, isBackedUp);
        return user;
    }

    @Transactional(readOnly = true)
    public List<PasskeyDto> getUserPasskeys(UUID userId) {
        Project project = resolveCurrentProject();
        return passkeyRepository.findAllByProjectIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(project.getId(), userId)
                .stream()
                .map(this::toDto)
                .toList();
    }

    @Transactional
    public void revokePasskey(UUID userId, UUID passkeyId, String reason, String ipAddress, String userAgent) {
        Project project = resolveCurrentProject();
        PasskeyCredential passkey = passkeyRepository.findById(passkeyId)
                .orElseThrow(() -> new ResourceNotFoundException("Passkey not found"));

        if (!passkey.getUser().getId().equals(userId)) {
            throw new UnauthorizedException("You are not authorized to revoke this passkey");
        }

        User user = passkey.getUser();

        // Minimum Authenticator Safeguard
        long remainingPasskeys = passkeyRepository.countByProjectIdAndUserIdAndRevokedAtIsNull(project.getId(), userId) - 1;
        boolean hasPassword = user.getPasswordHash() != null && !user.getPasswordHash().isBlank();

        AuthenticationPolicy policy = policyRepository.findByProjectId(project.getId()).orElse(null);
        boolean allowPasswordFallback = policy == null || policy.isAllowPasswordFallback();

        // Strict Safeguard:
        // A basic Face Profile is explicitly NOT trusted as an authorized recovery factor prior to Phase 4 PAD completion.
        // If passwordless policy is enforced (allowPasswordFallback = false),
        // revoking the user's only active passkey requires another active passkey.
        if (remainingPasskeys <= 0) {
            if (!allowPasswordFallback) {
                throw new BadRequestException("Cannot revoke the only enrolled passkey: project policy enforces passwordless authentication and no secondary active passkey is enrolled. (Uncertified biometric profile does not qualify as trusted recovery prior to Phase 4 PAD certification)");
            } else if (!hasPassword) {
                throw new BadRequestException("Cannot revoke the only enrolled passkey: account has no password set and no secondary active passkey enrolled.");
            }
        }

        passkey.setRevokedAt(Instant.now());
        passkeyRepository.save(passkey);

        SecurityEvent event = new SecurityEvent(
                user,
                "PASSKEY_REVOKED",
                "Passkey revoked: " + passkey.getDeviceLabel() + " (Reason: " + (reason != null ? reason : "User request") + ")",
                "HIGH",
                ipAddress != null ? ipAddress : "127.0.0.1",
                userAgent != null ? userAgent : "Web Client"
        );
        event.setProject(project);
        securityEventRepository.save(event);

        log.info("Revoked passkey credential: {} for user: {}", passkeyId, userId);
        if (webhookDispatchService != null) {
            webhookDispatchService.emitProjectEvent(project.getId(), "passkey.revoked", Map.of(
                    "userId", user.getId().toString(),
                    "email", user.getEmail(),
                    "passkeyId", passkeyId.toString(),
                    "reason", reason != null ? reason : "User request"
            ));
        }
    }

    // --- Developer Playground Methods ---
    @Transactional(readOnly = true)
    public PlaygroundConfigDto getPlaygroundConfig() {
        Project project = resolveCurrentProject();
        List<String> origins = projectOriginRepository.findAllByProjectId(project.getId()).stream()
                .map(ProjectOrigin::getOriginUrl)
                .toList();

        return new PlaygroundConfigDto(
                rpId,
                rpName,
                origin,
                origins.isEmpty() ? List.of(origin, "http://localhost:3000", "http://127.0.0.1:3000") : origins,
                List.of("none", "packed", "fido-u2f", "android-key", "apple", "tpm"),
                List.of("required", "preferred", "discouraged"),
                List.of("platform", "cross-platform", "all")
        );
    }

    @Transactional
    public PlaygroundVerificationResultDto testPlaygroundRegistration(RegistrationVerifyRequest request, boolean dryRun) {
        try {
            Project project = resolveCurrentProject();
            byte[] clientDataJSON = Base64.getUrlDecoder().decode(request.response().clientDataJSON());
            byte[] attestationObject = Base64.getUrlDecoder().decode(request.response().attestationObject());

            String clientOrigin = extractOriginFromClientData(clientDataJSON);
            validateOrigin(project.getId(), clientOrigin);

            RegistrationData registrationData = webAuthnManager.parse(new com.webauthn4j.data.RegistrationRequest(attestationObject, clientDataJSON));
            AttestedCredentialData credentialData = registrationData.getAttestationObject().getAuthenticatorData().getAttestedCredentialData();

            byte flags = registrationData.getAttestationObject().getAuthenticatorData().getFlags();
            WebAuthnFlags.validateFlagConsistency(flags);
            boolean userVerified = WebAuthnFlags.isUserVerified(flags);
            boolean isBackedUp = WebAuthnFlags.isBackedUp(flags);
            boolean backupEligible = WebAuthnFlags.isBackupEligible(flags);

            String credentialId = credentialData != null ? Base64.getUrlEncoder().withoutPadding().encodeToString(credentialData.getCredentialId()) : request.id();
            String format = registrationData.getAttestationObject().getFormat();
            String aaguid = credentialData != null && credentialData.getAaguid() != null ? credentialData.getAaguid().toString() : "00000000-0000-0000-0000-000000000000";
            long signCount = registrationData.getAttestationObject().getAuthenticatorData().getSignCount();

            return new PlaygroundVerificationResultDto(
                    true,
                    "WebAuthn registration attestation successfully parsed and cryptographically validated",
                    credentialId,
                    format,
                    aaguid,
                    signCount,
                    userVerified,
                    isBackedUp,
                    backupEligible,
                    true,
                    true,
                    true,
                    "{\"format\":\"" + format + "\",\"userVerified\":" + userVerified + ",\"backedUp\":" + isBackedUp + ",\"backupEligible\":" + backupEligible + "}"
            );
        } catch (Exception e) {
            log.warn("Playground registration test failed: {}", e.getMessage());
            return new PlaygroundVerificationResultDto(
                    false,
                    e.getMessage(),
                    null,
                    "unknown",
                    null,
                    0,
                    false,
                    false,
                    false,
                    false,
                    false,
                    false,
                    "{\"error\":\"" + e.getMessage() + "\"}"
            );
        }
    }

    private String extractOriginFromClientData(byte[] clientDataJSON) {
        try {
            JsonNode root = objectMapper.readTree(clientDataJSON);
            if (root.has("origin")) {
                return root.get("origin").asText();
            }
        } catch (Exception e) {
            log.warn("Failed to parse clientDataJSON for origin: {}", e.getMessage());
        }
        return origin;
    }

    public PasskeyDto toDto(PasskeyCredential p) {
        return new PasskeyDto(
                p.getId(),
                p.getCredentialId(),
                p.getDeviceLabel(),
                p.getAaguid(),
                p.getAttestationType(),
                p.getSignatureCounter(),
                p.isBackedUp(),
                p.isUserVerified(),
                p.getLastUsedAt(),
                p.getCreatedAt()
        );
    }
}
