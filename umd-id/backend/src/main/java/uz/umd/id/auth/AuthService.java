package uz.umd.id.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.audit.AuditService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.AuthRequests.*;
import uz.umd.id.dto.AuthResponses.*;
import uz.umd.id.entity.*;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.recovery.RecoveryPolicyViolationException;
import uz.umd.id.recovery.RecoveryRateLimitAndAuditService;
import uz.umd.id.recovery.RecoveryRateLimitException;
import uz.umd.id.repository.*;
import uz.umd.id.security.risk.SecurityIncidentPersistenceService;
import uz.umd.id.security.risk.SecurityRiskEngine;
import uz.umd.id.security.risk.SecurityRiskEngine.RiskAssessment;
import uz.umd.id.security.risk.SecurityRiskEngine.RiskEvaluationContext;
import uz.umd.id.security.risk.StepUpAuthenticationRequiredException;
import uz.umd.id.util.CryptoUtils;
import uz.umd.id.util.JwtUtils;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");

    private final UserRepository userRepository;
    private final UserProfileRepository profileRepository;
    private final AuthSessionRepository sessionRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TrustedDeviceRepository trustedDeviceRepository;
    private final ConsentRecordRepository consentRepository;
    private final EmailVerificationTokenRepository emailVerificationTokenRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final PasskeyCredentialRepository passkeyRepository;
    private final FaceProfileRepository faceProfileRepository;
    private final ProjectRepository projectRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtils jwtUtils;
    private final AuditService auditService;
    private final boolean autoVerifyEmail;
    private final long refreshTokenExpirationMs;

    private final AuthenticationPolicyRepository policyRepository;
    private final LoginHistoryRepository loginHistoryRepository;
    private final SecurityRiskEngine securityRiskEngine;
    private final SecurityIncidentPersistenceService incidentPersistenceService;
    private final RecoveryRateLimitAndAuditService recoveryRateLimitService;
    private uz.umd.id.core.developer.WebhookDispatchService webhookDispatchService;
    private PasswordResetDeliveryChannel passwordResetDeliveryChannel = new FailClosedPasswordResetDeliveryChannel();

    @Autowired(required = false)
    public void setWebhookDispatchService(uz.umd.id.core.developer.WebhookDispatchService webhookDispatchService) {
        this.webhookDispatchService = webhookDispatchService;
    }

    @Autowired(required = false)
    public void setPasswordResetDeliveryChannel(PasswordResetDeliveryChannel passwordResetDeliveryChannel) {
        if (passwordResetDeliveryChannel != null) {
            this.passwordResetDeliveryChannel = passwordResetDeliveryChannel;
        }
    }

    public AuthService(
            UserRepository userRepository,
            UserProfileRepository profileRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            TrustedDeviceRepository trustedDeviceRepository,
            ConsentRecordRepository consentRepository,
            EmailVerificationTokenRepository emailVerificationTokenRepository,
            PasswordResetTokenRepository passwordResetTokenRepository,
            PasskeyCredentialRepository passkeyRepository,
            FaceProfileRepository faceProfileRepository,
            ProjectRepository projectRepository,
            PasswordEncoder passwordEncoder,
            JwtUtils jwtUtils,
            AuditService auditService,
            boolean autoVerifyEmail,
            long refreshTokenExpirationMs) {
        this(
                userRepository,
                profileRepository,
                sessionRepository,
                refreshTokenRepository,
                trustedDeviceRepository,
                consentRepository,
                emailVerificationTokenRepository,
                passwordResetTokenRepository,
                passkeyRepository,
                faceProfileRepository,
                projectRepository,
                passwordEncoder,
                jwtUtils,
                auditService,
                autoVerifyEmail,
                refreshTokenExpirationMs,
                null,
                null,
                new SecurityRiskEngine(),
                null,
                null
        );
    }

    public AuthService(
            UserRepository userRepository,
            UserProfileRepository profileRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            TrustedDeviceRepository trustedDeviceRepository,
            ConsentRecordRepository consentRepository,
            EmailVerificationTokenRepository emailVerificationTokenRepository,
            PasswordResetTokenRepository passwordResetTokenRepository,
            PasskeyCredentialRepository passkeyRepository,
            FaceProfileRepository faceProfileRepository,
            ProjectRepository projectRepository,
            PasswordEncoder passwordEncoder,
            JwtUtils jwtUtils,
            AuditService auditService,
            boolean autoVerifyEmail,
            long refreshTokenExpirationMs,
            AuthenticationPolicyRepository policyRepository,
            LoginHistoryRepository loginHistoryRepository,
            SecurityRiskEngine securityRiskEngine,
            SecurityIncidentPersistenceService incidentPersistenceService) {
        this(
                userRepository,
                profileRepository,
                sessionRepository,
                refreshTokenRepository,
                trustedDeviceRepository,
                consentRepository,
                emailVerificationTokenRepository,
                passwordResetTokenRepository,
                passkeyRepository,
                faceProfileRepository,
                projectRepository,
                passwordEncoder,
                jwtUtils,
                auditService,
                autoVerifyEmail,
                refreshTokenExpirationMs,
                policyRepository,
                loginHistoryRepository,
                securityRiskEngine,
                incidentPersistenceService,
                null
        );
    }

    @Autowired
    public AuthService(
            UserRepository userRepository,
            UserProfileRepository profileRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            TrustedDeviceRepository trustedDeviceRepository,
            ConsentRecordRepository consentRepository,
            EmailVerificationTokenRepository emailVerificationTokenRepository,
            PasswordResetTokenRepository passwordResetTokenRepository,
            PasskeyCredentialRepository passkeyRepository,
            FaceProfileRepository faceProfileRepository,
            ProjectRepository projectRepository,
            PasswordEncoder passwordEncoder,
            JwtUtils jwtUtils,
            AuditService auditService,
            @Value("${app.dev-mode.auto-verify-email:true}") boolean autoVerifyEmail,
            @Value("${app.jwt.refresh-token-expiration-ms:604800000}") long refreshTokenExpirationMs,
            AuthenticationPolicyRepository policyRepository,
            LoginHistoryRepository loginHistoryRepository,
            SecurityRiskEngine securityRiskEngine,
            SecurityIncidentPersistenceService incidentPersistenceService,
            RecoveryRateLimitAndAuditService recoveryRateLimitService) {
        this.userRepository = userRepository;
        this.profileRepository = profileRepository;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.trustedDeviceRepository = trustedDeviceRepository;
        this.consentRepository = consentRepository;
        this.emailVerificationTokenRepository = emailVerificationTokenRepository;
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.passkeyRepository = passkeyRepository;
        this.faceProfileRepository = faceProfileRepository;
        this.projectRepository = projectRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtils = jwtUtils;
        this.auditService = auditService;
        this.autoVerifyEmail = autoVerifyEmail;
        this.refreshTokenExpirationMs = refreshTokenExpirationMs;
        this.policyRepository = policyRepository;
        this.loginHistoryRepository = loginHistoryRepository;
        this.securityRiskEngine = securityRiskEngine != null ? securityRiskEngine : new SecurityRiskEngine();
        this.incidentPersistenceService = incidentPersistenceService;
        this.recoveryRateLimitService = recoveryRateLimitService;
    }

    private Project resolveCurrentProject() {
        UUID projectId = TenantContext.getProjectId();
        if (projectId == null) {
            projectId = DEFAULT_PROJECT_ID;
        }
        return projectRepository.findById(projectId)
                .orElseGet(() -> projectRepository.findAll().stream().findFirst()
                        .orElse(null));
    }

    @Transactional
    public RegistrationResponse register(RegisterRequest req, String ipAddress, String userAgent) {
        if (!req.password().equals(req.confirmPassword())) {
            throw new BadRequestException("Passwords do not match");
        }
        if (!req.consentTerms()) {
            throw new BadRequestException("You must accept the terms of service and privacy policy to register");
        }

        Project project = resolveCurrentProject();
        String email = req.email().trim().toLowerCase();

        if (project != null) {
            if (userRepository.existsByProjectIdAndEmail(project.getId(), email)) {
                throw new BadRequestException("An account with this email already exists in this project");
            }
            if (req.phoneNumber() != null && !req.phoneNumber().isBlank()) {
                if (userRepository.existsByProjectIdAndPhoneNumber(project.getId(), req.phoneNumber().trim())) {
                    throw new BadRequestException("An account with this phone number already exists in this project");
                }
            }
        } else {
            if (userRepository.existsByEmail(email)) {
                throw new BadRequestException("An account with this email already exists");
            }
        }

        String hash = passwordEncoder.encode(req.password());
        User user = new User(email, req.phoneNumber() != null ? req.phoneNumber().trim() : null, hash);
        if (project != null) {
            user.setProject(project);
        }

        if (autoVerifyEmail) {
            user.setEmailVerified(true);
        }

        userRepository.save(user);

        UserProfile profile = new UserProfile(
                user,
                req.firstName().trim(),
                req.lastName().trim(),
                req.preferredLanguage() != null ? req.preferredLanguage() : "uz"
        );
        profileRepository.save(profile);

        // Record terms consent
        ConsentRecord consent = new ConsentRecord(
                user,
                "TERMS_AND_PRIVACY",
                "v1.0",
                true,
                ipAddress,
                userAgent
        );
        if (project != null) {
            consent.setProject(project);
        }
        consentRepository.save(consent);

        // Create email verification code
        String verificationCode = CryptoUtils.generateNumericCode(6);
        String tokenHash = CryptoUtils.sha256Hex(email + ":" + verificationCode);
        EmailVerificationToken emailToken = new EmailVerificationToken(
                user,
                tokenHash,
                verificationCode,
                Instant.now().plusSeconds(86400)
        );
        emailVerificationTokenRepository.save(emailToken);

        auditService.logSecurityEvent(
                user,
                "ACCOUNT_REGISTERED",
                "User account registered with email " + email,
                "INFO",
                ipAddress,
                userAgent
        );

        log.info("User registered successfully: id={}, email={}", user.getId(), user.getEmail());

        return new RegistrationResponse(
                user.getId(),
                user.getEmail(),
                !autoVerifyEmail,
                null,
                "Registration successful. Please follow your project verification and sign-in instructions."
        );
    }

    @Transactional(noRollbackFor = {UnauthorizedException.class, StepUpAuthenticationRequiredException.class})
    public AuthResponse login(LoginRequest req, String ipAddress, String userAgent) {
        String identifier = req.identifier().trim().toLowerCase();
        Project project = resolveCurrentProject();

        Optional<User> userOpt;
        if (project != null) {
            userOpt = userRepository.findByProjectIdAndEmail(project.getId(), identifier)
                    .or(() -> userRepository.findByProjectIdAndPhoneNumber(project.getId(), req.identifier().trim()));
        } else {
            userOpt = userRepository.findByEmail(identifier)
                    .or(() -> userRepository.findByPhoneNumber(req.identifier().trim()));
        }

        if (userOpt.isEmpty()) {
            auditService.recordLogin(null, identifier, "PASSWORD", false, "User not found", ipAddress, userAgent);
            throw new UnauthorizedException("Invalid email or password");
        }

        User user = userOpt.get();
        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            auditService.recordLogin(user, identifier, "PASSWORD", false, "Account inactive", ipAddress, userAgent);
            throw new UnauthorizedException("Account is not active");
        }

        // Check account lock
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(Instant.now())) {
            auditService.recordLogin(user, identifier, "PASSWORD", false, "Account locked", ipAddress, userAgent);
            throw new UnauthorizedException("Account is temporarily locked. Please try again later.");
        }

        Project effectiveProject = user.getProject() != null ? user.getProject() : project;
        AuthenticationPolicy policy = resolvePolicy(effectiveProject);
        int lockoutThreshold = policy != null && policy.getLockoutThreshold() > 0 ? policy.getLockoutThreshold() : 5;

        if (!passwordEncoder.matches(req.password(), user.getPasswordHash())) {
            if (incidentPersistenceService != null) {
                incidentPersistenceService.recordFailedPasswordAttempt(
                        effectiveProject != null ? effectiveProject.getId() : null,
                        user.getId(),
                        identifier,
                        ipAddress,
                        userAgent,
                        req.deviceFingerprint(),
                        lockoutThreshold
                );
            } else {
                int attempts = user.getFailedLoginAttempts() + 1;
                user.setFailedLoginAttempts(attempts);
                if (attempts >= lockoutThreshold) {
                    user.setLockedUntil(Instant.now().plusSeconds(900));
                    log.warn("User {} locked for 15 minutes due to {} failed password attempts", user.getEmail(), attempts);
                }
                userRepository.save(user);
                auditService.recordLogin(user, identifier, "PASSWORD", false, "Incorrect password", ipAddress, userAgent);
            }
            throw new UnauthorizedException("Invalid email or password");
        }

        // Evaluate Explainable Security Risk Engine & MFA escalation policy BEFORE resetting attempt history
        RiskAssessment riskAssessment = evaluateLoginRisk(
                user, effectiveProject, policy, "PASSWORD", ipAddress, userAgent, req.deviceFingerprint());
        if (riskAssessment.escalateMfa()) {
            handleEscalatedLogin(
                    effectiveProject, user, identifier, "PASSWORD", ipAddress, userAgent,
                    req.deviceFingerprint(), riskAssessment);
        }

        // Reset failed attempts only after passing credentials and risk/policy verification
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        return createAuthSession(
                user, "PASSWORD", req.deviceName(), req.deviceFingerprint(), ipAddress, userAgent, riskAssessment);
    }

    @Transactional(noRollbackFor = {UnauthorizedException.class, StepUpAuthenticationRequiredException.class})
    public AuthResponse loginWithVerifiedUser(User user, String authMethod, String deviceName, String deviceFingerprint, String ipAddress, String userAgent) {
        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            auditService.recordLogin(user, user.getEmail(), authMethod, false, "Account inactive", ipAddress, userAgent);
            throw new UnauthorizedException("Account is not active");
        }
        Project effectiveProject = user.getProject() != null ? user.getProject() : resolveCurrentProject();
        AuthenticationPolicy policy = resolvePolicy(effectiveProject);
        RiskAssessment riskAssessment = evaluateLoginRisk(
                user, effectiveProject, policy, authMethod, ipAddress, userAgent, deviceFingerprint);

        if (riskAssessment.escalateMfa()) {
            handleEscalatedLogin(
                    effectiveProject, user, user.getEmail(), authMethod, ipAddress, userAgent,
                    deviceFingerprint, riskAssessment);
        }
        return createAuthSession(user, authMethod, deviceName, deviceFingerprint, ipAddress, userAgent, riskAssessment);
    }

    @Transactional(noRollbackFor = {UnauthorizedException.class, StepUpAuthenticationRequiredException.class})
    public AuthResponse refreshToken(RefreshTokenRequest req, String ipAddress, String userAgent) {
        return refreshToken(req != null ? req.refreshToken() : null, ipAddress, userAgent);
    }

    @Transactional(noRollbackFor = {UnauthorizedException.class, StepUpAuthenticationRequiredException.class})
    public AuthResponse refreshToken(String refreshTokenRaw, String ipAddress, String userAgent) {
        if (refreshTokenRaw == null || refreshTokenRaw.isBlank()) {
            throw new UnauthorizedException("Refresh token is required");
        }
        String tokenHash = CryptoUtils.sha256Hex(refreshTokenRaw);
        RefreshToken token = refreshTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new UnauthorizedException("Invalid refresh token"));

        User user = token.getUser();
        AuthSession session = token.getSession();

        // Phase 5: Refresh Token Reuse Detection -> immediately revoke entire session & token family
        if (token.getRevokedAt() != null) {
            UUID familyId = token.getFamilyId() != null
                    ? token.getFamilyId()
                    : (session != null && session.getTokenFamilyId() != null
                    ? session.getTokenFamilyId()
                    : (session != null ? session.getId() : token.getId()));
            UUID projectId = user != null && user.getProject() != null ? user.getProject().getId() : null;
            if (incidentPersistenceService != null) {
                incidentPersistenceService.recordReuseAttackAndRevokeFamily(
                        token.getId(),
                        familyId,
                        session != null ? session.getId() : null,
                        user != null ? user.getId() : null,
                        projectId,
                        ipAddress,
                        userAgent
                );
            } else {
                revokeTokenFamilyInline(familyId, session, user, "REFRESH_TOKEN_REUSE_DETECTED", ipAddress, userAgent);
            }
            throw new UnauthorizedException("Refresh token reuse detected. Session family has been revoked.");
        }

        Instant now = Instant.now();
        if (token.getExpiresAt().isBefore(now)) {
            token.setRevokedAt(now);
            token.setRevokedReason("EXPIRED");
            refreshTokenRepository.save(token);
            throw new UnauthorizedException("Refresh token has expired or was revoked");
        }

        if (session == null || !session.isValid()) {
            token.setRevokedAt(now);
            token.setRevokedReason("SESSION_ENDED");
            refreshTokenRepository.save(token);
            throw new UnauthorizedException("Session has ended or is revoked");
        }

        if (user == null || !"ACTIVE".equalsIgnoreCase(user.getStatus())
                || (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now))) {
            revokeTokenFamilyInline(token.getFamilyId(), session, user, "USER_UNAVAILABLE", ipAddress, userAgent);
            throw new UnauthorizedException("Account is unavailable or temporarily locked");
        }

        // Detect network IP shift during refresh rotation
        String prevIp = SecurityRiskEngine.normalizeIp(token.getIpAddress());
        String currIp = SecurityRiskEngine.normalizeIp(ipAddress);
        if (prevIp != null && currIp != null && !Objects.equals(prevIp, currIp)) {
            auditService.logSecurityEvent(
                    user,
                    "REFRESH_TOKEN_IP_SHIFT",
                    "Refresh token rotated from changed IP (" + prevIp + " -> " + currIp + ")",
                    "WARNING",
                    ipAddress,
                    userAgent
            );
        }

        // Rotate refresh token within the same token family
        String newRefreshRaw = CryptoUtils.generateSecureToken(32);
        String newRefreshHash = CryptoUtils.sha256Hex(newRefreshRaw);
        UUID familyId = token.getFamilyId() != null ? token.getFamilyId() : session.getId();

        token.setRevokedAt(now);
        token.setRevokedReason("ROTATED");
        token.setReplacedByHash(newRefreshHash);
        refreshTokenRepository.save(token);

        RefreshToken newToken = new RefreshToken();
        newToken.setUser(user);
        newToken.setSession(session);
        newToken.setFamilyId(familyId);
        newToken.setParentTokenHash(token.getTokenHash());
        newToken.setIpAddress(ipAddress);
        newToken.setUserAgent(userAgent);
        newToken.setTokenHash(newRefreshHash);
        newToken.setExpiresAt(now.plusMillis(refreshTokenExpirationMs));
        refreshTokenRepository.save(newToken);

        // Update session activity
        session.setLastActiveAt(now);
        if (session.getTokenFamilyId() == null) {
            session.setTokenFamilyId(familyId);
        }
        sessionRepository.save(session);

        String newAccessToken = jwtUtils.generateAccessToken(user.getId(), user.getEmail());
        UserDto userDto = buildUserDto(user);

        return new AuthResponse(newAccessToken, newRefreshRaw, jwtUtils.getExpirationMs(), userDto);
    }

    @Transactional
    public void logout(String refreshTokenRaw, UUID userId) {
        Instant now = Instant.now();
        if (refreshTokenRaw != null && !refreshTokenRaw.isBlank()) {
            String tokenHash = CryptoUtils.sha256Hex(refreshTokenRaw);
            refreshTokenRepository.findByTokenHash(tokenHash).ifPresent(token -> {
                token.setRevokedAt(now);
                token.setRevokedReason("LOGOUT");
                refreshTokenRepository.save(token);
                if (token.getSession() != null) {
                    AuthSession session = token.getSession();
                    session.setRevokedAt(now);
                    session.setRevokedReason("LOGOUT");
                    sessionRepository.save(session);
                    revokeActiveSessionRefreshTokens(session.getId(), "LOGOUT", now);
                }
            });
        }
        if (userId != null) {
            userRepository.findById(userId).ifPresent(user ->
                    auditService.logSecurityEvent(user, "USER_LOGOUT", "User logged out successfully", "INFO", null, null)
            );
        }
    }

    private static final String PASSWORD_RESET_PURPOSE = "PASSWORD_RESET_V1";
    private static final long PASSWORD_RESET_TTL_SECONDS = 900L;

    @Transactional(noRollbackFor = {BadRequestException.class, RecoveryRateLimitException.class})
    public void verifyEmail(VerifyEmailRequest req) {
        String email = req.email().trim().toLowerCase();
        Project project = resolveCurrentProject();
        if (recoveryRateLimitService != null) {
            recoveryRateLimitService.assertNotRateLimited(
                    project != null ? project.getId() : null,
                    null,
                    email,
                    null,
                    "EMAIL_VERIFICATION",
                    null
            );
        }

        String tokenHash = CryptoUtils.sha256Hex(email + ":" + req.code().trim());
        EmailVerificationToken token = emailVerificationTokenRepository.findByTokenHash(tokenHash).orElse(null);

        if (token == null || !token.isValid()) {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        project != null ? project.getId() : null,
                        null,
                        email,
                        null,
                        "EMAIL_VERIFICATION",
                        false,
                        "INVALID_OR_EXPIRED_CODE"
                );
            }
            throw new BadRequestException("Invalid or expired verification code");
        }

        token.setUsedAt(Instant.now());
        emailVerificationTokenRepository.save(token);

        User user = token.getUser();
        user.setEmailVerified(true);
        userRepository.save(user);

        auditService.logSecurityEvent(user, "EMAIL_VERIFIED", "Email address verified successfully", "INFO", null, null);
    }

    @Transactional(noRollbackFor = {RecoveryRateLimitException.class, RecoveryPolicyViolationException.class, PasswordResetDeliveryUnavailableException.class})
    public void requestPasswordReset(ForgotPasswordRequest req, String ipAddress, String userAgent) {
        String email = req.email().trim().toLowerCase();
        Project project = resolveCurrentProject();
        UUID projectId = project != null ? project.getId() : DEFAULT_PROJECT_ID;
        AuthenticationPolicy policy = resolvePolicy(project);

        // Enforce project policy BEFORE account lookup to prevent account/policy enumeration
        if (policy != null && ("HIGH_SECURITY".equalsIgnoreCase(policy.getPolicyMode()) || !policy.isAllowPasswordFallback())) {
            String mode = policy.getPolicyMode() != null ? policy.getPolicyMode() : "HIGH_SECURITY";
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        projectId, null, email, ipAddress,
                        "PASSWORD_RESET_REQUEST", false, "BLOCKED_BY_POLICY_" + mode);
                recoveryRateLimitService.logRecoverySecurityEvent(
                        projectId, null,
                        "PASSWORD_RESET_BLOCKED_BY_POLICY",
                        "Legacy password reset blocked under mandatory " + mode + " policy.",
                        "HIGH", ipAddress, userAgent, null);
            }
            throw new RecoveryPolicyViolationException(
                    "PASSWORD_RECOVERY_DISABLED_BY_POLICY",
                    mode,
                    "Password reset is disabled under " + mode + " project policy. Use cryptographic backup codes with Passkey re-enrollment."
            );
        }

        if (recoveryRateLimitService != null) {
            recoveryRateLimitService.assertPasswordResetNotRateLimited(projectId, email, ipAddress, policy);
        }

        // Fail closed when no verified out-of-band delivery transport exists
        if (passwordResetDeliveryChannel == null || !passwordResetDeliveryChannel.isConfigured()) {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        projectId, null, email, ipAddress,
                        "PASSWORD_RESET_REQUEST", false, "DELIVERY_CHANNEL_UNCONFIGURED");
            }
            throw new PasswordResetDeliveryUnavailableException(
                    "Password reset delivery channel is not configured; out-of-band token delivery is unavailable. "
                            + "Use emergency backup recovery codes or contact your administrator."
            );
        }

        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(PASSWORD_RESET_TTL_SECONDS);
        String rawSecret = CryptoUtils.generateSecureToken(32);

        Optional<User> userOpt = (project != null)
                ? userRepository.findByProjectIdAndEmail(project.getId(), email)
                        .or(() -> userRepository.findByEmail(email))
                : userRepository.findByEmail(email);

        User user = userOpt.orElse(null);
        AuthenticationPolicy effectivePolicy = user != null && user.getProject() != null
                ? resolvePolicy(user.getProject()) : policy;
        boolean userEligible = user != null
                && "ACTIVE".equalsIgnoreCase(user.getStatus())
                && (effectivePolicy == null
                        || (!"HIGH_SECURITY".equalsIgnoreCase(effectivePolicy.getPolicyMode())
                            && effectivePolicy.isAllowPasswordFallback()));

        UUID targetProjectId = (user != null && user.getProject() != null) ? user.getProject().getId() : projectId;
        UUID targetUserId = user != null ? user.getId() : UUID.randomUUID();
        String boundHash = computePasswordResetTokenHash(targetProjectId, targetUserId, email, rawSecret);

        if (userEligible) {
            passwordResetTokenRepository.invalidateUnusedByUserId(user.getId(), now);
            PasswordResetToken reset = new PasswordResetToken(user, boundHash, expiresAt);
            passwordResetTokenRepository.save(reset);

            String boundToken = "pr1." + user.getId() + "." + rawSecret;
            passwordResetDeliveryChannel.deliverPasswordReset(targetProjectId, user.getId(), user.getEmail(), boundToken, expiresAt);

            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        targetProjectId, user.getId(), email, ipAddress,
                        "PASSWORD_RESET_REQUEST", true, null);
            }

            auditService.logSecurityEvent(
                    user,
                    "PASSWORD_RESET_REQUESTED",
                    "Password reset instructions dispatched via configured delivery channel",
                    "INFO",
                    ipAddress,
                    userAgent
            );
            log.info("Password reset dispatch completed for project={} userId={}", targetProjectId, user.getId());
        } else {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        projectId, null, email, ipAddress,
                        "PASSWORD_RESET_REQUEST", false, "ACCOUNT_NOT_FOUND_OR_INELIGIBLE");
            }
            log.info("Password reset request processed for project={}", projectId);
        }
    }

    @Transactional(noRollbackFor = {BadRequestException.class, RecoveryRateLimitException.class, RecoveryPolicyViolationException.class})
    public void resetPassword(ResetPasswordRequest req, String ipAddress, String userAgent) {
        Project project = resolveCurrentProject();
        UUID contextProjectId = project != null ? project.getId() : DEFAULT_PROJECT_ID;
        if (recoveryRateLimitService != null) {
            recoveryRateLimitService.assertPasswordResetNotRateLimited(
                    contextProjectId, null, ipAddress, resolvePolicy(project));
        }

        String rawToken = req.token() != null ? req.token().trim() : "";
        String[] parts = rawToken.split("\\.", -1);
        UUID parsedUserId = null;
        if (parts.length == 3 && "pr1".equals(parts[0]) && !parts[2].isBlank()) {
            try {
                parsedUserId = UUID.fromString(parts[1]);
            } catch (IllegalArgumentException ignored) {}
        }

        if (parsedUserId == null) {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        contextProjectId, null, null, ipAddress,
                        "PASSWORD_RESET_REDEEM", false, "MALFORMED_RESET_TOKEN");
            }
            throw new BadRequestException("Invalid or expired password reset token");
        }

        User user = userRepository.findById(parsedUserId).orElse(null);
        if (user == null || !"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        contextProjectId, parsedUserId, null, ipAddress,
                        "PASSWORD_RESET_REDEEM", false, "UNKNOWN_OR_INACTIVE_ACCOUNT");
            }
            throw new BadRequestException("Invalid or expired password reset token");
        }

        if (TenantContext.getProjectId() != null
                && user.getProject() != null
                && !user.getProject().getId().equals(TenantContext.getProjectId())) {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        contextProjectId, user.getId(), user.getEmail(), ipAddress,
                        "PASSWORD_RESET_REDEEM", false, "PROJECT_SCOPE_MISMATCH");
            }
            throw new BadRequestException("Invalid or expired password reset token");
        }

        Project effectiveProject = user.getProject() != null ? user.getProject() : project;
        UUID effectiveProjectId = effectiveProject != null ? effectiveProject.getId() : DEFAULT_PROJECT_ID;
        AuthenticationPolicy policy = resolvePolicy(effectiveProject);

        if (policy != null && ("HIGH_SECURITY".equalsIgnoreCase(policy.getPolicyMode()) || !policy.isAllowPasswordFallback())) {
            String mode = policy.getPolicyMode() != null ? policy.getPolicyMode() : "HIGH_SECURITY";
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.logRecoverySecurityEvent(
                        effectiveProjectId, user.getId(),
                        "PASSWORD_RESET_BLOCKED_BY_POLICY",
                        "Blocked password reset submission under mandatory " + mode + " policy.",
                        "CRITICAL", ipAddress, userAgent, null);
            }
            throw new RecoveryPolicyViolationException(
                    "PASSWORD_RECOVERY_DISABLED_BY_POLICY",
                    mode,
                    "Password reset is disabled under " + mode + " policy; use backup code + Passkey re-enrollment."
            );
        }

        String boundHash = computePasswordResetTokenHash(
                effectiveProjectId, user.getId(), user.getEmail().trim().toLowerCase(), parts[2]);
        PasswordResetToken resetToken = passwordResetTokenRepository.findByTokenHash(boundHash).orElse(null);

        if (resetToken == null || !resetToken.getUser().getId().equals(user.getId()) || !resetToken.isValid()) {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        effectiveProjectId, user.getId(), user.getEmail(), ipAddress,
                        "PASSWORD_RESET_REDEEM", false, "INVALID_EXPIRED_OR_REUSED_TOKEN");
            }
            throw new BadRequestException("Invalid or expired password reset token");
        }

        Instant now = Instant.now();
        int consumed = passwordResetTokenRepository.consumeAtomically(resetToken.getId(), now);
        if (consumed != 1) {
            if (recoveryRateLimitService != null) {
                recoveryRateLimitService.recordAttempt(
                        effectiveProjectId, user.getId(), user.getEmail(), ipAddress,
                        "PASSWORD_RESET_REDEEM", false, "CONCURRENT_TOKEN_CONSUMPTION");
            }
            throw new BadRequestException("Invalid or expired password reset token");
        }

        passwordResetTokenRepository.invalidateUnusedByUserId(user.getId(), now);

        user.setPasswordHash(passwordEncoder.encode(req.newPassword()));
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        // Revoke all existing sessions and active refresh tokens for security
        sessionRepository.findAllByUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(user.getId())
                .forEach(s -> {
                    s.setRevokedAt(now);
                    s.setRevokedReason("PASSWORD_RESET");
                    sessionRepository.save(s);
                });
        List<RefreshToken> activeTokens = refreshTokenRepository.findAllByUserIdAndRevokedAtIsNull(user.getId());
        if (activeTokens != null && !activeTokens.isEmpty()) {
            for (RefreshToken rt : activeTokens) {
                rt.setRevokedAt(now);
                rt.setRevokedReason("PASSWORD_RESET");
            }
            refreshTokenRepository.saveAll(activeTokens);
        }

        if (recoveryRateLimitService != null) {
            recoveryRateLimitService.recordAttempt(
                    effectiveProjectId, user.getId(), user.getEmail(), ipAddress,
                    "PASSWORD_RESET_REDEEM", true, null);
        }

        auditService.logSecurityEvent(
                user,
                "PASSWORD_CHANGED",
                "User password successfully reset via bound token; all sessions invalidated",
                "WARNING",
                ipAddress,
                userAgent
        );
    }

    private static String computePasswordResetTokenHash(
            UUID projectId, UUID userId, String normalizedEmail, String rawSecret) {
        return CryptoUtils.sha256Hex(
                PASSWORD_RESET_PURPOSE + "|" + projectId + "|" + userId + "|" + normalizedEmail + "|" + rawSecret);
    }

    private AuthResponse createAuthSession(User user, String authMethod, String deviceName,
                                          String deviceFingerprint, String ipAddress, String userAgent,
                                          RiskAssessment precomputedRisk) {
        Project project = user.getProject() != null ? user.getProject() : resolveCurrentProject();
        AuthenticationPolicy policy = resolvePolicy(project);
        RiskAssessment risk = precomputedRisk != null
                ? precomputedRisk
                : evaluateLoginRisk(user, project, policy, authMethod, ipAddress, userAgent, deviceFingerprint);

        Instant now = Instant.now();
        long effectiveSessionMs = resolveSessionDurationMs(policy);
        UUID familyId = UUID.randomUUID();

        // Create session
        String sessionRawToken = CryptoUtils.generateSecureToken(32);
        String sessionHash = CryptoUtils.sha256Hex(sessionRawToken);

        AuthSession session = new AuthSession();
        session.setProject(project);
        session.setUser(user);
        session.setSessionTokenHash(sessionHash);
        session.setTokenFamilyId(familyId);
        session.setRiskScore(risk.riskScore());
        session.setRiskLevel(risk.riskLevel());
        session.setIpAddress(ipAddress);
        session.setUserAgent(userAgent);
        session.setDeviceName(deviceName != null && !deviceName.isBlank() ? deviceName : (risk.browser() + " on " + risk.operatingSystem()));
        session.setExpiresAt(now.plusMillis(effectiveSessionMs));
        sessionRepository.save(session);

        // Create root refresh token for this family
        String refreshRawToken = CryptoUtils.generateSecureToken(32);
        String refreshHash = CryptoUtils.sha256Hex(refreshRawToken);

        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setSession(session);
        refreshToken.setFamilyId(familyId);
        refreshToken.setIpAddress(ipAddress);
        refreshToken.setUserAgent(userAgent);
        refreshToken.setTokenHash(refreshHash);
        refreshToken.setExpiresAt(now.plusMillis(effectiveSessionMs));
        refreshTokenRepository.save(refreshToken);

        // Register / update device trust record
        boolean isNewUnrecognizedDevice = false;
        if (deviceFingerprint != null && !deviceFingerprint.isBlank()) {
            Optional<TrustedDevice> existingOpt = trustedDeviceRepository.findByUserIdAndDeviceFingerprint(user.getId(), deviceFingerprint);
            if (existingOpt.isPresent()) {
                TrustedDevice d = existingOpt.get();
                d.setLastSeenAt(now);
                d.setLastIp(risk.normalizedIp() != null ? risk.normalizedIp() : ipAddress);
                d.setUserAgent(userAgent);
                if (!"Unknown".equals(risk.operatingSystem())) {
                    d.setOperatingSystem(risk.operatingSystem());
                }
                if (!"Unknown Client".equals(risk.browser())) {
                    d.setBrowser(risk.browser());
                }
                if (project != null && d.getProject() == null) {
                    d.setProject(project);
                }
                trustedDeviceRepository.save(d);
            } else {
                isNewUnrecognizedDevice = true;
                TrustedDevice td = new TrustedDevice();
                td.setUser(user);
                td.setProject(project);
                td.setDeviceFingerprint(deviceFingerprint);
                td.setDeviceName(deviceName != null && !deviceName.isBlank()
                        ? deviceName
                        : (risk.browser() + " on " + risk.operatingSystem()));
                td.setLastIp(risk.normalizedIp() != null ? risk.normalizedIp() : ipAddress);
                td.setUserAgent(userAgent);
                td.setOperatingSystem(risk.operatingSystem());
                td.setBrowser(risk.browser());
                td.setTrusted(risk.trustNewDevice());
                td.setTrustLevel(risk.trustNewDevice() ? "TRUSTED" : "RECOGNIZED");
                td.setApprovedAt(risk.trustNewDevice() ? now : null);
                trustedDeviceRepository.save(td);
            }
        }

        // Generate Access JWT
        String accessToken = jwtUtils.generateAccessToken(user.getId(), user.getEmail());

        // Audit login with explainable risk signals
        auditService.recordLogin(
                user,
                user.getEmail(),
                authMethod,
                true,
                null,
                ipAddress,
                userAgent,
                risk.resolvedLocation(),
                risk.riskScore(),
                risk.riskLevel(),
                risk.factorsSummary(),
                deviceFingerprint,
                false
        );

        if (risk.riskScore() >= 50) {
            auditService.logSecurityEvent(
                    user,
                    "SUSPICIOUS_LOGIN_DETECTED",
                    "High-risk sign-in permitted under " + risk.policyMode() + " policy (risk=" + risk.riskScore()
                            + " [" + risk.riskLevel() + "]): " + risk.factorsSummary(),
                    "HIGH",
                    ipAddress,
                    userAgent,
                    String.format("{\"riskScore\":%d,\"riskLevel\":\"%s\",\"familyId\":\"%s\"}",
                            risk.riskScore(), risk.riskLevel(), familyId)
            );
        } else if (isNewUnrecognizedDevice && risk.riskScore() >= 25) {
            auditService.logSecurityEvent(
                    user,
                    "NEW_UNVERIFIED_DEVICE_LOGIN",
                    "New unrecognized device observed (" + risk.operatingSystem() + " / " + risk.browser()
                            + ", risk=" + risk.riskScore() + "); awaiting user trust approval.",
                    "WARNING",
                    ipAddress,
                    userAgent
            );
        }

        UserDto userDto = buildUserDto(user);
        if (webhookDispatchService != null && project != null) {
            webhookDispatchService.emitProjectEvent(project.getId(), "auth.login.succeeded", java.util.Map.of(
                    "userId", user.getId().toString(),
                    "email", user.getEmail(),
                    "authMethod", authMethod,
                    "riskScore", risk.riskScore(),
                    "riskLevel", risk.riskLevel()
            ));
        }
        return new AuthResponse(accessToken, refreshRawToken, jwtUtils.getExpirationMs(), userDto);
    }

    private AuthenticationPolicy resolvePolicy(Project project) {
        if (policyRepository == null || project == null || project.getId() == null) {
            return null;
        }
        return policyRepository.findByProjectId(project.getId()).orElse(null);
    }

    private long resolveSessionDurationMs(AuthenticationPolicy policy) {
        if (policy != null && "HIGH_SECURITY".equalsIgnoreCase(policy.getPolicyMode())
                && policy.getSessionDurationMinutes() > 0) {
            long policyMs = policy.getSessionDurationMinutes() * 60_000L;
            return Math.min(refreshTokenExpirationMs, policyMs);
        }
        return refreshTokenExpirationMs;
    }

    private RiskAssessment evaluateLoginRisk(
            User user,
            Project project,
            AuthenticationPolicy policy,
            String authMethod,
            String ipAddress,
            String userAgent,
            String deviceFingerprint) {
        TrustedDevice matchedDevice = (deviceFingerprint != null && !deviceFingerprint.isBlank())
                ? trustedDeviceRepository.findByUserIdAndDeviceFingerprint(user.getId(), deviceFingerprint).orElse(null)
                : null;
        boolean hasKnownDevices = !trustedDeviceRepository.findAllByUserIdOrderByLastSeenAtDesc(user.getId()).isEmpty();

        boolean hasPriorSuccess = false;
        LoginHistory lastSuccess = null;
        long recentUserFailures = user.getFailedLoginAttempts();
        long recentIpFailures = 0L;

        if (loginHistoryRepository != null && user.getId() != null) {
            Instant windowStart = Instant.now().minus(15, ChronoUnit.MINUTES);
            hasPriorSuccess = loginHistoryRepository.existsByUserIdAndSuccessTrue(user.getId());
            lastSuccess = loginHistoryRepository.findFirstByUserIdAndSuccessTrueOrderByCreatedAtDesc(user.getId()).orElse(null);
            recentUserFailures = Math.max(
                    recentUserFailures,
                    loginHistoryRepository.countByUserIdAndSuccessFalseAndCreatedAtAfter(user.getId(), windowStart)
            );
            if (ipAddress != null && !ipAddress.isBlank()) {
                recentIpFailures = loginHistoryRepository.countByIpAddressAndSuccessFalseAndCreatedAtAfter(ipAddress, windowStart);
            }
        }

        boolean userHasPasskey = user.getId() != null && passkeyRepository.countByUserIdAndRevokedAtIsNull(user.getId()) > 0;
        boolean userHasFace = user.getId() != null && faceProfileRepository.existsByUserIdAndRevokedAtIsNull(user.getId());

        return securityRiskEngine.evaluate(new RiskEvaluationContext(
                user,
                authMethod,
                ipAddress,
                userAgent,
                deviceFingerprint,
                matchedDevice,
                hasKnownDevices,
                hasPriorSuccess,
                lastSuccess,
                recentUserFailures,
                recentIpFailures,
                userHasPasskey,
                userHasFace,
                policy
        ));
    }

    private void handleEscalatedLogin(
            Project project,
            User user,
            String emailAttempted,
            String authMethod,
            String ipAddress,
            String userAgent,
            String deviceFingerprint,
            RiskAssessment risk) {
        String eventType = "PASSWORD_LOGIN_DISABLED".equals(risk.decision())
                ? "PASSWORD_FALLBACK_BLOCKED"
                : ("DEVICE_REVOKED_OR_BLOCKED".equals(risk.decision())
                ? "REVOKED_DEVICE_LOGIN_BLOCKED"
                : "MFA_STEP_UP_ESCALATED");
        String severity = "HIGH";

        if (incidentPersistenceService != null) {
            incidentPersistenceService.recordEscalatedLoginAttempt(
                    project != null ? project.getId() : null,
                    user.getId(),
                    emailAttempted,
                    authMethod,
                    risk.decision(),
                    ipAddress,
                    userAgent,
                    deviceFingerprint,
                    risk,
                    eventType,
                    severity
            );
        } else {
            auditService.recordLogin(
                    user, emailAttempted, authMethod, false, risk.decision(), ipAddress, userAgent,
                    risk.resolvedLocation(), risk.riskScore(), risk.riskLevel(), risk.factorsSummary(),
                    deviceFingerprint, true);
            auditService.logSecurityEvent(user, eventType, risk.factorsSummary(), severity, ipAddress, userAgent);
        }

        String msg;
        if ("PASSWORD_LOGIN_DISABLED".equals(risk.decision())) {
            msg = "Password authentication is disabled by project policy; please authenticate with a Passkey.";
        } else if ("DEVICE_REVOKED_OR_BLOCKED".equals(risk.decision())) {
            msg = "This device was marked untrusted or revoked. Re-approve the device from Security Dashboard or use Passkey verification.";
        } else {
            msg = "Suspicious sign-in escalated (Risk " + risk.riskScore() + " [" + risk.riskLevel() + "] under "
                    + risk.policyMode() + " policy). Complete MFA verification using a Passkey.";
        }
        throw new StepUpAuthenticationRequiredException(risk.decision(), risk.riskScore(), risk.riskLevel(), msg);
    }

    private void revokeTokenFamilyInline(
            UUID familyId, AuthSession session, User user, String reason, String ipAddress, String userAgent) {
        Instant now = Instant.now();
        if (familyId != null) {
            List<RefreshToken> familyTokens = refreshTokenRepository.findAllByFamilyIdAndRevokedAtIsNull(familyId);
            if (familyTokens != null && !familyTokens.isEmpty()) {
                for (RefreshToken rt : familyTokens) {
                    rt.setRevokedAt(now);
                    rt.setRevokedReason(reason);
                }
                refreshTokenRepository.saveAll(familyTokens);
            }
            List<AuthSession> familySessions = sessionRepository.findAllByTokenFamilyIdAndRevokedAtIsNull(familyId);
            if (familySessions != null && !familySessions.isEmpty()) {
                for (AuthSession s : familySessions) {
                    s.setRevokedAt(now);
                    s.setRevokedReason(reason);
                }
                sessionRepository.saveAll(familySessions);
            }
        }
        if (session != null && session.getRevokedAt() == null) {
            session.setRevokedAt(now);
            session.setRevokedReason(reason);
            sessionRepository.save(session);
        }
        if (user != null) {
            auditService.logSecurityEvent(
                    user,
                    reason,
                    "Session family (" + familyId + ") revoked due to " + reason,
                    "REFRESH_TOKEN_REUSE_DETECTED".equals(reason) ? "CRITICAL" : "HIGH",
                    ipAddress,
                    userAgent
            );
        }
    }

    private void revokeActiveSessionRefreshTokens(UUID sessionId, String reason, Instant now) {
        if (sessionId == null) return;
        List<RefreshToken> active = refreshTokenRepository.findAllBySessionIdAndRevokedAtIsNull(sessionId);
        if (active != null && !active.isEmpty()) {
            for (RefreshToken rt : active) {
                rt.setRevokedAt(now);
                rt.setRevokedReason(reason);
            }
            refreshTokenRepository.saveAll(active);
        }
    }

    public UserDto buildUserDto(User user) {
        UserProfile profile = profileRepository.findByUserId(user.getId()).orElse(null);
        boolean hasPasskeys = passkeyRepository.countByUserIdAndRevokedAtIsNull(user.getId()) > 0;
        boolean hasFace = faceProfileRepository.existsByUserIdAndRevokedAtIsNull(user.getId());

        return new UserDto(
                user.getId(),
                user.getEmail(),
                user.getPhoneNumber(),
                profile != null ? profile.getFirstName() : "",
                profile != null ? profile.getLastName() : "",
                profile != null ? profile.getPreferredLanguage() : "uz",
                profile != null ? profile.getTimezone() : "Asia/Tashkent",
                user.isEmailVerified(),
                user.isPhoneVerified(),
                hasPasskeys,
                hasFace,
                user.getCreatedAt()
        );
    }
}
