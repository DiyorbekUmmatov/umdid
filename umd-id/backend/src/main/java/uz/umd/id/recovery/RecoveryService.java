package uz.umd.id.recovery;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.auth.AuthService;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.dto.AuthResponses.AuthResponse;
import uz.umd.id.dto.PasskeyDtos.PasskeyDto;
import uz.umd.id.dto.PasskeyDtos.RegistrationOptionsResponse;
import uz.umd.id.dto.RecoveryDtos.*;
import uz.umd.id.entity.*;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.passkey.PasskeyService;
import uz.umd.id.repository.*;
import uz.umd.id.util.CryptoUtils;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Phase 6 — UMD Recovery Service.
 * Implements cryptographic single-use backup codes, authorized device replacement &amp; passkey re-enrollment workflows,
 * immediate cross-device session invalidation, abuse rate limiting integration, and strict enforcement of
 * mandatory project high-security / passwordless policies.
 */
@Service
public class RecoveryService {

    private static final Logger log = LoggerFactory.getLogger(RecoveryService.class);
    private static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final String CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final int BACKUP_CODE_COUNT = 10;
    private static final int BACKUP_CODE_CHARS = 12;
    private static final long CEREMONY_TTL_SECONDS = 600L;

    private final UserRepository userRepository;
    private final ProjectRepository projectRepository;
    private final AuthenticationPolicyRepository policyRepository;
    private final RecoveryCodeRepository recoveryCodeRepository;
    private final RecoveryCeremonyRepository ceremonyRepository;
    private final AuthSessionRepository sessionRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TrustedDeviceRepository trustedDeviceRepository;
    private final PasskeyCredentialRepository passkeyRepository;
    private final ModuleRegistryService moduleRegistryService;
    private final PasskeyService passkeyService;
    private final AuthService authService;
    private final RecoveryRateLimitAndAuditService rateLimitService;
    private final PasswordEncoder passwordEncoder;
    private final SecureRandom secureRandom = new SecureRandom();

    @Autowired
    public RecoveryService(
            UserRepository userRepository,
            ProjectRepository projectRepository,
            AuthenticationPolicyRepository policyRepository,
            RecoveryCodeRepository recoveryCodeRepository,
            RecoveryCeremonyRepository ceremonyRepository,
            AuthSessionRepository sessionRepository,
            RefreshTokenRepository refreshTokenRepository,
            TrustedDeviceRepository trustedDeviceRepository,
            PasskeyCredentialRepository passkeyRepository,
            ModuleRegistryService moduleRegistryService,
            PasskeyService passkeyService,
            AuthService authService,
            RecoveryRateLimitAndAuditService rateLimitService,
            PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.projectRepository = projectRepository;
        this.policyRepository = policyRepository;
        this.recoveryCodeRepository = recoveryCodeRepository;
        this.ceremonyRepository = ceremonyRepository;
        this.sessionRepository = sessionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.trustedDeviceRepository = trustedDeviceRepository;
        this.passkeyRepository = passkeyRepository;
        this.moduleRegistryService = moduleRegistryService;
        this.passkeyService = passkeyService;
        this.authService = authService;
        this.rateLimitService = rateLimitService;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional(readOnly = true)
    public RecoveryStatusDto getRecoveryStatus(UUID userId) {
        Project project = resolveCurrentProject();
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        Project effectiveProject = user.getProject() != null ? user.getProject() : project;

        boolean moduleActive = moduleRegistryService.isModuleActive(effectiveProject.getId(), ModuleRegistryService.MODULE_RECOVERY);
        AuthenticationPolicy policy = resolvePolicy(effectiveProject);
        String policyMode = resolvePolicyMode(policy);
        boolean allowPasswordFallback = policy == null || policy.isAllowPasswordFallback();

        List<RecoveryCode> activeCodes = recoveryCodeRepository
                .findAllByUserIdAndUsedAtIsNullAndRevokedAtIsNullOrderByCreatedAtAsc(userId);
        int latestBatch = recoveryCodeRepository.findMaxBatchVersionByUserId(userId);
        Instant lastGen = activeCodes.stream()
                .map(RecoveryCode::getCreatedAt)
                .max(Comparator.naturalOrder())
                .orElse(null);

        List<String> hints = activeCodes.stream()
                .map(rc -> rc.getCodeHint() != null ? rc.getCodeHint() : "****-****")
                .toList();

        List<RecoveryCeremonySummaryDto> recentCeremonies = ceremonyRepository
                .findTop20ByUserIdOrderByCreatedAtDesc(userId)
                .stream()
                .map(c -> new RecoveryCeremonySummaryDto(
                        c.getId(),
                        c.getCeremonyType(),
                        c.getState(),
                        c.getPolicyModeSnapshot(),
                        c.getVerificationMethod(),
                        c.isSessionsInvalidated(),
                        c.getInvalidatedSessionCount(),
                        c.getCreatedAt(),
                        c.getCompletedAt()
                ))
                .toList();

        return new RecoveryStatusDto(
                moduleActive,
                activeCodes.size(),
                latestBatch,
                lastGen,
                policyMode,
                allowPasswordFallback,
                hints,
                recentCeremonies
        );
    }

    @Transactional
    public RecoveryCodeBatchResponse generateBackupCodes(UUID userId, String ipAddress, String userAgent) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            throw new UnauthorizedException("Account is not active");
        }

        Project project = user.getProject() != null ? user.getProject() : resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_RECOVERY);

        rateLimitService.assertCodeGenerationNotRateLimited(project.getId(), userId, ipAddress);

        Instant now = Instant.now();
        recoveryCodeRepository.revokeAllUnusedForUser(userId, now, "ROTATED");

        int nextVersion = recoveryCodeRepository.findMaxBatchVersionByUserId(userId) + 1;
        UUID batchId = UUID.randomUUID();
        List<String> plaintextCodes = new ArrayList<>(BACKUP_CODE_COUNT);
        List<RecoveryCode> entities = new ArrayList<>(BACKUP_CODE_COUNT);

        for (int i = 0; i < BACKUP_CODE_COUNT; i++) {
            String formatted = generateFormattedBackupCode();
            String compact = normalizeCode(formatted);
            String hash = hashRecoveryCode(project.getId(), userId, compact);

            RecoveryCode rc = new RecoveryCode();
            rc.setProject(project);
            rc.setUser(user);
            rc.setBatchId(batchId);
            rc.setBatchVersion(nextVersion);
            rc.setCodeHash(hash);
            rc.setCodeHint("****-" + compact.substring(compact.length() - 4));
            rc.setCreatedAt(now);
            entities.add(rc);
            plaintextCodes.add(formatted);
        }

        recoveryCodeRepository.saveAll(entities);
        rateLimitService.recordAttempt(project.getId(), userId, user.getEmail(), ipAddress, "GENERATE_CODES", true, null);
        rateLimitService.logRecoverySecurityEvent(
                project.getId(),
                userId,
                "BACKUP_CODES_GENERATED",
                "Generated " + BACKUP_CODE_COUNT + " single-use cryptographic recovery codes (batch v" + nextVersion + "). Previous unused codes rotated.",
                "WARNING",
                ipAddress,
                userAgent,
                String.format("{\"batchId\":\"%s\",\"batchVersion\":%d,\"count\":%d}", batchId, nextVersion, BACKUP_CODE_COUNT)
        );

        return new RecoveryCodeBatchResponse(
                batchId,
                nextVersion,
                BACKUP_CODE_COUNT,
                now,
                List.copyOf(plaintextCodes),
                "Store these 10 single-use recovery codes securely. They will not be displayed again."
        );
    }

    @Transactional
    public RecoveryInitiateResponse initiateBackupCodeRecovery(
            RecoveryInitiateRequest req, String ipAddress, String userAgent) {
        Project project = resolveCurrentProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_RECOVERY);

        String email = req.email().trim().toLowerCase(Locale.ROOT);
        Optional<User> userOpt = userRepository.findByProjectIdAndEmail(project.getId(), email)
                .or(() -> userRepository.findByEmail(email));

        Project effectiveProject = userOpt.map(User::getProject).filter(Objects::nonNull).orElse(project);
        moduleRegistryService.assertModuleActive(effectiveProject.getId(), ModuleRegistryService.MODULE_RECOVERY);
        AuthenticationPolicy policy = resolvePolicy(effectiveProject);

        rateLimitService.assertNotRateLimited(
                effectiveProject.getId(),
                userOpt.map(User::getId).orElse(null),
                email,
                ipAddress,
                "INITIATE_BACKUP_CODE",
                policy
        );

        if (userOpt.isEmpty() || !"ACTIVE".equalsIgnoreCase(userOpt.get().getStatus())) {
            rateLimitService.recordAttempt(effectiveProject.getId(), null, email, ipAddress,
                    "INITIATE_BACKUP_CODE", false, "ACCOUNT_NOT_FOUND_OR_INACTIVE");
            throw new UnauthorizedException("Invalid recovery credentials");
        }

        User user = userOpt.get();
        String compact = normalizeCode(req.backupCode());
        if (compact.length() < 8) {
            rateLimitService.recordAttempt(effectiveProject.getId(), user.getId(), email, ipAddress,
                    "INITIATE_BACKUP_CODE", false, "MALFORMED_CODE");
            throw new UnauthorizedException("Invalid or expired recovery code");
        }

        String hash = hashRecoveryCode(effectiveProject.getId(), user.getId(), compact);
        Optional<RecoveryCode> rcOpt = recoveryCodeRepository.findByCodeHash(hash);

        if (rcOpt.isEmpty()
                || !rcOpt.get().getUser().getId().equals(user.getId())
                || !rcOpt.get().getProject().getId().equals(effectiveProject.getId())
                || !rcOpt.get().isAvailable()) {
            boolean alreadyUsed = rcOpt.isPresent() && rcOpt.get().getUsedAt() != null;
            boolean alreadyRevoked = rcOpt.isPresent() && rcOpt.get().getRevokedAt() != null;
            String failReason = alreadyUsed
                    ? "CODE_ALREADY_USED"
                    : (alreadyRevoked ? "CODE_REVOKED" : "INVALID_BACKUP_CODE");
            rateLimitService.recordAttempt(
                    effectiveProject.getId(),
                    user.getId(),
                    email,
                    ipAddress,
                    "INITIATE_BACKUP_CODE",
                    false,
                    failReason
            );
            if (alreadyUsed || alreadyRevoked) {
                rateLimitService.logRecoverySecurityEvent(
                        effectiveProject.getId(),
                        user.getId(),
                        alreadyUsed ? "REUSED_RECOVERY_CODE_ATTEMPT" : "REVOKED_RECOVERY_CODE_ATTEMPT",
                        alreadyUsed
                                ? "Attempted replay of an already used single-use emergency backup code."
                                : "Attempted use of a previously rotated/revoked emergency backup code.",
                        "HIGH",
                        ipAddress,
                        userAgent,
                        null
                );
            }
            throw new UnauthorizedException("Invalid or already consumed recovery code");
        }

        Instant now = Instant.now();
        int consumed = recoveryCodeRepository.consumeAtomically(rcOpt.get().getId(), now, ipAddress, userAgent);
        if (consumed != 1) {
            rateLimitService.recordAttempt(effectiveProject.getId(), user.getId(), email, ipAddress,
                    "INITIATE_BACKUP_CODE", false, "CONCURRENT_CODE_CONSUMPTION");
            throw new UnauthorizedException("Recovery code has already been consumed");
        }

        String policyMode = resolvePolicyMode(policy);
        boolean allowPasswordFallback = policy == null || policy.isAllowPasswordFallback();
        boolean isHighSec = "HIGH_SECURITY".equalsIgnoreCase(policyMode);

        // Enforce mandatory UMD_PASSKEY presence before promising Passkey replacement under strict policies
        boolean passkeyModuleActive = moduleRegistryService.isModuleActive(effectiveProject.getId(), ModuleRegistryService.MODULE_PASSKEY);
        if ((isHighSec || !allowPasswordFallback) && !passkeyModuleActive) {
            moduleRegistryService.assertModuleActive(effectiveProject.getId(), ModuleRegistryService.MODULE_PASSKEY);
        }

        // Immediate cross-device session & token family invalidation upon recovery execution
        int invalidatedSessions = invalidateAllSessionsAndRefreshTokens(user.getId(), "ACCOUNT_RECOVERY_INITIATED", now);
        if (req.untrustExistingDevices() == null || req.untrustExistingDevices()) {
            untrustAllDevices(user.getId(), "REPLACED_BY_RECOVERY", now);
        }

        // Clear account brute-force lock only after cryptographic backup code consumption
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        String state = (isHighSec || !allowPasswordFallback) ? "PASSKEY_ENROLLMENT_REQUIRED" : "AUTHORIZED";
        boolean passkeyReplacementRequired = "PASSKEY_ENROLLMENT_REQUIRED".equals(state);
        boolean passwordResetPermitted = !isHighSec && allowPasswordFallback;

        String rawCeremonyToken = CryptoUtils.generateSecureToken(32);
        RecoveryCeremony ceremony = new RecoveryCeremony();
        ceremony.setProject(effectiveProject);
        ceremony.setUser(user);
        ceremony.setCeremonyTokenHash(CryptoUtils.sha256Hex(rawCeremonyToken));
        ceremony.setCeremonyType("BACKUP_CODE_RECOVERY");
        ceremony.setState(state);
        ceremony.setPolicyModeSnapshot(policyMode);
        ceremony.setVerificationMethod("BACKUP_CODE");
        ceremony.setDeviceFingerprint(req.deviceFingerprint());
        ceremony.setDeviceName(req.deviceName());
        ceremony.setSessionsInvalidated(true);
        ceremony.setInvalidatedSessionCount(invalidatedSessions);
        ceremony.setIpAddress(ipAddress);
        ceremony.setUserAgent(userAgent);
        ceremony.setExpiresAt(now.plusSeconds(CEREMONY_TTL_SECONDS));
        ceremony = ceremonyRepository.save(ceremony);

        RegistrationOptionsResponse regOptions = passkeyModuleActive
                ? passkeyService.generateRegistrationOptions(user.getId())
                : null;

        rateLimitService.recordAttempt(effectiveProject.getId(), user.getId(), email, ipAddress,
                "INITIATE_BACKUP_CODE", true, null);
        rateLimitService.logRecoverySecurityEvent(
                effectiveProject.getId(),
                user.getId(),
                "RECOVERY_BACKUP_CODE_CONSUMED",
                "Emergency backup code consumed (" + rcOpt.get().getCodeHint() + "); " + invalidatedSessions
                        + " active session(s) invalidated immediately. Policy=" + policyMode + ".",
                "HIGH",
                ipAddress,
                userAgent,
                String.format("{\"ceremonyId\":\"%s\",\"invalidatedSessions\":%d,\"policyMode\":\"%s\"}",
                        ceremony.getId(), invalidatedSessions, policyMode)
        );

        String message = passkeyReplacementRequired
                ? "Backup code verified and all active sessions revoked. Enroll a replacement Passkey to regain access (" + policyMode + " policy)."
                : "Backup code verified and all active sessions revoked. You may enroll a replacement Passkey or reset your password.";

        return new RecoveryInitiateResponse(
                ceremony.getId(),
                rawCeremonyToken,
                ceremony.getState(),
                policyMode,
                passkeyReplacementRequired,
                passwordResetPermitted,
                invalidatedSessions,
                regOptions,
                ceremony.getExpiresAt(),
                message
        );
    }

    @Transactional
    public RecoveryInitiateResponse initiateAuthenticatedDeviceReplacement(
            UUID userId, DeviceReplacementInitiateRequest req, String ipAddress, String userAgent) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        Project project = user.getProject() != null ? user.getProject() : resolveCurrentProject();

        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_RECOVERY);
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_PASSKEY);

        AuthenticationPolicy policy = resolvePolicy(project);
        String policyMode = resolvePolicyMode(policy);

        // Validate any target passkey IDs belong to this user
        List<UUID> targets = req != null && req.targetPasskeyIdsToReplace() != null
                ? req.targetPasskeyIdsToReplace() : List.of();
        for (UUID pkId : targets) {
            PasskeyCredential pk = passkeyRepository.findById(pkId)
                    .orElseThrow(() -> new ResourceNotFoundException("Target passkey not found: " + pkId));
            if (!pk.getUser().getId().equals(userId)) {
                throw new UnauthorizedException("Cannot authorize replacement for passkey belonging to another user");
            }
        }

        Instant now = Instant.now();
        String rawCeremonyToken = CryptoUtils.generateSecureToken(32);

        RecoveryCeremony ceremony = new RecoveryCeremony();
        ceremony.setProject(project);
        ceremony.setUser(user);
        ceremony.setCeremonyTokenHash(CryptoUtils.sha256Hex(rawCeremonyToken));
        ceremony.setCeremonyType("AUTHENTICATED_DEVICE_REPLACEMENT");
        ceremony.setState("PASSKEY_ENROLLMENT_REQUIRED");
        ceremony.setPolicyModeSnapshot(policyMode);
        ceremony.setVerificationMethod("ACTIVE_SESSION");
        ceremony.setRevokedPasskeyIds(targets.isEmpty() ? null : targets.stream().map(UUID::toString).collect(Collectors.joining(",")));
        ceremony.setIpAddress(ipAddress);
        ceremony.setUserAgent(userAgent);
        ceremony.setExpiresAt(now.plusSeconds(CEREMONY_TTL_SECONDS));
        ceremony = ceremonyRepository.save(ceremony);

        RegistrationOptionsResponse regOptions = passkeyService.generateRegistrationOptions(userId);
        rateLimitService.logRecoverySecurityEvent(
                project.getId(),
                userId,
                "DEVICE_REPLACEMENT_AUTHORIZED",
                "User authorized passkey replacement ceremony (" + targets.size() + " credential(s) staged for replacement).",
                "WARNING",
                ipAddress,
                userAgent,
                String.format("{\"ceremonyId\":\"%s\"}", ceremony.getId())
        );

        return new RecoveryInitiateResponse(
                ceremony.getId(),
                rawCeremonyToken,
                ceremony.getState(),
                policyMode,
                true,
                false,
                0,
                regOptions,
                ceremony.getExpiresAt(),
                "Complete WebAuthn registration on your replacement device to rotate credentials and revoke old sessions."
        );
    }

    @Transactional
    public RecoveryCompletionResponse completePasskeyReplacement(
            RecoveryCompletePasskeyRequest req, String ipAddress, String userAgent) {
        RecoveryCeremony ceremony = ceremonyRepository.findByCeremonyTokenHash(CryptoUtils.sha256Hex(req.ceremonyToken()))
                .orElseThrow(() -> new UnauthorizedException("Invalid or unknown recovery ceremony token"));

        User user = ceremony.getUser();
        Project project = ceremony.getProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_RECOVERY);
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_PASSKEY);

        AuthenticationPolicy policy = resolvePolicy(project);
        String policyMode = resolvePolicyMode(policy);

        rateLimitService.assertNotRateLimited(
                project.getId(), user.getId(), user.getEmail(), ipAddress, "COMPLETE_RECOVERY", policy);

        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            throw new UnauthorizedException("Account is not active");
        }
        if (!ceremony.isOpen()) {
            rateLimitService.recordAttempt(project.getId(), user.getId(), user.getEmail(), ipAddress,
                    "COMPLETE_RECOVERY", false, "CEREMONY_EXPIRED_OR_USED");
            throw new BadRequestException("Recovery ceremony token is expired or already completed");
        }

        // Enroll replacement passkey enforcing active WebAuthn origin, RP ID, and policy UserVerification
        PasskeyDto enrolledPasskey = passkeyService.verifyAndSaveRegistration(user.getId(), req.passkeyRegistration());

        Instant now = Instant.now();
        int transitioned = ceremonyRepository.markPasskeyReplacementCompletedAtomically(
                ceremony.getId(), enrolledPasskey.id(), now);
        if (transitioned != 1) {
            throw new BadRequestException("Recovery ceremony was already completed concurrently or expired");
        }

        // Safely revoke compromised / replaced old passkeys ONLY after new passkey is stored
        Set<UUID> toRevoke = new LinkedHashSet<>();
        if (ceremony.getRevokedPasskeyIds() != null && !ceremony.getRevokedPasskeyIds().isBlank()) {
            for (String s : ceremony.getRevokedPasskeyIds().split(",")) {
                if (!s.isBlank()) {
                    toRevoke.add(UUID.fromString(s.trim()));
                }
            }
        }
        if (req.revokePasskeyIds() != null) {
            toRevoke.addAll(req.revokePasskeyIds());
        }
        if (Boolean.TRUE.equals(req.revokeOtherPasskeys())) {
            passkeyRepository.findAllByProjectIdAndUserIdAndRevokedAtIsNullOrderByCreatedAtDesc(project.getId(), user.getId())
                    .stream()
                    .map(PasskeyCredential::getId)
                    .filter(id -> !id.equals(enrolledPasskey.id()))
                    .forEach(toRevoke::add);
        }

        List<UUID> revokedIds = new ArrayList<>();
        for (UUID pkId : toRevoke) {
            if (pkId.equals(enrolledPasskey.id())) {
                continue;
            }
            PasskeyCredential pk = passkeyRepository.findById(pkId)
                    .orElseThrow(() -> new ResourceNotFoundException("Passkey not found: " + pkId));
            if (!pk.getUser().getId().equals(user.getId())) {
                throw new UnauthorizedException("Cannot revoke passkey belonging to another user");
            }
            if (pk.getRevokedAt() == null) {
                pk.setRevokedAt(now);
                passkeyRepository.save(pk);
                revokedIds.add(pkId);
            }
        }

        // Immediate cross-device session & token invalidation before issuing clean replacement session
        int invalidatedSessions = invalidateAllSessionsAndRefreshTokens(user.getId(), "DEVICE_REPLACEMENT_COMPLETED", now);
        untrustAllDevices(user.getId(), "REPLACED_BY_RECOVERY", now);

        ceremony.setState("COMPLETED");
        ceremony.setCompletedAt(now);
        ceremony.setNewPasskeyId(enrolledPasskey.id());
        ceremony.setSessionsInvalidated(true);
        ceremony.setInvalidatedSessionCount(ceremony.getInvalidatedSessionCount() + invalidatedSessions);
        if (!revokedIds.isEmpty()) {
            ceremony.setRevokedPasskeyIds(revokedIds.stream().map(UUID::toString).collect(Collectors.joining(",")));
        }
        ceremonyRepository.save(ceremony);

        rateLimitService.recordAttempt(project.getId(), user.getId(), user.getEmail(), ipAddress, "COMPLETE_RECOVERY", true, null);
        rateLimitService.logRecoverySecurityEvent(
                project.getId(),
                user.getId(),
                "DEVICE_REPLACEMENT_COMPLETED",
                "Replacement Passkey (" + enrolledPasskey.deviceLabel() + ") enrolled; "
                        + revokedIds.size() + " old passkey(s) revoked and all prior sessions invalidated.",
                "HIGH",
                ipAddress,
                userAgent,
                String.format("{\"ceremonyId\":\"%s\",\"newPasskeyId\":\"%s\",\"revokedPasskeys\":%d,\"invalidatedSessions\":%d}",
                        ceremony.getId(), enrolledPasskey.id(), revokedIds.size(), invalidatedSessions)
        );

        String deviceName = (req.deviceName() != null && !req.deviceName().isBlank())
                ? req.deviceName()
                : (ceremony.getDeviceName() != null ? ceremony.getDeviceName() : enrolledPasskey.deviceLabel());
        String fp = (req.deviceFingerprint() != null && !req.deviceFingerprint().isBlank())
                ? req.deviceFingerprint()
                : ceremony.getDeviceFingerprint();

        AuthResponse authResponse = authService.loginWithVerifiedUser(
                user, "PASSKEY_RECOVERY", deviceName, fp, ipAddress, userAgent);

        return new RecoveryCompletionResponse(
                ceremony.getId(),
                "COMPLETED",
                policyMode,
                ceremony.getInvalidatedSessionCount(),
                revokedIds,
                enrolledPasskey,
                authResponse,
                "Device replacement completed. Replacement Passkey active and all previous sessions invalidated."
        );
    }

    @Transactional
    public RecoveryCompletionResponse completePasswordRecovery(
            RecoveryCompletePasswordRequest req, String ipAddress, String userAgent) {
        RecoveryCeremony ceremony = ceremonyRepository.findByCeremonyTokenHash(CryptoUtils.sha256Hex(req.ceremonyToken()))
                .orElseThrow(() -> new UnauthorizedException("Invalid or unknown recovery ceremony token"));

        User user = ceremony.getUser();
        Project project = ceremony.getProject();
        moduleRegistryService.assertModuleActive(project.getId(), ModuleRegistryService.MODULE_RECOVERY);

        AuthenticationPolicy policy = resolvePolicy(project);
        String policyMode = resolvePolicyMode(policy);
        boolean allowPasswordFallback = policy == null || policy.isAllowPasswordFallback();

        rateLimitService.assertNotRateLimited(
                project.getId(), user.getId(), user.getEmail(), ipAddress, "COMPLETE_RECOVERY", policy);

        if (!"ACTIVE".equalsIgnoreCase(user.getStatus())) {
            throw new UnauthorizedException("Account is not active");
        }
        if (!ceremony.isOpen()) {
            throw new BadRequestException("Recovery ceremony token is expired or already completed");
        }

        // Strict Acceptance Gate guard: recovery MUST NEVER bypass mandatory HIGH_SECURITY or passwordless policies
        if ("HIGH_SECURITY".equalsIgnoreCase(policyMode)
                || !allowPasswordFallback
                || "PASSKEY_ENROLLMENT_REQUIRED".equals(ceremony.getState())) {
            rateLimitService.recordAttempt(project.getId(), user.getId(), user.getEmail(), ipAddress,
                    "COMPLETE_RECOVERY", false, "POLICY_VIOLATION_" + policyMode);
            rateLimitService.logRecoverySecurityEvent(
                    project.getId(),
                    user.getId(),
                    "RECOVERY_POLICY_BYPASS_BLOCKED",
                    "Blocked attempt to complete password-only recovery under " + policyMode
                            + " (allowPasswordFallback=" + allowPasswordFallback + "); Passkey re-enrollment is mandatory.",
                    "CRITICAL",
                    ipAddress,
                    userAgent,
                    String.format("{\"ceremonyId\":\"%s\",\"policyMode\":\"%s\"}", ceremony.getId(), policyMode)
            );
            throw new RecoveryPolicyViolationException(
                    "RECOVERY_POLICY_VIOLATION",
                    policyMode,
                    "Password-only recovery is prohibited under " + policyMode
                            + " project policy. You must complete Passkey re-enrollment."
            );
        }

        Instant now = Instant.now();
        int transitioned = ceremonyRepository.markPasswordRecoveryCompletedAtomically(ceremony.getId(), now);
        if (transitioned != 1) {
            throw new BadRequestException("Recovery ceremony already completed or expired");
        }

        user.setPasswordHash(passwordEncoder.encode(req.newPassword()));
        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        int invalidatedSessions = invalidateAllSessionsAndRefreshTokens(user.getId(), "PASSWORD_RECOVERY_COMPLETED", now);
        ceremony.setState("COMPLETED");
        ceremony.setCompletedAt(now);
        ceremony.setSessionsInvalidated(true);
        ceremony.setInvalidatedSessionCount(ceremony.getInvalidatedSessionCount() + invalidatedSessions);
        ceremonyRepository.save(ceremony);

        rateLimitService.recordAttempt(project.getId(), user.getId(), user.getEmail(), ipAddress, "COMPLETE_RECOVERY", true, null);
        rateLimitService.logRecoverySecurityEvent(
                project.getId(),
                user.getId(),
                "PASSWORD_RECOVERED_VIA_BACKUP_CODE",
                "Account password reset completed under " + policyMode + " policy; all existing sessions invalidated.",
                "HIGH",
                ipAddress,
                userAgent,
                String.format("{\"ceremonyId\":\"%s\",\"invalidatedSessions\":%d}", ceremony.getId(), invalidatedSessions)
        );

        return new RecoveryCompletionResponse(
                ceremony.getId(),
                "COMPLETED",
                policyMode,
                ceremony.getInvalidatedSessionCount(),
                List.of(),
                null,
                null,
                "Password recovery completed and all active sessions invalidated. Please sign in with your new credentials."
        );
    }

    private int invalidateAllSessionsAndRefreshTokens(UUID userId, String reason, Instant now) {
        List<AuthSession> activeSessions = sessionRepository.findAllByUserIdAndRevokedAtIsNullOrderByLastActiveAtDesc(userId);
        for (AuthSession s : activeSessions) {
            s.setRevokedAt(now);
            s.setRevokedReason(reason);
        }
        if (!activeSessions.isEmpty()) {
            sessionRepository.saveAll(activeSessions);
        }

        List<RefreshToken> activeTokens = refreshTokenRepository.findAllByUserIdAndRevokedAtIsNull(userId);
        for (RefreshToken rt : activeTokens) {
            rt.setRevokedAt(now);
            rt.setRevokedReason(reason);
        }
        if (!activeTokens.isEmpty()) {
            refreshTokenRepository.saveAll(activeTokens);
        }
        return activeSessions.size();
    }

    private void untrustAllDevices(UUID userId, String trustLevelReason, Instant now) {
        List<TrustedDevice> devices = trustedDeviceRepository.findAllByUserIdOrderByLastSeenAtDesc(userId);
        for (TrustedDevice d : devices) {
            if (d.isTrusted() || d.getRevokedAt() == null) {
                d.setTrusted(false);
                d.setTrustLevel(trustLevelReason);
                d.setRevokedAt(now);
            }
        }
        if (!devices.isEmpty()) {
            trustedDeviceRepository.saveAll(devices);
        }
    }

    private String generateFormattedBackupCode() {
        StringBuilder sb = new StringBuilder(BACKUP_CODE_CHARS + 2);
        for (int i = 0; i < BACKUP_CODE_CHARS; i++) {
            if (i > 0 && i % 4 == 0) {
                sb.append('-');
            }
            sb.append(CODE_ALPHABET.charAt(secureRandom.nextInt(CODE_ALPHABET.length())));
        }
        return sb.toString();
    }

    private static String normalizeCode(String raw) {
        if (raw == null) return "";
        return raw.replaceAll("[-\\s]", "").trim().toUpperCase(Locale.ROOT);
    }

    private static String hashRecoveryCode(UUID projectId, UUID userId, String compactCode) {
        return CryptoUtils.sha256Hex("recovery:" + projectId + ":" + userId + ":" + compactCode);
    }

    private AuthenticationPolicy resolvePolicy(Project project) {
        if (project == null || project.getId() == null) {
            return null;
        }
        return policyRepository.findByProjectId(project.getId()).orElse(null);
    }

    private static String resolvePolicyMode(AuthenticationPolicy policy) {
        if (policy != null && policy.getPolicyMode() != null && !policy.getPolicyMode().isBlank()) {
            return policy.getPolicyMode().trim().toUpperCase(Locale.ROOT);
        }
        return "STANDARD";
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
}
