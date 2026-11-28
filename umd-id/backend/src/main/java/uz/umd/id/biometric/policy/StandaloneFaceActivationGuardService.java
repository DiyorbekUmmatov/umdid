package uz.umd.id.biometric.policy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import uz.umd.id.biometric.fusion.BiometricRiskFusionEngine;
import uz.umd.id.biometric.pad.ml.TrackBPadProperties;
import uz.umd.id.dto.TenantDtos.BiometricPolicyResponse;
import uz.umd.id.dto.TenantDtos.BiometricPolicyUpdateRequest;
import uz.umd.id.dto.TenantDtos.EvaluationGateRegistrationRequest;
import uz.umd.id.dto.TenantDtos.EvaluationGateResponse;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.BiometricActivationGate;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.SecurityEvent;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.repository.AuthenticationPolicyRepository;
import uz.umd.id.repository.BiometricActivationGateRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.SecurityEventRepository;
import uz.umd.id.repository.UserRepository;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Stage 4.5 Administrative Policy Guard &amp; Runtime Standalone Eligibility Enforcer.
 * <p>
 * Security &amp; Governance Invariants:
 * <ul>
 *   <li>{@code allow_face_standalone = true} is rejected fail-closed unless:
 *       (a) active PAD mode is {@code ACTIVE_CHALLENGE} or {@code HYBRID} with {@code requireLiveness=true},
 *       {@code HIGH_ASSURANCE} confidence policy, {@code padMinLivenessScore >= 0.80}, {@code padActionCount >= 2};
 *       (b) administrator explicitly accepts risk disclaimer with canonical acknowledgement string;
 *       (c) Stage 4.3 Track B ML sidecar &amp; pinned SHA-256 artifact are enabled and non-revoked;
 *       (d) Stage 4.4 Joint Risk Fusion engine carries empirical calibration origin (never {@code DESIGN_TARGET_UNVERIFIED_CORPUS});
 *       (e) an active non-expired Stage 4.5 evaluation gate (&gt;= 30,000 disjoint comparisons,
 *       APCER &lt;= 0.02, BPCER &lt;= 0.05) matches the pinned Track B model SHA-256.</li>
 *   <li>Blocked activation attempts persist an audit {@link SecurityEvent} in {@code REQUIRES_NEW}
 *       before rolling back policy mutations.</li>
 *   <li>Successful standalone activation emits a {@code CRITICAL} severity audit log entry.</li>
 * </ul>
 */
@Service
public class StandaloneFaceActivationGuardService {

    private static final Logger log = LoggerFactory.getLogger(StandaloneFaceActivationGuardService.class);

    public static final String REQUIRED_DISCLAIMER_ACK = "I_ACKNOWLEDGE_STANDALONE_BIOMETRIC_RISK";
    public static final String DEFAULT_DISCLAIMER_VERSION = "stage45-risk-disclaimer-v1";
    public static final String UNVERIFIED_CALIBRATION_ORIGIN = "DESIGN_TARGET_UNVERIFIED_CORPUS";
    public static final Set<String> ALLOWED_STANDALONE_PAD_MODES = Set.of("ACTIVE_CHALLENGE", "HYBRID");
    public static final int MIN_STATISTICAL_COMPARISONS = 30_000;
    public static final double MAX_ALLOWED_APCER = 0.02d;
    public static final double MAX_ALLOWED_BPCER = 0.05d;
    public static final double MAX_ALLOWED_APCER_CI_UPPER = 0.05d;
    public static final double MIN_STANDALONE_PAD_SCORE = 0.80d;
    public static final int MIN_STANDALONE_ACTION_COUNT = 2;
    private static final Pattern HEX64 = Pattern.compile("^[0-9a-fA-F]{64}$");

    private final AuthenticationPolicyRepository policyRepository;
    private final BiometricActivationGateRepository gateRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final SecurityEventRepository securityEventRepository;
    private final TransactionTemplate requiresNewAuditTx;
    private EvaluationAuthorityKeyRegistry evaluationAuthorityKeyRegistry = new EvaluationAuthorityKeyRegistry();

    @Autowired(required = false)
    public void setEvaluationAuthorityKeyRegistry(EvaluationAuthorityKeyRegistry evaluationAuthorityKeyRegistry) {
        if (evaluationAuthorityKeyRegistry != null) {
            this.evaluationAuthorityKeyRegistry = evaluationAuthorityKeyRegistry;
        }
    }

    @Autowired
    public StandaloneFaceActivationGuardService(
            AuthenticationPolicyRepository policyRepository,
            BiometricActivationGateRepository gateRepository,
            ProjectRepository projectRepository,
            UserRepository userRepository,
            SecurityEventRepository securityEventRepository,
            PlatformTransactionManager transactionManager) {
        this.policyRepository = Objects.requireNonNull(policyRepository);
        this.gateRepository = Objects.requireNonNull(gateRepository);
        this.projectRepository = Objects.requireNonNull(projectRepository);
        this.userRepository = Objects.requireNonNull(userRepository);
        this.securityEventRepository = Objects.requireNonNull(securityEventRepository);
        TransactionTemplate tt = new TransactionTemplate(Objects.requireNonNull(transactionManager));
        tt.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.requiresNewAuditTx = tt;
    }

    @Transactional
    public EvaluationGateResponse registerEvaluationGate(
            UUID projectId,
            UUID actorUserId,
            EvaluationGateRegistrationRequest req) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));
        User actor = userRepository.findById(actorUserId)
                .orElseThrow(() -> new ResourceNotFoundException("Actor user not found: " + actorUserId));

        if (req.evaluationRunId() == null || req.evaluationRunId().isBlank()
                || req.datasetIdentity() == null || req.datasetIdentity().isBlank()) {
            throw new BadRequestException("Evaluation gate rejected: evaluationRunId and datasetIdentity are required");
        }
        if (req.evaluatedAt() == null) {
            throw new BadRequestException("Evaluation gate rejected: evaluatedAt timestamp is required");
        }
        Instant evaluatedAt = EvaluationGateAttestationCodec.normalizeTimestamp(req.evaluatedAt());
        if (evaluatedAt.isAfter(Instant.now().plusSeconds(60))) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_GATE_FUTURE_TIMESTAMP",
                    "Evaluation gate timestamp cannot be in the future");
        }
        int days = req.validDays() != null ? Math.max(1, Math.min(365, req.validDays())) : 90;
        Instant expiresAt = evaluatedAt.plus(days, ChronoUnit.DAYS);

        byte[] canonicalBytes = EvaluationGateAttestationCodec.canonicalBytes(
                projectId,
                req.evaluationRunId(),
                req.datasetIdentity(),
                req.modelVersion(),
                req.calibrationVersion(),
                req.calibrationOrigin(),
                req.modelArtifactSha256(),
                req.reportSha256(),
                req.totalComparisons(),
                req.bonaFideCount(),
                req.attackCount(),
                req.apcer(),
                req.bpcer(),
                req.apcerCiUpper(),
                req.datasetDisjointVerified(),
                evaluatedAt,
                expiresAt
        );
        String payloadDigestSha256 = EvaluationGateAttestationCodec.digestSha256Hex(canonicalBytes);

        // Verify detached Ed25519 evaluation authority signature BEFORE trusting any statistical metrics
        try {
            if (evaluationAuthorityKeyRegistry == null) {
                throw new EvaluationGateSignatureException(
                        "EVALUATION_AUTHORITY_UNCONFIGURED",
                        "Evaluation authority key registry unavailable; failing closed.");
            }
            evaluationAuthorityKeyRegistry.verifyDetachedSignature(
                    req.authorityKeyId(), canonicalBytes, req.attestationSignatureBase64());
        } catch (EvaluationGateSignatureException sigEx) {
            persistAttestationRejectedAudit(
                    projectId, actorUserId,
                    "Rejected Stage 4.5 evaluation gate attestation (" + sigEx.getErrorCode()
                            + ", runId=" + req.evaluationRunId().trim()
                            + ", keyId=" + (req.authorityKeyId() != null ? req.authorityKeyId().trim() : "MISSING") + ")",
                    sigEx.getErrorCode());
            throw sigEx;
        }

        if (!expiresAt.isAfter(Instant.now())) {
            throw new BadRequestException("Evaluation gate rejected: attestation window is already expired");
        }

        String runId = req.evaluationRunId().trim();
        if (gateRepository.existsByProjectIdAndEvaluationRunId(projectId, runId)
                || gateRepository.existsByPayloadDigestSha256(payloadDigestSha256)) {
            throw new EvaluationGateSignatureException(
                    "EVALUATION_GATE_REPLAY_DETECTED",
                    "Evaluation gate attestation replay rejected for evaluationRunId=" + runId);
        }

        if (!req.datasetDisjointVerified()) {
            throw new BadRequestException("Evaluation gate rejected: strict subject-disjoint S_Train/S_Val/S_Calib/S_Test verification required");
        }
        if (UNVERIFIED_CALIBRATION_ORIGIN.equalsIgnoreCase(req.calibrationOrigin().trim())
                || "uncalibrated".equalsIgnoreCase(req.calibrationVersion().trim())) {
            throw new BadRequestException("Evaluation gate rejected: empirical calibrationOrigin and held-out calibrationVersion required");
        }
        if (!HEX64.matcher(req.modelArtifactSha256().trim()).matches()
                || !HEX64.matcher(req.reportSha256().trim()).matches()) {
            throw new BadRequestException("Evaluation gate rejected: 64-char SHA-256 hex required for modelArtifactSha256 and reportSha256");
        }
        if (req.totalComparisons() < MIN_STATISTICAL_COMPARISONS) {
            throw new BadRequestException("Evaluation gate rejected: minimum " + MIN_STATISTICAL_COMPARISONS + " comparisons required (observed " + req.totalComparisons() + ")");
        }
        if (req.bonaFideCount() <= 0 || req.attackCount() <= 0
                || (long) req.bonaFideCount() + (long) req.attackCount() > req.totalComparisons()) {
            throw new BadRequestException("Evaluation gate rejected: invalid bonaFideCount / attackCount breakdown");
        }
        if (!Double.isFinite(req.apcer()) || req.apcer() < 0.0d || req.apcer() > MAX_ALLOWED_APCER) {
            throw new BadRequestException("Evaluation gate rejected: APCER exceeds ceiling " + MAX_ALLOWED_APCER);
        }
        if (!Double.isFinite(req.bpcer()) || req.bpcer() < 0.0d || req.bpcer() > MAX_ALLOWED_BPCER) {
            throw new BadRequestException("Evaluation gate rejected: BPCER exceeds ceiling " + MAX_ALLOWED_BPCER);
        }
        if (!Double.isFinite(req.apcerCiUpper()) || req.apcerCiUpper() < req.apcer() || req.apcerCiUpper() > MAX_ALLOWED_APCER_CI_UPPER) {
            throw new BadRequestException("Evaluation gate rejected: apcerCiUpper invalid or exceeds ceiling " + MAX_ALLOWED_APCER_CI_UPPER);
        }

        gateRepository.deactivateAllForProject(projectId);

        BiometricActivationGate gate = new BiometricActivationGate();
        gate.setProject(project);
        gate.setEvaluationRunId(runId);
        gate.setDatasetIdentity(req.datasetIdentity().trim());
        gate.setAuthorityKeyId(req.authorityKeyId().trim());
        gate.setAttestationSignature(req.attestationSignatureBase64().trim());
        gate.setPayloadDigestSha256(payloadDigestSha256);
        gate.setModelVersion(req.modelVersion().trim());
        gate.setCalibrationVersion(req.calibrationVersion().trim());
        gate.setCalibrationOrigin(req.calibrationOrigin().trim());
        gate.setModelArtifactSha256(req.modelArtifactSha256().trim().toLowerCase(Locale.ROOT));
        gate.setReportSha256(req.reportSha256().trim().toLowerCase(Locale.ROOT));
        gate.setTotalComparisons(req.totalComparisons());
        gate.setBonaFideCount(req.bonaFideCount());
        gate.setAttackCount(req.attackCount());
        gate.setApcer(req.apcer());
        gate.setBpcer(req.bpcer());
        gate.setApcerCiUpper(req.apcerCiUpper());
        gate.setDatasetDisjointVerified(true);
        gate.setRegisteredBy(actorUserId);
        gate.setEvaluatedAt(evaluatedAt);
        gate.setExpiresAt(expiresAt);
        gate.setActive(true);
        gate = gateRepository.save(gate);

        SecurityEvent ev = new SecurityEvent(
                project, actor,
                "EVALUATION_GATE_REGISTERED",
                "Registered signed ISO/IEC 30107-3 Stage 4.5 evaluation gate (runId="
                        + runId + ", authorityKey=" + gate.getAuthorityKeyId()
                        + ", N=" + gate.getTotalComparisons() + ", APCER=" + gate.getApcer()
                        + ", BPCER=" + gate.getBpcer() + ", modelSha256=" + gate.getModelArtifactSha256() + ")",
                "INFO",
                "127.0.0.1", "Policy Admin API");
        securityEventRepository.save(ev);

        return new EvaluationGateResponse(
                gate.getId(), projectId, gate.getEvaluationRunId(), gate.getDatasetIdentity(),
                gate.getModelVersion(), gate.getCalibrationVersion(),
                gate.getCalibrationOrigin(), gate.getModelArtifactSha256(), gate.getReportSha256(),
                gate.getTotalComparisons(), gate.getApcer(), gate.getBpcer(), gate.getApcerCiUpper(),
                gate.isDatasetDisjointVerified(), gate.getEvaluatedAt(), gate.getExpiresAt(),
                gate.getAuthorityKeyId(), gate.getPayloadDigestSha256(), gate.isActive());
    }

    @Transactional
    public BiometricPolicyResponse updateBiometricPolicy(
            UUID projectId,
            UUID actorUserId,
            BiometricPolicyUpdateRequest req,
            BiometricRiskFusionEngine fusionEngine,
            TrackBPadProperties trackBProps,
            String ipAddress,
            String userAgent) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found: " + projectId));
        AuthenticationPolicy policy = policyRepository.findByProjectId(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Policy not found for project: " + projectId));
        User actor = userRepository.findById(actorUserId)
                .orElseThrow(() -> new ResourceNotFoundException("Actor user not found: " + actorUserId));

        if (req.policyMode() != null && !req.policyMode().isBlank()) {
            policy.setPolicyMode(req.policyMode().trim().toUpperCase(Locale.ROOT));
        }
        if (req.requireLiveness() != null) {
            policy.setRequireLiveness(req.requireLiveness());
        }
        if (req.allowPasswordFallback() != null) {
            policy.setAllowPasswordFallback(req.allowPasswordFallback());
        }
        if (req.lockoutThreshold() != null && req.lockoutThreshold() > 0) {
            policy.setLockoutThreshold(req.lockoutThreshold());
        }
        if (req.sessionDurationMinutes() != null && req.sessionDurationMinutes() > 0) {
            policy.setSessionDurationMinutes(req.sessionDurationMinutes());
        }
        if (req.faceMatchThreshold() != null) {
            policy.setFaceMatchThreshold(req.faceMatchThreshold());
        }
        if (req.faceConfidencePolicy() != null && !req.faceConfidencePolicy().isBlank()) {
            policy.setFaceConfidencePolicy(req.faceConfidencePolicy().trim().toUpperCase(Locale.ROOT));
        }
        if (req.faceAntiSpoofingMode() != null && !req.faceAntiSpoofingMode().isBlank()) {
            policy.setFaceAntiSpoofingMode(req.faceAntiSpoofingMode().trim().toUpperCase(Locale.ROOT));
        }
        if (req.padMinLivenessScore() != null) {
            policy.setPadMinLivenessScore(req.padMinLivenessScore());
        }
        if (req.padActionCount() != null) {
            policy.setPadActionCount(req.padActionCount());
        }

        boolean wasStandalone = policy.isAllowFaceStandalone();
        boolean targetStandalone = req.allowFaceStandalone() != null ? req.allowFaceStandalone() : wasStandalone;

        if (!targetStandalone) {
            policy.setAllowFaceStandalone(false);
            policy = policyRepository.save(policy);
            if (wasStandalone) {
                securityEventRepository.save(new SecurityEvent(
                        project, actor,
                        "STANDALONE_BIOMETRICS_DISABLED",
                        "Standalone facial authentication reverted to allow_face_standalone=false by administrator",
                        "MEDIUM", ipAddress, userAgent));
            }
            return toBiometricPolicyResponse(policy);
        }

        // Strict Fail-Closed Stage 4.5 Activation Guard
        List<String> unmet = evaluateStandalonePreconditions(projectId, policy, req, fusionEngine, trackBProps);
        if (!unmet.isEmpty()) {
            String summary = "Blocked standalone face activation: " + String.join("; ", unmet);
            persistBlockedAuditEvent(projectId, actorUserId, summary, ipAddress, userAgent);
            throw new StandaloneActivationGateException("STANDALONE_ACTIVATION_GATE_UNMET", summary, unmet);
        }

        Instant now = Instant.now();
        policy.setAllowFaceStandalone(true);
        policy.setStandaloneRiskDisclaimerAccepted(true);
        policy.setStandaloneDisclaimerVersion(
                (req.disclaimerVersion() != null && !req.disclaimerVersion().isBlank())
                        ? req.disclaimerVersion().trim()
                        : DEFAULT_DISCLAIMER_VERSION);
        policy.setStandaloneActivatedAt(now);
        policy.setStandaloneActivatedBy(actorUserId);
        policy = policyRepository.save(policy);

        if (!wasStandalone) {
            log.warn("CRITICAL SECURITY AUDIT: Standalone biometrics enabled on project {} by admin {}", projectId, actorUserId);
            securityEventRepository.save(new SecurityEvent(
                    project, actor,
                    "STANDALONE_BIOMETRICS_ENABLED",
                    "Standalone facial authentication activated (mode=" + policy.getFaceAntiSpoofingMode()
                            + ", disclaimerVersion=" + policy.getStandaloneDisclaimerVersion()
                            + ", calibrationOrigin=" + fusionEngine.getParameters().calibrationOrigin() + ")",
                    "CRITICAL", ipAddress, userAgent));
        }

        return toBiometricPolicyResponse(policy);
    }

    @Transactional(readOnly = true)
    public BiometricPolicyResponse getBiometricPolicy(UUID projectId) {
        AuthenticationPolicy policy = policyRepository.findByProjectId(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Policy not found for project: " + projectId));
        return toBiometricPolicyResponse(policy);
    }

    /**
     * Defense-in-depth runtime verification executed prior to issuing any standalone
     * face session token. Prevents DB flag tampering or stale calibration from granting sessions.
     */
    @Transactional(readOnly = true)
    public boolean isRuntimeStandaloneEligible(
            UUID projectId,
            AuthenticationPolicy policy,
            BiometricRiskFusionEngine fusionEngine,
            TrackBPadProperties trackBProps) {
        if (policy == null || !policy.isAllowFaceStandalone() || !policy.isStandaloneRiskDisclaimerAccepted()) {
            return false;
        }
        return collectRuntimePreconditions(projectId, policy, fusionEngine, trackBProps).isEmpty();
    }

    public Optional<BiometricActivationGate> findValidActiveGate(UUID projectId) {
        return gateRepository.findTopByProjectIdAndActiveTrueAndExpiresAtAfterOrderByEvaluatedAtDesc(
                        projectId, Instant.now())
                .filter(this::verifyPersistedGateIntegrity);
    }

    private boolean verifyPersistedGateIntegrity(BiometricActivationGate g) {
        if (evaluationAuthorityKeyRegistry == null
                || g.getEvaluationRunId() == null || g.getEvaluationRunId().isBlank()
                || g.getDatasetIdentity() == null || g.getDatasetIdentity().isBlank()
                || g.getAuthorityKeyId() == null || g.getAuthorityKeyId().isBlank()
                || g.getAttestationSignature() == null || g.getAttestationSignature().isBlank()
                || g.getPayloadDigestSha256() == null || g.getPayloadDigestSha256().isBlank()) {
            log.warn("Fail-closed Stage 4.5 guard: gate {} lacks valid signed attestation metadata", g.getId());
            return false;
        }
        try {
            byte[] canonical = EvaluationGateAttestationCodec.canonicalBytes(
                    g.getProject().getId(),
                    g.getEvaluationRunId(),
                    g.getDatasetIdentity(),
                    g.getModelVersion(),
                    g.getCalibrationVersion(),
                    g.getCalibrationOrigin(),
                    g.getModelArtifactSha256(),
                    g.getReportSha256(),
                    g.getTotalComparisons(),
                    g.getBonaFideCount(),
                    g.getAttackCount(),
                    g.getApcer(),
                    g.getBpcer(),
                    g.getApcerCiUpper(),
                    g.isDatasetDisjointVerified(),
                    g.getEvaluatedAt(),
                    g.getExpiresAt());
            String recomputedDigest = EvaluationGateAttestationCodec.digestSha256Hex(canonical);
            if (!recomputedDigest.equalsIgnoreCase(g.getPayloadDigestSha256())) {
                log.warn("Fail-closed Stage 4.5 guard: gate {} canonical digest mismatch (possible tampering)", g.getId());
                return false;
            }
            evaluationAuthorityKeyRegistry.verifyDetachedSignature(
                    g.getAuthorityKeyId(), canonical, g.getAttestationSignature());
            return true;
        } catch (RuntimeException ex) {
            log.warn("Fail-closed Stage 4.5 guard: persisted gate {} signature check failed ({})",
                    g.getId(), ex.getMessage());
            return false;
        }
    }

    private void persistAttestationRejectedAudit(
            UUID projectId,
            UUID actorUserId,
            String description,
            String reasonCode) {
        requiresNewAuditTx.executeWithoutResult(status -> {
            Project project = projectRepository.findById(projectId).orElse(null);
            User actor = userRepository.findById(actorUserId).orElse(null);
            if (project != null) {
                SecurityEvent event = new SecurityEvent(
                        project, actor,
                        "EVALUATION_GATE_ATTESTATION_REJECTED",
                        description,
                        "HIGH",
                        "127.0.0.1", "Policy Admin API");
                event.setMetadataJson("{\"reasonCode\":\"" + reasonCode + "\"}");
                securityEventRepository.save(event);
            }
        });
    }

    private List<String> evaluateStandalonePreconditions(
            UUID projectId,
            AuthenticationPolicy policy,
            BiometricPolicyUpdateRequest req,
            BiometricRiskFusionEngine fusionEngine,
            TrackBPadProperties trackBProps) {
        List<String> unmet = new ArrayList<>(collectRuntimePreconditions(projectId, policy, fusionEngine, trackBProps));
        if (!Boolean.TRUE.equals(req.riskDisclaimerAccepted())
                || !REQUIRED_DISCLAIMER_ACK.equals(req.disclaimerAcknowledgement())) {
            unmet.add("Informed risk disclaimer acknowledgement missing (must accept and match " + REQUIRED_DISCLAIMER_ACK + ")");
        }
        return unmet;
    }

    private List<String> collectRuntimePreconditions(
            UUID projectId,
            AuthenticationPolicy policy,
            BiometricRiskFusionEngine fusionEngine,
            TrackBPadProperties trackBProps) {
        List<String> unmet = new ArrayList<>();
        if (!policy.isRequireLiveness()) {
            unmet.add("requireLiveness must be true");
        }
        String mode = policy.getFaceAntiSpoofingMode() != null
                ? policy.getFaceAntiSpoofingMode().toUpperCase(Locale.ROOT)
                : "";
        if (!ALLOWED_STANDALONE_PAD_MODES.contains(mode)) {
            unmet.add("faceAntiSpoofingMode must be ACTIVE_CHALLENGE or HYBRID (was " + mode + ")");
        }
        if (!"HIGH_ASSURANCE".equalsIgnoreCase(policy.getFaceConfidencePolicy())) {
            unmet.add("faceConfidencePolicy must be HIGH_ASSURANCE");
        }
        if (policy.getPadMinLivenessScore() < MIN_STANDALONE_PAD_SCORE) {
            unmet.add("padMinLivenessScore must be >= " + MIN_STANDALONE_PAD_SCORE);
        }
        if (policy.getPadActionCount() < MIN_STANDALONE_ACTION_COUNT) {
            unmet.add("padActionCount must be >= " + MIN_STANDALONE_ACTION_COUNT);
        }
        String calOrigin = (fusionEngine != null && fusionEngine.getParameters() != null)
                ? fusionEngine.getParameters().calibrationOrigin()
                : UNVERIFIED_CALIBRATION_ORIGIN;
        if (calOrigin == null || calOrigin.isBlank() || UNVERIFIED_CALIBRATION_ORIGIN.equalsIgnoreCase(calOrigin)) {
            unmet.add("Risk fusion model lacks held-out empirical calibration (calibrationOrigin=" + calOrigin + ")");
        }
        if (trackBProps == null || !trackBProps.isEnabled()
                || trackBProps.getModelArtifactSha256() == null
                || !HEX64.matcher(trackBProps.getModelArtifactSha256().trim()).matches()) {
            unmet.add("Track B ML passive PAD must be enabled with pinned 64-hex ONNX artifact digest");
        }
        Optional<BiometricActivationGate> gateOpt = findValidActiveGate(projectId);
        if (gateOpt.isEmpty()) {
            unmet.add("No active non-expired Stage 4.5 statistical evaluation gate (>= 30,000 comparisons)");
        } else if (trackBProps != null && trackBProps.getModelArtifactSha256() != null
                && !trackBProps.getModelArtifactSha256().trim().equalsIgnoreCase(gateOpt.get().getModelArtifactSha256())) {
            unmet.add("Pinned Track B modelArtifactSha256 does not match active statistical evaluation gate");
        }
        return unmet;
    }

    private void persistBlockedAuditEvent(
            UUID projectId,
            UUID actorUserId,
            String description,
            String ipAddress,
            String userAgent) {
        requiresNewAuditTx.executeWithoutResult(status -> {
            Project project = projectRepository.findById(projectId).orElse(null);
            User actor = userRepository.findById(actorUserId).orElse(null);
            if (project != null) {
                securityEventRepository.save(new SecurityEvent(
                        project, actor,
                        "STANDALONE_BIOMETRICS_ACTIVATION_BLOCKED",
                        description,
                        "HIGH",
                        ipAddress,
                        userAgent));
            }
        });
    }

    private BiometricPolicyResponse toBiometricPolicyResponse(AuthenticationPolicy p) {
        Optional<BiometricActivationGate> gate = findValidActiveGate(p.getProject().getId());
        return new BiometricPolicyResponse(
                p.getId(),
                p.getProject().getId(),
                p.getPolicyMode(),
                p.isRequireLiveness(),
                p.isAllowPasswordFallback(),
                p.getLockoutThreshold(),
                p.getSessionDurationMinutes(),
                p.getFaceMatchThreshold(),
                p.getFaceConfidencePolicy(),
                p.isAllowFaceStandalone(),
                p.getFaceAntiSpoofingMode(),
                p.getPadMinLivenessScore(),
                p.getPadActionCount(),
                p.isStandaloneRiskDisclaimerAccepted(),
                p.getStandaloneDisclaimerVersion(),
                p.getStandaloneActivatedAt(),
                p.getStandaloneActivatedBy(),
                gate.isPresent(),
                gate.map(BiometricActivationGate::getTotalComparisons).orElse(null),
                gate.map(BiometricActivationGate::getExpiresAt).orElse(null),
                p.getUpdatedAt()
        );
    }
}
