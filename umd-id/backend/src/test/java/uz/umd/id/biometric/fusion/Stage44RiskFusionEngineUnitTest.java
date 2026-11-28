package uz.umd.id.biometric.fusion;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskDecision;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskFusionAssessment;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskFusionInput;
import uz.umd.id.biometric.pad.FailureReasonCategory;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.ScoreSemantics;
import uz.umd.id.biometric.pad.SignalAvailability;
import uz.umd.id.entity.AuthenticationPolicy;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit verification for Stage 4.4 {@link BiometricRiskFusionEngine}:
 * missing-signal non-imputation, uncalibrated Track A non-substitution,
 * Mahalanobis out-of-distribution gating, and standalone policy enforcement.
 */
class Stage44RiskFusionEngineUnitTest {

    private BiometricRiskFusionEngine fusionEngine;
    private AuthenticationPolicy policy;

    @BeforeEach
    void setUp() {
        fusionEngine = new BiometricRiskFusionEngine();
        policy = new AuthenticationPolicy();
        policy.setFaceMatchThreshold(0.72d);
        policy.setPadMinLivenessScore(0.80d);
        policy.setRiskStepupLowerThreshold(0.80d);
        policy.setRiskHighAssuranceThreshold(0.999d);
        policy.setRiskMahalanobisOodThreshold(3.50d);
        policy.setAllowFaceStandalone(false);
    }

    @Test
    void missingCalibratedPassiveSignalRoutesToStepUpNeverImputesOne() {
        // Track A DSP telemetry has rawScore=0.95 but calibratedProbability=null -> MUST NOT enter Bayesian fusion
        PadAssessmentResult trackADspOnly = new PadAssessmentResult(
                UUID.randomUUID(), "uz.umd.pad.passive-dsp.v1", "1.0.0", "dsp-v1", "heuristic-v1",
                PadStatus.BONA_FIDE, 0.95d, ScoreSemantics.HIGHER_IS_BONA_FIDE, null,
                SignalAvailability.COMPLETE, List.of(), FailureReasonCategory.NONE, Instant.now(), Map.of(), null);

        RiskFusionAssessment res = fusionEngine.evaluateRisk(new RiskFusionInput(
                0.91d, null, trackADspOnly, 0.85d, true, null, policy));

        assertEquals(RiskDecision.STEP_UP_REQUIRED, res.decision());
        assertFalse(res.standaloneAuthorized());
        assertTrue(res.missingSignalsObserved());
        assertEquals("MISSING_CALIBRATED_PASSIVE_SIGNAL", res.reasonCode());
    }

    @Test
    void outOfDistributionFeatureVectorTriggersMahalanobisStepUp() {
        // Extreme incongruence (high similarity 0.99 but low flow 0.05) falls far outside calibrated distribution
        PadAssessmentResult calibratedMl = bonaFideMl(0.98d);
        RiskFusionAssessment res = fusionEngine.evaluateRisk(new RiskFusionInput(
                0.99d, calibratedMl, null, 0.05d, true, null, policy));

        assertEquals(RiskDecision.STEP_UP_REQUIRED, res.decision());
        assertFalse(res.standaloneAuthorized());
        assertTrue(res.outOfDistribution());
        assertNotNull(res.mahalanobisDistance());
        assertTrue(res.mahalanobisDistance() > policy.getRiskMahalanobisOodThreshold());
        assertEquals("OUT_OF_DISTRIBUTION_MAHALANOBIS", res.reasonCode());
    }

    @Test
    void highConfidenceStaysStepUpWhileAllowFaceStandaloneFalse() {
        // Point right at calibrated centroid -> D_M = 0.0, posterior high, yet allowFaceStandalone=false blocks standalone
        PadAssessmentResult calibratedMl = bonaFideMl(0.96d);
        RiskFusionAssessment blockedStandalone = fusionEngine.evaluateRisk(new RiskFusionInput(
                0.92d, calibratedMl, null, 0.88d, true, null, policy));

        assertEquals(RiskDecision.STEP_UP_REQUIRED, blockedStandalone.decision());
        assertFalse(blockedStandalone.standaloneAuthorized());
        assertEquals("STANDALONE_DISABLED_PASSKEY_REQUIRED", blockedStandalone.reasonCode());
        assertTrue(blockedStandalone.jointPosteriorProbability() >= 0.80d);

        // Even with in-memory test flag standalone=true, must satisfy complete in-distribution high assurance
        policy.setAllowFaceStandalone(true);
        policy.setRiskHighAssuranceThreshold(0.95d);
        RiskFusionAssessment authorized = fusionEngine.evaluateRisk(new RiskFusionInput(
                0.92d, calibratedMl, null, 0.88d, true, null, policy));
        assertEquals(RiskDecision.AUTHORIZED_HIGH_ASSURANCE, authorized.decision());
        assertTrue(authorized.standaloneAuthorized());
        assertFalse(authorized.outOfDistribution());
        assertFalse(authorized.missingSignalsObserved());
    }

    @Test
    void confirmedAttackOrFailedLivenessRejectsImmediately() {
        PadAssessmentResult spoofMl = new PadAssessmentResult(
                UUID.randomUUID(), "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "onnx-v1", "2.1.0",
                PadStatus.ATTACK_DETECTED, -3.5d, ScoreSemantics.HIGHER_IS_BONA_FIDE, 0.02d,
                SignalAvailability.COMPLETE, List.of(), FailureReasonCategory.NONE, Instant.now(), Map.of(), null);

        RiskFusionAssessment spoofRes = fusionEngine.evaluateRisk(new RiskFusionInput(
                0.90d, spoofMl, null, 0.80d, true, null, policy));
        assertEquals(RiskDecision.REJECTED, spoofRes.decision());
        assertEquals("PASSIVE_ML_ATTACK_DETECTED", spoofRes.reasonCode());

        RiskFusionAssessment activeFailRes = fusionEngine.evaluateRisk(new RiskFusionInput(
                0.90d, bonaFideMl(0.92d), null, 0.80d, false, null, policy));
        assertEquals(RiskDecision.REJECTED, activeFailRes.decision());
        assertEquals("ACTIVE_LIVENESS_FAILED", activeFailRes.reasonCode());
    }

    private static PadAssessmentResult bonaFideMl(double calibratedProb) {
        return new PadAssessmentResult(
                UUID.randomUUID(), "uz.umd.pad.passive-ml-sidecar.v1", "1.0.0", "onnx-v1", "2.1.0",
                PadStatus.BONA_FIDE, 2.8d, ScoreSemantics.HIGHER_IS_BONA_FIDE, calibratedProb,
                SignalAvailability.COMPLETE, List.of(), FailureReasonCategory.NONE, Instant.now(), Map.of(), null);
    }
}
