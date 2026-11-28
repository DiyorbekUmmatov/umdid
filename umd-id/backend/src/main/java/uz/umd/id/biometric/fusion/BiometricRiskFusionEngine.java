package uz.umd.id.biometric.fusion;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import uz.umd.id.biometric.fusion.RiskFusionContract.JointFusionModelParameters;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskDecision;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskFusionAssessment;
import uz.umd.id.biometric.fusion.RiskFusionContract.RiskFusionInput;
import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.PadStatus;
import uz.umd.id.biometric.pad.stream.StreamIntegrityStatus;
import uz.umd.id.entity.AuthenticationPolicy;

import java.util.Objects;

/**
 * Stage 4.4 Multivariate Joint Risk Fusion Engine.
 * <p>
 * Security &amp; Mathematical Invariants:
 * <ul>
 *   <li>Never applies naive statistical independence multiplication across correlated biometrics.</li>
 *   <li>Never admits uncalibrated Track A DSP raw scores ({@code calibratedProbability == null}) into
 *       Bayesian log-odds inference and never imputes missing signals to 1.0 (routes to STEP_UP_REQUIRED).</li>
 *   <li>Enforces Mahalanobis out-of-distribution (OOD) gating before accepting any posterior score.</li>
 *   <li>Enforces {@code allow_face_standalone == false}: standalone login remains disabled unless policy permits.</li>
 * </ul>
 */
@Service
public class BiometricRiskFusionEngine {

    private final JointFusionModelParameters params;

    @Autowired
    public BiometricRiskFusionEngine() {
        this(JointFusionModelParameters.designDefault());
    }

    public BiometricRiskFusionEngine(JointFusionModelParameters params) {
        this.params = Objects.requireNonNull(params, "params must not be null");
    }

    public JointFusionModelParameters getParameters() {
        return params;
    }

    public RiskFusionAssessment evaluateRisk(RiskFusionInput input) {
        Objects.requireNonNull(input, "input must not be null");

        AuthenticationPolicy policy = input.policy();
        double faceMatchThreshold = policy != null ? policy.getFaceMatchThreshold() : 0.72d;
        double padMinScore = policy != null ? policy.getPadMinLivenessScore() : 0.80d;
        double stepUpLower = policy != null ? policy.getRiskStepupLowerThreshold() : 0.80d;
        double highAssurance = policy != null ? policy.getRiskHighAssuranceThreshold() : 0.999d;
        double oodThreshold = policy != null ? policy.getRiskMahalanobisOodThreshold() : 3.50d;
        boolean allowStandalone = policy != null && policy.isAllowFaceStandalone();

        // 1. Confirmed attack or active liveness / stream integrity violation -> REJECTED immediately
        if (!input.activeLivenessVerified()) {
            return rejected(0.0d, null, "ACTIVE_LIVENESS_FAILED",
                    "Server-verified active liveness ceremony failed", false, false);
        }
        if (input.streamEvidence() != null
                && input.streamEvidence().integrityStatus() != StreamIntegrityStatus.STREAM_VERIFIED) {
            return rejected(0.0d, null, "STREAM_INTEGRITY_FAILED",
                    "Verified stream evidence status is " + input.streamEvidence().integrityStatus(), false, false);
        }
        PadAssessmentResult mlPad = input.passiveMlResult();
        if (mlPad != null && mlPad.status() == PadStatus.ATTACK_DETECTED) {
            return rejected(0.0d, null, "PASSIVE_ML_ATTACK_DETECTED",
                    "Track B passive ML PAD detected presentation attack", false, false);
        }
        PadAssessmentResult dspPad = input.passiveDspTelemetry();
        if (dspPad != null && dspPad.status() == PadStatus.ATTACK_DETECTED) {
            return rejected(0.0d, null, "PASSIVE_DSP_ATTACK_DETECTED",
                    "Track A passive DSP telemetry flagged presentation attack artifact", false, false);
        }

        // 2. Hard similarity threshold reject
        Double sObj = input.faceSimilarityScore();
        if (sObj == null || !Double.isFinite(sObj)) {
            return stepUp(0.0d, null, "MISSING_FACE_SIMILARITY",
                    "Face similarity score missing or non-finite; mandatory step-up", true, false);
        }
        if (sObj < faceMatchThreshold) {
            return rejected(0.0d, null, "FACE_SIMILARITY_BELOW_THRESHOLD",
                    "Facial similarity score below configured policy threshold", false, false);
        }

        // 3. Missing-signal invariant: never substitute uncalibrated DSP for Track B P_cal, never impute 1.0
        Double pObj = (mlPad != null) ? mlPad.calibratedProbability() : null;
        if (mlPad == null || mlPad.status() != PadStatus.BONA_FIDE || pObj == null || !Double.isFinite(pObj)) {
            return stepUp(0.0d, null, "MISSING_CALIBRATED_PASSIVE_SIGNAL",
                    "Calibrated Track B passive PAD probability missing or non-bona-fide; step-up Passkey required (zero imputation)",
                    true, false);
        }
        if (pObj < padMinScore) {
            return rejected(0.0d, null, "PAD_PROBABILITY_BELOW_POLICY_MIN",
                    "Calibrated passive PAD score below policy pad_min_liveness_score", false, false);
        }

        Double cObj = input.opticalFlowNormalizedScore();
        if (cObj == null || !Double.isFinite(cObj) || cObj < 0.0d || cObj > 1.0d) {
            return stepUp(0.0d, null, "MISSING_OPTICAL_FLOW_SIGNAL",
                    "Normalized temporal optical flow score missing or invalid; mandatory step-up", true, false);
        }

        // 4. Mahalanobis Out-of-Distribution (OOD) gating over complete vector x = [s, p, c]
        double[] x = new double[]{sObj, pObj, cObj};
        double dm = computeMahalanobisDistance(x);
        if (!Double.isFinite(dm) || dm > oodThreshold) {
            return stepUp(0.0d, Double.isFinite(dm) ? dm : null, "OUT_OF_DISTRIBUTION_MAHALANOBIS",
                    "Biometric feature vector fell outside calibrated training distribution (D_M=" + dm + "); Passkey step-up required",
                    false, true);
        }

        // 5. Multivariate Joint Platt Scaling (w^T x + x^T W_inter x + b)
        double posterior = computeJointPosterior(x);
        if (!Double.isFinite(posterior) || posterior < stepUpLower) {
            return rejected(posterior, dm, "JOINT_RISK_POSTERIOR_REJECTED",
                    "Joint calibrated posterior fell below rejection bound", false, false);
        }
        if (posterior < highAssurance) {
            return stepUp(posterior, dm, "BORDERLINE_JOINT_CONFIDENCE",
                    "Joint posterior in borderline zone; WebAuthn Passkey step-up required", false, false);
        }

        // 6. Policy safeguard: allow_face_standalone = false blocks standalone auth even at high posterior
        if (!allowStandalone) {
            return stepUp(posterior, dm, "STANDALONE_DISABLED_PASSKEY_REQUIRED",
                    "High joint confidence achieved but allow_face_standalone is false; Passkey factor remains mandatory",
                    false, false);
        }

        return new RiskFusionAssessment(
                RiskDecision.AUTHORIZED_HIGH_ASSURANCE,
                true,
                posterior,
                dm,
                "JOINT_HIGH_ASSURANCE_AUTHORIZED",
                "Calibrated multi-modal posterior and Mahalanobis in-distribution check satisfied",
                params.modelVersion(),
                params.calibrationOrigin(),
                false,
                false
        );
    }

    public double computeMahalanobisDistance(double[] x) {
        double[] diff = new double[3];
        for (int i = 0; i < 3; i++) {
            diff[i] = x[i] - params.mu()[i];
        }
        double quad = quadraticForm(diff, params.invCov());
        if (!Double.isFinite(quad) || quad < 0.0d) {
            return Double.POSITIVE_INFINITY;
        }
        return Math.sqrt(quad);
    }

    public double computeJointPosterior(double[] x) {
        double z = params.bias();
        for (int i = 0; i < 3; i++) {
            z += params.linearWeights()[i] * x[i];
        }
        z += quadraticForm(x, params.interactionMatrix());
        if (z > 60.0d) {
            return 1.0d;
        }
        if (z < -60.0d) {
            return 0.0d;
        }
        return 1.0d / (1.0d + Math.exp(-z));
    }

    private static double quadraticForm(double[] v, double[][] mat) {
        double sum = 0.0d;
        for (int i = 0; i < 3; i++) {
            double rowDot = 0.0d;
            for (int j = 0; j < 3; j++) {
                rowDot += mat[i][j] * v[j];
            }
            sum += v[i] * rowDot;
        }
        return sum;
    }

    private RiskFusionAssessment stepUp(
            double posterior,
            Double dm,
            String code,
            String msg,
            boolean missing,
            boolean ood) {
        return new RiskFusionAssessment(
                RiskDecision.STEP_UP_REQUIRED,
                false,
                posterior,
                dm,
                code,
                msg,
                params.modelVersion(),
                params.calibrationOrigin(),
                missing,
                ood
        );
    }

    private RiskFusionAssessment rejected(
            double posterior,
            Double dm,
            String code,
            String msg,
            boolean missing,
            boolean ood) {
        return new RiskFusionAssessment(
                RiskDecision.REJECTED,
                false,
                posterior,
                dm,
                code,
                msg,
                params.modelVersion(),
                params.calibrationOrigin(),
                missing,
                ood
        );
    }
}
