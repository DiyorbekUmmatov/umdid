package uz.umd.id.biometric.fusion;

import uz.umd.id.biometric.pad.PadAssessmentResult;
import uz.umd.id.biometric.pad.stream.StreamProvenanceService;
import uz.umd.id.entity.AuthenticationPolicy;

import java.util.Objects;

/**
 * Strongly typed contracts for Stage 4.4 Joint Risk Fusion, Mahalanobis
 * Out-of-Distribution gating, and missing-signal fail-closed routing.
 */
public final class RiskFusionContract {

    private RiskFusionContract() {}

    public enum RiskDecision {
        AUTHORIZED_HIGH_ASSURANCE,
        STEP_UP_REQUIRED,
        REJECTED
    }

    /**
     * Joint calibration parameters over x = [faceSimilarity s, passiveCalibratedProb p, opticalFlow c]^T.
     * Note: Default parameters represent design-target weights prior to empirical Stage 4.5 fitting
     * and explicitly declare their calibrationOrigin.
     */
    public record JointFusionModelParameters(
            String modelVersion,
            String calibrationOrigin,
            double[] mu,
            double[][] invCov,
            double[] linearWeights,
            double[][] interactionMatrix,
            double bias
    ) {
        public JointFusionModelParameters {
            Objects.requireNonNull(modelVersion, "modelVersion must not be null");
            Objects.requireNonNull(calibrationOrigin, "calibrationOrigin must not be null");
            validateVector3(mu, "mu");
            validateVector3(linearWeights, "linearWeights");
            validateMatrix3(invCov, "invCov");
            validateMatrix3(interactionMatrix, "interactionMatrix");
            if (!Double.isFinite(bias)) {
                throw new IllegalArgumentException("bias must be finite");
            }
        }

        public static JointFusionModelParameters designDefault() {
            return new JointFusionModelParameters(
                    "joint-platt-mahalanobis-v1",
                    "DESIGN_TARGET_UNVERIFIED_CORPUS",
                    new double[]{0.86d, 0.90d, 0.78d},
                    new double[][]{
                            {65.0d, -18.0d, -10.0d},
                            {-18.0d, 70.0d, -14.0d},
                            {-10.0d, -14.0d, 45.0d}
                    },
                    new double[]{5.20d, 4.80d, 2.40d},
                    new double[][]{
                            {0.80d, 0.95d, 0.35d},
                            {0.95d, 0.70d, 0.45d},
                            {0.35d, 0.45d, 0.30d}
                    },
                    -9.00d
            );
        }

        private static void validateVector3(double[] v, String name) {
            if (v == null || v.length != 3) {
                throw new IllegalArgumentException(name + " must have length 3");
            }
            for (double d : v) {
                if (!Double.isFinite(d)) {
                    throw new IllegalArgumentException(name + " must contain only finite values");
                }
            }
        }

        private static void validateMatrix3(double[][] m, String name) {
            if (m == null || m.length != 3) {
                throw new IllegalArgumentException(name + " must be 3x3");
            }
            for (double[] row : m) {
                if (row == null || row.length != 3) {
                    throw new IllegalArgumentException(name + " must be 3x3");
                }
                for (double d : row) {
                    if (!Double.isFinite(d)) {
                        throw new IllegalArgumentException(name + " must contain only finite values");
                    }
                }
            }
        }
    }

    public record RiskFusionInput(
            Double faceSimilarityScore,
            PadAssessmentResult passiveMlResult,
            PadAssessmentResult passiveDspTelemetry,
            Double opticalFlowNormalizedScore,
            boolean activeLivenessVerified,
            StreamProvenanceService.DownstreamVerificationRequest streamEvidence,
            AuthenticationPolicy policy
    ) {
    }

    public record RiskFusionAssessment(
            RiskDecision decision,
            boolean standaloneAuthorized,
            double jointPosteriorProbability,
            Double mahalanobisDistance,
            String reasonCode,
            String reasonMessage,
            String fusionModelVersion,
            String calibrationOrigin,
            boolean missingSignalsObserved,
            boolean outOfDistribution
    ) {
    }
}
