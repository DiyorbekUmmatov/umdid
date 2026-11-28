package uz.umd.id.biometric.pipeline;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class FaceVerifier {

    private static final Logger log = LoggerFactory.getLogger(FaceVerifier.class);

    /**
     * Performs strict 1:1 biometric identity verification against an enrolled template vector.
     * Separates raw similarity calculation from policy decisions and confidence evaluation.
     */
    public FaceVerificationResult verify(
            double[] capturedVector,
            double[] enrolledVector,
            double threshold,
            String confidencePolicy,
            boolean livenessPassed) {

        if (capturedVector == null || enrolledVector == null) {
            return FaceVerificationResult.rejected(0.0, threshold, "REJECTED", "REJECTED_PAYLOAD", false, "Missing biometric vector payload");
        }

        if (capturedVector.length != enrolledVector.length) {
            return FaceVerificationResult.rejected(0.0, threshold, "REJECTED", "REJECTED_DIMENSION", false,
                    "Biometric dimension mismatch: captured=" + capturedVector.length + " vs enrolled=" + enrolledVector.length);
        }

        // 1. Calculate raw Cosine Similarity on bounded support [-1.0, 1.0]
        double rawScore = cosineSimilarity(capturedVector, enrolledVector);

        // 2. Adjust threshold if High Assurance policy is active
        double effectiveThreshold = threshold;
        if ("HIGH_ASSURANCE".equalsIgnoreCase(confidencePolicy)) {
            effectiveThreshold = Math.max(threshold, 0.82);
        }

        // 3. Classify score category tier
        // Note: These tiers are heuristic geometric score bands relative to threshold, NOT calibrated posterior probabilities.
        String scoreCategory;
        if (rawScore < effectiveThreshold) {
            if (rawScore >= Math.max(-1.0, effectiveThreshold - 0.12)) {
                scoreCategory = "LOW";
            } else {
                scoreCategory = "REJECTED";
            }
        } else {
            double highMark = Math.max(0.88, effectiveThreshold + 0.05);
            if (rawScore >= highMark) {
                scoreCategory = "HIGH";
            } else {
                scoreCategory = "MEDIUM";
            }
        }

        // 4. Liveness evaluation check (Phase 3 baseline, preparatory for Phase 4 PAD)
        if (!livenessPassed) {
            log.warn("Biometric verification rejected: Liveness check not passed (score={})", String.format("%.4f", rawScore));
            return FaceVerificationResult.rejected(rawScore, effectiveThreshold, scoreCategory, "REJECTED_LIVENESS", false,
                    "Liveness challenge failed: Face motion or presentation attack anomaly detected");
        }

        // 5. Score comparison against effective policy threshold
        boolean matched = rawScore >= effectiveThreshold;
        if (!matched) {
            log.warn("Biometric verification rejected: score {} below effective threshold {} (policy={})",
                    String.format("%.4f", rawScore), String.format("%.4f", effectiveThreshold), confidencePolicy);
            return FaceVerificationResult.rejected(rawScore, effectiveThreshold, scoreCategory, "REJECTED_LOW_SCORE", true,
                    "Biometric identity verification failed: Face features do not match enrolled identity (score below security threshold)");
        }

        log.info("Biometric verification accepted (1:1 match): score={}, threshold={}, tier={}, policy={}",
                String.format("%.4f", rawScore), String.format("%.4f", effectiveThreshold), scoreCategory, confidencePolicy);

        return FaceVerificationResult.accepted(rawScore, effectiveThreshold, scoreCategory, true);
    }

    public static double cosineSimilarity(double[] a, double[] b) {
        double dotProduct = 0.0;
        double normA = 0.0;
        double normB = 0.0;

        for (int i = 0; i < a.length; i++) {
            dotProduct += a[i] * b[i];
            normA += a[i] * a[i];
            normB += b[i] * b[i];
        }

        if (normA == 0.0 || normB == 0.0) {
            return 0.0;
        }

        double sim = dotProduct / (Math.sqrt(normA) * Math.sqrt(normB));
        return Math.max(-1.0, Math.min(1.0, sim));
    }
}
