package uz.umd.id.biometric.pipeline;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class FeatureExtractor {

    private static final Logger log = LoggerFactory.getLogger(FeatureExtractor.class);
    
    /**
     * Minimum acceptable component variance of embedding vector components.
     * 
     * Mathematical Definition:
     * This method computes the population variance across the d components of the vector:
     *   sigma^2 = (1 / d) * sum_{i=1}^d (v_i - mu)^2  (using division by d, population variance)
     * 
     * Theoretical Maximum:
     * For any 128-d L2-normalized vector (||v||_2 = 1.0), the component variance is strictly
     * bounded by:
     *   sigma_max^2 = 1 / d = 1 / 128 = 0.0078125 (achieved when mean component mu = 0).
     * For unit-normalized embeddings with near-zero mean (|mu| <= 0.02), component variance lies in [0.0065, 0.0078125].
     * 
     * Note on 0.0120 & Normalization Order:
     * Values > 0.0078125 (such as 0.0120) can only occur on raw unnormalized vectors (||v||_2 > 1.0).
     * Since normalization occurs after this variance check, raw unnormalized vectors may exceed 0.0078125.
     * Describing 0.0120 as applying to unit-normalized vectors is mathematically impossible.
     * 
     * A threshold of 1e-4 effectively identifies degenerate constant/flat vectors without rejecting real facial data.
     */
    private static final double MIN_FEATURE_VARIANCE = 1e-4;

    /**
     * Validates raw feature vector, ensures minimum sample variance across dimensions
     * (rejecting flat, constant, or degenerate vectors), and applies strict L2 unit-sphere normalization.
     */
    public FeatureExtractionResult extract(double[] rawVector, String modelVersion) {
        if (rawVector == null || rawVector.length < 64) {
            String msg = rawVector == null ? "Missing biometric feature vector" : "Insufficient feature vector dimensions: " + rawVector.length + " (minimum 64)";
            log.warn("Feature extraction rejected: {}", msg);
            return FeatureExtractionResult.failure(modelVersion, msg);
        }

        double variance = calculateVariance(rawVector);
        if (variance < MIN_FEATURE_VARIANCE) {
            log.warn("Feature extraction rejected: Degenerate sample with variance {} below threshold {}", variance, MIN_FEATURE_VARIANCE);
            return FeatureExtractionResult.failure(modelVersion, "Degenerate biometric sample: insufficient feature vector variance across dimensions (constant or flat vector)");
        }

        // L2 Unit-Sphere Normalization: v_norm = v / ||v||_2
        double norm = calculateL2Norm(rawVector);
        if (norm < 1e-6) {
            return FeatureExtractionResult.failure(modelVersion, "Degenerate zero-magnitude feature vector");
        }

        double[] normalized = new double[rawVector.length];
        for (int i = 0; i < rawVector.length; i++) {
            normalized[i] = rawVector[i] / norm;
        }

        return FeatureExtractionResult.success(normalized, variance, modelVersion);
    }

    public static double calculateVariance(double[] vector) {
        double sum = 0.0;
        for (double v : vector) {
            sum += v;
        }
        double mean = sum / vector.length;

        double sumSq = 0.0;
        for (double v : vector) {
            sumSq += (v - mean) * (v - mean);
        }
        return sumSq / vector.length;
    }

    public static double calculateL2Norm(double[] vector) {
        double sumSquares = 0.0;
        for (double v : vector) {
            sumSquares += v * v;
        }
        return Math.sqrt(sumSquares);
    }
}
