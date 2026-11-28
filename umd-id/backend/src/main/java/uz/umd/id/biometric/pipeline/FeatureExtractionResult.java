package uz.umd.id.biometric.pipeline;

public record FeatureExtractionResult(
        boolean success,
        double[] featureVector,
        int dimensions,
        double sampleVariance,
        String modelVersion,
        String failureReason
) {
    /**
     * Backward-compatible accessor for callers expecting the legacy 'entropy' method name.
     */
    public double entropy() {
        return sampleVariance;
    }

    public static FeatureExtractionResult success(double[] vector, double sampleVariance, String modelVersion) {
        return new FeatureExtractionResult(true, vector, vector.length, sampleVariance, modelVersion, null);
    }

    public static FeatureExtractionResult failure(String modelVersion, String reason) {
        return new FeatureExtractionResult(false, null, 0, 0.0, modelVersion, reason);
    }
}
