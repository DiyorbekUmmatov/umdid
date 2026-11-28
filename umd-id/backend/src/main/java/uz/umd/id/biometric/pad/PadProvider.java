package uz.umd.id.biometric.pad;

/**
 * PadProvider
 * Core SPI interface for Presentation Attack Detection providers.
 * Evaluates presentation attack characteristics and returns descriptive advisory results.
 * MUST NOT authorize user sessions or issue access tokens.
 */
public interface PadProvider {

    PadProviderDescriptor getDescriptor();

    PadProviderHealth checkHealth();

    PadAssessmentResult evaluate(PadAssessmentRequest request);
}
