package uz.umd.id.biometric.pad;

import java.util.List;
import java.util.Objects;
import java.util.Set;

public record PadProviderDescriptor(
        String providerId,
        String providerVersion,
        String algorithmVersion,
        String modelVersion,
        String calibrationVersion,
        String providerConfigurationVersion,
        Set<PadCapability> supportedCapabilities,
        Set<MediaFormat> supportedInputFormats,
        Set<EvaluationMode> supportedEvaluationModes,
        List<String> declaredLimitations
) {
    public PadProviderDescriptor {
        Objects.requireNonNull(providerId, "providerId must not be null");
        Objects.requireNonNull(providerVersion, "providerVersion must not be null");
        Objects.requireNonNull(algorithmVersion, "algorithmVersion must not be null");
        Objects.requireNonNull(providerConfigurationVersion, "providerConfigurationVersion must not be null");
        supportedCapabilities = Set.copyOf(supportedCapabilities);
        supportedInputFormats = Set.copyOf(supportedInputFormats);
        supportedEvaluationModes = Set.copyOf(supportedEvaluationModes);
        declaredLimitations = List.copyOf(declaredLimitations != null ? declaredLimitations : List.of());
    }
}
