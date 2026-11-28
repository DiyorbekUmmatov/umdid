package uz.umd.id.biometric.pad;

import java.time.Instant;

public record PadProviderHealth(
        String providerId,
        HealthState state,
        long averageLatencyMs,
        double recentErrorRate,
        Instant lastEvaluatedAt,
        String operationalMessage
) {
    public enum HealthState {
        READY,
        DEGRADED,
        UNAVAILABLE,
        MISCONFIGURED,
        UNSUPPORTED
    }

    public static PadProviderHealth ready(String providerId) {
        return new PadProviderHealth(providerId, HealthState.READY, 5, 0.0, Instant.now(), "Operational");
    }
}
