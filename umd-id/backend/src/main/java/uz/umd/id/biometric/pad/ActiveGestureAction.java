package uz.umd.id.biometric.pad;

import java.util.Map;

public record ActiveGestureAction(
        ActiveGesturePrompt prompt,
        long timestampMs,
        double confidence,
        Map<String, Double> metrics
) {
    public ActiveGestureAction {
        if (metrics == null) {
            metrics = Map.of();
        } else {
            metrics = Map.copyOf(metrics);
        }
    }
}
