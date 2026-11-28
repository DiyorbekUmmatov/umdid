package uz.umd.id.biometric.pad;

import java.util.List;

public record ActiveGesturePayload(
        List<ActiveGestureAction> actions,
        long durationMs,
        String clientSignature
) {
    public ActiveGesturePayload {
        actions = actions != null ? List.copyOf(actions) : List.of();
    }
}
