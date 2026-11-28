package uz.umd.id.biometric.policy;

import java.util.List;

/**
 * Thrown fail-closed (HTTP 409) when an administrator attempts to enable
 * {@code allow_face_standalone = true} without satisfying Stage 4.5 PAD,
 * empirical calibration, statistical evaluation, and risk-disclaimer gates.
 */
public class StandaloneActivationGateException extends RuntimeException {

    private final String errorCode;
    private final List<String> unmetPreconditions;

    public StandaloneActivationGateException(String errorCode, String message, List<String> unmetPreconditions) {
        super(message);
        this.errorCode = errorCode != null ? errorCode : "STANDALONE_ACTIVATION_GATE_UNMET";
        this.unmetPreconditions = unmetPreconditions != null ? List.copyOf(unmetPreconditions) : List.of();
    }

    public String getErrorCode() {
        return errorCode;
    }

    public List<String> getUnmetPreconditions() {
        return unmetPreconditions;
    }
}
