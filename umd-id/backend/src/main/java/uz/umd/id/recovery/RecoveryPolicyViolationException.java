package uz.umd.id.recovery;

/**
 * Thrown when a recovery workflow attempts an operation prohibited by the project's
 * mandatory security policy (e.g. password-only reset under HIGH_SECURITY or passwordless mode).
 */
public class RecoveryPolicyViolationException extends RuntimeException {

    private final String errorCode;
    private final String policyMode;

    public RecoveryPolicyViolationException(String errorCode, String policyMode, String message) {
        super(message);
        this.errorCode = errorCode;
        this.policyMode = policyMode;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public String getPolicyMode() {
        return policyMode;
    }
}
