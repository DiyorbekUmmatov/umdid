package uz.umd.id.biometric.policy;

/**
 * Thrown when Stage 4.5 statistical evaluation-gate submission fails detached Ed25519
 * signature verification, trusted key pinning, key revocation, or replay protection.
 */
public class EvaluationGateSignatureException extends RuntimeException {

    private final String errorCode;

    public EvaluationGateSignatureException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }
}
