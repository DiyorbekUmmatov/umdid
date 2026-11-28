package uz.umd.id.security.risk;

/**
 * Thrown when Phase 5 policy enforcement or Security Risk Engine escalates a login
 * (e.g. HIGH/CRITICAL risk under ADVANCED policy or password attempt under HIGH_SECURITY)
 * and requires phishing-resistant MFA step-up (such as FIDO2 Passkey).
 */
public class StepUpAuthenticationRequiredException extends RuntimeException {

    private final String errorCode;
    private final int riskScore;
    private final String riskLevel;

    public StepUpAuthenticationRequiredException(String errorCode, int riskScore, String riskLevel, String message) {
        super(message);
        this.errorCode = errorCode;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getRiskLevel() {
        return riskLevel;
    }
}
