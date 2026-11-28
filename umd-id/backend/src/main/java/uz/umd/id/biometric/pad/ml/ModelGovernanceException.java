package uz.umd.id.biometric.pad.ml;

import uz.umd.id.biometric.pad.FailureReasonCategory;

/**
 * Unchecked fail-closed governance exception raised when ML PAD artifacts fail
 * cryptographic SHA-256 verification, model version revocation checks,
 * tenant/ceremony echo verification, or calibration invariants.
 * <p>
 * Must NEVER silently fall back to Track A heuristic evaluation.
 */
public class ModelGovernanceException extends RuntimeException {

    private final String reasonCode;
    private final FailureReasonCategory failureCategory;

    public ModelGovernanceException(String reasonCode, String message, FailureReasonCategory failureCategory) {
        super(message);
        this.reasonCode = reasonCode;
        this.failureCategory = failureCategory;
    }

    public String getReasonCode() {
        return reasonCode;
    }

    public FailureReasonCategory getFailureCategory() {
        return failureCategory;
    }
}
