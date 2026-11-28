package uz.umd.id.biometric.broker;

/**
 * Thrown fail-closed during disaster-recovery reconciliation if any gap in WORM manifest
 * sequences or hash-chain breaks are detected (SEC-01-H).
 */
public class RevocationHistoryIncompleteException extends RuntimeException {

    public RevocationHistoryIncompleteException(String message) {
        super(message);
    }
}
