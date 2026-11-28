package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.ApiException;

/**
 * Thrown when atomic Step 7 PostgreSQL fenced completion returns 0 updated rows,
 * forcing immediate TransactionTemplate rollback and rejecting stale/expired workers (HTTP 503).
 */
public class StaleLeaseFencingException extends ApiException {

    public StaleLeaseFencingException(String message) {
        super(message);
    }
}
