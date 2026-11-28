package uz.umd.id.recovery;

/**
 * Thrown when recovery attempts exceed abuse rate limits (HTTP 429).
 */
public class RecoveryRateLimitException extends RuntimeException {

    private final long retryAfterSeconds;
    private final String scope;

    public RecoveryRateLimitException(String scope, long retryAfterSeconds, String message) {
        super(message);
        this.scope = scope;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }

    public String getScope() {
        return scope;
    }
}
