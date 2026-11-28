package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.ApiException;

/**
 * Thrown when Track A worker queue capacity or cluster lease infrastructure is unavailable (HTTP 503).
 */
public class ProviderUnavailableException extends ApiException {

    public ProviderUnavailableException(String message) {
        super(message);
    }

    public ProviderUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
