package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.ApiException;

/**
 * Thrown when Track A decoder or evaluator exceeds its bounded 1,500 ms deadline (HTTP 504).
 */
public class ProviderTimeoutException extends ApiException {

    public ProviderTimeoutException(String message) {
        super(message);
    }

    public ProviderTimeoutException(String message, Throwable cause) {
        super(message, cause);
    }
}
