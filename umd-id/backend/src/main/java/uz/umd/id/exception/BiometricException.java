package uz.umd.id.exception;

public class BiometricException extends ApiException {
    public BiometricException(String message) {
        super(message);
    }

    public BiometricException(String message, Throwable cause) {
        super(message, cause);
    }
}
