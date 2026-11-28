package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.ApiException;

/**
 * Exception thrown when bounded stream decoding or slot acquisition aborts
 * at a cooperative interruption or deadline checkpoint.
 */
public class StreamInterruptedException extends ApiException {

    public StreamInterruptedException(String message) {
        super(message);
    }

    public StreamInterruptedException(String message, Throwable cause) {
        super(message, cause);
    }
}
