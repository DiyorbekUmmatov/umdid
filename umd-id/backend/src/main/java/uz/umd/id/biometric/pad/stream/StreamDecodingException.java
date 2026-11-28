package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.BadRequestException;

/**
 * Exception thrown when Stage 4.3 stream containers or baseline SOF0 JPEGs
 * violate syntactic, structural, dimension, or framing invariants (mapped to HTTP 400).
 */
public class StreamDecodingException extends BadRequestException {

    private final String errorCode;

    public StreamDecodingException(String message) {
        this("MALFORMED_PAYLOAD_FORMAT", message);
    }

    public StreamDecodingException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode != null ? errorCode : "MALFORMED_PAYLOAD_FORMAT";
    }

    public String getErrorCode() {
        return errorCode;
    }
}
