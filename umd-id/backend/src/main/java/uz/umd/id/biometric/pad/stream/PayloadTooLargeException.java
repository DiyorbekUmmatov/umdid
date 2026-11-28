package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.ApiException;

/**
 * Exception thrown immediately when compressed stream or frame sizes exceed
 * Track A hard limits (8,388,608 bytes stream ceiling or 2,097,152 bytes per frame).
 */
public class PayloadTooLargeException extends ApiException {

    public PayloadTooLargeException(String message) {
        super(message);
    }
}
