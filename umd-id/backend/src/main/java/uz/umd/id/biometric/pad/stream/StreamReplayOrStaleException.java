package uz.umd.id.biometric.pad.stream;

import uz.umd.id.exception.UnauthorizedException;

/**
 * Thrown fail-closed when downstream Stage 4.3 stream verification fails Format V2 checks,
 * HMAC authentication, key revocation status, integrity status check, fencing token parity,
 * ceremony window, or at-most-once atomic CTE consumption (HTTP 401).
 */
public class StreamReplayOrStaleException extends UnauthorizedException {

    public StreamReplayOrStaleException(String message) {
        super(message);
    }
}
