package uz.umd.id.biometric.broker;

/**
 * Thrown fail-closed whenever the authoritative generation revocation registry or
 * WORM tombstone ledger cannot be verified (outage, timeout, or partition).
 */
public class AuthoritativeRevocationStateUnavailableException extends RuntimeException {

    public AuthoritativeRevocationStateUnavailableException(String message) {
        super(message);
    }

    public AuthoritativeRevocationStateUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
