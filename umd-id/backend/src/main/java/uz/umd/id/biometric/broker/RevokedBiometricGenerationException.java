package uz.umd.id.biometric.broker;

/**
 * Thrown fail-closed when decryption, key release, or ACK verification targets a permanently
 * revoked or tombstoned {@code share_generation_id}, invalid identifier, or replayed ACK nonce.
 */
public class RevokedBiometricGenerationException extends RuntimeException {

    public RevokedBiometricGenerationException(String message) {
        super(message);
    }
}
