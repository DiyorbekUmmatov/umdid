package uz.umd.id.auth;

/**
 * Thrown when password reset is requested while no verified out-of-band delivery channel
 * (e.g., transactional email/SMTP integration) is configured, enforcing fail-closed behavior.
 */
public class PasswordResetDeliveryUnavailableException extends RuntimeException {

    private static final String ERROR_CODE = "PASSWORD_RESET_DELIVERY_UNAVAILABLE";

    public PasswordResetDeliveryUnavailableException(String message) {
        super(message);
    }

    public String getErrorCode() {
        return ERROR_CODE;
    }
}
