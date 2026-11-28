package uz.umd.id.auth;

import java.time.Instant;
import java.util.UUID;

/**
 * Fail-closed default delivery channel used whenever no verified email/notification integration
 * is configured. Rejects reset issuance explicitly without generating or disclosing plaintext tokens.
 */
public class FailClosedPasswordResetDeliveryChannel implements PasswordResetDeliveryChannel {

    @Override
    public boolean isConfigured() {
        return false;
    }

    @Override
    public void deliverPasswordReset(UUID projectId, UUID userId, String email, String rawResetToken, Instant expiresAt) {
        throw new PasswordResetDeliveryUnavailableException(
                "Password reset delivery channel is not configured; out-of-band token delivery is unavailable. "
                        + "Use emergency backup recovery codes or contact your administrator."
        );
    }
}
