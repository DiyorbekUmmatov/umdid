package uz.umd.id.auth;

import java.time.Instant;
import java.util.UUID;

/**
 * Out-of-band password reset token delivery contract.
 * Implementations must transmit reset tokens strictly via a verified private delivery transport
 * (e.g., authenticated SMTP/transactional email provider) and NEVER echo tokens in HTTP responses or logs.
 */
public interface PasswordResetDeliveryChannel {

    /**
     * @return true only when a verified private delivery transport is actively configured.
     */
    boolean isConfigured();

    /**
     * Delivers a password reset token out-of-band to the intended account recipient.
     */
    void deliverPasswordReset(UUID projectId, UUID userId, String email, String rawResetToken, Instant expiresAt);
}
