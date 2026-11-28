package uz.umd.id.auth;

import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the fail-closed default {@link PasswordResetDeliveryChannel} unless an explicit
 * verified out-of-band email/delivery adapter bean is registered.
 */
@Configuration
public class AuthDeliveryConfiguration {

    @Bean
    @ConditionalOnMissingBean(PasswordResetDeliveryChannel.class)
    public PasswordResetDeliveryChannel defaultPasswordResetDeliveryChannel() {
        return new FailClosedPasswordResetDeliveryChannel();
    }
}
