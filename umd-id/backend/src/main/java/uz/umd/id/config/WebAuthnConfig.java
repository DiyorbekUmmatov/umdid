package uz.umd.id.config;

import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.data.client.Origin;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.Collections;
import java.util.Set;

@Configuration
public class WebAuthnConfig {

    @Value("${app.webauthn.rp-id:localhost}")
    private String rpId;

    @Value("${app.webauthn.origin:http://localhost:3000}")
    private String origin;

    @Bean
    public WebAuthnManager webAuthnManager() {
        return WebAuthnManager.createNonStrictWebAuthnManager();
    }

    @Bean
    public Set<Origin> allowedOrigins() {
        return Collections.singleton(new Origin(origin));
    }

    public String getRpId() {
        return rpId;
    }

    public String getOrigin() {
        return origin;
    }
}
