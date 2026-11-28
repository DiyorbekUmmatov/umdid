package uz.umd.id.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.ApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import uz.umd.id.auth.PasswordResetDeliveryChannel;
import uz.umd.id.biometric.pad.PadProvenanceKeyRegistry;

import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies production Spring profile boots fail-closed:
 * - No dev-token controller or verification code leakage route exists
 * - Password reset fails closed without exposing devResetToken when unconfigured
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("prod")
class AudCrit001ProdProfileSecurityIntegrationTest {

    @MockBean
    private PadProvenanceKeyRegistry padProvenanceKeyRegistry;

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private PasswordResetDeliveryChannel deliveryChannel;
    @Autowired private ApplicationContext applicationContext;
    @Autowired private JdbcTemplate jdbcTemplate;

    private String testedEmail;

    @AfterEach
    void tearDown() {
        if (testedEmail != null) {
            jdbcTemplate.update("DELETE FROM recovery_attempts WHERE email_attempted = ?", testedEmail);
        }
    }

    @Test
    @DisplayName("Production profile blocks all dev token functionality and fails closed on reset delivery")
    void prodProfileBlocksDevTokensAndFailsClosed() throws Exception {
        testedEmail = "prod-verify-" + UUID.randomUUID() + "@umd.uz";
        assertFalse(deliveryChannel.isConfigured());
        assertEquals(0, applicationContext.getBeanNamesForType(Object.class).length > 0
                ? java.util.Arrays.stream(applicationContext.getBeanDefinitionNames())
                        .filter(name -> name.toLowerCase().contains("devtoken"))
                        .count()
                : -1);

        mockMvc.perform(get("/api/v1/auth/dev-tokens").param("email", "admin@umd.uz"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.latestCode").doesNotExist())
                .andExpect(jsonPath("$.code").doesNotExist());

        mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .with(r -> { r.setRemoteAddr("198.51.100.250"); return r; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", testedEmail))))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("PASSWORD_RESET_DELIVERY_UNAVAILABLE"))
                .andExpect(jsonPath("$.devResetToken").doesNotExist());
    }
}
