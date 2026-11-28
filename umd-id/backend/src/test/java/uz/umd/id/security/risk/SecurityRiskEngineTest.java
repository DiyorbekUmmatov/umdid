package uz.umd.id.security.risk;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.LoginHistory;
import uz.umd.id.entity.TrustedDevice;
import uz.umd.id.entity.User;
import uz.umd.id.security.risk.SecurityRiskEngine.RiskAssessment;
import uz.umd.id.security.risk.SecurityRiskEngine.RiskEvaluationContext;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class SecurityRiskEngineTest {

    private final SecurityRiskEngine engine = new SecurityRiskEngine();

    @Test
    @DisplayName("Known trusted device on matching IP subnet evaluates as LOW risk and allows")
    void testTrustedDeviceBaselineLowRisk() {
        User user = new User("user@umd.uz", null, "hash");
        TrustedDevice td = new TrustedDevice();
        td.setDeviceFingerprint("fp_trusted_1");
        td.setTrusted(true);
        td.setTrustLevel("TRUSTED");
        td.setLastIp("198.51.100.12");
        td.setOperatingSystem("Windows");
        td.setBrowser("Chrome");

        LoginHistory lastSuccess = new LoginHistory(user, "user@umd.uz", "PASSWORD", true, null, "198.51.100.12", "Mozilla/5.0 Chrome/120.0", "External");
        AuthenticationPolicy policy = new AuthenticationPolicy();
        policy.setPolicyMode("ADVANCED");

        RiskAssessment res = engine.evaluate(new RiskEvaluationContext(
                user, "PASSWORD", "198.51.100.25",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0",
                "fp_trusted_1", td, true, true, lastSuccess, 0, 0, true, false, policy
        ));

        assertEquals(0, res.riskScore());
        assertEquals("LOW", res.riskLevel());
        assertEquals("ALLOW", res.decision());
        assertFalse(res.escalateMfa());
        assertTrue(res.trustNewDevice());
    }

    @Test
    @DisplayName("Novel device + IP shift escalates to STEP_UP_MFA_REQUIRED under ADVANCED policy")
    void testNovelDeviceAndIpShiftEscalationUnderAdvanced() {
        User user = new User("user@umd.uz", null, "hash");
        LoginHistory lastSuccess = new LoginHistory(user, "user@umd.uz", "PASSWORD", true, null, "198.51.100.12", "Chrome", "External");
        lastSuccess.setCreatedAt(Instant.now().minusSeconds(600));

        AuthenticationPolicy advanced = new AuthenticationPolicy();
        advanced.setPolicyMode("ADVANCED");
        advanced.setAllowPasswordFallback(true);

        RiskAssessment res = engine.evaluate(new RiskEvaluationContext(
                user, "PASSWORD", "203.0.113.88",
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/122.0",
                "fp_unknown_99", null, true, true, lastSuccess, 0, 0, true, false, advanced
        ));

        assertTrue(res.riskScore() >= 55);
        assertEquals("HIGH", res.riskLevel());
        assertTrue(res.escalateMfa());
        assertEquals("STEP_UP_MFA_REQUIRED", res.decision());
        assertFalse(res.trustNewDevice());
        assertTrue(res.factors().stream().anyMatch(f -> "NEW_UNRECOGNIZED_DEVICE".equals(f.code())));
        assertTrue(res.factors().stream().anyMatch(f -> "RAPID_LOCATION_SHIFT".equals(f.code())));
    }

    @Test
    @DisplayName("HIGH_SECURITY escalates password when Passkey is enrolled or password fallback is disabled")
    void testHighSecurityPolicyEnforcement() {
        User user = new User("sec@umd.uz", null, "hash");
        TrustedDevice td = new TrustedDevice();
        td.setDeviceFingerprint("fp_known");
        td.setTrusted(true);
        td.setTrustLevel("TRUSTED");
        td.setLastIp("127.0.0.1");

        AuthenticationPolicy highSec = new AuthenticationPolicy();
        highSec.setPolicyMode("HIGH_SECURITY");
        highSec.setAllowPasswordFallback(true);

        RiskAssessment passWithPasskey = engine.evaluate(new RiskEvaluationContext(
                user, "PASSWORD", "127.0.0.1", "Mozilla/5.0 Chrome/120.0",
                "fp_known", td, true, true, null, 0, 0, true, false, highSec
        ));
        assertTrue(passWithPasskey.escalateMfa());
        assertEquals("STEP_UP_MFA_REQUIRED", passWithPasskey.decision());

        // Same user authenticating with Passkey succeeds without escalation
        RiskAssessment passkeyAuth = engine.evaluate(new RiskEvaluationContext(
                user, "PASSKEY", "127.0.0.1", "Mozilla/5.0 Chrome/120.0",
                "fp_known", td, true, true, null, 0, 0, true, false, highSec
        ));
        assertFalse(passkeyAuth.escalateMfa());
        assertEquals("ALLOW", passkeyAuth.decision());

        // Disabling password fallback strictly blocks password login
        highSec.setAllowPasswordFallback(false);
        RiskAssessment noFallback = engine.evaluate(new RiskEvaluationContext(
                user, "PASSWORD", "127.0.0.1", "Mozilla/5.0 Chrome/120.0",
                "fp_known", td, true, true, null, 0, 0, false, false, highSec
        ));
        assertTrue(noFallback.escalateMfa());
        assertEquals("PASSWORD_LOGIN_DISABLED", noFallback.decision());
    }

    @Test
    @DisplayName("Repeated failures and revoked device combine to CRITICAL risk")
    void testRepeatedFailuresAndRevokedDevice() {
        User user = new User("victim@umd.uz", null, "hash");
        user.setFailedLoginAttempts(4);
        TrustedDevice revoked = new TrustedDevice();
        revoked.setDeviceFingerprint("fp_stolen");
        revoked.setTrusted(false);
        revoked.setTrustLevel("REVOKED");
        revoked.setRevokedAt(Instant.now().minusSeconds(120));
        revoked.setLastIp("192.0.2.5");

        AuthenticationPolicy standard = new AuthenticationPolicy();
        standard.setPolicyMode("STANDARD");

        RiskAssessment res = engine.evaluate(new RiskEvaluationContext(
                user, "PASSWORD", "198.51.100.44", "curl/8.0",
                "fp_stolen", revoked, true, true, null, 4, 6, false, false, standard
        ));

        assertEquals(100, res.riskScore());
        assertEquals("CRITICAL", res.riskLevel());
        assertEquals("ALLOW_WITH_ALERT", res.decision());
        assertFalse(res.trustNewDevice());
        assertTrue(res.factors().stream().anyMatch(f -> "REVOKED_OR_UNTRUSTED_DEVICE".equals(f.code())));
        assertTrue(res.factors().stream().anyMatch(f -> "REPEATED_FAILED_ATTEMPTS".equals(f.code())));
        assertTrue(res.factors().stream().anyMatch(f -> "IP_BRUTE_FORCE_VELOCITY".equals(f.code())));
    }
}
