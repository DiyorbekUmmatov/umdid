package uz.umd.id.security.challenge;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ChallengeOriginValidatorTest {

    private ChallengeOriginValidator validator;

    @BeforeEach
    void setUp() {
        validator = new ChallengeOriginValidator();
    }

    // --- POSITIVE TEST VECTORS (SEC-02 §4.4) ---

    @Test
    @DisplayName("Origin Vector POS-1: Standard subdomain matches parent domain (https://auth.example.com -> example.com)")
    void testPos1_SubdomainMatch() {
        assertTrue(validator.isValidOrigin("https://auth.example.com", false));
        assertTrue(validator.isLabelBoundaryMatch("https://auth.example.com", "example.com", false));
    }

    @Test
    @DisplayName("Origin Vector POS-2: Multi-part TLD with valid organization domain (https://id.bank.co.uk -> bank.co.uk)")
    void testPos2_MultiPartTldMatch() {
        assertTrue(validator.isValidOrigin("https://id.bank.co.uk", false));
        assertTrue(validator.isLabelBoundaryMatch("https://id.bank.co.uk", "bank.co.uk", false));
    }

    @Test
    @DisplayName("Origin Vector POS-3: Localhost development origin with custom port (http://localhost:3000 -> localhost)")
    void testPos3_LocalhostDevMatch() {
        assertTrue(validator.isValidOrigin("http://localhost:3000", true));
        assertTrue(validator.isLabelBoundaryMatch("http://localhost:3000", "localhost", true));
    }

    @Test
    @DisplayName("Origin Vector POS-4: Deeply nested subdomain matches intermediate RP ID (https://app.sub.example.com -> sub.example.com)")
    void testPos4_DeepSubdomainMatch() {
        assertTrue(validator.isValidOrigin("https://app.sub.example.com", false));
        assertTrue(validator.isLabelBoundaryMatch("https://app.sub.example.com", "sub.example.com", false));
    }

    @Test
    @DisplayName("Origin Vector POS-5: Explicit default port 443 normalized canonical match (https://example.com:443 -> example.com)")
    void testPos5_DefaultPortNormalization() {
        assertTrue(validator.isValidOrigin("https://example.com:443", false));
        assertTrue(validator.isLabelBoundaryMatch("https://example.com:443", "example.com", false));
    }

    // --- NEGATIVE TEST VECTORS (SEC-02 §4.4) ---

    @Test
    @DisplayName("Origin Vector NEG-1: Label-boundary attack rejected (https://evil-example.com -> example.com)")
    void testNeg1_LabelBoundaryAttackRejected() {
        assertFalse(validator.isLabelBoundaryMatch("https://evil-example.com", "example.com", false));
        assertFalse(validator.isLabelBoundaryMatch("https://notexample.com", "example.com", false));
    }

    @Test
    @DisplayName("Origin Vector NEG-2: Public Suffix as RP ID rejected (https://user.github.io -> github.io / co.uk)")
    void testNeg2_PublicSuffixAsRpIdRejected() {
        assertFalse(validator.isLabelBoundaryMatch("https://user.github.io", "github.io", false));
        assertFalse(validator.isLabelBoundaryMatch("https://bank.co.uk", "co.uk", false));
        assertFalse(validator.isLabelBoundaryMatch("https://app.com", "com", false));
    }

    @Test
    @DisplayName("Origin Vector NEG-3: Cleartext HTTP scheme rejected for non-localhost (http://example.com -> example.com)")
    void testNeg3_CleartextHttpRejected() {
        assertFalse(validator.isValidOrigin("http://example.com", false));
        assertFalse(validator.isLabelBoundaryMatch("http://example.com", "example.com", false));
    }

    @Test
    @DisplayName("Origin Vector NEG-4: Userinfo in Origin rejected (https://user:pass@example.com)")
    void testNeg4_UserinfoRejected() {
        assertFalse(validator.isValidOrigin("https://user:pass@example.com", false));
        assertFalse(validator.isValidOrigin("https://user@example.com", false));
    }

    @Test
    @DisplayName("Origin Vector NEG-5: Wildcards, null, empty or paths in origin rejected")
    void testNeg5_MalformedOriginRejected() {
        assertFalse(validator.isValidOrigin("https://example.com/path", false));
        assertFalse(validator.isValidOrigin("https://*.example.com", false));
        assertFalse(validator.isValidOrigin("", false));
        assertFalse(validator.isValidOrigin(null, false));
        assertFalse(validator.isLabelBoundaryMatch("https://example.com", null, false));
        assertFalse(validator.isLabelBoundaryMatch("https://example.com", "", false));
        assertFalse(validator.isLabelBoundaryMatch("https://example.com", "*.example.com", false));
    }

    @Test
    @DisplayName("Localhost: HTTP localhost rejected when allowLocalhost=false")
    void testLocalhostDisallowedWhenFlagFalse() {
        assertFalse(validator.isValidOrigin("http://localhost:3000", false));
        assertFalse(validator.isLabelBoundaryMatch("http://localhost:3000", "localhost", false));
    }
}
