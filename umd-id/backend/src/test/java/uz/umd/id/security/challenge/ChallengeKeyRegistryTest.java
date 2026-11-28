package uz.umd.id.security.challenge;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.exception.UnauthorizedException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import static org.junit.jupiter.api.Assertions.*;

class ChallengeKeyRegistryTest {

    private ChallengeKeyRegistry registry;

    @BeforeEach
    void setUp() {
        registry = new ChallengeKeyRegistry();
    }

    @Test
    @DisplayName("Initial state: Key version 1 is ACTIVE and signing capable")
    void testInitialActiveKey() {
        assertEquals(1, registry.getActiveKeyVersion());
        byte[] payload = "test-payload".getBytes(StandardCharsets.UTF_8);
        byte[] sig = registry.sign(1, payload);
        assertNotNull(sig);
        assertEquals(32, sig.length);
        assertTrue(registry.verifyHmac(1, payload, sig));
    }

    @Test
    @DisplayName("Rotation: Rotating keys creates Key 2 ACTIVE and transitions Key 1 to OVERLAP_VERIFY_ONLY")
    void testKeyRotationAndOverlap() {
        byte[] payload = "test-overlap".getBytes(StandardCharsets.UTF_8);
        byte[] sig1 = registry.sign(1, payload);

        byte[] newSecret = "new-key-secret-256-bit-for-key-2".getBytes(StandardCharsets.UTF_8);
        registry.rotateKey(2, newSecret);

        assertEquals(2, registry.getActiveKeyVersion());

        // Key 2 can sign and verify
        byte[] sig2 = registry.sign(2, payload);
        assertNotNull(sig2);
        assertTrue(registry.verifyHmac(2, payload, sig2));

        // Key 1 can NO LONGER sign, but can still verify during 15-minute overlap window
        assertThrows(UnauthorizedException.class, () -> registry.sign(1, payload));
        assertTrue(registry.verifyHmac(1, payload, sig1), "Key 1 must remain verifiable in overlap window");
    }

    @Test
    @DisplayName("Emergency Revocation: Immediately terminates verification capability for compromised key")
    void testEmergencyRevocation() {
        int activeVer = registry.getActiveKeyVersion();
        byte[] payload = "test-revocation".getBytes(StandardCharsets.UTF_8);
        byte[] sig = registry.sign(activeVer, payload);

        // Emergency revoke
        registry.revokeKey(activeVer);

        // Verification must immediately return false (rejected)
        assertFalse(registry.verifyHmac(activeVer, payload, sig));
        assertThrows(UnauthorizedException.class, () -> registry.sign(activeVer, payload));
    }

    @Test
    @DisplayName("Unknown Key: Requesting nonexistent key version fails closed")
    void testUnknownKeyThrows() {
        byte[] payload = "test-unknown".getBytes(StandardCharsets.UTF_8);
        assertThrows(UnauthorizedException.class, () -> registry.sign(999, payload));
        assertFalse(registry.verifyHmac(999, payload, new byte[32]));
    }

    @Test
    @DisplayName("Cryptographic isolation: Rotated keys produce distinct HMACs for identical input")
    void testRotatedKeysProduceDifferentSignatures() {
        byte[] data = "canonical-challenge-payload".getBytes(StandardCharsets.UTF_8);

        byte[] sig1 = registry.sign(1, data);
        byte[] newSecret = "distinct-key-secret-bytes-v2".getBytes(StandardCharsets.UTF_8);
        registry.rotateKey(2, newSecret);
        byte[] sig2 = registry.sign(2, data);

        assertFalse(MessageDigest.isEqual(sig1, sig2),
                "Distinct key versions must produce distinct HMAC signatures");
    }
}

