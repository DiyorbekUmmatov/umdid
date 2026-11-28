package uz.umd.id;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.passkey.WebAuthnFlags;

import static org.junit.jupiter.api.Assertions.*;

class WebAuthnAuthenticatorFlagsTest {

    @Test
    @DisplayName("Verify exact W3C WebAuthn Level 3 flag bitmask definitions")
    void testExactBitmaskDefinitions() {
        assertEquals(0x01, WebAuthnFlags.FLAG_UP, "UP must be bit 0 (0x01)");
        assertEquals(0x04, WebAuthnFlags.FLAG_UV, "UV must be bit 2 (0x04)");
        assertEquals(0x08, WebAuthnFlags.FLAG_BE, "BE must be bit 3 (0x08)");
        assertEquals(0x10, WebAuthnFlags.FLAG_BS, "BS must be bit 4 (0x10)");
        assertEquals(0x40, WebAuthnFlags.FLAG_AT, "AT must be bit 6 (0x40)");
        assertEquals((byte) 0x80, WebAuthnFlags.FLAG_ED, "ED must be bit 7 (0x80)");
    }

    @Test
    @DisplayName("Single-device hardware key (YubiKey): UP=1, UV=1, AT=1, BE=0, BS=0 (flags=0x45)")
    void testYubiKeyHardwareFlags() {
        // 0x45 = 0100 0101 (UP=1, UV=1, AT=1, BE=0, BS=0)
        byte flags = 0x45;

        assertDoesNotThrow(() -> WebAuthnFlags.validateFlagConsistency(flags));
        assertTrue(WebAuthnFlags.isUserPresent(flags));
        assertTrue(WebAuthnFlags.isUserVerified(flags));
        assertFalse(WebAuthnFlags.isBackupEligible(flags));
        assertFalse(WebAuthnFlags.isBackedUp(flags));
        assertTrue(WebAuthnFlags.hasAttestedCredentialData(flags));
        assertFalse(WebAuthnFlags.hasExtensionData(flags));
    }

    @Test
    @DisplayName("Synchronized passkey (Apple iCloud / Google Password Manager): UP=1, UV=1, BE=1, BS=1, AT=1 (flags=0x5D)")
    void testSynchronizedPasskeyFlags() {
        // 0x5D = 0101 1101 (UP=1, UV=1, BE=1, BS=1, AT=1)
        byte flags = 0x5D;

        assertDoesNotThrow(() -> WebAuthnFlags.validateFlagConsistency(flags));
        assertTrue(WebAuthnFlags.isUserPresent(flags));
        assertTrue(WebAuthnFlags.isUserVerified(flags));
        assertTrue(WebAuthnFlags.isBackupEligible(flags));
        assertTrue(WebAuthnFlags.isBackedUp(flags));
        assertTrue(WebAuthnFlags.hasAttestedCredentialData(flags));
    }

    @Test
    @DisplayName("Backup eligible passkey on initial local device before cloud sync: UP=1, UV=1, BE=1, BS=0, AT=1 (flags=0x4D)")
    void testBackupEligibleLocalPasskeyFlags() {
        // 0x4D = 0100 1101 (UP=1, UV=1, BE=1, BS=0, AT=1)
        byte flags = 0x4D;

        assertDoesNotThrow(() -> WebAuthnFlags.validateFlagConsistency(flags));
        assertTrue(WebAuthnFlags.isUserPresent(flags));
        assertTrue(WebAuthnFlags.isUserVerified(flags));
        assertTrue(WebAuthnFlags.isBackupEligible(flags));
        assertFalse(WebAuthnFlags.isBackedUp(flags));
    }

    @Test
    @DisplayName("Presence-only authenticator (no biometrics/PIN): UP=1, UV=0, AT=1 (flags=0x41)")
    void testPresenceOnlyFlags() {
        // 0x41 = 0100 0001 (UP=1, UV=0, AT=1)
        byte flags = 0x41;

        assertDoesNotThrow(() -> WebAuthnFlags.validateFlagConsistency(flags));
        assertTrue(WebAuthnFlags.isUserPresent(flags));
        assertFalse(WebAuthnFlags.isUserVerified(flags));
    }

    @Test
    @DisplayName("Inconsistent flags: BS=1 when BE=0 must be rejected per W3C specification")
    void testInconsistentBackupFlagsRejected() {
        // 0x11 = 0001 0001 (UP=1, BS=1, BE=0) -> Impossible: cannot be backed up if not backup eligible!
        byte flags = 0x11;

        BadRequestException ex = assertThrows(BadRequestException.class,
                () -> WebAuthnFlags.validateFlagConsistency(flags));
        assertTrue(ex.getMessage().contains("Backup State (BS=1) cannot be set without Backup Eligibility (BE=1)"));
    }

    @Test
    @DisplayName("Extension data present: ED=1 (flags=0xC5)")
    void testExtensionDataFlag() {
        // 0xC5 = 1100 0101 (UP=1, UV=1, AT=1, ED=1)
        byte flags = (byte) 0xC5;

        assertDoesNotThrow(() -> WebAuthnFlags.validateFlagConsistency(flags));
        assertTrue(WebAuthnFlags.hasExtensionData(flags));
    }
}
