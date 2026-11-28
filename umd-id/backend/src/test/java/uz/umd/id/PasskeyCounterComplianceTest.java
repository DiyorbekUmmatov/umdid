package uz.umd.id;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.passkey.PasskeyService;

import static org.junit.jupiter.api.Assertions.*;

class PasskeyCounterComplianceTest {

    @Test
    @DisplayName("Synchronized passkeys with counter = 0 are valid per modern WebAuthn specifications")
    void testSynchronizedPasskeyZeroCounterAccepted() {
        // Authenticator doesn't support signature counter (counter always 0)
        assertTrue(PasskeyService.isCounterValid(0, 0),
                "Synchronized passkey reporting 0 stored and 0 new must be accepted");
    }

    @Test
    @DisplayName("Synchronized passkey used across devices where new counter is 0 is valid")
    void testSynchronizedPasskeyCrossDeviceZeroCounterAccepted() {
        // Authenticator previously reported counter 42 on macOS, now accessed via iOS keychain with 0
        assertTrue(PasskeyService.isCounterValid(42, 0),
                "Synchronized passkey reporting 0 on a different device must be accepted");
    }

    @Test
    @DisplayName("Monotonically increasing signature counter is accepted")
    void testMonotonicCounterIncrementAccepted() {
        assertTrue(PasskeyService.isCounterValid(10, 11),
                "Monotonically increasing counter must be accepted");
        assertTrue(PasskeyService.isCounterValid(0, 1),
                "Initial jump from 0 to 1 must be accepted");
    }

    @Test
    @DisplayName("Signature counter rollback or static non-zero counter triggers clone detection")
    void testCounterRollbackRejected() {
        assertFalse(PasskeyService.isCounterValid(15, 14),
                "Signature counter decremented from 15 to 14 must be rejected as potential clone");
        assertFalse(PasskeyService.isCounterValid(10, 10),
                "Signature counter unchanged at non-zero value must be rejected as clone suspect");
    }
}
