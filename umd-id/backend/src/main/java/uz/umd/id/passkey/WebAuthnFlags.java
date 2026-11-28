package uz.umd.id.passkey;

import uz.umd.id.exception.BadRequestException;

/**
 * W3C WebAuthn Level 3 Authenticator Data Flags Specification:
 *
 * Bit 0: UP (User Present)               - 0x01
 * Bit 1: RFU1 (Reserved for Future Use)  - 0x02
 * Bit 2: UV (User Verified)              - 0x04
 * Bit 3: BE (Backup Eligibility)         - 0x08
 * Bit 4: BS (Backup State)               - 0x10
 * Bit 5: RFU2 (Reserved for Future Use)  - 0x20
 * Bit 6: AT (Attested credential data)   - 0x40
 * Bit 7: ED (Extension data included)   - 0x80
 */
public final class WebAuthnFlags {

    public static final byte FLAG_UP = 0x01;        // Bit 0: User Present
    public static final byte FLAG_UV = 0x04;        // Bit 2: User Verified
    public static final byte FLAG_BE = 0x08;        // Bit 3: Backup Eligibility
    public static final byte FLAG_BS = 0x10;        // Bit 4: Backup State
    public static final byte FLAG_AT = 0x40;        // Bit 6: Attested credential data included
    public static final byte FLAG_ED = (byte) 0x80; // Bit 7: Extension data included

    private WebAuthnFlags() {}

    public static boolean isUserPresent(byte flags) {
        return (flags & FLAG_UP) != 0;
    }

    public static boolean isUserVerified(byte flags) {
        return (flags & FLAG_UV) != 0;
    }

    public static boolean isBackupEligible(byte flags) {
        return (flags & FLAG_BE) != 0;
    }

    public static boolean isBackedUp(byte flags) {
        return (flags & FLAG_BS) != 0;
    }

    public static boolean hasAttestedCredentialData(byte flags) {
        return (flags & FLAG_AT) != 0;
    }

    public static boolean hasExtensionData(byte flags) {
        return (flags & FLAG_ED) != 0;
    }

    /**
     * W3C WebAuthn Level 3 Consistency Rule:
     * A passkey credential cannot have Backup State (BS=1) set if Backup Eligibility (BE=0).
     */
    public static void validateFlagConsistency(byte flags) {
        if (isBackedUp(flags) && !isBackupEligible(flags)) {
            throw new BadRequestException("Invalid WebAuthn authenticator flags: Backup State (BS=1) cannot be set without Backup Eligibility (BE=1)");
        }
    }
}
