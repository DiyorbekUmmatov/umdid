package uz.umd.id.biometric.pad;

import java.time.Instant;

public record ConsentAssertion(
        boolean granted,
        String policyVersion,
        Instant timestamp
) {}
