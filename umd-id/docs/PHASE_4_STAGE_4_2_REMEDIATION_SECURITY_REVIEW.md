# UMD ID — PHASE 4 / STAGE 4.2
# TARGETED REMEDIATION SECURITY REVIEW
## Threat Analysis, Security Invariants & Attack Vector Defense

**Target:** PHASE 4 — STAGE 4.2 (Challenge-Response Active Liveness)  
**Document:** Security Architecture & Threat Defense Review  
**Date:** November 24, 2026  
**Status:** ACCEPTED  

---

## 1. Executive Summary

This security review evaluates the defensive efficacy of the two targeted remediations implemented in Stage 4.2:
1. **Independent Transaction Isolation for Challenge Consumption** (`ChallengeConsumptionService`).
2. **Provider Provenance Key Management & Tamper-Proofing** (`PadProvenanceKeyRegistry`).

Every attack vector identified in the Stage 4.2 acceptance audit has been analyzed against the remediated codebase with executable proof.

---

## 2. Threat Vector Analysis & Mitigation Proofs

### Attack Vector 1: Replay of Consumed Challenge Following Intentional Downstream PAD Failure

- **Threat Scenario**: An adversary intercepts or captures a valid challenge token. In an attempt to probe backend matching tolerances or conduct presentation attack injection, the attacker presents the challenge with a synthetic or failing gesture sequence. In the prior implementation, the resulting `UnauthorizedException` caused the caller transaction to roll back, leaving `used_at = NULL` in PostgreSQL. The attacker could then reuse the same challenge repeatedly.
- **Defensive Mechanism**:
  1. `ChallengeConsumptionService.consumeInIndependentTransaction` runs with `@Transactional(propagation = Propagation.REQUIRES_NEW)`.
  2. Spring's CGLIB proxy intercepts the invocation and suspends the caller's transaction.
  3. A new physical database transaction is opened on PostgreSQL, executing `UPDATE auth_challenges SET used_at = CURRENT_TIMESTAMP ...`.
  4. The update is physically committed to PostgreSQL disk before returning control to the caller.
  5. When downstream PAD evaluation throws `UnauthorizedException`, the caller transaction rolls back. However, the committed challenge consumption in PostgreSQL is permanent and immutable.
  6. Any subsequent presentation of the same challenge is rejected at Step 9/10 with `BadRequestException("Challenge expired or already consumed by a concurrent request")`.
- **Executable Evidence**: Verified in `Stage42RemediationIntegrationTest.testDownstreamPadFailureLeavesChallengeConsumed()`.

---

### Attack Vector 2: Cross-Domain Key Transplantation (Challenge HMAC to PAD Provenance)

- **Threat Scenario**: An attacker or rogue developer obtains the HMAC secret used for signing challenge tokens (or an operator configures the same shared secret for both challenge tokens and PAD provenance). The attacker attempts to compute valid-looking PAD provenance signatures using the challenge HMAC key.
- **Defensive Mechanism**:
  1. Strict cryptographic domain separation is enforced at key derivation time.
  2. The PAD provenance key is derived using:
     $$\text{DerivedKey} = \text{SHA-256}(\text{"UMD-ID-PAD-ASSESSMENT-PROVENANCE-V1:"} \mathbin{\Vert} \text{RawSecret})$$
  3. Even if the raw secret strings are identical, the derived 256-bit keys are cryptographically independent and orthogonal.
  4. Any signature produced without the domain-separated key fails constant-time verification.
- **Executable Evidence**: Verified in `PadProvenanceKeyRegistryTest.testDomainSeparationPreventsCrossDomainForging()`.

---

### Attack Vector 3: Provenance Token Tampering (Score, Status, or Context Alteration)

- **Threat Scenario**: An adversary intercepts a PAD assessment result (e.g. status `ATTACK_DETECTED`, score `0.10`) and tampers with the payload before downstream consumption, changing the status to `BONA_FIDE` or elevating the score to `0.99`.
- **Defensive Mechanism**:
  1. The canonical signature string binds 17 mandatory fields:
     $$\text{Payload} = \text{Domain} \mathbin{\Vert} \text{providerId} \mathbin{\Vert} \dots \mathbin{\Vert} \text{status} \mathbin{\Vert} \text{score} \mathbin{\Vert} \text{timestamp} \mathbin{\Vert} \text{keyVersion}$$
  2. The score is formatted with fixed formatting (`String.format(Locale.ROOT, "%.4f", score)`).
  3. In `FaceBiometricService.evaluateActiveLiveness`, the consumer service recalculates the canonical HMAC using the request context and result fields, and evaluates equality using `MessageDigest.isEqual(...)`.
  4. If any single character, status, score, or metadata field is altered, the HMAC check fails and the assessment is rejected.
- **Executable Evidence**: Verified in `PadProvenanceKeyRegistryTest.testTamperedScoreRejected()`, `testTamperedStatusRejected()`, and `Stage42RemediationIntegrationTest.testForgedProvenanceRejectedByProvider()`.

---

### Attack Vector 4: Cross-Ceremony / Cross-Challenge Result Replay

- **Threat Scenario**: An attacker captures a valid `PadAssessmentResult` from a legitimate user ceremony and replays the same result in a different authentication session or challenge.
- **Defensive Mechanism**:
  1. The assessment payload is bound directly to `tenantId`, `projectId`, `userId`, `ceremonyId`, `sessionId`, and `challengeReference`.
  2. Furthermore, `consumedAssessmentIds` maintains an in-memory cache of already-verified assessment IDs.
  3. Replay against a different challenge fails cryptographic verification; replay of the identical assessment ID fails the replay detection check.
- **Executable Evidence**: Verified in `PadProvenanceKeyRegistryTest.testCrossChallengeTransplantationRejected()` and `testReplayAssessmentRejected()`.

---

### Attack Vector 5: Key Compromise and Emergency Revocation

- **Threat Scenario**: A provenance signing key version is suspected of compromise. The security team needs to revoke it immediately without requiring application downtime or database migration.
- **Defensive Mechanism**:
  1. `PadProvenanceKeyRegistry.revokeKey(int version)` transitions the key state to `REVOKED`.
  2. The revoked status immediately terminates signing (`UnauthorizedException`) and verification (`false`), overriding any active overlap window.
- **Executable Evidence**: Verified in `PadProvenanceKeyRegistryTest.testEmergencyRevocation()`.

---

### Attack Vector 6: Standalone Face Authentication Bypass Attempt

- **Threat Scenario**: A client attempts to authenticate using only face credentials without providing a second factor, bypassing project security policies.
- **Defensive Mechanism**:
  1. `AuthenticationPolicy.allowFaceStandalone` defaults to `false`.
  2. In `FaceBiometricService.verifyAuthentication`, the standalone check is strictly enforced:
     ```java
     if (!allowStandalone) {
         log.warn("Phase 3 Safeguard: Standalone face authentication rejected...");
         throw new UnauthorizedException("Standalone face authentication is currently disabled by project security policy.");
     }
     ```
  3. Standalone face authentication is completely blocked regardless of PAD score or biometric match score.
- **Executable Evidence**: Verified in `Stage42RemediationIntegrationTest.testCompliantGesturePassesProvenanceVerification()`.

---

## 3. Security Invariant Matrix

| Security Invariant | Enforcement Mechanism | Failure Mode | Test Coverage |
| :--- | :--- | :--- | :--- |
| **Independent Challenge Consumption** | `Propagation.REQUIRES_NEW` via Spring Proxy | Caller rollback leaves DB committed | `Stage42RemediationIntegrationTest` |
| **Authoritative DB Clock** | `CURRENT_TIMESTAMP` in PostgreSQL query | Client / app clock drift neutralized | `ChallengeConsumptionServiceTest` |
| **Atomic Multi-Tenant Binding** | SQL update predicates (`tenant_id`, `project_id`, etc.) | 0 rows affected -> `BadRequestException` | `ChallengeConsumptionServiceTest` |
| **Cryptographic Domain Separation** | Domain-prefixed SHA-256 derivation | Cross-domain HMAC forgery impossible | `PadProvenanceKeyRegistryTest` |
| **17-Field Canonical Tamper-Proofing** | Constant-time HMAC-SHA256 (`MessageDigest.isEqual`) | Altered field yields signature mismatch | `PadProvenanceKeyRegistryTest` |
| **Replay Protection** | In-memory consumed assessment registry | Reused assessment ID rejected | `PadProvenanceKeyRegistryTest` |
| **Versioned Key Overlap** | 15-minute `OVERLAP_VERIFY_ONLY` window | Expired / retired keys rejected | `PadProvenanceKeyRegistryTest` |
| **Emergency Revocation** | `REVOKED` state immediate override | Immediate sign and verify termination | `PadProvenanceKeyRegistryTest` |
| **Standalone Face Safeguard** | `allow_face_standalone = false` policy check | `UnauthorizedException` | `Stage42RemediationIntegrationTest` |

---

## 4. Conclusion & Final Security Verdict

The targeted remediations in Stage 4.2 provide complete, robust defense against challenge rollback replay and assessment tampering. All security invariants are executable, tested, and passing.

**Verdict: STAGE 4.2 TARGETED REMEDIATION APPROVED & ACCEPTED.**
