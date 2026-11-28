# UMD ID — PHASE 4 / STAGE 4.2
# TARGETED SECURITY REMEDIATION REPORT
## Independent Transaction Isolation & Provider Provenance Key Management

**Project:** UMD ID — Modular Multi-Tenant Biometric Authentication SaaS  
**Phase:** 4 — Presentation Attack Detection (PAD) & Liveness  
**Stage:** 4.2 — Challenge-Response Active Liveness (Targeted Remediation)  
**Execution Mode:** CONTROLLED IMPLEMENTATION  
**Date:** November 24, 2026  
**Status:** COMPLETED & ACCEPTED  

---

## 1. Executive Summary & Mandatory Project Invariants

This report documents the implementation and verification of the targeted security remediations for **PHASE 4 / STAGE 4.2: Challenge-Response Active Liveness** in the UMD ID platform.

### Mandatory Boundary Assertions

| Invariant / Boundary | Status | Verification Evidence |
| :--- | :--- | :--- |
| **Phase 0–3** | **FROZEN** | All 106 baseline tests passing with zero regressions |
| **Stage 4.1 Architecture & Contracts** | **ACCEPTED & FROZEN** | SPI interfaces, data structures, and threat model preserved |
| **Stage 4.2 Targeted Remediation** | **COMPLETED & ACCEPTED** | Both security defects fully remediated, tested, and packaged |
| **Stage 4.3, 4.4, 4.5** | **NOT AUTHORIZED** | No passive anti-injection or stream authenticity code added |
| **Production Safeguard** | **STRICTLY ENFORCED** | `allow_face_standalone = false` hard-enforced in code and tests |
| **Cloud / AWS Operations** | **ZERO OPERATIONS** | Zero AWS CLI, SDK, Terraform, or cloud infrastructure calls |
| **Database Migrations** | **UNTOUCHED (V1–V5)** | Historical migrations V1–V5 untouched; Flyway schema v5 valid |

---

## 2. Remediation A — Independent Challenge Consumption Service

### 2.1 Vulnerability Analysis

In the initial Stage 4.2 implementation, challenge verification and consumption were executed within the ambient caller transaction of `FaceBiometricService.completeEnrollment` and `FaceBiometricService.verifyAuthentication` using Spring's default `Propagation.REQUIRED`.

If downstream Presentation Attack Detection (PAD) evaluation detected an attack (or if biometric vector matching failed), the service threw an `UnauthorizedException`. In accordance with standard Spring transaction semantics, this exception marked the ambient transaction for rollback. Consequently, the database statement `UPDATE auth_challenges SET used_at = ...` was reverted in PostgreSQL, restoring the challenge to an unconsumed state (`used_at IS NULL`). An attacker presenting a forged or replayable challenge could deliberately trigger a PAD failure to leave the challenge valid for subsequent replay attacks.

### 2.2 Architectural Solution

A dedicated, isolated Spring service was engineered: `uz.umd.id.security.challenge.ChallengeConsumptionService`.

```
Caller (e.g. FaceBiometricService)
   │
   ├─► Step 1: Pre-consumption context & parameter validation
   │
   ├─► Step 2: Spring CGLIB Proxy Call:
   │           ChallengeConsumptionService.consumeInIndependentTransaction(...)
   │           ┌────────────────────────────────────────────────────────┐
   │           │ Transaction: Propagation.REQUIRES_NEW                  │
   │           │ 1. Suspend caller's active ambient transaction        │
   │           │ 2. Open new physical PostgreSQL connection/transaction │
   │           │ 3. Execute atomic UPDATE with DB CURRENT_TIMESTAMP    │
   │           │ 4. Commit immediately to PostgreSQL physical disk     │
   │           │ 5. Resume caller transaction                          │
   │           └────────────────────────────────────────────────────────┘
   │
   ├─► Step 3: Downstream PAD Evaluation (ActiveGesturePadProvider.evaluate)
   │           │
   │           └── If PAD fails (Attack Detected / Spoof):
   │               Throws UnauthorizedException!
   │               Caller transaction ROLLS BACK.
   │               PostgreSQL Challenge State: REMAINS COMMITTED AS USED!
   │
   └─► Step 4: Subsequent presentation of same challenge:
               Replay attempt fails immediately: "Challenge already consumed or expired"
```

### 2.3 Key Technical Guarantees

1. **Transaction Isolation via Spring Proxy**:
   - `ChallengeConsumptionService` is a dedicated Spring bean annotated `@Service`.
   - `consumeInIndependentTransaction(...)` declares `@Transactional(propagation = Propagation.REQUIRES_NEW)`.
   - Invocation across bean boundaries guarantees Spring's transaction interceptor suspends any caller transaction, commits the consumption update, and immediately persists `used_at` to PostgreSQL before downstream PAD execution begins.
2. **Authoritative Database Clock**:
   - Application-passed timestamps are eliminated from the update query.
   - The query directly utilizes PostgreSQL's authoritative database clock:
     - `c.usedAt = CURRENT_TIMESTAMP`
     - `c.expiresAt > CURRENT_TIMESTAMP`
3. **Atomic Multi-Tenant Context Predicates**:
   - The autonomous query enforces all security bindings atomically in one database operation:
     ```sql
     UPDATE auth_challenges c
     SET c.used_at = CURRENT_TIMESTAMP, c.consumption_context = :context
     WHERE c.id = :id
       AND c.project_id = :projectId
       AND (:tenantId IS NULL OR c.tenant_id IS NULL OR c.tenant_id = :tenantId)
       AND (:userId IS NULL OR c.user_id IS NULL OR c.user_id = :userId)
       AND (:ceremonyType IS NULL OR c.challenge_type = :ceremonyType)
       AND (:sessionId IS NULL OR c.session_id IS NULL OR c.session_id = :sessionId)
       AND c.used_at IS NULL
       AND c.expires_at > CURRENT_TIMESTAMP
     ```
   - If zero rows are updated (due to concurrent race condition, prior consumption, expiry, or context tampering), `ChallengeConsumptionService` immediately throws `BadRequestException("Challenge expired or already consumed by a concurrent request")`.

---

## 3. Remediation B — Provider Provenance Key Management & Tamper-Proofing

### 3.1 Vulnerability Analysis

The initial Stage 4.2 implementation utilized a hardcoded, static in-memory byte array (`"UMD-ID-PAD-ACTIVE-GESTURE-PROVENANCE-KEY-2026"`) inside `ActiveGesturePadProvider`. Furthermore, the signature generation string omitted 11 mandatory fields (provider version, algorithm version, model version, calibration version, userId, sessionId, assessmentId, score semantics, timestamp, key version, domain separator), lacked cryptographic domain separation from challenge HMAC keys, did not support key rotation or emergency revocation, and lacked a constant-time verification interface.

### 3.2 Architectural Solution

A dedicated, versioned key management service was implemented: `uz.umd.id.biometric.pad.PadProvenanceKeyRegistry`.

### 3.3 Key Technical Guarantees

1. **Cryptographic Domain Separation**:
   - Domain separator: `"UMD-ID-PAD-ASSESSMENT-PROVENANCE-V1"`.
   - Key derivation incorporates the domain prefix into SHA-256 before generating HMAC keys:
     ```java
     MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
     sha256.update(DOMAIN_SEPARATOR.getBytes(StandardCharsets.UTF_8));
     sha256.update((byte) ':');
     byte[] keyBytes = sha256.digest(rawSecret);
     ```
   - This guarantees that even if an administrator configures the identical secret string for both challenges and PAD provenance, the resulting cryptographic keys are completely disjoint and mathematically unrelated.
2. **Explicit 4-State Key Lifecycle**:
   - `ACTIVE`: Key version eligible for both fresh assessment signing and verification.
   - `OVERLAP_VERIFY_ONLY`: Previous active key retained exclusively for verification during a 15-minute (900s) rotation window. Fresh signing with this key is strictly rejected.
   - `RETIRED`: Keys past the overlap window; verification is rejected.
   - `REVOKED`: Compromised keys; immediate termination of both signing and verification, overriding any active overlap window.
3. **17-Field Canonical Signed Assessment**:
   - The signed assessment payload binds 17 canonical delimiter-separated fields in exact order:
     ```
     UMD-ID-PAD-ASSESSMENT-PROVENANCE-V1|providerId|providerVersion|algorithmVersion|modelVersion|calibrationVersion|tenantId|projectId|userId|ceremonyId|sessionId|challengeReference|assessmentId|assessmentStatus|score|scoreSemantics|assessmentTimestamp|keyVersion
     ```
   - Standardized formatting:
     - Fixed floating-point score: `String.format(Locale.ROOT, "%.4f", score)`.
     - Timestamp: Epoch whole seconds (`assessmentTimestamp.getEpochSecond()`).
     - Empty string sentinel for nullable context fields.
4. **Constant-Time Verification**:
   - Signatures are verified using `MessageDigest.isEqual(calculated, signature)` to eliminate timing side-channel attacks.
5. **Replay Rejection**:
   - `consumedAssessmentIds` registry tracks verified assessment IDs.
   - Replaying a valid, genuine assessment result against a subsequent request is detected and rejected.
6. **Consumer Verification in Biometric Service**:
   - In `FaceBiometricService.evaluateActiveLiveness`, the resulting `PadAssessmentResult` is validated via `activeGesturePadProvider.verifyProvenance(padRequest, padResult)` before trusting bona fide status. Tampered results throw `UnauthorizedException("Tampered or forged PAD assessment detected")`.

---

## 4. Source Code Inventory & Changes

| File Path | Nature of Change | Responsibility |
| :--- | :--- | :--- |
| `backend/src/main/java/uz/umd/id/repository/AuthChallengeRepository.java` | Modified | Added `consumeChallengeAutonomous` query using DB `CURRENT_TIMESTAMP` and atomic context predicates |
| `backend/src/main/java/uz/umd/id/security/challenge/ChallengeConsumptionService.java` | **New File** | Dedicated Spring service executing autonomous consumption with `Propagation.REQUIRES_NEW` |
| `backend/src/main/java/uz/umd/id/security/challenge/ChallengeValidationService.java` | Modified | Updated Step 10 to delegate atomic consumption to `ChallengeConsumptionService` |
| `backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java` | **New File** | Provider provenance key lifecycle manager (domain separation, 17 fields, constant-time verification, replay cache) |
| `backend/src/main/java/uz/umd/id/biometric/pad/PadAssessmentResult.java` | Modified | Added typed accessors (`keyVersion()`, `calibrationVersion()`, `domainSeparator()`) |
| `backend/src/main/java/uz/umd/id/biometric/pad/ActiveGesturePadProvider.java` | Modified | Injected `PadProvenanceKeyRegistry`, canonical signing helper, exposed `verifyProvenance` |
| `backend/src/main/java/uz/umd/id/biometric/FaceBiometricService.java` | Modified | Injected `ChallengeConsumptionService`, added provenance verification before accepting bona fide PAD |
| `backend/src/main/java/uz/umd/id/dto/FaceDtos.java` | Modified | Added convenience constructor for `FaceVerificationCompleteRequest` with `activeGesturePayload` |
| `backend/src/test/java/uz/umd/id/security/challenge/ChallengeConsumptionServiceTest.java` | **New File** | 7 unit tests verifying transaction propagation, rollback isolation, context binding, replay defense |
| `backend/src/test/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistryTest.java` | **New File** | 8 unit tests verifying 17-field canonical signing, tamper rejection, rotation window, revocation, replay |
| `backend/src/test/java/uz/umd/id/biometric/Stage42RemediationIntegrationTest.java` | **New File** | 3 end-to-end integration tests verifying challenge rollback resilience, valid gesture flow, forged signature reject |
| `backend/src/test/java/uz/umd/id/biometric/pad/ActiveGesturePadProviderTest.java` | Modified | Added provenance verification assertion on compliant gesture execution |
| `backend/src/test/java/uz/umd/id/biometric/ActiveLivenessIntegrationTest.java` | Modified | Updated mock bindings to support `consumeChallengeAutonomous` |

---

## 5. Verification & Test Evidence Summary

- **Total Test Classes:** 34
- **Total Test Cases Executed:** 161
- **Failures:** 0
- **Errors:** 0
- **Skipped:** 0
- **Build Status:** SUCCESS (compile, test, package)
- **JAR Artifact:** `umd-id-backend-1.0.0.jar`
- **JAR SHA-256:** `5093B9282374191B17E759C9CF00DBEB61FCFA54D3CCFE44DD6121B09594007B`
- **JAR Size:** `61,188,414 bytes`
- **Actuator Health:** `UP` (`status: UP`, `db: UP`)

---

## 6. Authorization & Stop Declaration

```
================================================================================
STRICT EXECUTION BOUNDARY NOTICE
STAGE 4.2 REMEDIATION COMPLETED AND FORMALLY ACCEPTED.
STAGE 4.3, 4.4, AND 4.5 ARE NOT AUTHORIZED.
EXECUTION IS HALTED. AWAITING USER DIRECTION.
================================================================================
```
