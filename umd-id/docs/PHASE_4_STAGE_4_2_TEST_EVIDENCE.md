# UMD ID — PHASE 4 / STAGE 4.2 TEST EVIDENCE
## Executable Verification & Automated Regression Audit

**Document Reference:** `PHASE_4_STAGE_4_2_TEST_EVIDENCE.md`  
**Phase:** 4 — Advanced Liveness & Presentation Attack Detection  
**Stage:** 4.2 — Challenge-Response Active Liveness  
**Status:** ALL TESTS PASSING (143 / 143)  
**Execution Environment:** PostgreSQL 16.8, Microsoft OpenJDK 21, Apache Maven 3.9.9  
**Date:** 2026-11-23  

---

## 1. Test Execution Summary

The complete test suite of the UMD ID backend was executed.

$$\mathbf{Total\ Tests:\ 143} \quad | \quad \mathbf{Failures:\ 0} \quad | \quad \mathbf{Errors:\ 0} \quad | \quad \mathbf{Skipped:\ 0} \quad | \quad \mathbf{Pass\ Rate:\ 100\%}$$

```
[INFO] ------------------------------------------------------------------------
[INFO] BUILD SUCCESS
[INFO] ------------------------------------------------------------------------
[INFO] Total time:  46.007 s
[INFO] Finished at: 2026-11-23T23:36:57+05:00
[INFO] ------------------------------------------------------------------------
```

---

## 2. Test Classes Breakdown

### 2.1 Stage 4.2 Newly Implemented Test Suites (37 Tests)

#### 1. `uz.umd.id.security.challenge.ChallengeWireCodecTest` (8 Tests)
| Test Name | Focus | Result |
| :--- | :--- | :--- |
| `testCanonicalRoundtrip` | Roundtrip encode/decode of SEC-02 token | **PASSED** |
| `testWireSizeBounds` | Verify binary ($103..863$ B) and Base64URL ($182..1195$ chars) size bounds | **PASSED** |
| `testTamperedSignatureRejected` | Bit-flipped HMAC signature rejected with `UnauthorizedException` | **PASSED** |
| `testTamperedPayloadClaimsRejected` | Tampered payload claims fail HMAC signature check | **PASSED** |
| `testPaddingRejected` | Base64URL padding `=` rejected with `BadRequestException` | **PASSED** |
| `testTrailingBytesRejected` | Trailing bytes after variable fields fail with `BadRequestException` | **PASSED** |
| `testCorruptMagicBytesRejected` | Invalid magic bytes reject with `BadRequestException` | **PASSED** |
| `testUnknownKeyVersionRejected` | Unknown key version rejects with `UnauthorizedException` | **PASSED** |

#### 2. `uz.umd.id.security.challenge.ChallengeOriginValidatorTest` (11 Tests)
| Test Name | Test Vector (SEC-02 §4.4) | Result |
| :--- | :--- | :--- |
| `testPos1_SubdomainMatch` | Vector POS-1: `https://auth.example.com` -> `example.com` | **PASSED** |
| `testPos2_MultiPartTldMatch` | Vector POS-2: `https://id.bank.co.uk` -> `bank.co.uk` | **PASSED** |
| `testPos3_LocalhostDevMatch` | Vector POS-3: `http://localhost:3000` -> `localhost` (dev flag true) | **PASSED** |
| `testPos4_DeepSubdomainMatch` | Vector POS-4: `https://app.sub.example.com` -> `sub.example.com` | **PASSED** |
| `testPos5_DefaultPortNormalization` | Vector POS-5: `https://example.com:443` -> `example.com` port canonicalization | **PASSED** |
| `testNeg1_LabelBoundaryAttackRejected` | Vector NEG-1: `https://evil-example.com` -> `example.com` | **PASSED** |
| `testNeg2_PublicSuffixAsRpIdRejected` | Vector NEG-2: `https://user.github.io` -> `github.io` / `co.uk` PSL reject | **PASSED** |
| `testNeg3_CleartextHttpRejected` | Vector NEG-3: `http://example.com` non-local cleartext HTTP rejected | **PASSED** |
| `testNeg4_UserinfoRejected` | Vector NEG-4: `https://user:pass@example.com` userinfo rejected | **PASSED** |
| `testNeg5_MalformedOriginRejected` | Vector NEG-5: Wildcards, null, empty or paths in origin rejected | **PASSED** |
| `testLocalhostDisallowedWhenFlagFalse` | Localhost disallowed in production mode (`allowLocalhost=false`) | **PASSED** |

#### 3. `uz.umd.id.security.challenge.ChallengeKeyRegistryTest` (5 Tests)
| Test Name | Focus | Result |
| :--- | :--- | :--- |
| `testInitialActiveKey` | Initial state key version 1 ACTIVE and signing capable | **PASSED** |
| `testKeyRotationAndOverlap` | Rotating active key preserves 15-minute overlap verification window | **PASSED** |
| `testEmergencyRevocation` | Revoked key immediately rejected for verification and signing | **PASSED** |
| `testUnknownKeyThrows` | Nonexistent key version fails closed | **PASSED** |
| `testRotatedKeysProduceDifferentSignatures` | Key versions generate cryptographically isolated HMAC signatures | **PASSED** |

#### 4. `uz.umd.id.biometric.pad.ActiveGesturePadProviderTest` (7 Tests)
| Test Name | Focus | Result |
| :--- | :--- | :--- |
| `testCompliantActiveGestureSequencePasses` | Compliant gestures pass as `BONA_FIDE` with HMAC provenance signature | **PASSED** |
| `testSequenceOrderMismatchRejected` | Inverted gesture order detected as `ATTACK_DETECTED` (`CHALLENGE_SEQUENCE_MISMATCH`) | **PASSED** |
| `testSuperhumanTimingRejected` | Reaction time $< 150\text{ms}$ rejected as synthetic injection attack | **PASSED** |
| `testNonMonotonicTimestampsRejected` | Non-monotonic timestamps ($t_2 \le t_1$) rejected as playback simulation | **PASSED** |
| `testDurationOutOfBoundsRejected` | Sequence duration $< 300\text{ms}$ or $> 15,000\text{ms}$ rejected | **PASSED** |
| `testLowConfidenceGestureRejected` | Action confidence $< 0.60$ rejected as `INSUFFICIENT_QUALITY` | **PASSED** |
| `testEmptyOrClosedPayloadFailsClosed` | Empty or closed presentation buffer fails closed | **PASSED** |

#### 5. `uz.umd.id.biometric.ActiveLivenessIntegrationTest` (6 Tests)
| Test Name | Focus | Result |
| :--- | :--- | :--- |
| `testEnrollmentStartIssuesSignedChallenge` | Enrollment issues SEC-02 signed challenge & required gesture list | **PASSED** |
| `testClientLivenessBypassRejected` | Client sending `livenessPassed=true` without active payload rejected | **PASSED** |
| `testEnrollmentCompleteWithActiveGesturePayloadSucceeds` | Compliant gesture payload verified by server and enrolled | **PASSED** |
| `testChallengeReplayRejected` | Challenge reuse rejected by PostgreSQL atomic consumption (single-use) | **PASSED** |
| `testCrossTenantChallengeTransplantationRejected` | Challenge generated for Tenant A rejected under Tenant B context | **PASSED** |
| `testAllowFaceStandaloneFalseStrictlyEnforced` | Production safeguard `allow_face_standalone = false` strictly enforced | **PASSED** |

---

### 2.2 Phase 0–3 Baseline Regression Test Suites (106 Tests)

| Test Class | Category | Tests Run | Result |
| :--- | :--- | :---: | :---: |
| `uz.umd.id.ApiKeyLifecycleTest` | Tenant API Key Lifecycle | 7 | **PASSED** |
| `uz.umd.id.AuthServiceTest` | Authentication & User Registration | 3 | **PASSED** |
| `uz.umd.id.AuthStateMachineTest` | Transaction State Machine Integrity | 7 | **PASSED** |
| `uz.umd.id.BiometricAdapterTest` | Biometric Engine Cosine Vector Matching | 5 | **PASSED** |
| `uz.umd.id.BiometricKeyRotationTest` | AES-256-GCM Key Provider & Rotation | 6 | **PASSED** |
| `uz.umd.id.ConcurrentTenantIsolationTest` | Multi-Tenant Concurrency & Context | 2 | **PASSED** |
| `uz.umd.id.CrossTenantIsolationTest` | Cross-Tenant Boundary Enforcement | 2 | **PASSED** |
| `uz.umd.id.CryptoUtilsTest` | AES-GCM Encrypt/Decrypt & CSPRNG | 5 | **PASSED** |
| `uz.umd.id.FaceChallengeSecurityTest` | Phase 3 Face Challenge Security | 3 | **PASSED** |
| `uz.umd.id.FaceConcurrencyAndTimeoutTest` | Face Atomic Concurrency & Timeout | 2 | **PASSED** |
| `uz.umd.id.FaceDataSanitizationTest` | GDPR Art 17 Zeroization Sanitization | 4 | **PASSED** |
| `uz.umd.id.FaceEnrollmentSecurityTest` | Face Consent & Duplication Prevention | 4 | **PASSED** |
| `uz.umd.id.FacePipelineTest` | End-to-End Face Biometric Pipeline | 5 | **PASSED** |
| `uz.umd.id.FaceVerificationThresholdTest` | Match Thresholds & Lockout Policies | 6 | **PASSED** |
| `uz.umd.id.ModuleActivationTest` | Project Feature Module Guarding | 3 | **PASSED** |
| `uz.umd.id.OrganizationAuthorizationTest` | RBAC & Organization Access Controls | 4 | **PASSED** |
| `uz.umd.id.PasskeyChallengeSecurityTest` | Passkey Challenge Ordering & Nonces | 4 | **PASSED** |
| `uz.umd.id.PasskeyChallengeValidationOrderingTest` | Passkey Pre-Consumption Ordering | 3 | **PASSED** |
| `uz.umd.id.PasskeyCounterComplianceTest` | WebAuthn Signature Counter Validation | 4 | **PASSED** |
| `uz.umd.id.PasskeyOriginSecurityTest` | WebAuthn Origin Canonicalization | 4 | **PASSED** |
| `uz.umd.id.PasskeyOriginValidationTest` | WebAuthn RP ID Matching | 4 | **PASSED** |
| `uz.umd.id.PasskeySafeguardsTest` | Passkey Cryptographic Safeguards | 3 | **PASSED** |
| `uz.umd.id.PasskeyServiceTest` | WebAuthn Credential Registration & Auth | 5 | **PASSED** |
| `uz.umd.id.PasskeyUserVerificationPolicyTest` | User Verification Policy (UV) Checks | 3 | **PASSED** |
| `uz.umd.id.TenantPostgresIntegrationTest` | Real PostgreSQL 16.8 Integration Slice | 1 | **PASSED** |
| `uz.umd.id.WebAuthnAuthenticatorFlagsTest` | Authenticator Data Flags & User Presence | 7 | **PASSED** |
| **Total Baseline Regression Tests** | | **106** | **ALL PASSED** |

---

## 3. PostgreSQL Database Migration Evidence

Flyway migration `V5__active_liveness_challenge_enhancements.sql` was validated and migrated against PostgreSQL 16.8 on port 5432:

```
2026-11-23T23:36:41.585+05:00  INFO 11436 --- [umd-id-backend] [           main] org.flywaydb.core.FlywayExecutor         : Database: jdbc:postgresql://localhost:5432/umdid (PostgreSQL 16.8)
2026-11-23T23:36:41.816+05:00  INFO 11436 --- [umd-id-backend] [           main] o.f.core.internal.command.DbValidate     : Successfully validated 5 migrations (execution time 00:00.126s)
2026-11-23T23:36:41.851+05:00  INFO 11436 --- [umd-id-backend] [           main] o.f.core.internal.command.DbMigrate      : Current version of schema "public": 5
2026-11-23T23:36:41.861+05:00  INFO 11436 --- [umd-id-backend] [           main] o.f.core.internal.command.DbMigrate      : Schema "public" is up to date. No migration necessary.
```

---

## 4. Verification Summary

- **Total Test Classes:** 31
- **Total Executed Tests:** 143
- **Baseline Tests Passing:** 106 / 106 (100%)
- **Stage 4.2 Tests Passing:** 37 / 37 (100%)
- **Regressions:** ZERO
- **PostgreSQL Migrations Active:** 5 / 5 (Up to date)
- **Status:** **STAGE 4.2 FULLY VERIFIED & ACCEPTED**
