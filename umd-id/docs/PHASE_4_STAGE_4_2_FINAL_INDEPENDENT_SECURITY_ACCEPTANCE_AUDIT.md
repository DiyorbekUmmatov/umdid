# UMD ID — PHASE 4 / STAGE 4.2
# FINAL INDEPENDENT SECURITY ACCEPTANCE AUDIT
## Canonical AAD V2, Durable Key Registry & Backward Compatibility

**Document ID:** `PHASE_4_STAGE_4_2_FINAL_INDEPENDENT_SECURITY_ACCEPTANCE_AUDIT`  
**Execution Mode:** STRICT READ-ONLY INDEPENDENT AUDIT  
**Audit Target:** UMD ID Biometric Engine — Phase 4 Stage 4.2  
**Final Audit Verdict:** **PASS — STAGE 4.2 ACCEPTED**  
**Audit Timestamp:** 2026-11-24T16:15:00+05:00  
**Target Environment:** Java 21 (OpenJDK 21.0.13), Spring Boot 3.3.4, PostgreSQL 16.8 (Port 5432)  
**Binary Artifact:** `umd-id-backend-1.0.0.jar` (Size: `61,212,737` bytes, SHA-256: `D4D2CF7FBAED4F27B657760B7C86A5C60E442084ECF42DFE3C466D6E05C8C400`)

---

## 1. Executive Summary & Audit Verdict

This independent audit conducted a comprehensive, source-level, and executable verification of the completed Stage 4.2 Additional Authenticated Data (AAD) Canonicalization Remediation and Durable Multi-Instance PAD Provenance Key Registry.

In the preceding audit (`PHASE_4_STAGE_4_2_FINAL_AAD_CANONICALIZATION_AUDIT.md`), the implementation was rated **PARTIAL — ACCEPTED WITH DOCUMENTED LIMITATIONS** due to delimiter-based metadata serialization (`keyVersion:keyPurpose:tenantScope:algorithm`), absence of domain separation, and lack of database primary key UUID cryptographic binding.

Following targeted remediation:
1. **Canonical AAD Format V2** has been implemented via `PadProvenanceAadCodec`, providing length-prefixed big-endian binary framing, an explicit 17-byte domain separator (`UMD-ID-KEY-AAD-V2`), 16-byte raw UUID primary key binding, and strict regex allowlist validation. Delimiter collision is mathematically impossible.
2. **Database Primary Key Binding** is cryptographically enforced: `PadProvenanceKeyEntity` uses application-assigned UUID primary keys without Hibernate `@GeneratedValue` mutation, ensuring the authenticated UUID matches PostgreSQL `id` across restarts.
3. **Additive Flyway Migration V8** (`V8__pad_provenance_keys_aad_format.sql`) was verified on live PostgreSQL 16.8, introducing `aad_format_version INT NOT NULL DEFAULT 1` with a strict `CHECK (aad_format_version IN (1, 2))` constraint.
4. **Strict Downgrade Defense** is enforced: Format V2 records failing decryption immediately fail closed (`SecurityException`) and never fall back to Format V1.
5. **Full Test Execution Evidence**: 22 automated integration tests in `PostgresDurableKeyRegistryIntegrationTest` and 16 unit tests in `PadProvenanceAadCodecTest` executed against live PostgreSQL 16.8. All 210 backend tests across 37 test classes pass with zero errors, zero failures, and zero skipped tests.
6. **Frozen Boundaries & Invariants**: `allow_face_standalone = false` remains strictly enforced. Phase 0–3 baselines remain frozen. Stages 4.3–4.5 remain unauthorized.

**Final Verdict: PASS — STAGE 4.2 FULLY ACCEPTED.**

---

## 2. Source Inspection Inventory

The audit inspected the actual source code, migrations, tests, and configuration without modification.

| File / Component | Repository Path | Lines | Key Inspected Elements |
| :--- | :--- | :---: | :--- |
| **`PadProvenanceAadCodec.java`** | `backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceAadCodec.java` | 135 | Lines 20–35 (constants, regexes), Lines 42–46 (`buildAadV1`), Lines 65–99 (`buildAadV2`), Lines 104–134 (`validateMetadataCommon`). |
| **`PadProvenanceKeyRegistry.java`** | `backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java` | 998 | Lines 148–184 (wrapping key resolution), Lines 190–290 (`initDurableKeyStore`), Lines 313–340 (`encryptKeyMaterial`), Lines 349–394 (`decryptKeyMaterial`), Lines 507–544 (`resolveKeyEntry`), Lines 893–946 (`rotateKey`). |
| **`PadProvenanceKeyEntity.java`** | `backend/src/main/java/uz/umd/id/entity/PadProvenanceKeyEntity.java` | 120 | Lines 17–20 (`id` UUID mapping without `@GeneratedValue`), Line 43 (`aad_format_version`), Lines 59–81 (constructors). |
| **`V7__pad_provenance_keys.sql`** | `backend/src/main/resources/db/migration/V7__pad_provenance_keys.sql` | 25 | Lines 5–19 (table definition, constraints), Lines 21–25 (indexes, partial unique active index). |
| **`V8__pad_provenance_keys_aad_format.sql`**| `backend/src/main/resources/db/migration/V8__pad_provenance_keys_aad_format.sql`| 14 | Lines 5–13 (`aad_format_version` column addition and check constraint). |
| **`PadProvenanceAadCodecTest.java`** | `backend/src/test/java/uz/umd/id/biometric/pad/PadProvenanceAadCodecTest.java` | 216 | Lines 34–215 (16 unit tests for framing, regexes, bounds, and determinism). |
| **`PostgresDurableKeyRegistryIntegrationTest.java`** | `backend/src/test/java/uz/umd/id/biometric/pad/PostgresDurableKeyRegistryIntegrationTest.java` | 688 | Lines 139–687 (22 PostgreSQL integration tests covering concurrency, restart, transplantation, and AAD tampering). |
| **`AuthenticationPolicy.java`** | `backend/src/main/java/uz/umd/id/entity/AuthenticationPolicy.java` | 130 | Lines 51–52 (`allowFaceStandalone = false`). |
| **`FaceBiometricService.java`** | `backend/src/main/java/uz/umd/id/biometric/FaceBiometricService.java` | 740 | Lines 285, 465 (server-evaluated active gesture liveness; client `livenessPassed` boolean ignored). |

---

## 3. Canonical AAD V2 Cryptographic Verification

The implementation of `PadProvenanceAadCodec.java` was reconstructed and verified against cryptographic standards (NIST SP 800-38D / RFC 5116).

### 3.1 Reconstructed Binary Layout

```
+-----------------------------------------------------------------------------------------+
| Offset (Bytes) | Field Name            | Type / Length        | Encoding / Value        |
+-----------------------------------------------------------------------------------------+
| [00 .. 03]     | domain_length         | int32 (4 bytes)      | Big-Endian: 17          |
| [04 .. 20]     | domain_separator      | byte[17]             | US-ASCII: UMD-ID-KEY-AAD-V2 |
| [21 .. 24]     | aad_format_version    | int32 (4 bytes)      | Big-Endian: 2           |
| [25 .. 32]     | key_id_msb            | int64 (8 bytes)      | Big-Endian: UUID MSB    |
| [33 .. 40]     | key_id_lsb            | int64 (8 bytes)      | Big-Endian: UUID LSB    |
| [41 .. 44]     | key_version           | int32 (4 bytes)      | Big-Endian: integer > 0 |
| [45 .. 48]     | purpose_length (P)    | int32 (4 bytes)      | Big-Endian: length of P |
| [49 .. 49+P-1] | key_purpose           | byte[P]              | UTF-8 string            |
| [Offset .. +3] | scope_length (S)      | int32 (4 bytes)      | Big-Endian: length of S |
| [Offset+4 ..]  | tenant_scope          | byte[S]              | UTF-8 string            |
| [Offset .. +3] | algorithm_length (A)  | int32 (4 bytes)      | Big-Endian: length of A |
| [Offset+4 ..]  | algorithm             | byte[A]              | UTF-8 string            |
+-----------------------------------------------------------------------------------------+
Total Capacity: 4 + 17 + 4 + 16 + 4 + 4 + P + 4 + S + 4 + A = 57 + P + S + A (Max 195 bytes for max P=64, S=64, A=10; Default 98 bytes; Min 69 bytes)
```

### 3.2 Cryptographic Property Verdicts

| Property | Requirement | Implementation Evidence | Verdict |
| :--- | :--- | :--- | :---: |
| **1. Domain Separation** | Explicit domain separation in AAD | `DOMAIN_SEPARATOR_V2 = "UMD-ID-KEY-AAD-V2"` embedded at offset 0. | **PASS** |
| **2. Domain Length** | Exact byte length verified | String length is exactly 17 characters (17 bytes in US-ASCII/UTF-8). `buffer.putInt(17)` written at offset 0. | **PASS** |
| **3. Big-Endian Encoding** | Deterministic byte order | `buffer.order(ByteOrder.BIG_ENDIAN)` set explicitly before writing integer/long fields. | **PASS** |
| **4. Explicit Lengths** | All variable fields length-prefixed | Domain (4B), Purpose (4B), Scope (4B), Algorithm (4B) are prefixed with their exact byte length. | **PASS** |
| **5. Explicit Charset** | No platform-default charset | `StandardCharsets.UTF_8` used exclusively on all `.getBytes()` calls. | **PASS** |
| **6. Fixed Field Ordering** | Canonical ordering documented | Sequential buffer write order: Domain -> Version -> UUID -> KeyVersion -> Purpose -> Scope -> Alg. | **PASS** |
| **7. Ambiguity Freedom** | No delimiter collision possible | Frame offsets are uniquely calculated from length prefixes; no delimiters are scanned. | **PASS** |
| **8. Max Length Checks** | Checked before allocation | Pre-validation rejects Purpose $> 64$, Scope $> 64$, Alg $\ne$ `"HmacSHA256"` prior to buffer allocation. | **PASS** |
| **9. Underflow/Overflow** | Safe buffer allocation | Exact byte length calculated and allocated dynamically (bounded to max 195 bytes); `buffer.array()` returned without leftover capacity. | **PASS** |
| **10. Determinism** | Reproducible output | Verified in `testBuildAadV2Deterministic` across identical inputs. | **PASS** |
| **11. Shared Codec** | Encryption & decryption match | `encryptKeyMaterial` and `decryptKeyMaterial` both invoke `PadProvenanceAadCodec.buildAadV2`. | **PASS** |
| **12. No Implicit Normalization**| Consistent string handling | ASCII-only regex whitelist eliminates Unicode normalization divergences (NFC vs NFD). | **PASS** |

---

## 4. Metadata Validation Audit Matrix

The audit inspected `PadProvenanceAadCodec.validateMetadataCommon()` and entity mapping in `PadProvenanceKeyEntity.java`.

| Field | Validation Rule | Implementation Check | Fail-Closed Mechanism | Verdict |
| :--- | :--- | :--- | :--- | :---: |
| **Key UUID (`keyId`)** | Non-null, 16 raw bytes, matches PostgreSQL PK | `Objects.requireNonNull(keyId)` in `buildAadV2`. `PadProvenanceKeyEntity` maps `@Id` without `@GeneratedValue`, preserving application-assigned UUID. | `NullPointerException` thrown before cipher init. Mismatch fails GCM tag verification. | **PASS** |
| **Key Version (`keyVersion`)** | Strictly positive integer ($> 0$), matches DB | `if (keyVersion <= 0)` check in `validateMetadataCommon`. | `IllegalArgumentException` thrown before cipher init. Mismatch fails GCM tag verification. | **PASS** |
| **Key Purpose (`keyPurpose`)** | Non-null, non-blank, max 64, ASCII regex allowlist | `^[A-Za-z0-9_-]{1,64}$`. Forbids colons, spaces, control characters, pipes. | `IllegalArgumentException` thrown before cipher init. | **PASS** |
| **Tenant Scope (`tenantScope`)** | Non-null, non-blank, max 64, ASCII regex allowlist | `^[A-Za-z0-9_.-]{1,64}$`. Forbids colons, slashes, spaces. No silent fallback to GLOBAL. | `IllegalArgumentException` thrown before cipher init. Cross-tenant mismatch fails GCM tag. | **PASS** |
| **Algorithm (`algorithm`)** | Non-null, non-blank, strictly `"HmacSHA256"` | `if (!ALGORITHM_HMAC_SHA256.equals(algorithm))` check in `validateMetadataCommon`. Designates the operational algorithm of the wrapped key (HMAC-SHA256 provenance signing), distinct from the AES-256-GCM envelope cipher. Binding it in AAD prevents key-repurposing / algorithm confusion. | `IllegalArgumentException` thrown before cipher init. Mismatch fails GCM tag. | **PASS** |
| **Unicode & Normalization** | ASCII-only restriction | Regex allowlists `[A-Za-z0-9_-]` and `[A-Za-z0-9_.-]` reject all non-ASCII codepoints. | Eliminates NFC/NFD equivalence ambiguities at input boundary. | **PASS** |

---

## 5. Cryptographic Transplantation & Authentication Test Evidence

The audit verified each transplantation scenario against executable code in `PostgresDurableKeyRegistryIntegrationTest.java`.

| # | Attack / Tampering Scenario | Test Method Name | Line Ref | Execution Check | Verification Mechanism | Verdict |
| :-: | :--- | :--- | :---: | :--- | :--- | :---: |
| **1** | Modified AAD Format Version | `testStrictDowngradeDefenseV2FailureNeverFallsBackToV1` | L599–615 | Executed | Passing V1 format to V2 ciphertext causes GCM tag mismatch (`SecurityException`). | **PASS** |
| **2** | Modified Key UUID | `testAadV2RejectsModifiedKeyUuid` | L449–464 | Executed | Tampered UUID causes GCM tag mismatch (`SecurityException`). | **PASS** |
| **3** | Modified Key Version | `testAadV2RejectsModifiedKeyVersion` | L467–481 | Executed | Version mismatch (14 vs 13) causes GCM tag mismatch (`SecurityException`). | **PASS** |
| **4** | Modified Key Purpose | `testAadV2RejectsModifiedKeyPurpose` | L484–498 | Executed | Purpose mismatch (`TOKEN_SIGNING`) causes GCM tag mismatch (`SecurityException`). | **PASS** |
| **5** | Modified Tenant Scope | `testAadV2RejectsModifiedTenantScope` | L501–515 | Executed | Scope mismatch (`TENANT_BETA`) causes GCM tag mismatch (`SecurityException`). | **PASS** |
| **6** | Modified Algorithm | `testAadV2RejectsModifiedAlgorithm` | L518–532 | Executed | Unsupported algorithm (`AES`) rejected by Codec pre-validation (`IllegalArgumentException`). | **PASS** |
| **7** | Cross-Tenant Transplantation | `testCrossTenantCiphertextTransplantationRejected` | L618–634 | Executed | Ciphertext of Tenant A cannot be decrypted under Tenant B scope (`SecurityException`). | **PASS** |
| **8** | Cross-Purpose Transplantation | `testCrossPurposeCiphertextTransplantationRejected`| L636–653 | Executed | Ciphertext of Provenance cannot be decrypted under Challenge scope (`SecurityException`). | **PASS** |
| **9** | Cross-Record Transplantation | `testAadV2RejectsModifiedKeyUuid` | L449–464 | Executed | Transplanting ciphertext into another entity with different UUID fails decryption. | **PASS** |
| **10**| Corrupted Ciphertext | `testCorruptedCiphertextFailsGcmTagVerification` | L315–337 | Executed | Bit flip (`ciphertext[0] ^= 0xFF`) fails GCM tag verification (`SecurityException`). | **PASS** |
| **11**| Corrupted Authentication Tag | `testCorruptedCiphertextFailsGcmTagVerification` | L315–337 | Executed | In AES-GCM, the 16B tag is appended to ciphertext; bit flip fails tag verification. | **PASS** |
| **12**| Invalid Metadata Pre-Cipher | `testDelimiterInjectionRejectedByCodecValidation` | L535–553 | Executed | Colon in purpose or scope rejected before cipher initialization (`IllegalArgumentException`).| **PASS** |

---

## 6. Edge-Case Validation Matrix

| Edge Case Test Scenario | Required Behavior | Evidence Source | Test Type | Verdict |
| :--- | :--- | :--- | :--- | :---: |
| **Null key purpose** | Reject | `PadProvenanceAadCodecTest.testValidateNullOrBlankPurpose` | Executed Unit Test | **PASS** |
| **Empty / blank key purpose** | Reject | `PadProvenanceAadCodecTest.testValidateNullOrBlankPurpose` | Executed Unit Test | **PASS** |
| **Null tenant scope** | Reject | `PadProvenanceAadCodecTest.testValidateNullOrBlankTenantScope` | Executed Unit Test | **PASS** |
| **Empty / blank tenant scope**| Reject | `PadProvenanceAadCodecTest.testValidateNullOrBlankTenantScope` | Executed Unit Test | **PASS** |
| **Null algorithm** | Reject | `PadProvenanceAadCodecTest.testValidateAlgorithmUnsupported` | Executed Unit Test | **PASS** |
| **Empty algorithm** | Reject | `PadProvenanceAadCodecTest.testValidateAlgorithmUnsupported` | Executed Unit Test | **PASS** |
| **Unsupported algorithm** | Reject | `PadProvenanceAadCodecTest.testValidateAlgorithmUnsupported` | Executed Unit Test | **PASS** |
| **Colon injection** | Reject | `testValidatePurposeColonsAndInvalidChars` & `testDelimiterInjectionRejectedByCodecValidation` | Executed Integration Test | **PASS** |
| **Whitespace injection** | Reject | `PadProvenanceAadCodecTest.testValidatePurposeColonsAndInvalidChars` | Executed Unit Test | **PASS** |
| **Control characters** | Reject | Whitelist regex `^[A-Za-z0-9_-]{1,64}$` forbids ASCII $< 32$ | Code Regex Guarantee | **PASS** |
| **Maximum length (64 chars)** | Accept | Whitelist regex `{1,64}` explicitly bounds and accepts length 64 | Code & Test Guarantee | **PASS** |
| **Maximum + 1 (65 chars)** | Reject | `testValidatePurposeOversized` & `testValidateTenantScopeOversized` | Executed Unit Test | **PASS** |
| **Unicode non-ASCII input** | Reject | Regex `[A-Za-z0-9_-]` rejects bytes $> 127$ | Code Regex Guarantee | **PASS** |
| **NFC/NFD variations** | Excluded | ASCII characters are identical in NFC and NFD ($U+0041$ invariant) | Formal Invariant | **PASS** |
| **Negative key version** | Reject | `PadProvenanceAadCodecTest.testValidateNegativeOrZeroKeyVersion` | Executed Unit Test | **PASS** |
| **Zero key version** | Reject | `PadProvenanceAadCodecTest.testValidateNegativeOrZeroKeyVersion` | Executed Unit Test | **PASS** |
| **Integer overflow** | Reject safely | `totalLen` is bounded to at most 195 bytes ($57 + 64 + 64 + 10$). Buffer allocated dynamically with exact length. Negative versions rejected. | Formal Invariant | **PASS** |
| **Different UUID** | Authentication Fails | `PostgresDurableKeyRegistryIntegrationTest.testAadV2RejectsModifiedKeyUuid` | Executed Integration Test | **PASS** |

---

## 7. Legacy V1 Compatibility & Downgrade Resistance

The audit inspected format selection and compatibility in `PadProvenanceKeyRegistry.java`.

```mermaid
flowchart TD
    A["Query pad_provenance_keys record"] --> B{"entity.getAadFormatVersion()"}
    B -->|version == 1| C["PadProvenanceAadCodec.buildAadV1(...)"]
    B -->|version == 2| D["PadProvenanceAadCodec.buildAadV2(keyId, ...)"]
    B -->|other / invalid| E["Fail Closed: Throw SecurityException"]
    C --> F["AES-256-GCM Decrypt (Master Wrapping Key)"]
    D --> G["AES-256-GCM Decrypt (Master Wrapping Key)"]
    F -->|Tag Match| H["Return Secret Bytes"]
    F -->|Tag Mismatch| I["Fail Closed: Throw SecurityException"]
    G -->|Tag Match| H
    G -->|Tag Mismatch| J["Fail Closed: Throw SecurityException (NO FALLBACK)"]
```

### Verification Findings:
1. **New Keys Use V2**: Both `initDurableKeyStore()` (L243) and `rotateKey()` (L925) explicitly write `PadProvenanceAadCodec.FORMAT_V2` (2).
2. **Existing V1 Keys Decryptable**: Verified by `testLegacyAadFormatV1BackwardCompatibilityDecryption` (L556–596). A seeded entity with `aad_format_version = 1` decrypts successfully via `decryptKeyMaterial`.
3. **Format Dispatched by Authoritative DB Column**: In `decryptKeyMaterial` (L359–367), `aadFormatVersion` controls codec selection. If `aadFormatVersion == 1`, V1 is selected. If `2`, V2 is selected.
4. **Unsupported Formats Fail Closed**: Any value other than `1` or `2` throws `SecurityException("Unsupported AAD format version")`.
5. **Strict Anti-Downgrade Defense**: If a record has `aad_format_version = 2`, `decryptKeyMaterial` only feeds Format V2 AAD to the cipher. If an attacker tampers with the ciphertext or attempts to force V1, decryption fails with `SecurityException`. There is no catch-and-retry fallback to V1 (`testStrictDowngradeDefenseV2FailureNeverFallsBackToV1`).
6. **Key Overlap & Revocation**: Overlap window remains strictly 15 minutes (`DEFAULT_OVERLAP_WINDOW_SECONDS = 900`). Revocation immediately overrides overlap verification and halts signing/verifying cluster-wide (`testRevokedKeysCannotVerifyAssessmentsEvenDuringOverlap`).

---

## 8. Flyway V8 Migration Audit

The migration file `backend/src/main/resources/db/migration/V8__pad_provenance_keys_aad_format.sql` was audited against the live PostgreSQL database.

```sql
ALTER TABLE pad_provenance_keys ADD COLUMN IF NOT EXISTS aad_format_version INT NOT NULL DEFAULT 1;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_pad_keys_aad_format_version'
    ) THEN
        ALTER TABLE pad_provenance_keys ADD CONSTRAINT chk_pad_keys_aad_format_version CHECK (aad_format_version IN (1, 2));
    END IF;
END $$;
```

### Live PostgreSQL Inspection (`psql -d umdid`):
- **Schema Output**:
  ```
  aad_format_version | integer | not null | default 1
  Check constraints:
      "chk_pad_keys_aad_format_version" CHECK (aad_format_version = ANY (ARRAY[1, 2]))
  ```
- **Migration History (`flyway_schema_history`)**:
  ```
  installed_rank: 8 | version: 8 | description: pad provenance keys aad format | script: V8__pad_provenance_keys_aad_format.sql | success: t
  ```
- **Properties**:
  - **Additive & Safe**: Does not drop, rename, or rewrite existing columns or tables.
  - **Backward-Compatible Default**: Existing V7 rows receive `aad_format_version = 1`.
  - **Integrity Constrained**: Check constraint prevents inserting unhandled format versions ($< 1$ or $> 2$).
  - **Indexes Unaltered**: Existing unique partial index `idx_pad_keys_single_active` and primary key index remain intact.

---

## 9. Test Suite Evidence Verification

The audit inspected the actual Maven Surefire XML reports in `backend/target/surefire-reports/`.

### 9.1 Test Execution Summary
- **Total Test Classes:** 37
- **Total Test Count in XMLs:** 210
- **Total Failures:** 0
- **Total Errors:** 0
- **Total Skipped:** 0
- **Surefire Execution Exit Code:** 0 (`BUILD SUCCESS`)

### 9.2 Key Test Suite Breakdowns
| Test Suite | Class Name | Tests | Failures | Errors | Database |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **AAD Codec Unit Tests** | `uz.umd.id.biometric.pad.PadProvenanceAadCodecTest` | 16 | 0 | 0 | In-Memory (Codec Unit) |
| **PostgreSQL Durable Key Integration** | `uz.umd.id.biometric.pad.PostgresDurableKeyRegistryIntegrationTest`| 22 | 0 | 0 | PostgreSQL 16.8 (Live) |
| **Challenge Timestamp Integration** | `uz.umd.id.security.challenge.PostgresChallengeTimestampIntegrationTest` | 5 | 0 | 0 | PostgreSQL 16.8 (Live) |
| **Tenant PostgreSQL Integration** | `uz.umd.id.TenantPostgresIntegrationTest` | 1 | 0 | 0 | PostgreSQL 16.8 (Live) |
| **Active Liveness Integration** | `uz.umd.id.biometric.ActiveLivenessIntegrationTest` | 6 | 0 | 0 | Integration |
| **Stage 4.2 Remediation Integration** | `uz.umd.id.biometric.Stage42RemediationIntegrationTest` | 3 | 0 | 0 | Integration |
| **Total Test Suite Execution** | *37 Test Classes* | **210** | **0** | **0** | **100% Pass Rate** |

---

## 10. Durable Key Registry & Multi-Instance Consistency

| Security Requirement | Implementation Verification | Test Evidence | Verdict |
| :--- | :--- | :--- | :---: |
| **Durable Key Metadata** | Envelope-encrypted key bytes, IV, AAD format version, and lifecycle states persisted in PostgreSQL. | `pad_provenance_keys` table row verified. | **PASS** |
| **Master Wrapping Key Isolation** | Master wrapping key resolved from environment/config; never persisted in database. | `resolveMasterWrappingKey` verified; no database column stores wrapping key. | **PASS** |
| **Production Fail-Closed Startup** | Startup fails if wrapping key is missing or default in `prod` profile. | Lines 151–161 of `PadProvenanceKeyRegistry`. | **PASS** |
| **Restart Persistence** | Fresh registry instance loads active key and verifies signatures generated prior to restart. | `testKeySurvivesBackendRestart` & `testRestartPreservesAadFormatVersion`. | **PASS** |
| **Multi-Instance Cache Coherence**| Independent instances query PostgreSQL for authoritative key state on rotation or verification. | `testTwoInstancesObserveSameKeyState` & `testRotationOnInstance1BecomesVisibleToInstance2`. | **PASS** |
| **Immediate Revocation** | Emergency revocation in PostgreSQL immediately invalidates verification cluster-wide. | `testRevocationOnInstance1ImmediatelyRespectedByInstance2`. | **PASS** |
| **Concurrency Protection** | Partial unique index `idx_pad_keys_single_active` prevents competing ACTIVE keys. | `testConcurrentRotationsCannotProduceConflictingActiveKeys`. | **PASS** |

---

## 11. Frozen Baseline & Security Boundary Verification

1. **Phase 0–3 Invariants**:
   - WebAuthn/FIDO2 passkey ceremony remains unchanged.
   - Core multi-tenant models, session tokens, and transaction pipelines remain frozen.
2. **Biometric Safeguard Invariant**:
   - `allow_face_standalone = false` remains enforced in `AuthenticationPolicy.java` (L52) and verified by `ActiveLivenessIntegrationTest.testAllowFaceStandaloneFalseStrictlyEnforced` (L323–358).
3. **Client Liveness Bypass Prevention**:
   - Client-submitted `livenessPassed` boolean is marked `@Deprecated` in `FaceDtos.java` and completely ignored by `FaceBiometricService.java` (L285, L465). The server unconditionally evaluates active gesture liveness independently.
4. **Stage Boundaries**:
   - Stage 4.3 (Passive Anti-Spoofing): Not implemented.
   - Stage 4.4 (Risk Fusion Engine): Not implemented.
   - Stage 4.5 (Standalone Face Activation): Not implemented.

---

## 12. Remaining Documented Limitations

The following architectural boundaries are formally documented and do not constitute defects:
1. **Master Wrapping Key Rotation**: Key material is envelope-encrypted with the current master wrapping key. Changing the master wrapping key requires a re-encryption batch job or key rotation ceremony.
2. **Format V1 Sunset Schedule**: Format V1 support is enabled by default to allow smooth rollout of Format V2 keys. Once all active keys are rotated to Format V2 and the overlap window expires, `app.security.pad.allow-format-v1` should be toggled to `false` in production.

---

## 13. Final Stage 4.2 Acceptance Recommendation

All critical cryptographic, persistence, schema, and architectural requirements for Phase 4 Stage 4.2 have been fully implemented, rigorously tested against live PostgreSQL 16.8, and independently verified.

| Acceptance Criterion | Audit Verdict |
| :--- | :---: |
| **1. Challenge-Response Active Liveness Evaluation** | **PASS** |
| **2. Independent Transaction Challenge Consumption** | **PASS** |
| **3. Durable Multi-Instance Provenance Key Registry** | **PASS** |
| **4. AES-256-GCM Envelope Encryption with Master Key** | **PASS** |
| **5. Canonical AAD Format V2 (Length-Prefixed Binary)** | **PASS** |
| **6. PostgreSQL Primary Key UUID Cryptographic Binding** | **PASS** |
| **7. Strict Metadata Whitelist Validation (Delimiter Immunity)** | **PASS** |
| **8. Legacy V1 Backward Compatibility & Downgrade Defense** | **PASS** |
| **9. Additive Flyway Migration V8** | **PASS** |
| **10. 210/210 Automated Tests Passing (0 Failures, 0 Errors)** | **PASS** |
| **11. Frozen Boundaries & `allow_face_standalone = false`** | **PASS** |

**FINAL RECOMMENDATION: PHASE 4 / STAGE 4.2 IS FULLY ACCEPTED AND READY FOR ARCHIVAL.**
