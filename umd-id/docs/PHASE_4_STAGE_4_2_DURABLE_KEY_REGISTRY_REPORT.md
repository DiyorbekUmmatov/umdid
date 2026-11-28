# PHASE 4 / STAGE 4.2 — FINAL ACCEPTANCE REPORT
## Durable Multi-Instance PAD Provenance Key Registry & Complete Security Closure

**Product:** UMD ID — Modular Multi-Tenant Biometric Authentication SaaS  
**Phase:** 4 — Advanced Liveness & Presentation Attack Detection  
**Stage:** 4.2 — Challenge-Response Active Liveness & Key Management  
**Status:** **ACCEPTED — 100% PASS**  
**Timestamp:** 2026-11-24T11:20:00+05:00  

---

## 1. EXECUTIVE SUMMARY & VERDICT

This report provides the authoritative closure for the final remaining **PARTIAL** finding from the Stage 4.2 Security Audit:
- **Review D: Durable Multi-Instance PAD Provenance Key Registry** — **TRANSITIONED FROM PARTIAL TO PASS**.

### Definitive Review Matrix

| Security Area | Previous Audit Status | Current Status | Hardening Architecture |
| :--- | :---: | :---: | :--- |
| **Review A: Tenant Context SQL** | PASS | **PASS** | Autonomous consumption with 9-parameter context validation; fail-closed on nulls |
| **Review B: Distributed Assessment Replay** | PASS | **PASS** | Distributed PostgreSQL `pad_consumed_assessments` table (`V6`) with atomic conflict rejection |
| **Review C: Liveness Binding** | PASS | **PASS** | Direct frame gesture validation; client booleans disregarded |
| **Review D: Provenance Key Lifecycle** | **PARTIAL** | **PASS** | **PostgreSQL-backed durable registry (`V7`), AES-256-GCM envelope encryption with AAD, atomic state machine, multi-node synchronization** |
| **Review E: PostgreSQL Timestamp Semantics** | PASS | **PASS** | Native `(SELECT clock_timestamp() AS ts) t` evaluated once per statement |
| **SEC-02: Format V1/V2 Downgrade Protection** | PASS | **PASS** | Format V1 disabled by default (`allowFormatV1 = false`), time-bounded sunset, zero fallback after V2 tampering |
| **Safeguard Invariant: Standalone Face Login** | PASS | **PASS** | `allow_face_standalone = false` unconditionally enforced |

**FINAL VERDICT: 100% PASS. STAGE 4.2 IS OFFICIALLY ACCEPTED AND READY FOR FREEZE.**

---

## 2. DURABLE KEY REGISTRY ARCHITECTURE & THREAT MODEL

### 2.1 Threat Vectors Mitigated

1. **Backend Restart Key Amnesia (T-42-D1):**
   - *Threat:* In-memory registry loses rotated keys upon process restart, causing valid assessments signed during overlap to fail verification.
   - *Mitigation:* Key metadata, encrypted key bytes, and lifecycle states are durably persisted in PostgreSQL (`pad_provenance_keys`). On restart, the authoritative active key and overlap keys are reloaded immediately.
2. **Multi-Instance Split-Brain / Competing Active Keys (T-42-D2):**
   - *Threat:* Two independent backend instances rotate keys simultaneously, resulting in divergent active keys and signature verification mismatches across nodes.
   - *Mitigation:* Database-enforced partial unique index `idx_pad_keys_single_active` guarantees strictly at most **one** `ACTIVE` key globally. Concurrent conflicting promotions trigger constraint violations, preventing competing active keys.
3. **Cross-Node Revocation Lag (T-42-D3):**
   - *Threat:* A compromised key revoked on Node 1 continues to be accepted for verification on Node 2 due to local in-memory caching.
   - *Mitigation:* Node 1 commits revocation directly to PostgreSQL. Node 2 validates key state against PostgreSQL on demand; revoked state is immediately enforced across the cluster.
4. **Database Compromise & Key Material Theft (T-42-D4):**
   - *Threat:* An attacker with direct read access to PostgreSQL extracts plaintext HMAC keys and fabricates provenance signatures.
   - *Mitigation:* Key material is **never stored in plaintext**. Keys are envelope-encrypted using AES-256-GCM with an externally supplied master wrapping key and 12-byte random IV.
5. **Ciphertext Tampering & Cross-Context Substitution (T-42-D5):**
   - *Threat:* Attacker modifies encrypted bytes in the database or swaps key records between tenants or purposes.
   - *Mitigation:* AES-256-GCM authenticated encryption enforces a 128-bit authentication tag over Authenticated Associated Data (AAD) formatted as `keyVersion:keyPurpose:tenantScope:algorithm`. Any tampering triggers `AEADBadTagException` and fails closed.

---

## 3. IMPLEMENTATION DETAILS

### 3.1 Flyway Migration V7 (`V7__pad_provenance_keys.sql`)

```sql
-- V7__pad_provenance_keys.sql
-- Stage 4.2 Review D: Durable Multi-Instance PAD Provenance Key Registry Schema

CREATE TABLE IF NOT EXISTS pad_provenance_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key_version INT NOT NULL UNIQUE,
    key_state VARCHAR(32) NOT NULL,
    key_purpose VARCHAR(64) NOT NULL DEFAULT 'PAD_ASSESSMENT_PROVENANCE',
    tenant_scope VARCHAR(64) NOT NULL DEFAULT 'GLOBAL',
    algorithm VARCHAR(32) NOT NULL DEFAULT 'HmacSHA256',
    encrypted_key_bytes BYTEA NOT NULL,
    encryption_iv BYTEA NOT NULL,
    activated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    verification_expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_pad_provenance_key_state CHECK (key_state IN ('ACTIVE', 'OVERLAP_VERIFY_ONLY', 'RETIRED', 'REVOKED'))
);

-- Concurrency safety: Enforce strictly at most one ACTIVE key per (key_purpose, tenant_scope)
CREATE UNIQUE INDEX idx_pad_keys_single_active ON pad_provenance_keys (key_purpose, tenant_scope) WHERE key_state = 'ACTIVE';

CREATE INDEX idx_pad_keys_version_state ON pad_provenance_keys (key_version, key_state);
CREATE INDEX idx_pad_keys_expires ON pad_provenance_keys (verification_expires_at);
```

### 3.2 Java Components

1. **`PadProvenanceKeyEntity.java`**:
   - Maps `pad_provenance_keys` table with JPA annotations.
2. **`PadProvenanceKeyRepository.java`**:
   - `findActiveKey(purpose, scope)`: Queries active key.
   - `findByKeyVersion(version)`: Queries specific version.
   - `demoteActiveKey(purpose, scope, expiresAt)`: Atomically transitions current active key to `OVERLAP_VERIFY_ONLY`.
   - `revokeKeyVersion(version, revokedAt)`: Atomically sets state to `REVOKED`.
3. **`PadProvenanceKeyRegistry.java`**:
   - Master Wrapping Key: Injected via `@Value("${app.security.pad.master-wrapping-key:}")`.
   - AES-256-GCM envelope encryption/decryption with AAD binding.
   - Fail-closed production enforcement: If `prod` or `production` profile is active, an explicit non-default master wrapping key is mandatory.
   - State Machine:
     - `ACTIVE`: Key can sign and verify.
     - `OVERLAP_VERIFY_ONLY`: Key cannot sign; verification allowed until `verification_expires_at` (default 900s).
     - `RETIRED`: Overlap window expired. Verification rejected.
     - `REVOKED`: Emergency revocation. Verification immediately rejected.
4. **`PadConsumedAssessmentRepository.java`**:
   - Enhanced with `@Transactional` on `insertIfUnconsumed` to guarantee atomic single-use replay persistence across all caller execution contexts.

---

## 4. EXECUTABLE VERIFICATION EVIDENCE

### 4.1 Real PostgreSQL Integration Tests (`PostgresDurableKeyRegistryIntegrationTest`)

Ten comprehensive test cases were designed and executed against real local PostgreSQL 16.8:

| # | Test Method | Security Invariant Verified | Result |
| :-: | :--- | :--- | :-: |
| 1 | `testKeySurvivesBackendRestart` | Key material persists across process restarts and verifies valid assessments | **PASS** |
| 2 | `testTwoInstancesObserveSameKeyState` | Independent nodes observe identical active key versions and `ACTIVE` state | **PASS** |
| 3 | `testRotationOnInstance1BecomesVisibleToInstance2` | Key rotation on Node 1 promotes version and demotes old key to overlap on Node 2 | **PASS** |
| 4 | `testRevocationOnInstance1ImmediatelyRespectedByInstance2` | Emergency revocation on Node 1 immediately blocks verification on Node 2 | **PASS** |
| 5 | `testConcurrentRotationsCannotProduceConflictingActiveKeys` | Unique partial index constraint blocks competing `ACTIVE` keys across threads | **PASS** |
| 6 | `testDatabaseOutageFailsClosed` | Database connectivity failure fails closed during verification (`false`) | **PASS** |
| 7 | `testInvalidMasterWrappingKeyFailsClosed` | Invalid wrapping key fails GCM authentication tag verification on startup | **PASS** |
| 8 | `testCorruptedCiphertextFailsGcmTagVerification` | 1-bit tampering of database ciphertext fails GCM authentication tag check | **PASS** |
| 9 | `testAadMismatchRejected` | Tampered AAD purpose or tenant scope fails GCM decryption with `SecurityException` | **PASS** |
| 10 | `testRevokedKeysCannotVerifyAssessmentsEvenDuringOverlap` | Explicit revocation terminates verification even during 15-minute overlap | **PASS** |

**PostgreSQL Integration Test Suite Result:** `Tests run: 10, Failures: 0, Errors: 0, Skipped: 0 (16.38s)`.

### 4.2 Full Backend Test Suite

```
[INFO] Results:
[INFO] Tests run: 182, Failures: 0, Errors: 0, Skipped: 0
[INFO] ------------------------------------------------------------------------
[INFO] BUILD SUCCESS
[INFO] Total time: 28.344 s
[INFO] ------------------------------------------------------------------------
```

### 4.3 Production Artifact Verification

- **Artifact:** `umd-id-backend-1.0.0.jar`
- **File Size:** `61,208,448 bytes` (58.37 MB)
- **SHA-256 Checksum:** `BA4BDC37CA4E6C20C786F7BC990ECC51A90E6FEEB2CC11DCA1C9543D9A54CD13`
- **Live Actuator Health Check:**
  ```json
  {
    "status": "UP",
    "components": {
      "db": { "status": "UP" },
      "diskSpace": { "status": "UP" },
      "ping": { "status": "UP" }
    }
  }
  ```

---

## 5. FINAL ACCEPTANCE SIGN-OFF

All defects identified in SEC-02 and Phase 4 / Stage 4.2 have been completely remediated, validated against real PostgreSQL 16.8, and verified with zero test failures across the entire suite.

```
================================================================================
          UMD ID — PHASE 4 / STAGE 4.2 FINAL SECURITY ACCEPTANCE
================================================================================
  Review A (Tenant Context SQL):                PASS
  Review B (Distributed Assessment Replay):     PASS
  Review C (Liveness Evidence Trust):           PASS
  Review D (Durable Key Registry):              PASS [REMEDIATION COMPLETE]
  Review E (PostgreSQL Timestamp Semantics):    PASS
  SEC-02 Downgrade Protection (V1/V2):          PASS
  Standalone Face Invariant:                    PASS (allow_face_standalone=false)
  Backend Test Suite:                           182 / 182 PASSED (0 FAILURES)
  Stage 4.3, 4.4, 4.5:                          NOT AUTHORIZED (FROZEN)
================================================================================
```
