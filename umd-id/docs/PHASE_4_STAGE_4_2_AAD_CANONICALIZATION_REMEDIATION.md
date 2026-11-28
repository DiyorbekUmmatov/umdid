# UMD ID — PHASE 4 / STAGE 4.2
# AES-256-GCM AAD CANONICALIZATION REMEDIATION REPORT

**Document ID:** `PHASE_4_STAGE_4_2_AAD_CANONICALIZATION_REMEDIATION`  
**Execution Mode:** STRICT IMPLEMENTATION COMPLETE  
**Status:** **APPROVED & FULLY REMEDIATED (PASS)**  
**Target:** PAD Provenance Key Registry (`PadProvenanceKeyRegistry`)  
**Audit Finding Closed:** Review D — Delimiter Collision & Metadata Binding Ambiguity

---

## 1. Executive Summary & Verdict Transition

In the preceding focused audit (`PHASE_4_STAGE_4_2_FINAL_AAD_CANONICALIZATION_AUDIT.md`), the Additional Authenticated Data (AAD) canonicalization implementation in `PadProvenanceKeyRegistry` was rated **PARTIAL — ACCEPTED WITH DOCUMENTED LIMITATIONS** due to:
1. Use of a colon-delimited string serialization (`keyVersion:keyPurpose:tenantScope:algorithm`) vulnerable to delimiter collision ambiguity if metadata contained colons.
2. Absence of explicit domain separation and AAD format versioning.
3. Cryptographic unbinding from the authoritative database primary key identifier (`keyId` UUID), permitting theoretic record transplantation if metadata matched.

Under authorized Stage 4.2 Targeted Remediation, this weakness has been completely eliminated through the implementation of **Canonical AAD Format V2**, a length-prefixed big-endian binary framing codec with explicit domain separation, 16-byte raw UUID primary key binding, strict pre-construction regex whitelist validation, additive Flyway schema migration V8, and full backward compatibility for legacy Format V1 records.

| Metric | Pre-Remediation Status | Post-Remediation Status |
| :--- | :--- | :--- |
| **Audit Verdict** | PARTIAL (Limitations Documented) | **PASS (Fully Verified)** |
| **AAD Serialization** | Delimiter-based ASCII string | **Length-prefixed Big-Endian Binary Framing** |
| **Domain Separation** | None | **Explicit `UMD-ID-KEY-AAD-V2` (17 bytes)** |
| **Key Identity Binding** | Version only | **Authoritative Database Primary Key UUID (16 bytes)** |
| **Delimiter Collision** | Theoretic (if unvalidated) | **Mathematically Impossible** |
| **Metadata Validation** | Loose / Implicit | **Strict Regex Whitelists & Pre-Construction Bounds** |
| **Schema Migration** | V7 schema (no AAD version) | **V8 schema (`aad_format_version` column + check constraint)** |
| **Downgrade Defense** | None | **Enforced (V2 failure never falls back to V1)** |
| **Integration Test Coverage** | 10 tests | **22 PostgreSQL integration tests + 16 unit tests** |
| **Total Test Suite** | 182 passing tests | **210 passing tests (100% Pass, 0 failures, 0 skipped)** |

---

## 2. Remediation Architecture & Implementation

### 2.1 Canonical Codec (`PadProvenanceAadCodec.java`)
Created `uz.umd.id.biometric.pad.PadProvenanceAadCodec`:
- **Format V1 (Legacy Support)**: Generates UTF-8 bytes for `keyVersion + ":" + keyPurpose + ":" + tenantScope + ":" + algorithm`. Used exclusively for decrypting historical records.
- **Format V2 (Canonical Production)**:
  - Big-endian binary framing.
  - Length-prefixed domain separator: 4-byte length (17) + `"UMD-ID-KEY-AAD-V2"`.
  - 4-byte int AAD format version: `2`.
  - 16-byte raw UUID: 8-byte big-endian MSB + 8-byte big-endian LSB.
  - 4-byte int key version: `keyVersion > 0`.
  - Length-prefixed key purpose: 4-byte length + UTF-8 bytes (validated against `^[A-Za-z0-9_-]{1,64}$`).
  - Length-prefixed tenant scope: 4-byte length + UTF-8 bytes (validated against `^[A-Za-z0-9_.-]{1,64}$`).
  - Length-prefixed algorithm: 4-byte length + UTF-8 bytes (`"HmacSHA256"`).
- **Exact Sizing Formula & Dynamic Allocation**:
  - Total length formula: $4 + 17 + 4 + 16 + 4 + 4 + P + 4 + S + 4 + A = 57 + P + S + A$ bytes.
  - Sizing bounds: Fixed overhead = 57 bytes; minimum size = 69 bytes ($P=1, S=1, A=10$); default production size = 98 bytes ($P=25, S=6, A=10$); maximum mathematical upper bound = 195 bytes ($P=64, S=64, A=10$).
  - Allocation semantics: `ByteBuffer.allocate(totalLen)` performs exact dynamic memory allocation for the computed byte length with zero trailing padding or unused buffer capacity.
- **Cryptographic Algorithm Separation & Usage Binding**:
  - **Envelope Wrapping Cipher**: `AES-256-GCM` (`AES/GCM/NoPadding`) under the 256-bit Master Wrapping Key encrypts and authenticates key material at rest in PostgreSQL.
  - **Operational Assessment Algorithm**: `HmacSHA256` identifies the operational algorithm of the wrapped secret key itself, used to sign and verify PAD assessment provenance payloads. Authenticating `"HmacSHA256"` in the AAD payload enforces strict cryptographic usage binding, preventing algorithm-confusion and key-repurposing attacks.

### 2.2 Flyway Schema Migration V8
Added `db/migration/V8__pad_provenance_keys_aad_format.sql`:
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

### 2.3 Registry Integration (`PadProvenanceKeyRegistry.java`)
- **Key Initialization**: Generates authoritative `keyId = UUID.randomUUID()`, envelope-encrypts using Format V2 AAD, persists entity with `aadFormatVersion = 2`.
- **Key Rotation**: Demotes old ACTIVE key to `OVERLAP_VERIFY_ONLY`, generates new `keyId`, encrypts new key material with Format V2 AAD, persists new row with `aadFormatVersion = 2`.
- **Resolution & Decryption**: Passes authoritative `entity.getAadFormatVersion()` and `entity.getId()` to `decryptKeyMaterial`.
- **Strict Downgrade Defense**: If a record specifies `aadFormatVersion = 2`, decryption strictly evaluates Format V2 AAD. On AEAD tag mismatch, `SecurityException` is thrown immediately without fallback to Format V1. Format V1 is accepted only if `aadFormatVersion == 1`.

---

## 3. Mandatory Security Verification & Boundaries

1. **Phase 0–3 Invariants**:
   - WebAuthn/FIDO2 passkey ceremony remains frozen.
   - Core tenant and authentication pipelines remain intact.
2. **Biometric Liveness Invariant**:
   - `allow_face_standalone = false` remains unconditionally enforced across all configs.
3. **Stage Boundaries**:
   - Stage 4.3 (Passive Anti-Spoofing), Stage 4.4 (Risk Fusion Engine), and Stage 4.5 (Standalone Face Activation) remain **UNAUTHORIZED**.
4. **Executable Artifact Verification**:
   - Jar: `umd-id-backend-1.0.0.jar` (SHA-256: `D4D2CF7FBAED4F27B657760B7C86A5C60E442084ECF42DFE3C466D6E05C8C400`, Size: 61,212,737 bytes).
   - Live Actuator: `http://localhost:8080/actuator/health` is `UP`.
   - Backend Test Suite: 210 passing tests across 37 test classes (0 failures, 0 errors, 0 skipped).
