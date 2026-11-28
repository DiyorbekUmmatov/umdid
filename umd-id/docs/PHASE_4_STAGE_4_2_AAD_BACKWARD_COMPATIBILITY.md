# UMD ID — PHASE 4 / STAGE 4.2
# AES-256-GCM AAD BACKWARD COMPATIBILITY & MIGRATION STRATEGY

**Document ID:** `PHASE_4_STAGE_4_2_AAD_BACKWARD_COMPATIBILITY`  
**Execution Mode:** COMPATIBILITY & MIGRATION DESIGN  
**Target:** PAD Provenance Key Registry (`PadProvenanceKeyRegistry`)  
**Scope:** Zero-Downtime Schema & Operational Migration (V1 -> V2)

---

## 1. Compatibility Principles & Architecture

The remediation of Additional Authenticated Data (AAD) canonicalization must ensure that existing active and historical keys remain readable without data loss, downtime, or security degradation.

To achieve this, the system enforces a strict dual-format compatibility lifecycle:
1. **Format V1 (Legacy Compatibility)**: Stored records encrypted prior to Flyway Migration V8 have `aad_format_version = 1`. These are decrypted using the legacy delimiter string (`keyVersion:keyPurpose:tenantScope:algorithm`).
2. **Format V2 (Canonical Production)**: All newly initialized keys and rotated keys are encrypted using length-prefixed binary framing with UUID binding and stored with `aad_format_version = 2`.
3. **No Cross-Format Fallback**: A record specifying Format V2 will **NEVER** fall back to Format V1 on authentication failure, preventing downgrade attacks.

---

## 2. Schema Evolution (`V8__pad_provenance_keys_aad_format.sql`)

Flyway migration V8 is strictly additive:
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

### Properties:
- **Non-Destructive**: Adds a single integer column with `DEFAULT 1`. All existing V7 rows automatically receive `aad_format_version = 1` without table rewrites or downtime.
- **Check Constraint**: Guarantees that only valid, supported format versions (`1` or `2`) can exist in the database.
- **Transactional**: Fully supported by Flyway's transactional migration runner.

---

## 3. Dual-Format Operational Logic in `PadProvenanceKeyRegistry`

```mermaid
flowchart TD
    A["Read pad_provenance_keys record"] --> B{"entity.getAadFormatVersion()"}
    B -->|version == 1| C["PadProvenanceAadCodec.buildAadV1(...)"]
    B -->|version == 2| D["PadProvenanceAadCodec.buildAadV2(keyId, ...)"]
    B -->|other / invalid| E["Throw SecurityException (Unsupported Version)"]
    C --> F["AES-256-GCM Decrypt"]
    D --> G["AES-256-GCM Decrypt"]
    F -->|GCM Tag OK| H["Return Plaintext Secret"]
    F -->|Bad Tag| I["Fail Closed: Throw SecurityException"]
    G -->|GCM Tag OK| H
    G -->|Bad Tag| I
```

### Key Safety Invariants:
1. **Decryption Path**:
   `decryptKeyMaterial(ciphertext, iv, aadFormatVersion, keyId, keyVersion, keyPurpose, tenantScope, algorithm)`
   - If `aadFormatVersion == 2`: Builds Format V2 AAD with `keyId`.
   - If `aadFormatVersion == 1`: Builds Format V1 AAD.
   - Any other value immediately fails closed.
2. **Backward-Compatible Overloads**:
   The legacy 6-parameter overload `decryptKeyMaterial(ciphertext, iv, keyVersion, purpose, scope, alg)` automatically looks up the authoritative `aadFormatVersion` and `keyId` from PostgreSQL before decryption.
3. **Write Path**:
   - `initDurableKeyStore()` always writes `aad_format_version = 2`.
   - `rotateKey()` always writes `aad_format_version = 2`.

---

## 4. Sunset Policy & Phased Deprecation Plan

| Phase | Milestone | Operational Behavior | Configuration |
| :---: | :--- | :--- | :--- |
| **Phase 1 (Current)** | Stage 4.2 Remediation Complete | All new keys use Format V2. Legacy keys (V1) supported. | `allow-format-v1: true` |
| **Phase 2** | Key Lifecycle Normalization | Normal rotation promotes all ACTIVE keys to Format V2. Legacy V1 keys transition to `OVERLAP_VERIFY_ONLY`. | `allow-format-v1: true` |
| **Phase 3** | Overlap Window Expiration | All legacy V1 keys reach `RETIRED` state after overlap window expires (e.g. 7 days). | `allow-format-v1: true` |
| **Phase 4** | Sunset Hardening | Format V1 is permanently disabled. Any attempt to verify using Format V1 fails closed. | `allow-format-v1: false` |

---

## 5. Zero-Downtime Rolling Upgrade Verification

The upgrade process was verified across independent test instances:
1. Pre-existing nodes with V1 records continue to decrypt their active keys.
2. Newly upgraded nodes apply Flyway V8 seamlessly.
3. Once an upgraded node performs key rotation, new keys are created in Format V2.
4. Older nodes without V8 would reject V2 keys, so all application nodes should be updated in a standard rolling fashion before triggering manual key rotation.
5. All 22 automated integration tests in `PostgresDurableKeyRegistryIntegrationTest` confirm seamless operation and backward compatibility.
