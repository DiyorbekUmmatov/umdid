# UMD ID — Production KMS Migration Strategy & Biometric Key Management

## 1. Executive Summary & Objective

In UMD ID, facial biometric templates (128-d or 512-d feature vectors) represent sensitive, irreversible biometric data. To comply with GDPR Art. 9, ISO/IEC 24745 (Biometric Information Protection), and FIPS 140-3 Level 3 standards, biometric templates are encrypted at rest using Authenticated AES-256-GCM.

Phase 1 established the **Key Versioning Foundation** in the database schema (`face_profiles.key_version INT NOT NULL DEFAULT 1`) and the service layer (`BiometricKeyProvider`). This document establishes the migration path from local key derivation to managed enterprise Key Management Services (AWS KMS, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault Transit Engine).

---

## 2. Cryptographic Architecture: Envelope Encryption

```mermaid
flowchart TD
    subgraph KMS ["Enterprise KMS / Cloud HSM (FIPS 140-3 Level 3)"]
        KEK["Key Encryption Key (KEK)<br/>Versioned, Non-Exportable"]
    end

    subgraph Service ["UMD ID Core Service Layer"]
        DEK["Data Encryption Key (DEK)<br/>256-bit AES-GCM (Ephemeral)"]
        Plaintext["Face Feature Vector<br/>512-double array"]
        AES["AES-256-GCM Engine<br/>12-byte IV + 128-bit Auth Tag"]
    end

    subgraph Database ["PostgreSQL (Encrypted at Rest)"]
        DBRow["face_profiles<br/>- encrypted_template (bytea)<br/>- encryption_iv (bytea)<br/>- encryption_tag (bytea)<br/>- key_version (int)<br/>- project_id (UUID)"]
    end

    KMS -->|"Decrypt DEK / GenerateDataKey"| DEK
    Plaintext --> AES
    DEK --> AES
    AES --> DBRow
```

### 2.1 Two-Tier Key Hierarchy
1. **Key Encryption Key (KEK)**:
   - Resides permanently inside the hardware security module (HSM).
   - Never leaves the KMS boundary in plaintext.
   - Controlled via strict IAM role policies (`kms:GenerateDataKey`, `kms:Decrypt`).
2. **Data Encryption Key (DEK)**:
   - Ephemeral 256-bit AES key generated per project or per key version.
   - Stored encrypted alongside tenant metadata or cached in secure memory with short TTLs.

---

## 3. Key Versioning & Backward Compatibility

Phase 1 introduced explicit version tracking on every biometric profile:
- Every face profile stores `key_version` (e.g. `1`, `2`, `3`).
- When enrolling: `FaceBiometricService` requests `keyProvider.getActiveKeyVersion()` (e.g. `v2`) and encrypts using the active key.
- When verifying: `FaceBiometricService` inspects the profile's `key_version` and retrieves the corresponding key (`keyProvider.getKeyBytes(profile.getKeyVersion())`).
- **Zero-Downtime Rotation**: Rotating to a new key version does NOT require an immediate, blocking re-encryption of millions of existing templates. Legacy templates continue to decrypt safely with their original key version until an asynchronous re-encryption background worker processes them.

---

## 4. Cloud KMS Adapter Specifications

### 4.1 AWS KMS Implementation Blueprint
```java
// Production adapter implementing BiometricKeyProvider
public class AwsKmsBiometricKeyProvider implements BiometricKeyProvider {
    private final KmsClient kmsClient;
    private final String keyArn;
    private volatile int activeKeyVersion;

    @Override
    public byte[] getKeyBytes(int version) {
        // Calls kms:Decrypt using ciphertext blob tied to key_version alias
    }

    @Override
    public synchronized void rotateKey(int newVersion, byte[] newKeyBytes) {
        // Invokes AWS KMS key rotation or creates new KMS Key Alias version
    }
}
```

### 4.2 GCP Cloud KMS Implementation Blueprint
- Target: `projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/umd-biometric-kek`
- Automatic rotation period: 90 days.
- Uses `cloudkms.cryptoKeyVersions` mapped directly to `face_profiles.key_version`.

### 4.3 HashiCorp Vault Transit Engine
- Endpoint: `/v1/transit/encrypt/umd-face-kek` and `/v1/transit/decrypt/umd-face-kek`
- Uses Vault's built-in key versioning (`min_decryption_version`, `latest_version`).

---

## 5. Phased Migration Execution Plan

| Step | Action | Safety Gate / Rollback Mechanism |
| :--- | :--- | :--- |
| **Phase 1 (Completed)** | Key versioning foundation (`key_version` column, `BiometricKeyProvider` abstraction, backward-compatible decryption). | Verified via `BiometricKeyRotationTest` (100% pass). |
| **Phase 2–3** | Maintain KMS interface compatibility; keep biometric authentication isolated in dev/eval mode. | Production activation gate enforces non-production flags. |
| **Phase 4** | Deploy production Cloud KMS adapter (AWS KMS / GCP KMS); integrate certified ISO/IEC 30107-3 PAD. | Local mock adapter remains available for unit tests via Spring `@Profile("test")`. |
| **Phase 5** | Run background re-encryption worker (`ReEncryptionBatchJob`) to migrate legacy `v1` templates to `v2` KMS keys. | Non-destructive batch worker: retains old template backup until validation passes. |

---

## 6. Strict Security Guarantees
1. **Zero Secret Leakage**: Encryption keys are never written to source code, database tables, or application logs.
2. **Side-Channel Timing Resistance**: Constant-time comparison (`MessageDigest.isEqual`) applied across all credential checks.
3. **Revocation Cleanliness**: When a face profile is revoked, encryption IV and tags are severed, rendering ciphertext permanently undecryptable upon sanitization.
