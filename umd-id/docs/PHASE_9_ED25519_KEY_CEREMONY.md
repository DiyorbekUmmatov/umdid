# UMD ID — Phase 9 Stage 4.5 Ed25519 Evaluation Authority Key Ceremony & Lifecycle Procedure

> **Related Finding:** `AUD-HIGH-001` (Code/DB boundary `VERIFIED` locally; external key ceremony `BLOCKED_ON_EXTERNAL_ENVIRONMENT`)  
> **Non-Fabrication Rule:** **ZERO** private keys, seed material, or production public keys are generated or committed in this repository.  
> **Policy Invariant:** `allow_face_standalone` MUST remain **`false`** in `authentication_policies` until Gate 0-B commercial ONNX evaluation, valid attested gate registration, and authorized human approval exist.

---

## 1. Verified Code Trust Boundaries

Inspected runtime trust controls:
- [EvaluationAuthorityKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/EvaluationAuthorityKeyRegistry.java): Stores JDK 21 `Ed25519` public keys parsed strictly from Base64-encoded X.509 `SubjectPublicKeyInfo` (`X509EncodedKeySpec`) indexed by immutable `keyId` via `app.stage45.evaluation-authority.trusted-public-keys` and revoked IDs via `app.stage45.evaluation-authority.revoked-key-ids`. Starts **empty and fails closed** (`EVALUATION_AUTHORITY_UNCONFIGURED`) unless keys are explicitly injected.
- [EvaluationGateAttestationCodec.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/EvaluationGateAttestationCodec.java): Builds deterministic UTF-8 canonical payload with domain prefix `UMD-ID-STAGE45-EVAL-GATE-V1`, UTC second-truncated timestamps, stripped-trailing-zero decimals, and lowercase 64-hex `modelArtifactSha256` & `reportSha256`.
- [StandaloneFaceActivationGuardService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/StandaloneFaceActivationGuardService.java): Verifies detached Ed25519 signature *before* accepting statistical metrics (`>= 30,000` comparisons, `apcer <= 0.02`, `bpcer <= 0.05`, `apcerCiUpper <= 0.05`, `datasetDisjointVerified = true`), persists `REQUIRES_NEW` audit alerts on rejected signatures, blocks replay (`evaluationRunId` & `payloadDigestSha256`), and enforces `REQUIRED_DISCLAIMER_ACK = "I_ACKNOWLEDGE_STANDALONE_BIOMETRIC_RISK"`.

---

## 2. Operational Key Ceremony & Lifecycle Procedures (Items KEY-01 through KEY-07)

### KEY-01 — HSM / KMS Ed25519 Keypair Generation & Private-Key Protection
- **Responsible Role:** Hardware Security Custodian / PKI Administrator (with Security Witness)
- **Required Input:** Approved cryptographic policy, FIPS 140-3 Level 3 / PKCS#11 HSM (or air-gapped hardware token / Cloud KMS supporting asymmetric `ECC_ED25519` or air-gapped Ed25519 signing appliance).
- **Exact Execution Procedure:**
  1. Conduct ceremony inside restricted dual-control HSM/KMS session; never execute `KeyPairGenerator` on a shared developer laptop or CI agent for production keys.
  2. Mark private key attributes strictly **non-extractable** (`CKA_EXTRACTABLE=FALSE`, `CKA_SENSITIVE=TRUE`), bound to an immutable versioned `keyId` (e.g., `eval-authority-2026-v1`).
  3. Export **only** the public key in X.509 SPKI DER format (`SubjectPublicKeyInfo`), convert to raw Base64 (no `-----BEGIN PUBLIC KEY-----` wrapper lines or newlines).
  4. Verify HSM access ACL restricts signing operations solely to authorized Evaluation Authority quorum after statistical audit sign-off.
- **Expected Evidence:** Signed ceremony log recording quorum attendees, HSM partition/key ARN, immutable `keyId`, SHA-256 fingerprint of exported X.509 SPKI public key bytes, and zero private-key export confirmation.
- **Acceptance Criteria:** Private key is non-extractable and absent from all repo/Compose/CI files; public key decodes cleanly via JDK `KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)))`.
- **Blocking Dependencies:** Provisioned production HSM / KMS (`BLOCKED_ON_EXTERNAL_ENVIRONMENT`).

---

### KEY-02 — Trusted Public-Key Registration in Production Secrets
- **Responsible Role:** SecOps / Infrastructure Engineer
- **Required Input:** Verified `keyId` and Base64 X.509 SPKI public key string from KEY-01; Cloud Secrets Manager / Kubernetes Secret / Vault.
- **Exact Execution Procedure:**
  1. Verify key formatting locally without storing private key: extract Base64 string of ASN.1 `SubjectPublicKeyInfo` (`44` decoded bytes for standard Ed25519 SPKI).
  2. Store inside runtime secret store mapped to `APP_STAGE45_EVALUATION_AUTHORITY_TRUSTED_PUBLIC_KEYS` in exact Spring SpEL map notation, e.g.:  
     `{'eval-authority-2026-v1':'<BASE64_SPKI_PUBLIC_KEY>'}`
  3. Leave `APP_STAGE45_EVALUATION_AUTHORITY_TRUSTED_PUBLIC_KEYS` **unset** in default `docker-compose.yml` whenever Stage 4.5 is intentionally disabled (never inject an empty string `""`, which breaks `#{{}}` SpEL).
  4. Verify at backend boot logs: `Initialized Stage 4.5 EvaluationAuthorityKeyRegistry (activeKeys=1, revokedKeys=0)` (only once Stage 4.5 authority provisioning is intentionally enabled).
- **Expected Evidence:** Redacted secrets-manager policy audit + backend startup log confirming exact `activeKeys` count.
- **Acceptance Criteria:** Backend starts cleanly, loads the exact intended `keyId`, rejects unknown `keyId` values (`EVALUATION_KEY_UNTRUSTED`), and stores zero private keys in app memory or environment.
- **Blocking Dependencies:** KEY-01 and Secrets Manager environment (`BLOCKED_ON_EXTERNAL_ENVIRONMENT`).

---

### KEY-03 — Verification of Fail-Closed Unconfigured Behavior
- **Responsible Role:** Security QA / Backend Engineer
- **Required Input:** Default backend Compose config without `APP_STAGE45_EVALUATION_AUTHORITY_TRUSTED_PUBLIC_KEYS` set.
- **Exact Execution Procedure:**
  ```bash
  # Already verified locally in AudHigh001EvaluationGateSecurityIntegrationTest; confirm in staging Compose:
  # Submit forged/unsigned POST /api/v1/projects/{projectId}/biometric/evaluation-gate with admin JWT -> verify HTTP 400/403 failure with error=EVALUATION_AUTHORITY_UNCONFIGURED
  mvn -B -o -f umd-id\backend\pom.xml test "-Dtest=AudHigh001EvaluationGateSecurityIntegrationTest,Stage45StandaloneActivationIntegrationTest"
  ```
- **Expected Evidence:** `Tests run: 4, Failures: 0` locally (`exit 0`) plus staging probe verifying `EVALUATION_AUTHORITY_UNCONFIGURED` when no key is configured and `EVALUATION_GATE_SIGNATURE_INVALID` on forged signature.
- **Acceptance Criteria:** Unsigned or forged evaluation-gate submissions fail closed, increment zero trusted rows in `biometric_activation_gates`, emit `SecurityEvent`, and leave `allow_face_standalone = false`.
- **Blocking Dependencies:** Local check `VERIFIED`; staging Compose probe blocked on `AUD-MED-001`.

---

### KEY-04 — Authorized Statistical Gate Signing Procedure *(Deferred Until Gate 0-B Clearance)*
- **Responsible Role:** Independent Evaluation Lab Signer + Security Lead
- **Required Input:** Completed Gate 0-B commercial ONNX evaluation report (`>= 30,000` disjoint comparisons, empirical held-out `calibrationOrigin`, pinned SHA-256 artifacts) and signed Gate 0-B approval.
- **Exact Execution Procedure:**
  1. Serialize exact canonical bytes using [EvaluationGateAttestationCodec.buildCanonicalPayload](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/EvaluationGateAttestationCodec.java#L37-L78) (`UMD-ID-STAGE45-EVAL-GATE-V1\n...`).
  2. Compute Ed25519 signature over raw UTF-8 `canonicalBytes` inside HSM using non-extractable key `keyId` and encode detached signature in standard Base64 (`attestationSignatureBase64`).
  3. Submit signed JSON payload to evaluation-gate registration API under authenticated `OWNER`/`SECURITY_MANAGER` session.
  4. **Strict Policy Guard:** Even with a valid signed gate, do **NOT** flip `allow_face_standalone = true` unless explicit executive/business authorization + required disclaimer ack (`I_ACKNOWLEDGE_STANDALONE_BIOMETRIC_RISK`) exist.
- **Expected Evidence:** Signed canonical payload digest (`payloadDigestSha256`), HSM signing audit entry, PostgreSQL `biometric_activation_gates` row (`dataset_disjoint_verified = true`, `total_comparisons >= 30000`).
- **Acceptance Criteria:** Detached Ed25519 signature verifies on first check; all PostgreSQL `V15` CHECK bounds hold; `allow_face_standalone` remains `false` unless separately authorized.
- **Blocking Dependencies:** Commercial Track B ONNX weights & Gate 0-B empirical calibration ([PHASE_9_EXTERNAL_DEPENDENCY_REGISTER.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_EXTERNAL_DEPENDENCY_REGISTER.md)).

---

### KEY-05 — Zero-Downtime Ed25519 Key Rotation Procedure
- **Responsible Role:** Security Custodian + Platform SRE
- **Required Input:** Existing active `keyId_v1` and newly generated HSM key `keyId_v2`.
- **Exact Execution Procedure:**
  1. Generate `keyId_v2` via KEY-01.
  2. Update `APP_STAGE45_EVALUATION_AUTHORITY_TRUSTED_PUBLIC_KEYS` in Secrets Manager to include **both** public keys (`{'<keyId_v1>':'<b64_v1>','<keyId_v2>':'<b64_v2>'}`).
  3. Rolling-restart backend instances and confirm `activeKeys=2` in boot logs.
  4. Switch HSM evaluation signing workflow to `keyId_v2`.
  5. Once all prior `biometric_activation_gates` signed under `keyId_v1` have either expired (`validDays`) or been re-attested under `keyId_v2`, remove `keyId_v1` from `trusted-public-keys` and rolling-restart backend.
- **Expected Evidence:** Change ticket, pre/post Secrets Manager version IDs, rolling restart health verification (`activeKeys=2` -> `activeKeys=1`).
- **Acceptance Criteria:** Zero validation downtime for valid in-flight gates during overlap window; obsolete key cleanly retired afterwards.
- **Blocking Dependencies:** KEY-02 deployment.

---

### KEY-06 — Emergency Key Compromise & Revocation Procedure
- **Responsible Role:** Incident Commander + SecOps Lead
- **Required Input:** Compromised `keyId` string.
- **Exact Execution Procedure:**
  1. Add compromised `keyId` to `APP_STAGE45_EVALUATION_AUTHORITY_REVOKED_KEY_IDS` (comma-separated list, e.g., `<compromisedKeyId>`), and remove or leave in `revoked-key-ids` (note `EvaluationAuthorityKeyRegistry` skips loading any key present in `revokedKeyIds` cleanly and rejects submissions with `EVALUATION_KEY_REVOKED`).
  2. Execute immediate rolling restart across all backend containers.
  3. Audit PostgreSQL `biometric_activation_gates` for any gates recorded with `authority_key_id = '<compromisedKeyId>'`: invalidate/delete compromised gates and force `allow_face_standalone = false` across affected `authentication_policies`.
  4. Record security incident & initiate KEY-05 replacement ceremony (`keyId_new`).
- **Expected Evidence:** Backend log `Skipped loading revoked Stage 4.5 evaluation authority keyId=...` (or `EVALUATION_KEY_REVOKED` audit event), SQL audit confirming `allow_face_standalone = false`, incident timeline.
- **Acceptance Criteria:** Zero gates signed by compromised `keyId` can validate or keep standalone face active across any replica.
- **Blocking Dependencies:** Production cluster access & incident response authorization.

---

### KEY-07 — Key Ceremony Audit Package Archival
- **Responsible Role:** Compliance / Security Auditor
- **Required Input:** Artifacts from KEY-01 through KEY-06.
- **Exact Execution Procedure:** Bundle signed ceremony minutes, public key SHA-256 digests, redacted config snapshots, and verification outputs into immutable WORM audit storage alongside signed Phase 9 release records.
- **Expected Evidence:** Immutable audit bundle digest & dual-custody sign-off.
- **Acceptance Criteria:** Complete cryptographic chain of custody from HSM generation to runtime verification, with zero plaintext private keys archived.
- **Blocking Dependencies:** KEY-01, KEY-02.
