# UMD ID — Phase 9 External Dependency & Gate Register

> **Current Verdict:** **`NOT ACCEPTED`**  
> **Scope:** Authoritative inventory of external dependencies blocking final release sign-off or intentionally deferred post-MVP (Track B / Stage 4.5).  
> **Invariant:** Track B remains disabled (`stage43.pad.ml.enabled = false`, `track-b-ml` Compose profile off) and `allow_face_standalone = false` remains strictly enforced.

---

## Dependency Matrix Summary

| ID | Dependency / External Gate | Blocking Impact on MVP Release | Current Classification |
| :--- | :--- | :--- | :---: |
| **`EXT-01`** | Human Release Owner Sign-Off & Signed VCS History (`AUD-HIGH-002`) | **MANDATORY BLOCKER** | `BLOCKED_ON_HUMAN_APPROVAL` |
| **`EXT-02`** | Docker Engine + Compose v2 Execution Runner (`AUD-MED-001`) | **MANDATORY BLOCKER** | `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |
| **`EXT-03`** | Cloud KMS / Secrets Manager for 8 Mandatory Compose Secrets | **MANDATORY BLOCKER** *(for live deployment)* | `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |
| **`EXT-04`** | Production DNS, CA TLS Certs & `:443` Edge Termination | **MANDATORY BLOCKER** *(for public HTTPS edge)* | `NOT_IMPLEMENTED` / `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |
| **`EXT-05`** | Live Transactional SMTP / Email API MTA (`AUD-CRIT-001` reset mail) | **OPERATIONAL FEATURE** *(System fails closed HTTP `503` until wired)* | `NOT_IMPLEMENTED` |
| **`EXT-06`** | Prometheus/OTel Scraper & Enterprise SIEM Alerting | **RECOMMENDED GO-LIVE GATE** | `NOT_IMPLEMENTED` / `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |
| **`EXT-07`** | HSM/KMS Ed25519 Evaluation Authority Public-Key Provisioning (`AUD-HIGH-001`) | **DEFERRED** *(Required only before Stage 4.5 evaluation-gate submission; fails closed today)* | `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |
| **`EXT-08`** | Licensed Commercial Track B ONNX Models & Held-Out Calibration (`Gate 0-B`) | **EXPLICITLY DEFERRED** *(Track B disabled by default)* | `NOT_IMPLEMENTED` / `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |
| **`EXT-09`** | Standalone Face Activation Business/Regulatory Sign-Off (`allow_face_standalone`) | **EXPLICITLY DEFERRED** *(`allow_face_standalone = false` strictly retained)* | `BLOCKED_ON_HUMAN_APPROVAL` |

---

## Detailed Dependency Records (`EXT-01` through `EXT-09`)

### `EXT-01` — Human Release Owner Governance Sign-Off (`AUD-HIGH-002`)
- **Responsible Role:** Release Owner / Security Officer (Human Approver)
- **Required Input:** [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md), [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256), authorized GPG/SSH signing key.
- **Exact Execution Procedure:** Verify `477/477` manifest hashes + `8/8` frozen file hashes, execute `git init -b main`, `git commit -S`, and `git tag -s`, acknowledge missing pre-Phase-7 historical digests, and sign the approval record template.
- **Expected Evidence:** Verified `sha256sum -c` output (`0` mismatches), `git verify-commit HEAD`, `git verify-tag`, and signed human approval record.
- **Acceptance Criteria:** Cryptographically signed VCS baseline exists and formal written disposition of `AUD-HIGH-002` is archived.
- **Blocking Dependencies:** None technical; awaiting authorized human execution.

---

### `EXT-02` — Docker-Enabled Runner & Container Runtime Verification (`AUD-MED-001`)
- **Responsible Role:** DevOps / Platform Verification Engineer
- **Required Input:** Linux or Windows+WSL2 host running Docker Engine + Docker Compose v2 and [PHASE_9_DOCKER_EXECUTION_CHECKLIST.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_DOCKER_EXECUTION_CHECKLIST.md).
- **Exact Execution Procedure:** Execute steps `D-01` through `D-12` (`docker compose build --no-cache --pull`, clean PostgreSQL V1–V15 boot, healthchecks, internal network check, Nginx header/404 checks, quota check, restart, `down --timeout 30`, log-hygiene scan).
- **Expected Evidence:** Captured unedited logs (`docker_verification_full.log`), image digests, `psql` V1–V15 table, health payloads, `DOWN_EXIT=0`, clean log scan.
- **Acceptance Criteria:** Zero build/runtime errors on non-Track-B Compose stack; zero secrets in logs; all healthchecks green.
- **Blocking Dependencies:** `EXT-03` (ephemeral verification secrets for test runner; real KMS secrets for staging/prod).

---

### `EXT-03` — Production Secrets Management Infrastructure
- **Responsible Role:** Cloud SecOps / Platform Engineer
- **Required Input:** Cloud KMS / AWS Secrets Manager / HashiCorp Vault / K8s Secret Store; secret inventory from [umd-id/.env.production.example](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/.env.production.example).
- **Exact Execution Procedure:** Generate 8 independent >= 256-bit CSPRNG secrets (`DB_PASSWORD`, `JWT_SECRET`, `BIOMETRIC_ENCRYPTION_KEY`, `APP_BIOMETRIC_KMS_WRAPPING_KEY`, `APP_BIOMETRIC_BKCS_CUSTODY_KEY`, `PAD_MASTER_WRAPPING_KEY`, `APP_SECURITY_CHALLENGE_HMAC_KEY`, `WEBHOOK_SIGNING_MASTER_KEY`), inject strictly at container runtime, and enable pre-commit/CI secret scanning.
- **Expected Evidence:** Secrets-manager IAM least-privilege policy + `docker compose config --quiet` exit `0` + startup verification proving zero dev-default key reuse.
- **Acceptance Criteria:** All 8 secrets distinct, rotated per policy, and absent from disk `.env` files or VCS history.
- **Blocking Dependencies:** External Cloud / Secrets Manager environment.

---

### `EXT-04` — DNS Domain, CA Certificates & Edge TLS `:443` Termination
- **Responsible Role:** Infrastructure / Cloud Networking Lead
- **Required Input:** Production domain (`WEBAUTHN_RP_ID`), public CA cert/chain (`fullchain.pem` + private key or ACM managed cert), [PHASE_9_TLS_MONITORING_PLAN.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_TLS_MONITORING_PLAN.md).
- **Exact Execution Procedure:** Implement items `TM-01` through `TM-03` (`:443` TLS 1.2/1.3 termination, `:80 -> https://` `301` redirect, HSTS, HTTPS WebAuthn/origin alignment).
- **Expected Evidence:** `openssl s_client` TLS 1.3 verification, HTTP redirect check, WebAuthn ceremony pass over HTTPS origin.
- **Acceptance Criteria:** Valid CA TLS everywhere externally, zero unencrypted traffic accepted cleanly, `/v3/api-docs` & `/swagger-ui` remain `404`.
- **Blocking Dependencies:** Provisioned cloud load balancer / domain DNS / CA certs.

---

### `EXT-05` — Production Transactional SMTP / Email MTA Integration
- **Responsible Role:** Backend Engineer + SecOps Engineer
- **Required Input:** Verified transactional email provider account/SMTP creds, sending domain DNS (`SPF`/`DKIM`/`DMARC`), [PHASE_9_SMTP_PRODUCTION_SPEC.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_SMTP_PRODUCTION_SPEC.md).
- **Exact Execution Procedure:** Execute items `SMTP-01` through `SMTP-05` (`PasswordResetDeliveryChannel` adapter preserving fail-closed `503`, `pr1.*` token binding, atomic single-use redemption, rate limiting, and zero token logging).
- **Expected Evidence:** Live staging email receipt, fail-closed `503` test when disabled/unhealthy, `AudCrit001*` + Logback zero-leak check.
- **Acceptance Criteria:** Reset emails deliver over authenticated TLS/MTA cleanly while misconfiguration still fails closed (`503`) without token disclosure.
- **Blocking Dependencies:** Email provider contract, DNS records, and architecture approval if modifying frozen `pom.xml`.

---

### `EXT-06` — Prometheus Metrics Collector & Enterprise SIEM Alerting
- **Responsible Role:** Observability SRE + SOC Lead
- **Required Input:** SIEM cluster, Prometheus/OpenTelemetry collector, [PHASE_9_TLS_MONITORING_PLAN.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_TLS_MONITORING_PLAN.md).
- **Exact Execution Procedure:** Execute items `TM-04` through `TM-08` (internal-only metrics scrape without modifying frozen `pom.xml` via OTel agent or approved `micrometer-registry-prometheus`, SIEM forwarding with token/biometric redaction, synthetic alert validation).
- **Expected Evidence:** SIEM redaction check pass + triggered synthetic alert proofs for `RECOVERY_RATE_LIMIT_EXCEEDED`, `EVALUATION_GATE_SIGNATURE_INVALID`, `PASSWORD_RESET_DELIVERY_UNAVAILABLE`, and Hikari `503`.
- **Acceptance Criteria:** Full alerting coverage with zero PII/token/vector exposure in metrics or log indices.
- **Blocking Dependencies:** External SIEM / metrics stack (`EXT-02`).

---

### `EXT-07` — HSM / KMS Ed25519 Evaluation Authority Key Provisioning (`AUD-HIGH-001`)
- **Responsible Role:** Hardware Security Custodian + PKI Admin
- **Required Input:** FIPS HSM / KMS asymmetric signing enclave, [PHASE_9_ED25519_KEY_CEREMONY.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_ED25519_KEY_CEREMONY.md).
- **Exact Execution Procedure:** Execute `KEY-01` through `KEY-07` cleanly (non-extractable Ed25519 keypair, Base64 SPKI registration via Secrets Manager, fail-closed verification check, rotation/revocation readiness).
- **Expected Evidence:** Signed ceremony record, SPKI SHA-256 fingerprint, `activeKeys=1` boot log (once enabled).
- **Acceptance Criteria:** Private key remains inside HSM; system fails closed (`EVALUATION_AUTHORITY_UNCONFIGURED` / `EVALUATION_KEY_REVOKED`) on missing/revoked keys.
- **Blocking Dependencies:** Production HSM (`EXT-03`) and Gate 0-B program initiation (`EXT-08`).

---

### `EXT-08` — Commercial Track B ONNX Models & Gate 0-B Calibration *(Keep Disabled)*
- **Responsible Role:** Biometric Research Lead + Independent Evaluation Lab + Security Officer
- **Required Input:** Commercial anti-spoofing neural model (`pad_spatiotemporal.onnx`) + pixel face detector (`face_detector.onnx`), subject-disjoint evaluation corpus (`>= 30,000` held-out comparisons), [biometric-engine/models/README.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/models/README.md).
- **Exact Execution Procedure:**
  1. Keep `stage43.pad.ml.enabled=false`, `BIOMETRIC_ENGINE_MODE=LOCAL_ENGINE`, and Compose `track-b-ml` disabled in MVP production until Gate 0-B clearance is formally granted.
  2. When authorized later: perform subject-disjoint evaluation via `biometric-engine/adapter/evaluate_iso30107.py`, pin exact 64-hex ONNX SHA-256 digests (`PAD_MODEL_SHA256`, `FACE_DETECTOR_SHA256`), verify `/health` `ready=true`, and run `D-06`.
- **Expected Evidence:** Signed ISO/IEC 30107 evaluation report, immutable `calibration_manifest.json`, matching SHA-256 model manifests, Gate 0-B executive sign-off.
- **Acceptance Criteria:** Zero uncalibrated or placeholder models allowed; Track B sidecar runs read-only, internal-only, SHA-256-pinned, and verified (`APCER <= 0.02`, `BPCER <= 0.05`, `apcerCiUpper <= 0.05`).
- **Blocking Dependencies:** Commercial model licensing, independent test dataset, Gate 0-B approval.

---

### `EXT-09` — Stage 4.5 Standalone Face Authentication Activation *(Keep Disabled)*
- **Responsible Role:** Executive Sponsor + Chief Security Officer + Tenant Admin
- **Required Input:** Completed `EXT-07` & `EXT-08`, non-expired `BiometricActivationGate` DB record verified via Ed25519 signature, explicit string `I_ACKNOWLEDGE_STANDALONE_BIOMETRIC_RISK`.
- **Exact Execution Procedure:** Preserve **`allow_face_standalone = false`** across all tenants in `authentication_policies` (`standalone_true_count = 0`). Do NOT call standalone activation until `EXT-07`, `EXT-08`, regulatory/GDPR DPIA sign-off, and human executive waiver are complete.
- **Expected Evidence:** Periodic `psql` invariant confirmation (`allow_face_standalone = false` = 100% until explicitly authorized).
- **Acceptance Criteria:** Standalone face login returns fail-closed rejection whenever `allow_face_standalone = false`.
- **Blocking Dependencies:** `EXT-07`, `EXT-08`, and executive/legal compliance approval.
