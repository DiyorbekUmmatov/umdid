# UMD ID — Phase 9 Final Operational Execution Plan

> **Audit Date:** `2026-11-27`  
> **Current Overall Release Verdict:** **`NOT ACCEPTED`**  
> **Invariant Protection:** Preserve `AUD-CRIT-001`, `AUD-HIGH-001`, `AUD-MED-002`, `AUD-MED-003`, `RL-TENANT-001`, all **8 frozen baseline files**, Flyway `V1–V15`, Track B disabled (`stage43.pad.ml.enabled = false`), and `allow_face_standalone = false`.  
> **Honesty Rule:** No external task below may be marked complete without observed runtime/cryptographic evidence.

---

## Sequenced Operational Waves Overview

1. **Wave 1 — Governance Closure & Baseline Preservation (`AUD-HIGH-002`)**
2. **Wave 2 — Secrets Manager & Edge/SMTP Provisioning (`EXT-03`, `EXT-04`, `EXT-05`)**
3. **Wave 3 — Reproducible Docker Runtime Verification (`AUD-MED-001`)**
4. **Wave 4 — Telemetry, SIEM Alerting & Key Management (`TM-04`–`TM-08`, `KEY-01`–`KEY-07`)**
5. **Wave 5 — Deferred Gate 0-B Track B ML & Standalone Face Control (`EXT-08`, `EXT-09` — Remain Disabled for Initial Release)**

---

## Wave 1 — Governance Closure & Baseline Preservation (`AUD-HIGH-002`)

Inspected baseline artifact: [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md).

### `GOV-01` — Acknowledge Unrecoverable Pre-Phase-7 Provenance & Preserve Prospective Baseline
- **Responsible Role:** Release Owner / Security Officer *(Human Decision Required — AI cannot sign)*
- **Required Input:** [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md), [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256).
- **Exact Execution Procedure:**
  1. Review explicit disclosure confirming pre-Phase-7 source SHA-256 digests and Git history do not exist locally (only Phase 3 test counts/`LastWriteTime` and Stage 4.2 JAR digests existed historically).
  2. Enforce Baseline Preservation Checklist:
     - Make **zero edits** to any of the `477` tracked files between verification and initial signed Git commit.
     - Keep build/secret directories (`backend/target`, `node_modules`, `.next`, `sdk/dist`, `.venv`, `.env.production`) excluded via `.gitignore`.
     - Verify all **8 frozen baseline files** (`pom.xml`, `application.yml`, `application-stage43.yml`, `WebSecurityConfig.java`, `GlobalExceptionHandler.java`, `PadProvenanceKeyRegistry.java`, `BufferLease.java`, `StreamProvenanceService.java`) match byte-for-byte.
- **Expected Evidence:** Signed written acknowledgment referencing Section 1 & Section 6 of [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md) (plus offsite backup diff if any external backup exists).
- **Acceptance Criteria:** Explicit written human disposition recorded without fabricated historical hashes.
- **Blocking Dependencies:** Authorized human reviewer availability (`BLOCKED_ON_HUMAN_APPROVAL`).

---

### `GOV-02` — Independent Cryptographic Verification of All 477 Manifest Entries & 8 Frozen Files
- **Responsible Role:** Release Owner / Independent Auditor
- **Required Input:** Workspace root directory containing `umd-id/` and [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256).
- **Exact Execution Procedure:**
  - **Linux / macOS / Git Bash / WSL2:**
    ```bash
    cd "<WORKSPACE_ROOT>"
    sha256sum -c umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256 > manifest_verify.log
    grep -v ': OK$' manifest_verify.log || echo "ALL_477_MATCHED=True"
    wc -l manifest_verify.log
    ```
  - **Windows PowerShell:**
    ```powershell
    $root = (Get-Location).Path
    $entries = Get-Content 'umd-id\docs\PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256' | Where-Object { $_ -and -not $_.StartsWith('#') }
    $bad = 0
    foreach ($e in $entries) {
      $expected, $rel = $e -split '  ', 2
      $actual = (Get-FileHash -Path (Join-Path $root ($rel.Replace('/','\'))) -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($expected -ne $actual) { $bad++; Write-Warning "MISMATCH: $rel" }
    }
    "ENTRIES=$($entries.Count) MISMATCHES=$bad"
    ```
- **Expected Evidence:** Captured output displaying `ENTRIES=477` / `477 lines` and `MISMATCHES=0` / `ALL_477_MATCHED=True`, plus matching SHA-256 digests on all 8 frozen files.
- **Acceptance Criteria:** `0` missing files, `0` hash mismatches, `exit 0`.
- **Blocking Dependencies:** None (`sha256sum` / PowerShell available on workstation; human reviewer must execute & attach own verification output).

---

### `GOV-03` — Signed Git Repository Initialization, Commit & Release Tag Creation
- **Responsible Role:** Release Owner
- **Required Input:** Verified clean `477`-file check (`GOV-02`) and authorized personal hardware GPG key or SSH signing key.
- **Exact Execution Procedure:**
  1. Write clean `.gitignore` excluding build outputs and live secrets (`backend/target/`, `frontend/.next/`, `node_modules/`, `sdk/dist/`, `biometric-engine/.venv/`, `__pycache__/`, `.pytest_cache/`, `*.log`, `*.tsbuildinfo`, `umd-id/.env`, `umd-id/.env.production`).
  2. Run from workspace root:
     ```bash
     git init -b main
     git config user.name "<AUTHORIZED_OWNER_NAME>"
     git config user.email "<AUTHORIZED_OWNER_EMAIL>"
     # Configure GPG (-S / -s) OR SSH signing (`gpg.format=ssh`), then:
     git add .gitignore umd-id/
     git commit -S -m "chore(release): establish signed UMD ID Phase 9 prospective baseline"
     git tag -s umd-id-phase9-baseline-v1.0.0 -m "Signed UMD ID Phase 9 prospective baseline (AUD-HIGH-002 approval)"
     git verify-commit HEAD
     git verify-tag umd-id-phase9-baseline-v1.0.0
     ```
- **Expected Evidence:** `git rev-parse HEAD`, `git verify-commit HEAD`, `git verify-tag` verification transcripts, and completed unsigned -> signed [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md) Section 6 approval record.
- **Acceptance Criteria:** Signed commit and signed annotated tag verify cleanly with authorized human key; zero secrets staged in Git tree; `AUD-HIGH-002` formally closed by human approver.
- **Blocking Dependencies:** `GOV-01`, `GOV-02`, authorized signing key (`BLOCKED_ON_HUMAN_APPROVAL`).

---

## Wave 2 — External Infrastructure, Secrets & SMTP Integration

### `INF-01` — Production KMS / Secrets Provisioning
- **Responsible Role:** Cloud SecOps Lead
- **Required Input:** [umd-id/.env.production.example](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/.env.production.example), KMS/Vault.
- **Exact Execution Procedure:** Provision 8 high-entropy (`>= 256-bit`) secrets cleanly via secret manager for `DB_PASSWORD`, `JWT_SECRET`, `BIOMETRIC_ENCRYPTION_KEY`, `APP_BIOMETRIC_KMS_WRAPPING_KEY`, `APP_BIOMETRIC_BKCS_CUSTODY_KEY`, `PAD_MASTER_WRAPPING_KEY`, `APP_SECURITY_CHALLENGE_HMAC_KEY`, and `WEBHOOK_SIGNING_MASTER_KEY`.
- **Expected Evidence:** Secret store audit log & `docker compose --env-file ... config --quiet` exit `0`.
- **Acceptance Criteria:** Zero dev-default fallback secrets used; secrets excluded from disk `.env` and Git.
- **Blocking Dependencies:** `EXT-03`.

### `INF-02` — TLS `:443`, Certificate Renewal & Edge Headers
- **Responsible Role:** Infrastructure / Cloud Networking Lead
- **Required Input:** Domain, CA TLS certificates, [PHASE_9_TLS_MONITORING_PLAN.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_TLS_MONITORING_PLAN.md) items `TM-01`–`TM-03`.
- **Exact Execution Procedure:** Terminate TLS 1.2/1.3 (`:443`), configure HTTP->HTTPS `301`, HSTS, auto-renewal, HTTPS `WEBAUTHN_ORIGIN` & `project_origins`, keeping `/v3/api-docs` & `/swagger-ui` at `404`.
- **Expected Evidence:** `openssl s_client` transcript, ACME/ACM auto-renewal dry run, curl header checks.
- **Acceptance Criteria:** External HTTPS enforced everywhere; WebAuthn works cleanly against HTTPS domain.
- **Blocking Dependencies:** `EXT-04`.

### `INF-03` — Transactional SMTP / Email MTA Adapter *(Fail-Closed Fallback Active Until Wired)*
- **Responsible Role:** Backend Engineer + SecOps Engineer
- **Required Input:** [PHASE_9_SMTP_PRODUCTION_SPEC.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_SMTP_PRODUCTION_SPEC.md) items `SMTP-01`–`SMTP-05`.
- **Exact Execution Procedure:** Register production `PasswordResetDeliveryChannel` bean (HTTPS transactional API or approved SMTP dependency) while preserving fail-closed `503` when disabled/unreachable, project/purpose/user `pr1.*` token binding, atomic single-use redemption, rate limiting, and zero HTTP/log token disclosure.
- **Expected Evidence:** Sandbox email delivery transcript + fail-closed `503` test + `AudCrit001*` suite pass.
- **Acceptance Criteria:** All `SMTP-01`–`SMTP-05` checks pass cleanly with zero committed credentials.
- **Blocking Dependencies:** `EXT-05`.

---

## Wave 3 — Docker Runtime Verification (`AUD-MED-001`)

### `OPS-01` — Clean Compose Build, Migrations, Networking, Quotas & Shutdown Execution
- **Responsible Role:** DevOps / Release Verification Engineer
- **Required Input:** Docker Engine + Compose v2 host, `INF-01` secrets, [PHASE_9_DOCKER_EXECUTION_CHECKLIST.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_DOCKER_EXECUTION_CHECKLIST.md).
- **Exact Execution Procedure:** Execute `D-01` through `D-12` sequentially (`D-06` sidecar step skipped until `Wave 5 / Gate 0-B` clearance).
- **Expected Evidence:** Unedited console/CI log, image digests, clean `V1–V15` `psql` dump, container `healthy` states, `Internal=true` bridge verify, `404` Swagger/OpenAPI curls, `docker stats` & inspect quota verification, `down --timeout 30` (`exit 0`), and clean `LOG_SECRET_SCAN_CLEAN=True`.
- **Acceptance Criteria:** Every non-sidecar Compose step `D-01`–`D-05` & `D-07`–`D-12` passes cleanly on clean database volume; zero container secrets logged.
- **Blocking Dependencies:** `EXT-02`, `EXT-03`.

---

## Wave 4 — Observability, SIEM Alerting & Key Management

### `OBS-01` — Prometheus Metrics, SIEM Shipping & Security/Health Alerts
- **Responsible Role:** Observability SRE + SOC Lead
- **Required Input:** [PHASE_9_TLS_MONITORING_PLAN.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_TLS_MONITORING_PLAN.md) (`TM-04`–`TM-08`).
- **Exact Execution Procedure:** Deploy private internal metrics collection (OTel agent or authorized Prometheus registry), SIEM shipping with secret/biometric scrubbing, and alerts covering auth/recovery abuse, `EVALUATION_GATE_SIGNATURE_INVALID`, `allow_face_standalone`, webhook dead-letters/SSRF, and DB `503` health.
- **Expected Evidence:** SIEM scrub confirmation, Grafana dashboards, triggered synthetic alert logs.
- **Acceptance Criteria:** Metrics & logs omit sensitive tokens/embeddings/secrets cleanly while firing SOC/SRE alerts within SLA.
- **Blocking Dependencies:** `EXT-06`, `OPS-01`.

### `OPS-02` — HSM Ed25519 Evaluation Key Readiness & Rotation Drills *(Provisioning Prior to Gate 0-B)*
- **Responsible Role:** PKI / Security Custodian
- **Required Input:** HSM/KMS, [PHASE_9_ED25519_KEY_CEREMONY.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_ED25519_KEY_CEREMONY.md) (`KEY-01`–`KEY-07`).
- **Exact Execution Procedure:** When provisioning Stage 4.5 evaluation trust anchors, generate HSM keypair (`KEY-01`), inject SPKI public keys via Secrets Manager (`KEY-02`), verify fail-closed unconfigured behavior (`KEY-03`), and drill rotation/revocation (`KEY-05`, `KEY-06`). Keep `APP_STAGE45_EVALUATION_AUTHORITY_TRUSTED_PUBLIC_KEYS` unset until ready (`fail-closed`).
- **Expected Evidence:** Signed ceremony record, SPKI SHA-256 fingerprint, revocation drill output.
- **Acceptance Criteria:** Private keys remain strictly inside HSM; unknown/revoked keyIds rejected cleanly (`EVALUATION_KEY_UNTRUSTED` / `EVALUATION_KEY_REVOKED`).
- **Blocking Dependencies:** `EXT-07`.

---

## Wave 5 — Track B ML Passive PAD & Standalone Face Governance *(Explicitly Disabled Today)*

### `TRKB-01` — Keep Track B Disabled & `allow_face_standalone = false` Enforced
- **Responsible Role:** Biometric Lead + Compliance / Release Owner
- **Required Input:** [biometric-engine/models/README.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/models/README.md), [TrackBPadProperties.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/ml/TrackBPadProperties.java), [StandaloneFaceActivationGuardService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/StandaloneFaceActivationGuardService.java).
- **Exact Execution Procedure:**
  1. Do **NOT** enable `stage43.pad.ml.enabled=true` or Compose `--profile track-b-ml` during initial MVP release.
  2. Do **NOT** enable `allow_face_standalone = true` on any project policy; verify after any config or DB migration change:  
     `SELECT COUNT(*) FILTER (WHERE allow_face_standalone = true) FROM authentication_policies;` == `0`.
  3. Require future Gate 0-B program (licensed commercial ONNX artifacts + SHA-256 pinning + held-out `>= 30,000` subject-disjoint evaluation + HSM Ed25519 attestation `KEY-04` + executive approval) before ever modifying these invariants.
- **Expected Evidence:** Verified runtime flags (`BIOMETRIC_ENGINE_MODE=LOCAL_ENGINE`, `stage43.pad.ml.enabled=false`) and SQL query returning `0` standalone policies.
- **Acceptance Criteria:** Zero uncalibrated models loaded; standalone face login remains blocked cleanly (`STANDALONE_ACTIVATION_GATE_UNMET`).
- **Blocking Dependencies:** `EXT-08`, `EXT-09` (deliberately excluded from initial MVP acceptance).

---

## Mandatory Exit Condition Before Changing Overall Verdict to `ACCEPTED`

The release verdict MUST remain **`NOT ACCEPTED`** until verified written evidence proves **all** of the following:
1. **`AUD-HIGH-002` Closed:** Signed human approval record + `477/477` manifest verify + signed Git commit/tag (`GOV-01`–`GOV-03`).
2. **`AUD-MED-001` Closed:** Full Docker runbook/checklist execution (`D-01`–`D-05`, `D-07`–`D-12`) on real Docker Engine with archived build/health/shutdown/clean-log evidence (`OPS-01`).
3. **Production Runtime Hardening Confirmed:** Real KMS/Vault secrets (`INF-01`), HTTPS `:443` TLS & certs (`INF-02`), live SMTP or explicit documented fail-closed operational waiver (`INF-03`), monitoring & SIEM alerts (`OBS-01`), and unbroken regression suite + `allow_face_standalone = false`.
