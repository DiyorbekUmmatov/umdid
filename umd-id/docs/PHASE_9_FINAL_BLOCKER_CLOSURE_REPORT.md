# UMD ID — Phase 9 Final Blocker Closure & Independent Acceptance Report

> **Audit Date:** `2026-11-27`  
> **Product:** UMD ID — Modular Multi-Tenant Biometric & Passkey SaaS Platform  
> **Overall Acceptance Verdict:** **`NOT ACCEPTED`** *(Mandatory release gates `AUD-HIGH-002` and `AUD-MED-001` remain unresolved)*  
> **Previously Remediated Findings Preserved:** `AUD-CRIT-001`, `AUD-HIGH-001`, `AUD-MED-002`, `AUD-MED-003` (**CLOSED** + `RL-TENANT-001` resolved)  
> **Open / Unexecuted Mandatory Findings:** `AUD-HIGH-002` (**OPEN**), `AUD-MED-001` (**NOT EXECUTED**)  
> **Mandatory Policy Invariant:** `allow_face_standalone = false` strictly enforced across database & runtime

---

## 1. Executive Decision Summary

All executable host-level code, migration, API security, SDK, sample application, frontend build, and Python sidecar unit/synthetic-ONNX checks pass cleanly after final remediation (`302/302` backend tests across `68` classes, `20/20` Next.js production routes, `5/5` `@umd-id/sdk` tests, `2/2` sample-app tests, `2/2` Python sidecar pytest checks, `15/15` Flyway PostgreSQL migrations).

However, in accordance with strict evidence-driven acceptance criteria, **UMD ID cannot be marked `ACCEPTED` for production release** because two mandatory blockers cannot be unilaterally closed in this workstation environment:

1. **`AUD-HIGH-002` (`OPEN` — Governance Blocker):** Pre-Phase-7 / Phase 0–3 per-file source SHA-256 baseline manifests, Git commit history, and signed release archives do not exist in the workspace and cannot be recovered or fabricated retroactively. A verified prospective baseline ([PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256)) now exists, awaiting authorized human sign-off and signed VCS initialization.
2. **`AUD-MED-001` (`NOT EXECUTED` — Container Verification):** No container runtime (`docker`, `podman`, `nerdctl`) or WSL installation exists on the Windows workstation (`WSL not installed`). Clean multi-service Docker builds, Compose startup, container healthchecks, live DB migrations inside containers, and shutdown tests have not been executed.

---

## 2. `AUD-HIGH-002` — Historical Provenance Investigation & Prospective Baseline (`OPEN`)

### 2.1 Forensic Evidence Check Results (`2026-11-27`)

Direct filesystem and documentation inspection confirmed:
- **Version Control History:** Neither workspace root nor `umd-id/` contains `.git`, `.hg`, or `.svn` metadata (while `C:\Program Files\Git\cmd\git.exe` is present as a binary, the repository was never initialized under Git).
- **Release Archives & Signatures:** Recursive search across the repository found zero `.sha256`, `.sig`, `.asc`, `.gpg`, `.bundle`, `.tar`, `.zip`, or `.tgz` provenance bundles.
- **Historical Freeze Documentation:** Inspection of [PHASE_3_FREEZE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_3_FREEZE_REPORT.md), [PHASE_3_FINAL_ACCEPTANCE_EVIDENCE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_3_FINAL_ACCEPTANCE_EVIDENCE.md), [PHASE_4_FINAL_SECURITY_ACCEPTANCE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_FINAL_SECURITY_ACCEPTANCE_REPORT.md), and Stage 4.2/4.3 docs (`grep` for 64-hex SHA-256 digests across `umd-id/docs/*.md`) established that:
  - Phase 3 freeze evidence recorded test counts (`106/106` across `26` classes) and Windows `LastWriteTime` metadata, without per-file SHA-256 source checksums.
  - Stage 4.2 acceptance docs recorded build output JAR SHA-256 digests (`umd-id-backend-1.0.0.jar`), without a complete per-source-file SHA-256 manifest; the JAR binary is no longer present under `umd-id/backend/target/`.
  - Per-file SHA-256 checksums for the 8 core frozen files first appeared retroactively in [PHASE_4_3_TO_PHASE_9_FINAL_INDEPENDENT_ACCEPTANCE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_3_TO_PHASE_9_FINAL_INDEPENDENT_ACCEPTANCE_REPORT.md).

**Explicit Limitation Statement:** Historical source hashes prior to Phase 7 cannot be independently reconstructed from local artifacts and have **not** been fabricated.

### 2.2 Prospective Baseline Manifest Created

Generated and self-verified after final test/rate-limit remediation at `2026-11-27T20:27:53+05:00`:
- **File:** [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256)
- **Classification:** **Prospective Current-State Snapshot Only** (explicitly distinct from missing pre-Phase-7 historical baselines).
- **Coverage:** **477** verified files across `umd-id/` source, `V1–V15` migrations, configs, Docker/Nginx manifests, SDK, sample-app, frontend, Python sidecar, and pre-closure documentation (`0` self-verify mismatches).
- **Exclusions:** `backend/target`, `node_modules`, `frontend/.next`, `sdk/dist`, `biometric-engine/.venv`, `__pycache__`, `.pytest_cache`, `*.tsbuildinfo`, `*.log`, and the 4 self-referential Phase 9 final blocker closure deliverables.

### 2.3 Preservation of the 8 Tracked Frozen Baseline Files

All 8 previously recorded frozen baseline files retained exact byte-for-byte SHA-256 identity:

| File | Verified SHA-256 Digest | Status |
| :--- | :--- | :--- |
| [pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml) | `5dfd34513254c655bd65663eafd222e517788daae403eb903d128f0273e071ae` | Unchanged |
| [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) | `95e6cf1c9cfae005ae30dca7e82d0779df4213d2c1c0675393da6dc8f48a1d09` | Unchanged |
| [application-stage43.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application-stage43.yml) | `a6ac1856490a49e679b9b934c4a4a11b96a1eead946c648e02a0b3b65e0db240` | Unchanged |
| [WebSecurityConfig.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java) | `427cc124abc3c4170e301294dbe03564f6e5e274251d13bb963f8ee5cad2173a` | Unchanged |
| [GlobalExceptionHandler.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/exception/GlobalExceptionHandler.java) | `0f0ae098f36e19a09a4341f5636b645a41e873dc64c0ea8bd02c4df25a738c96` | Unchanged |
| [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) | `7cd1390b8c31ede51fbe752b299b217fadaaba44926b7761b6dc738e7be612c8` | Unchanged |
| [BufferLease.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/BufferLease.java) | `e661879ec5d738a4b940bcca537637d085bfcd83e4c182d543a422386eed934b` | Unchanged |
| [StreamProvenanceService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/StreamProvenanceService.java) | `4fd215e27ec504d2480e684208d5af6dd91099c176622516de433f355273cd45` | Unchanged |

### 2.4 Required Human Approval Procedure to Close `AUD-HIGH-002`

Because `AUD-HIGH-002` concerns authoritative historical provenance outside machine-verifiable state, closure requires an authorized human release owner to execute all four steps:

1. **Independent Code Review / Waiver Decision:** Confirm acceptance of [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256) as the authoritative Phase 9 baseline (or locate external offsite Phase 0–3 backups for diffing).
2. **Verify Manifest Integrity on Clean Host:**
   ```bash
   sha256sum -c umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256
   ```
3. **Establish Signed VCS History & Release Tag:**
   ```bash
   git init
   # Add .gitignore excluding backend/target, node_modules, .next, sdk/dist, .venv, *.log
   git add umd-id/
   git commit -S -m "chore(release): establish signed prospective Phase 9 baseline manifest"
   git tag -s umd-id-phase9-baseline -m "Signed Phase 9 prospective baseline (AUD-HIGH-002 human sign-off)"
   ```
4. **Sign Formal Release Governance Record:** Record approver identity, UTC timestamp, Git commit SHA, signed tag fingerprint, and formal disposition of the historical pre-Phase-7 provenance gap.

---

## 3. `AUD-MED-001` — Docker & Runtime Prerequisite Verification (`NOT EXECUTED`)

Container probes verified `docker` (`NOT_FOUND`), `C:\Program Files\Docker\Docker\resources\bin\docker.exe` (`False`), `podman` (`NOT_FOUND`), `nerdctl` (`NOT_FOUND`), and `wsl -l -v` (`Windows Subsystem for Linux is not installed`).

Static audit of [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml), Dockerfiles, [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf), [sidecar_server.py](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/adapter/sidecar_server.py), and [next.config.mjs](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/frontend/next.config.mjs) identified four operational pre-flight requirements (full commands and closure checklist documented in [PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md)):
1. Track B sidecar ONNX weights are not bundled (`biometric-engine/models/README.md`), and `docker-compose.yml` does not yet mount `/models` or pass `PAD_MODEL_ONNX_PATH`, `PAD_MODEL_SHA256`, `FACE_DETECTOR_ONNX_PATH`, `FACE_DETECTOR_SHA256`, `PAD_MODEL_ID`, `PAD_MODEL_VERSION`, and `FACE_DETECTOR_VERSION`.
2. `docker-compose.yml` omits `SPRING_PROFILES_ACTIVE=prod`, production key overrides (`KMS`, `BKCS`, `Challenge HMAC`, `PAD Provenance`, `Webhook Master`, `Stage 4.5 Evaluation Authority`), hardened dev flags (`auto-verify-email=false`, `allow-localhost=false`), and SMTP/delivery wiring (defaults fail-closed via `FailClosedPasswordResetDeliveryChannel`).
3. [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf) serves plaintext HTTP `:80` without TLS `:443` and leaves `/v3/api-docs` / `/swagger-ui` un-restricted.
4. Compose services omit explicit `cpus`/`mem_limit` quotas, and `frontend` container requires `BACKEND_INTERNAL_URL=http://backend:8080`.

---

## 4. Regression Fix Discovered & Remediated During Final Clean Audit

During the initial clean Maven verification run (`2026-11-27T20:19:28+05:00` -> `20:21:50+05:00`), `Phase6RecoveryProtocolIntegrationTest.recoveryInvalidatesAllSessionsAndEnforcesHighSecurityPasskeyReplacement:287` failed with `429` instead of `401` (`Tests run: 302, Failures: 1`).

**Root Cause Analysis:**
- `RecoveryRateLimitAndAuditService.assertNotRateLimited(...)` and `assertPasswordResetNotRateLimited(...)` queried `RecoveryAttemptRepository` globally by `ip_address` / `email_attempted` without filtering by `projectId`.
- Leftover `REQUIRES_NEW` rows in PostgreSQL `recovery_attempts` (`DEFAULT_PROJECT_ID`, `admin@umd.uz`, `127.0.0.1`) written by `AudCrit001ProdProfileSecurityIntegrationTest` (which previously lacked `@AfterEach` cleanup) leaked across tenant boundaries into Phase 6's isolated `HIGH_SECURITY` project (`limit = 3`).

**Targeted Remediation Applied (Zero Frozen Files Modified):**
- [RecoveryAttemptRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/RecoveryAttemptRepository.java): Added project-scoped failure and reset-attempt count queries.
- [RecoveryRateLimitAndAuditService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/recovery/RecoveryRateLimitAndAuditService.java): Scoped recovery and password-reset rate limits and abuse alerts strictly by `projectId` whenever `projectId != null`.
- [AudCrit001ProdProfileSecurityIntegrationTest.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/test/java/uz/umd/id/security/AudCrit001ProdProfileSecurityIntegrationTest.java): Added isolated per-test email, synthetic test IP, and `@AfterEach` DB cleanup; removed the 3 stale `admin@umd.uz` test rows created earlier in the day.

All prior remediations (`AUD-CRIT-001`, `AUD-HIGH-001`, `AUD-MED-002`, `AUD-MED-003`) remained intact and passed all tests after this fix.

---

## 5. Final Executed Verification Results (Post-Final-Edit)

All checks listed below ran **after** the final Java/test edit (`2026-11-27T20:24:54+05:00` onwards):

| Subsystem / Check | Exact Command Executed | Start / End (`+05:00`) | Result & Counts | Exit Code |
| :--- | :--- | :--- | :--- | :---: |
| **Backend Clean Suite** | `mvn -B -o -f umd-id\backend\pom.xml clean test` | `20:24:54` -> `20:27:01` (`02:04 min`) | **302 / 302 PASS** (`68` Surefire classes, `0` fail, `0` error, `0` skip) | `0` |
| **Backend `prod` Profile** | `mvn -B -o -f umd-id\backend\pom.xml test "-Dtest=AudCrit001ProdProfileSecurityIntegrationTest"` | `~20:27:03` -> `20:27:32` (`28.664 s`) | **1 / 1 PASS** (`@ActiveProfiles("prod")`, `devTokens` blocked, `503` fail-closed reset) | `0` |
| **Frontend Typecheck** | `Push-Location umd-id\frontend; npx.cmd tsc --noEmit` | `20:25:08` | **PASS** (zero TypeScript errors) | `0` |
| **Frontend Prod Build** | `Push-Location umd-id\frontend; npm.cmd run build` | `20:25:19` -> `20:26:29` | **PASS** (`Next.js 14.2.11`, `20/20` static routes generated) | `0` |
| **SDK Build & Unit Tests** | `Push-Location umd-id\sdk; npm.cmd run build; node --test tests\*.test.mjs` | `20:25:22` -> `20:25:31` | **PASS** (`tsc` exit `0`, **5 / 5 PASS**) | `0` |
| **Sample App Tests** | `Push-Location umd-id\examples\sample-app; node --test sample-app.test.mjs` | `20:25:31` -> `20:25:34` | **PASS** (**2 / 2 PASS**) | `0` |
| **Python PAD Sidecar Tests** | `Push-Location umd-id\biometric-engine; .\.venv\Scripts\python.exe -m pytest -v` | `20:25:34` -> `20:25:50` (`14.20 s`) | **PASS** (**2 / 2 PASS** synthetic KAT ONNX + ISO/IEC 30107 bounds) | `0` |
| **PostgreSQL 16.8 Schema & Invariants** | `psql.exe -h localhost -p 5432 -U postgres -d umdid -v ON_ERROR_STOP=1` | `~20:27:32` | `flyway_schema_history`: `15/15` (`V1–V15` `success = t`, `V15` checksum `-1387654733`); `biometric_activation_gates`: `9` constraints (`7` CHECKs + PK + FK); `trg_prevent_worm_tombstone_mutation`: `O`; `authentication_policies`: `policy_rows = 1`, `standalone_true_count = 0`; `recovery_attempts = 0`, `gates = 0`, `reset_tokens = 0`, `webhooks = 0`, `webhook_deliveries = 0` | `0` |
| **Prospective SHA-256 Verification** | PowerShell `Get-FileHash -Algorithm SHA256` against manifest | `20:27:53` | **PASS** (**477 / 477 files** match, `0` mismatches; all `8` frozen hashes match) | `0` |

### Checks Not Executed in Current Environment

| Check / Gate | Status | Reason / Evidence Reference |
| :--- | :--- | :--- |
| **Docker Build & Compose Stack (`AUD-MED-001`)** | **NOT EXECUTED** | No container engine or WSL installed on host (`docker`, `podman`, `nerdctl` `NOT_FOUND`). See [PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md). |
| **Signed Historical Release Provenance (`AUD-HIGH-002`)** | **OPEN** | No Git repository or pre-Phase-7 per-file SHA-256 manifest exists; awaiting human review, signed commit/tag, and approval record. |
| **Live Production Email MTA / Gate 0-B Commercial ONNX Weights** | **NOT EXECUTED** | No production SMTP credentials configured (`FailClosedPasswordResetDeliveryChannel` enforced by design); production Track B ONNX weights require external Gate 0-B licensing/evaluation (`biometric-engine/models/README.md`). |

---

## 6. Remaining Human & Operational Approvals

1. **Governance / Security Lead (`AUD-HIGH-002`):** Inspect repository state against [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256), initialize signed Git history/tag, and sign formal baseline waiver/acceptance.
2. **Infrastructure / DevOps Lead (`AUD-MED-001`):** Provision Docker-capable CI/staging host, resolve Compose env/TLS/model-mount pre-flight items, execute [PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md), and archive runtime verification logs.
3. **Production Integration Owner (Pre-Go-Live):** Wire a verified `PasswordResetDeliveryChannel` bean (`prod` email MTA) and provision production Ed25519 evaluation-authority keys + TLS termination before public traffic.
