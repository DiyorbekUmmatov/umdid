# UMD ID — Phase 9 Git Staging Review & `.gitignore` Proposal (`GOV-01`–`GOV-03`)

> **Audit Scope:** Full workspace filesystem safety scan prior to Git initialization  
> **Repository Root Candidate:** Workspace root containing `umd-id/` (aligns directly with `umd-id/...` paths in [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256))  
> **VCS Rule:** No `.gitignore`, `.git`, commit, or signature was modified/created on disk during this audit.

---

## 1. Secret, Credential, Key, Certificate, Dump & Log Discovery

Scan across workspace root (excluding `node_modules/`, `.venv/`, `target/`, `.next/`) checked `.env*`, `.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.crt`, `.cer`, `.pub`, `.der`, `.log`, `.dump`, `.bak`, `.sqlite`, `.db`, non-migration `.sql`, `.tsbuildinfo`, and high-risk token/private-key patterns across all `492` non-cache files under `umd-id/`.

| File / Category Inspected | Variable Keys / Finding (Zero Secret Values Printed) | Risk Classification | Proposed Staging Action |
| :--- | :--- | :---: | :--- |
| `umd-id/.env.production.example` (`2040` B) | `23` runtime config keys; `10` `CHANGE_ME_*` placeholders, zero real passwords/tokens | **Safe Template** | **STAGE** *(keep tracked as template; explicitly negated from `.env*` ignore)* |
| `umd-id/frontend/.env.example` (`121` B) | Keys: `NEXT_PUBLIC_API_URL`, `NEXT_PUBLIC_APP_NAME`, `NEXT_PUBLIC_APP_URL` | **Safe Template** | **STAGE** *(keep tracked as frontend template)* |
| `umd-id/frontend/.env.local` (`121` B) | Identical SHA-256 (`3611e064b5c90e7a4ac66dbdcc0b833ed5dbc4b7bade995fe068449ffcf3f42b`) to `.env.example`; keys: `NEXT_PUBLIC_*` only | **Local Env Override** *(Low today, High policy risk if ever modified)* | **EXCLUDE (`.gitignore`)** — keeps local disk intact for manifest check without tracking `.env.local` in Git |
| `umd-id/.env`, `umd-id/.env.production` | Verified absent (`False` on disk) | **Not Present** | **EXCLUDE (`.gitignore`)** |
| Private Keys / Certs (`.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.crt`, `.pub`) | `0` files found on disk; only `2` benign `grep` command examples inside `PHASE_9_DOCKER_*` docs referencing text `"BEGIN PRIVATE KEY"` | **Clean** | **EXCLUDE patterns in `.gitignore`** |
| DB Dumps & Logs (`.dump`, `.bak`, `.sqlite`, `.db`, non-migration `.sql`, `.log`) | `0` files found outside Flyway `db/migration/V1__...V15__...sql` | **Clean** | **EXCLUDE patterns in `.gitignore`** |
| `umd-id/backend/src/main/resources/application.yml` (`L12, 30, 40, 52`) | Frozen Spring config with `${VAR:DEV_DEFAULT}` placeholders (overridden cleanly in production Compose via `:?`) | **Verified Dev Defaults (No Live Prod Secrets)** | **STAGE** *(Frozen baseline file — unchanged)* |
| Root `setup_dirs.ps1`, `.vscode/settings.json`, `scratch/`, `.pytest_cache/` | Root bootstrap script, IDE settings, prior audit helper scripts, pytest cache | **Non-Product / Workspace Local** | **EXCLUDE (`.gitignore`)** |
| `umd-id/frontend/tsconfig.tsbuildinfo` (`84172` B), `.next/`, `node_modules/`, `backend/target/`, `sdk/dist/`, `biometric-engine/.venv/`, `__pycache__/`, `.pytest_cache/` | Generated build artifacts & dependency caches | **Build / Cache Artifacts** | **EXCLUDE (`.gitignore`)** |

---

## 2. Existing `.gitignore` Review

Only tool-generated cache `.gitignore` files currently exist:
1. `<root>\.pytest_cache\.gitignore` (contents: `*`)
2. `<root>\umd-id\biometric-engine\.pytest_cache\.gitignore` (contents: `*`)

No root or project `.gitignore` exists yet.

---

## 3. Proposed Root `.gitignore` *(To Be Created by Release Owner Before `git add`)*

Preserves all `umd-id/` source code, `V1–V15` Flyway migrations, unit/integration tests, required Phase 0–9 documentation, infrastructure templates, and [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256), while blocking secrets, keys, dumps, logs, build caches, and non-product workspace files:

```gitignore
# --- UMD ID Root .gitignore (Release Owner Controlled) ---

# 1. Secrets, Local Environments, Keys & Certificates (Strict Exclusion)
.env
**/.env
**/.env.*
!**/.env.example
!**/.env.*.example
!**/.env.production.example
*.pem
*.key
*.p12
*.pfx
*.jks
*.keystore
*.crt
*.cer
*.der

# 2. Build Outputs, Dependency Trees & Caches
umd-id/backend/target/
umd-id/frontend/.next/
umd-id/frontend/node_modules/
umd-id/frontend/tsconfig.tsbuildinfo
umd-id/sdk/dist/
umd-id/sdk/node_modules/
umd-id/examples/**/node_modules/
umd-id/biometric-engine/.venv/
umd-id/biometric-engine/**/__pycache__/
**/__pycache__/
**/.pytest_cache/
*.pyc

# 3. Runtime Data, Database Dumps, Logs & Temp Files
*.log
*.dump
*.bak
*.sqlite
*.db
*.pid
*.tmp
*.swp

# 4. Root Workspace Tooling / Non-Product Helpers
/.vscode/
/scratch/
/setup_dirs.ps1
```

*(Note: Because no SQL dump files exist outside `umd-id/backend/src/main/resources/db/migration/`, Flyway `V1–V15` migrations remain tracked and protected.)*

---

## 4. Exact Reviewed Staging Candidates

When initialized at the workspace root (`c:\Users\ummat\OneDrive\Desktop\New folder (2)`) with the proposed `.gitignore`:

1. `.gitignore` *(1 new file created by Release Owner)*
2. **All verified `umd-id/` application, migration, config, infra, SDK, frontend, sample-app, Python sidecar, and pre-closure documentation files** (`476` of the `477` manifest files — every manifest entry *except* ignored `umd-id/frontend/.env.local`)
3. **All Phase 9 governance, operational readiness, remediation, and audit documents under `umd-id/docs/` (`20` files total: `2` inside the 477-file manifest and `18` created outside the manifest):**
   - `PHASE_9_BLOCKING_SECURITY_REMEDIATION_REPORT.md` *(in 477-manifest)*
   - `PHASE_9_PRODUCTION_READINESS_REPORT.md` *(in 477-manifest)*
   - `PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256`
   - `PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md`
   - `PHASE_9_FINAL_ACCEPTANCE_MATRIX.md`
   - `PHASE_9_FINAL_BLOCKER_CLOSURE_REPORT.md`
   - `PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md`
   - `PHASE_9_DOCKER_REMEDIATION_PLAN.md`
   - `PHASE_9_PRODUCTION_INTEGRATION_CHECKLIST.md`
   - `PHASE_9_RELEASE_READINESS_MATRIX.md`
   - `PHASE_9_FINAL_OPERATIONAL_EXECUTION_PLAN.md`
   - `PHASE_9_DOCKER_EXECUTION_CHECKLIST.md`
   - `PHASE_9_SMTP_PRODUCTION_SPEC.md`
   - `PHASE_9_ED25519_KEY_CEREMONY.md`
   - `PHASE_9_TLS_MONITORING_PLAN.md`
   - `PHASE_9_EXTERNAL_DEPENDENCY_REGISTER.md`
   - `PHASE_9_EXECUTION_TRANSITION_SNAPSHOT.md`
   - `PHASE_9_GOVERNANCE_GOV01_GOV03_AUDIT.md`, `PHASE_9_GIT_INITIALIZATION_COMMANDS.md`, `PHASE_9_GIT_STAGING_REVIEW.md` *(these 3 GOV deliverables)*

**Total Expected Staging Set:** **`495` files** (`1` `.gitignore` + `476` non-`.env.local` manifest files + `18` non-manifest Phase 9 governance/readiness docs/manifest = `495`; corresponding to `495` non-cache files inside `umd-id/` minus `1` excluded `frontend/.env.local` plus `1` root `.gitignore`). Let the Release Owner inspect `git diff --cached --stat` to confirm zero `.env.local`, `.vscode/`, `scratch/`, `setup_dirs.ps1`, `.venv/`, `node_modules/`, or `target/` files appear!
