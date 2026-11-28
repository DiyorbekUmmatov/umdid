# UMD ID — Phase 9 Release Owner Governance Sign-Off Package (`AUD-HIGH-002`)

> **Finding ID:** `AUD-HIGH-002`  
> **Current Status:** **`OPEN`** (`BLOCKED_ON_HUMAN_APPROVAL`)  
> **Classification Rule:** This document prepares verifiable technical evidence for human decision-making. **No human approval, signature, or Git tag has been executed or forged.**  
> **Source Artifacts Inspected:** [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256), [PHASE_9_FINAL_BLOCKER_CLOSURE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_FINAL_BLOCKER_CLOSURE_REPORT.md), [PHASE_9_FINAL_ACCEPTANCE_MATRIX.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_FINAL_ACCEPTANCE_MATRIX.md)

---

## 1. Explicit Disclosure of Historical Provenance Gap

Independent filesystem, VCS, and documentation checks established:

1. **No Pre-Phase-7 Per-File Source Hashes Exist:** Neither the repository root nor `umd-id/` contains `.git`, `.hg`, or `.svn` version history, nor any pre-Phase-7 `.sha256`, `.sig`, `.asc`, `.gpg`, `.bundle`, `.tar`, or `.tgz` release archives.
2. **Phase 0–3 & Stage 4.2 Historical Records Are Non-Reconstructible:**
   - [PHASE_3_FREEZE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_3_FREEZE_REPORT.md) and [PHASE_3_FINAL_ACCEPTANCE_EVIDENCE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_3_FINAL_ACCEPTANCE_EVIDENCE.md) recorded automated test counts (`106/106` across `26` classes) and file timestamps (`LastWriteTime`), not source SHA-256 digests.
   - Stage 4.2 acceptance reports recorded build-time JAR checksums (`umd-id-backend-1.0.0.jar`, binary no longer present under `umd-id/backend/target/`) rather than per-source-file manifests.
   - Retroactive SHA-256 source checksums for the 8 core frozen files first appeared in [PHASE_4_3_TO_PHASE_9_FINAL_INDEPENDENT_ACCEPTANCE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_3_TO_PHASE_9_FINAL_INDEPENDENT_ACCEPTANCE_REPORT.md).
3. **Non-Fabrication Guarantee:** Pre-Phase-7 historical digests cannot be recovered locally and have **not** been reconstructed or fabricated. Signing below accepts the **prospective baseline** as the authoritative Phase 9 baseline (or records an explicit human waiver referencing offsite backups).

---

## 2. Exact 477-File Prospective Manifest Verification Result

- **Manifest File:** [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256)
- **Scope:** All source, migration (`V1–V15`), config, infrastructure, SDK, sample-app, frontend, Python sidecar, and pre-closure documentation files under `umd-id/` (excluding build outputs `backend/target`, `node_modules`, `frontend/.next`, `sdk/dist`, `.venv`, `__pycache__`, `.pytest_cache`, `*.tsbuildinfo`, `*.log`, and the 8 self-referential Phase 9 Blocker Closure & Release Readiness governance files).
- **Observed Verification Runs (`2026-11-27`):**
  - *Initial verified snapshot (`20:27:53+05:00`, checked at `20:30:57+05:00`):* `ENTRIES=477`, `MISSING=0`, `MISMATCHES=0`.
  - *Refreshed snapshot after safe Phase 9 container/Nginx hardening (`Generated-At: 2026-11-27T20:33:37+05:00`):* **`ENTRIES=477`, `MISSING=0`, `MISMATCHES=0`**.
  - Updated SHA-256 digests for the 3 hardened infrastructure files:
    - `umd-id/docker-compose.yml`: `e072467dd4b67ba42b5c5b14d9296cdb49ed55a08b57948c6e55d37a0de5d16d`
    - `umd-id/.env.production.example`: `22d82d88b8909cce3b4ec4c34b9b41e9436ea1c8284346ec195e81c07bd8819b`
    - `umd-id/infrastructure/nginx/nginx.conf`: `d1e257d4d000833d7d1cf032d61ec309b86bc044734c668a867c3319d7176c81`

---

## 3. Exact 8 Frozen-File Verification Result

All 8 previously recorded frozen files matched both the historical baseline digests from `PHASE_4_3_TO_PHASE_9_FINAL_INDEPENDENT_ACCEPTANCE_REPORT.md` and the current prospective manifest byte-for-byte (`2026-11-27T20:33:37+05:00`):

| Frozen File Path | Observed SHA-256 Checksum | Manifest Match |
| :--- | :--- | :---: |
| [umd-id/backend/pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml) | `5dfd34513254c655bd65663eafd222e517788daae403eb903d128f0273e071ae` | `True` |
| [umd-id/backend/src/main/resources/application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) | `95e6cf1c9cfae005ae30dca7e82d0779df4213d2c1c0675393da6dc8f48a1d09` | `True` |
| [umd-id/backend/src/main/resources/application-stage43.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application-stage43.yml) | `a6ac1856490a49e679b9b934c4a4a11b96a1eead946c648e02a0b3b65e0db240` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java) | `427cc124abc3c4170e301294dbe03564f6e5e274251d13bb963f8ee5cad2173a` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/exception/GlobalExceptionHandler.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/exception/GlobalExceptionHandler.java) | `0f0ae098f36e19a09a4341f5636b645a41e873dc64c0ea8bd02c4df25a738c96` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) | `7cd1390b8c31ede51fbe752b299b217fadaaba44926b7761b6dc738e7be612c8` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/BufferLease.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/BufferLease.java) | `e661879ec5d738a4b940bcca537637d085bfcd83e4c182d543a422386eed934b` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/StreamProvenanceService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/StreamProvenanceService.java) | `4fd215e27ec504d2480e684208d5af6dd91099c176622516de433f355273cd45` | `True` |

---

## 4. Baseline Verification Instructions (For Release Owner)

Run from workspace root (`c:\Users\ummat\OneDrive\Desktop\New folder (2)`):

### Linux / macOS / WSL2 / Git Bash
```bash
sha256sum -c umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256 | tail -n 10
# Fail immediately if any line != OK
sha256sum -c --quiet umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256 && echo "BASELINE_477_OK"
```

### Windows PowerShell
```powershell
$root = (Get-Location).Path
$entries = Get-Content 'umd-id\docs\PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256' | Where-Object { $_ -and -not $_.StartsWith('#') }
$bad = 0
foreach ($e in $entries) {
  $expected, $rel = $e -split '  ', 2
  $actual = (Get-FileHash -Path (Join-Path $root ($rel.Replace('/','\'))) -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($expected -ne $actual) { $bad++; Write-Warning "MISMATCH: $rel" }
}
"VERIFIED=$($entries.Count) MISMATCHES=$bad"
```

---

## 5. Mandatory Signed Git Initialization, Commit & Tag Procedure

Execute only after reviewing the diff / prospective manifest and establishing an authorized signing key (GPG or SSH):

```bash
# 1. Create clean .gitignore before staging so build caches and live secrets are never committed
cat << 'EOF' > .gitignore
umd-id/backend/target/
umd-id/frontend/.next/
umd-id/frontend/node_modules/
umd-id/frontend/.env.local
umd-id/sdk/dist/
umd-id/sdk/node_modules/
umd-id/examples/*/node_modules/
umd-id/biometric-engine/.venv/
umd-id/**/__pycache__/
.pytest_cache/
umd-id/**/.pytest_cache/
*.log
*.tsbuildinfo
umd-id/.env
umd-id/.env.production
!umd-id/.env.production.example
EOF

# 2. Initialize Git repository & configure cryptographic signing (choose Option A OR Option B)
git init -b main
git config user.name "<AUTHORIZED_OWNER_NAME>"
git config user.email "<AUTHORIZED_OWNER_EMAIL>"

# Option A — Hardware/GPG key signing:
# git config commit.gpgsign true
# git config tag.gpgSign true
# git config user.signingkey <GPG_KEY_FINGERPRINT>

# Option B — SSH signing key (if GPG is unavailable on host):
# git config gpg.format ssh
# git config user.signingkey ~/.ssh/<AUTHORIZED_SIGNING_KEY>.pub
# git config commit.gpgsign true
# git config tag.gpgSign true

# 3. Verify 477-file prospective manifest passes prior to commit
sha256sum -c --quiet umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256

# 4. Stage source, migrations, infra, and Phase 9 governance docs cleanly and create signed commit + tag
git add .gitignore umd-id/
git status
git commit -S -m "chore(release): establish signed UMD ID Phase 9 prospective baseline"
git tag -s umd-id-phase9-baseline-v1.0.0 -m "Signed UMD ID Phase 9 prospective baseline (AUD-HIGH-002 approval)"

# 5. Independently verify signatures & archive verification outputs
git verify-commit HEAD
git verify-tag umd-id-phase9-baseline-v1.0.0
git rev-parse HEAD
```

---

## 6. Formal Human Approval Record Template *(UNSIGNED — AWAITING AUTHORIZED OWNER)*

```text
=== UMD ID PHASE 9 — AUD-HIGH-002 GOVERNANCE APPROVAL RECORD ===

Approval Status        : PENDING HUMAN DECISION (DO NOT EDIT TO APPROVED WITHOUT SIGNATURE)
Finding Reference      : AUD-HIGH-002 (Missing Pre-Phase-7 Provenance & VCS Baseline)
Manifest File          : umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256
Manifest Entry Count   : 477 files (Generated-At: 2026-11-27T20:33:37+05:00)
Frozen Files Preserved : 8 / 8 exact SHA-256 matches confirmed

Authorized Reviewer    : _______________________________  (Full Legal Name & Title)
Organization / Role    : _______________________________  (Release Owner / CISO Delegate)
Decision               : [ ] APPROVE Prospective Baseline   [ ] REJECT / HOLD

Historical Gap Acknowledged:
[ ] I acknowledge that pre-Phase-7 per-file SHA-256 source digests and historical VCS logs
    do not exist locally and accept the verified 477-file prospective manifest as baseline
    (or attach offsite archival provenance reference: _______________________________).

Evidence Captured:
- Manifest Check Output (sha256sum -c): ______________________ (0 mismatches required)
- Git Commit SHA-1 / SHA-256         : ________________________________________
- Signed Release Tag                 : ________________________________________
- Signing Key Fingerprint (GPG/SSH)  : ________________________________________
- `git verify-tag` Output Attached   : [ ] YES

Human Signature        : _______________________________
UTC Timestamp          : ____-__-__T__:__:__Z
```
