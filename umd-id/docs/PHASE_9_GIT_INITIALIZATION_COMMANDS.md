# UMD ID — Phase 9 Human-Only Git Initialization & Signing Commands (`GOV-01`–`GOV-03`)

> **Operator:** Authorized Human Release Owner ONLY  
> **Workstation Note:** Local environment lacks Git `user.name`/`user.email`/`user.signingkey`, `gpg`, and `~/.ssh`. Execute on a host holding your personal hardware/GPG or SSH signing key.  
> **Prohibition:** Never sign commits/tags with an AI-generated, synthetic, or shared unattributed key, and never fill Section 6 without human authority.

---

## Step 1 — Pre-Initialization Integrity Verification (Read-Only)

Run from workspace root (`c:\Users\ummat\OneDrive\Desktop\New folder (2)`):

```powershell
# Confirm no prior .git exists
if ((Test-Path '.git') -or (Test-Path 'umd-id\.git')) { throw 'Existing .git detected - STOP' }

# Verify all 477 baseline manifest entries match cleanly before touching Git
$root = (Get-Location).Path
$entries = Get-Content 'umd-id\docs\PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256' | Where-Object { $_ -and -not $_.StartsWith('#') }
$bad = 0; $miss = 0
foreach ($e in $entries) {
  $expected, $rel = $e -split '  ', 2
  $p = Join-Path $root ($rel.Replace('/', '\'))
  if (-not (Test-Path $p)) { $miss++; Write-Warning "MISSING: $rel"; continue }
  if ($expected -ne (Get-FileHash $p -Algorithm SHA256).Hash.ToLowerInvariant()) { $bad++; Write-Warning "MISMATCH: $rel" }
}
"ENTRIES=$($entries.Count) MATCHES=$($entries.Count - $miss - $bad) MISSING=$miss MISMATCHES=$bad"
if ($miss -ne 0 -or $bad -ne 0) { throw 'Integrity failure - STOP' }
```

*(Linux / Git Bash equivalent: `sha256sum -c --quiet umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256`)*

---

## Step 2 — Create Reviewed `.gitignore` & Initialize `main`

```bash
# Confirm repository root (contains umd-id/)
pwd
ls -la umd-id/

# Create .gitignore from PHASE_9_GIT_STAGING_REVIEW.md Section 3
cat << 'EOF' > .gitignore
# Secrets, Local Environments, Keys & Certificates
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

# Build Outputs, Dependency Trees & Caches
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

# Runtime Data, Dumps, Logs & Temp Files
*.log
*.dump
*.bak
*.sqlite
*.db
*.pid
*.tmp
*.swp

# Workspace Tooling / Non-Product Helpers
/.vscode/
/scratch/
/setup_dirs.ps1
EOF

git init -b main
```

---

## Step 3 — Configure Personal Human Signing Identity

Choose your sanctioned organization signing method (do NOT set dummy values):

### Option A — GPG Key Signing
```bash
git config user.name "<RELEASE_OWNER_FULL_NAME>"
git config user.email "<RELEASE_OWNER_EMAIL>"
git config user.signingkey "<AUTHORIZED_GPG_KEY_FINGERPRINT>"
git config commit.gpgsign true
git config tag.gpgSign true
```

### Option B — SSH Key Signing
```bash
git config user.name "<RELEASE_OWNER_FULL_NAME>"
git config user.email "<RELEASE_OWNER_EMAIL>"
git config gpg.format ssh
git config user.signingkey "<PATH_TO_AUTHORIZED_PUBLIC_KEY.pub>"
git config commit.gpgsign true
git config tag.gpgSign true
```

---

## Step 4 — Explicit Reviewed Staging & Safety Inspection

```bash
# Stage ONLY .gitignore and non-ignored files under umd-id/ (excludes .vscode/, scratch/, setup_dirs.ps1, .pytest_cache/, .env.local, target/, node_modules/, .venv/, .next/)
git add .gitignore umd-id/

# Verify no unexpected secrets/env files/build dirs entered staging index
git status --short
git diff --cached --stat
git diff --cached --name-only | grep -E '(\.env\.local$|\.env\.production$|^\.env$|scratch/|setup_dirs\.ps1|\.vscode/|/target/|/node_modules/|/\.venv/|/\.next/|\.log$|\.pem$|\.key$)' && { echo "BLOCKED_FILE_STAGED - STOP"; exit 1; } || echo "STAGING_SET_CLEAN=True"

# Whitespace & conflict marker sanity check
git diff --cached --check
```

---

## Step 5 — Signed Commit & Signed Baseline Tag

```bash
git commit -S -m "chore(release): freeze UMD ID Phase 9 prospective baseline (AUD-HIGH-002 human sign-off)"

git tag -s umd-id-phase9-baseline-v1.0.0 -m "Signed UMD ID Phase 9 prospective baseline manifest (pre-Phase-7 history unrecoverable; snapshot verified 477/477)"
```

---

## Step 6 — Cryptographic Signature Verification & Audit Archival

```bash
git verify-commit HEAD
git verify-tag umd-id-phase9-baseline-v1.0.0
git rev-parse HEAD
git show --show-signature --stat umd-id-phase9-baseline-v1.0.0 | head -n 40
```

Finally:
1. Complete and physically/digitally sign **Section 6** of [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md) recording the Git commit SHA, signed tag name, signing key fingerprint, and explicit acknowledgement of missing pre-Phase-7 historical digests.
2. Only after `AUD-MED-001` Docker runtime execution and remaining external production gates close may the overall project status advance from **`NOT ACCEPTED`**.
