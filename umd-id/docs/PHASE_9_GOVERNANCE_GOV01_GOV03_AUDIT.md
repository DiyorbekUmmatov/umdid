# UMD ID — Phase 9 Governance Gate `GOV-01`–`GOV-03` Audit Report

> **Audit Date:** `2026-11-27T20:48:20+05:00`  
> **Execution Mode:** Governance-Only, Strict Read-Only Baseline Verification  
> **Gate Verdict:** **`BLOCKED — HUMAN ACTION REQUIRED`** *(Stop condition triggered: required human Git/GPG/SSH signing identity is unavailable on workstation and Release Owner approval/Section 6 signature remains pending; integrity & secret-exclusion verification passed cleanly)*  
> **Overall Release Verdict:** **`NOT ACCEPTED`**

---

## 1. Mandatory Read-Only Manifest & Frozen Baseline Verification

Inspected governance documents:
- [PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256)
- [PHASE_9_EXECUTION_TRANSITION_SNAPSHOT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_EXECUTION_TRANSITION_SNAPSHOT.md)
- [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md)
- [PHASE_9_FINAL_ACCEPTANCE_MATRIX.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_FINAL_ACCEPTANCE_MATRIX.md)

### 1.1 Exact 477-Entry Manifest Verification Totals *(Without Modifying Manifest)*

```text
ENTRIES=477
MATCHES=477
MISSING=0
MISMATCHES=0
```

### 1.2 Eight Frozen Baseline Files — Byte-for-Byte Verification

| Frozen File Path | Observed Bytes | Observed SHA-256 Digest | Byte Match |
| :--- | :---: | :--- | :---: |
| [umd-id/backend/pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml) | `4518` | `5dfd34513254c655bd65663eafd222e517788daae403eb903d128f0273e071ae` | `True` |
| [umd-id/backend/src/main/resources/application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) | `1915` | `95e6cf1c9cfae005ae30dca7e82d0779df4213d2c1c0675393da6dc8f48a1d09` | `True` |
| [umd-id/backend/src/main/resources/application-stage43.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application-stage43.yml) | `1030` | `a6ac1856490a49e679b9b934c4a4a11b96a1eead946c648e02a0b3b65e0db240` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java) | `4566` | `427cc124abc3c4170e301294dbe03564f6e5e274251d13bb963f8ee5cad2173a` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/exception/GlobalExceptionHandler.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/exception/GlobalExceptionHandler.java) | `4525` | `0f0ae098f36e19a09a4341f5636b645a41e873dc64c0ea8bd02c4df25a738c96` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) | `55620` | `7cd1390b8c31ede51fbe752b299b217fadaaba44926b7761b6dc738e7be612c8` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/BufferLease.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/BufferLease.java) | `21013` | `e661879ec5d738a4b940bcca537637d085bfcd83e4c182d543a422386eed934b` | `True` |
| [umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/StreamProvenanceService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/StreamProvenanceService.java) | `13213` | `4fd215e27ec504d2480e684208d5af6dd91099c176622516de433f355273cd45` | `True` |

---

## 2. Explicit Historical Provenance Limitation (`AUD-HIGH-002`)

Pre-Phase-7 per-file source hashes and historical Git commits/tags do **not** exist locally and are unrecoverable. The prospective `477`-file manifest ([PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256)) proves the **current workspace snapshot only**; it does **not** establish pre-Phase-7 historical provenance.

---

## 3. Immutable Security Invariants Verified (`2026-11-27`)

| Invariant / Control | Observed Verification Result | Status |
| :--- | :--- | :---: |
| `stage43.pad.ml.enabled = false` | Verified default `private boolean enabled = false;` in [TrackBPadProperties.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/ml/TrackBPadProperties.java); zero overrides in `application*.yml` | Preserved |
| `allow_face_standalone = false` | PostgreSQL query: `policies = 1`, `standalone_true = 0`; zero Stage 4.5 bypasses | Preserved |
| `AUD-CRIT-001` *(no token leakage, reset binding)* | Zero reset-token disclosure routes or changes to `AuthService` / `AuthDeliveryConfiguration` | Preserved |
| `AUD-HIGH-001` *(Ed25519 evaluation-gate boundary)* | Zero changes to `EvaluationAuthorityKeyRegistry` / `StandaloneFaceActivationGuardService` | Preserved |
| `AUD-MED-002` *(webhook SSRF & retries)* | Zero changes to `WebhookSigningService` / `PinnedWebhookHttpClient` / `WebhookDispatchService` | Preserved |
| `AUD-MED-003` & `RL-TENANT-001` *(origins & tenant isolation)* | Zero changes to `ProjectOriginPolicyService` / `RecoveryRateLimitAndAuditService`; `flyway_ok = 15` | Preserved |
| `spring.jpa.open-in-view = false` | Verified line `17` in [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) | Preserved |

---

## 4. Secret-Exclusion, `.gitignore` & Signing Readiness Summary

See full file/risk breakdown in [PHASE_9_GIT_STAGING_REVIEW.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_GIT_STAGING_REVIEW.md) and exact human commands in [PHASE_9_GIT_INITIALIZATION_COMMANDS.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_GIT_INITIALIZATION_COMMANDS.md).

- **Existing VCS:** None (`ROOT_HAS_GIT=False`, `UMD_HAS_GIT=False`, zero `.hg`/`.svn`).
- **Existing `.gitignore`:** Only auto-generated pytest `*` files inside `.pytest_cache/.gitignore` and `umd-id/biometric-engine/.pytest_cache/.gitignore`; no root `.gitignore` exists yet.
- **Secret-Exclusion Audit:** Zero private keys, certificates, live `.env` / `.env.production` secrets, DB dumps, or `.log` files exist. `umd-id/frontend/.env.local` matches `umd-id/frontend/.env.example` byte-for-byte (`sha256: 3611e064b5c90e7a4ac66dbdcc0b833ed5dbc4b7bade995fe068449ffcf3f42b`, public `NEXT_PUBLIC_*` keys only) and is explicitly excluded in the proposed `.gitignore` so no `.env.local` override can ever enter Git.
- **Staging Boundary Decision Note (`477` Manifest vs `.gitignore`):** Because `umd-id/frontend/.env.local` is currently one of the `477` hashed files on disk, excluding it from Git via `.gitignore` keeps the `477`-file local workspace manifest verification passing cleanly (`477/477` on this disk) while preventing `.env.local` tracking in Git; document that exclusion in the signed commit/audit record (or run `.env.example` copy on CI runners).

---

## 5. Blockers Preventing Immediate Signed Git Initialization on Workstation

1. **Signing Identity Unavailable (`STOP CONDITION TRIGGERED`):** Local Git audit observed empty `GIT_SIGNING_CONFIG` (unset `user.name`, `user.email`, `user.signingkey`), `gpg` missing from host `PATH`, and absent `~/.ssh` directory. No assistant-generated or synthetic key may be created or used.
2. **Release Owner Human Approvals Pending:**
   - Release Owner must provide authorized personal GPG or SSH signing key and identity.
   - Release Owner must confirm workspace root (`c:\Users\ummat\OneDrive\Desktop\New folder (2)`) as Git repository root matching `umd-id/...` manifest paths alongside the proposed `.gitignore`.
   - Release Owner must personally execute and sign **Section 6** of [PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_RELEASE_OWNER_SIGNOFF_PACKAGE.md) acknowledging pre-Phase-7 historical provenance limits.
