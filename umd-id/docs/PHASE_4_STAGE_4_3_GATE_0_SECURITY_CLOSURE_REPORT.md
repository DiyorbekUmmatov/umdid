# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — SECURITY CLOSURE REPORT
## Cryptographic, Protocol, Resource-Safety & Policy Boundary Verification

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_SECURITY_CLOSURE_REPORT`  
**Execution Mode:** STRICT READ-ONLY VERIFICATION — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Closure Verdict:** **GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL**  

---

## 1. Security Closure Scope

This report verifies that the finalized Gate 0 resolutions (`F01`–`F06`), Technical Verification (`F01`–`F04`), Lease/Immutability Audit (`F05`–`F08`), Distributed Fencing Audit (`F09`–`F12`), Fenced Publication Audit (`F13`–`F16`), Downstream Fencing & CTE Rollback Audit (`F17`–`F19`), and Signed Fencing Binding & Format V2 Audit (`F20`–`F22`) establish accurate, non-overclaimed guarantees without weakening Phase 0–3, Stage 4.1, or Stage 4.2 invariants.

---

## 2. Security Closure Verification by Finding (`F01`–`F05`)

### 2.1 `F01`: Native Attack Surface Resolution & Epistemic Calibration Honesty
* **Verified Boundary (`libjavajpeg` Choice):** Bytecode audit (`javap`) proved JDK `JPEGImageReader` invokes JNI `System.loadLibrary("javajpeg")` (`structPointer` native heap). Track A shuts off third-party native CV/DL libraries (`FFmpeg`, `OpenCV`, `onnxruntime` JNI barred from auth JVM) and requires explicit Gate 0 human sign-off selecting either **Option 2A** (bespoke Pure Java baseline `SOF0` JPEG decoder — strict `0` JNI) or **Option 2B** (explicit policy exception permitting *only* JDK-bundled `libjavajpeg` pinned directly to `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi` to prevent `IIORegistry` hijacking). Java 21 has zero built-in FFT API; 2D FFT, SSIM, optical flow, and photometric signals are custom Pure Java code.
* **Eliminated Attack Class:** Zero third-party C/C++ native CV/ML memory corruption inside the Spring authentication JVM (or `0` total JNI under Opt 2A).
* **Scientific & Statistical Integrity:** `calibratedProbability` is mandated as `null` until Track B delivers an audited model, independent held-out calibration curve, and ISO/IEC 30107-3 benchmark corpus. No unverified `APCER`/`BPCER` or memory benchmarks are claimed prior to Step 8/9 empirical runs.

### 2.2 `F02`/`F20`/`F21`: Key Isolation, Oracle Elimination & Format V2 Signed Fencing Binding (`Pattern B-Typed V2`)
* **Raw Key Confidentiality:** Private `KeyEntry.secretBytes()`, `masterWrappingKey`, and AES-256-GCM decrypted key material never leave `PadProvenanceKeyRegistry.java`. The prior raw-key-decryption shortcut is permanently barred.
* **Format V2 Cryptographic Subkey Separation (`29` Bytes, `F21`):** Format V2 derives an independent 256-bit HMAC subkey via `computeHmac(entry.secretBytes(), STREAM_V2_DOMAIN_BYTES)` locked to `"UMD-ID-STREAM-VERIFICATION-V2"` (**29 ASCII bytes**), isolating Format V2 strictly from Stage 4.2 `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2` AND from legacy 19-token Format V1 (`"UMD-ID-STREAM-VERIFICATION-V1"`, `aadFormatVersion = 1`), and zeroing temporary subkey arrays inside `finally`.
* **Zero Signing Oracle & Signed `fencingToken` Binding (`F03`/`F06`/`F20`):** `signStreamVerificationPayload(byte[], int)` is permanently removed. `StreamEvidenceSigningPayloadV2` validates all `17` JDK components inside a compact canonical constructor — including strictly positive `long fencingToken >= 1L` alongside `(streamEvidenceId, tenantId, projectId, userId, ceremonyId)` and `-0.0 -> +0.0` normalization — while `StreamVerificationSignature` defensively `.clone()`s its 32-byte `hmacSha256` array in constructor and accessor. Both `signStreamVerificationV2` and `verifyStreamVerificationSignatureV2` serialize the exact **20-token Big-Endian Format V2** buffer (`min 254 B`) inside `PadProvenanceKeyRegistry`.
* **Cluster Revocation, No Unsigned Override & Atomic Replay (`F20`/`F22`):** `getKeyState(version)` / `resolveKeyEntry(version)` enforce `ACTIVE`, `OVERLAP_VERIFY_ONLY`, `RETIRED`, and `REVOKED` states across cluster nodes. Consumers enforce `formatVersion == 2` (`allowStreamFormatV1 = false` default), bind authoritative `(tenantId, projectId, userId, ceremonyId)` context into `StreamEvidenceSigningPayloadV2`, verify constant-time MAC (`MessageDigest.isEqual`) BEFORE touching DB, extract `:verifiedFencingToken` strictly from the verified signed payload (zero unsigned caller parameter), and atomically commit `verifyAndConsumeStreamEvidence` (`pad_stream_ceremonies` + `stream_consumed_evidence`).

### 2.3 `F03`: Sub-Second Server Monotonicity & Single-Use Consumption
* **Whole-Second Skew Closed:** Direct codebase inspection proved `ChallengeValidationService.issueChallenge` truncates `issued_at` to whole seconds (`nowEpochSec`), introducing `0–999 ms` timing uncertainty against a $10,000\text{ ms}$ window.
* **Single Clock Authority:** Recording `issued_at_db = clock_timestamp()` and `expires_at_db = issued_at_db + INTERVAL '10000 milliseconds'` inside `V9` `pad_stream_ceremonies` (paired with `ttlSeconds = 11` outer SEC-02 wire envelope) guarantees **exact server-enforced $10,000\text{ ms}$ millisecond enforcement** immune to multi-pod JVM NTP drift.
* **Non-Bypassable Atomic Lockout Prevention:** SEC-02 signature, `CEREMONY_PAD` (`0x03`), `TenantContext` constant-time tenant match, `SecurityUser.getId()`, `ChallengeOriginValidator` origin/RP-ID match, and `REQUIRES_NEW` atomic consumption (`pad_stream_ceremonies` + `ChallengeConsumptionService`) commit prior to expensive stream decoding/DSP. Downstream spoof detection terminates the ceremony (`401`) without touching `user.failedLoginAttempts` or `passkey_credentials`.

### 2.4 `F04`: Zero Disk Persistence, Single Size Ceiling & Multi-Layer Bomb Defense
* **Zero `/tmp` Biometric Spill:** Rejecting `multipart/form-data` in favor of incremental socket reads (`application/vnd.umd.stream-burst.v1`) prevents `StandardServletMultipartResolver` from flushing raw facial frames to OS `/tmp` disk.
* **Unambiguous Size & Rate Ceilings:** Eliminates soft/hard ceiling contradictions by enforcing a single **`8,388,608` bytes ($8\text{ MiB}$)** request cap (`413`), $5 \le N \le 30$ frames, $[240, 1280] \times [240, 720]$, `width * height <= 921_600` px, max 3 simultaneous decoded frames in flight (`8,294,400` B raw), **`4` concurrent valid PostgreSQL leases globally per tenant** enforced via `V9` `pad_stream_concurrency_leases` + global `pad_stream_fencing_seq` (`3,000 ms` slice TTL + `1,000 ms` heartbeat up to `12,000 ms` `max_expires_at_db`, 256-bit `owner_token_hash`, monotonic local fence `System.nanoTime()`, Step 7 single-statement CTE commit fencing inside `TransactionTemplate(REQUIRES_NEW)` asserting `rows == 1` or throwing `StaleLeaseFencingException`, explicit `application-stage43.yml` HTTP/JDBC bounds, `429`/`503`), and per-instance `min(16, 2 * cores)` + queue `50` pool limits (`503`). Downstream consumers execute `verifyAndConsumeStreamEvidence` (`accepted_ceremony` CTE checking `30s` TTL & same-user supersession -> `stream_consumed_evidence`, throwing `StreamReplayOrStaleException` if `insertedRows != 1`).
* **Anti-Bomb Depth:** Explicit byte-level JPEG marker structural validation (requiring SOI + Baseline `SOF0`, 8-bit, $3$ components, bounded non-image markers) paired with either Opt 2A Pure Java decoder or Opt 2B pinned `JPEGImageReaderSpi` (`setDestination` fixed buffer + same-thread `IIOReadProgressListener.abort()` + `dispose()`).

### 2.5 `F05`/`F09`–`F11`: Race-Safe Ref-Counted Cleanup, Monotonic Fencing & Honest Timeout Boundaries
* **No Use-After-Wipe Bugs:** Reference-counted `BufferLease` (`AtomicInteger refCount` + idempotent per-holder `StreamSlotHandle`) prevents the HTTP timeout handler from zeroing buffers while a worker is still executing. The final handle exiting clears arrays deterministically via `Arrays.fill((byte) 0)`.
* **Single-Statement CTE Rollback, Signed Fencing Binding & Atomic Consumer Gate (`F13`–`F22`):** Step 7 runs inside programmatic `TransactionTemplate(REQUIRES_NEW)` throwing an unchecked exception whenever `rows != 1` (preventing PostgreSQL from committing a CTE `DELETE` if the outer `UPDATE` hits `0` rows). Frozen Stage 4.2 `ChallengeConsumptionService` commits `auth_challenges.used_at` in a separate `REQUIRES_NEW` TX upfront (fail-closed **at-most-once**, NOT end-to-end exactly-once). Downstream `verifyAndConsumeStreamEvidence` validates Format V2 (`UMD-ID-STREAM-VERIFICATION-V2`, `fencingToken >= 1L`) against authenticated context first, derives `:verifiedFencingToken` strictly from the verified signed payload, and executes BOTH ceremony update (`tenant_id`, `project_id`, `user_id`, `completion_fencing_token = :verifiedFencingToken`, `30s` TTL, zero newer `(tenant_id, user_id)` ceremony/fence) AND `INSERT stream_consumed_evidence ON CONFLICT DO NOTHING` in one atomic CTE inside `TransactionTemplate` (asserting `insertedRows == 1`), treating HMAC validity strictly as integrity rather than current authorization.

---

## 3. Immutable Baseline & Biometric Policy Compliance

| Protected Baseline / Gate | Gate 0 Verification | Implementation Authorization Required? |
| :--- | :--- | :--- |
| **Phase 0–3 Core & Auth** (`AuthService`, `Passkey*`, `FaceBiometricService`, `WebSecurityConfig`, `V1`–`V4`) | **100% Frozen & Immutable** (`0` edits required) | N/A (Protected) |
| **Stage 4.1 PAD SPI** (`PadProvider*`, `PresentationPayload`, `PadProviderRegistry`) | **100% Frozen & Immutable** (`0` edits required) | N/A (Protected) |
| **Stage 4.2 Challenges & AAD** (`ChallengeValidationService`, `ChallengeConsumptionService`, `PadProvenanceAadCodec`, `V5`–`V8`) | **100% Frozen & Immutable** (`0` edits required) | N/A (Protected) |
| **Stage 4.2 `PadProvenanceKeyRegistry.java`** | **Explicit Narrow Additive Exception Scoped** (`Pattern B-Typed V2`: ~80 LOC deeply immutable `StreamEvidenceSigningPayloadV2` binding `fencingToken >= 1L` + cloned sig + 20-token `"UMD-ID-STREAM-VERIFICATION-V2"`; zero `byte[]` payload parameter; zero edits to existing methods) | **YES — Not Yet Authorized** |
| **Additive Stage 4.3 `V9` Migration** | `stream_consumed_evidence` + `pad_stream_ceremonies` + `pad_stream_concurrency_leases` (zero `BYTEA`/`BLOB` columns) | **YES — Not Yet Authorized** |
| **`allow_face_standalone = false`** | Unconditionally enforced across DB (`V4`), policy, and `PadStreamController` (zero JWT issued) | Always Enforced |
| **Stage 4.4 / Stage 4.5** | Strictly out-of-scope & **UNAUTHORIZED** | Forbidden |

---

## 4. Strict Read-Only Execution Audit

Inspection of repository file timestamps confirms:
* **Modified Source / Test / Config / Migration / Dependency Files:** **0**.
* **All Stage 4.3 Planning & Gate 0 Documents Mirrored Cleanly:** Verified in `umd-id/docs/` and artifact brain directory.
