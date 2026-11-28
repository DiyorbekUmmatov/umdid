# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL HUMAN APPROVAL RECORD

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_HUMAN_APPROVAL_RECORD`  
**Formal Gate 0 Status:** **`GATE 0 — HUMAN APPROVED`**  
**Approval Date:** `2026-11-25`  
**Authorized Execution Track:** Stage 4.3 Track A Backend Implementation (Incremental)  
**Policy Invariant:** `allow_face_standalone = false` (Unconditionally Enforced)

---

## 1. Formally Approved Gate 0 Decisions (`2026-11-25`)

The human project owner has explicitly approved all five Gate 0 decisions for **Stage 4.3 Track A**:

| Decision ID | Approved Decision | Exact Mandated Constraints & Scope |
| :--- | :--- | :--- |
| **`DEC-G0-01A`** | **APPROVED: Option 2A** | Pure Java ITU-T T.81 baseline `SOF0` JPEG decoder; strict `0` JNI; no native JPEG dependency; bounded decoding; cooperative `Thread.isInterrupted()` checkpoints per MCU/scanline; strict validation; reject unsupported JPEG modes (`SOF2`, progressive, arithmetic, 12/16-bit, CMYK, bombs) cleanly. |
| **`DEC-G0-01B-FFT`** | **APPROVED: Custom Pure Java Radix-2 2D FFT** | Zero additional third-party Maven dependencies; deterministic numerical behavior; explicit validation of dimensions, overflow, finite values, and resource bounds; tested against independently calculated DFT/analytic reference vectors. |
| **`DEC-G0-02`** | **APPROVED: Strictly Additive Typed API (`Pattern B-Typed V2`)** | Additive `StreamEvidenceSigningPayloadV2` (`UMD-ID-STREAM-VERIFICATION-V2`, `29` ASCII bytes, `aadFormatVersion = 2`, `20`-token BE layout binding `fencingToken >= 1L` + `streamEvidenceId`, `tenantId`, `projectId`, `userId`, `ceremonyId`), cloned `StreamVerificationSignature`, and typed signing/verification methods on `PadProvenanceKeyRegistry.java`. **Zero generic `byte[]` signing oracle, zero raw key exposure, and zero edits to Stage 4.2 existing behavior, keys, AAD, constructors, `signAssessment`, `verifyProvenance`, `rotateKey`, or `revokeKey`.** |
| **`DEC-G0-V9`** | **APPROVED: Additive `V9` Migration** | Create forward-only `V9__stage_4_3_stream_verification.sql` defining `stream_consumed_evidence`, `pad_stream_ceremonies`, `pad_stream_fencing_seq`, and `pad_stream_concurrency_leases` with zero `BYTEA`/`BLOB` columns, tenant/uniqueness constraints & indexes, PostgreSQL `clock_timestamp()` lease/ceremony time, tested against a real PostgreSQL instance cleanly from empty schema and current `V1`–`V8` schema. **`V1`–`V8` remain untouched.** |
| **`DEC-G0-05-CFG`** | **APPROVED: Separate Additive `application-stage43.yml`** | Independently verify and align Hikari acquisition timeout, PostgreSQL `statement_timeout`, JDBC `socketTimeout`, Tomcat request/upload timeout, and `1,500 ms` worker evaluation timeout so layers never contradict; verify empirically under slow DB, interrupted connections, oversized inputs, and worker timeouts. |

---

## 2. Preserved Immutable Baselines & Authorized Implementation Boundary

* **Frozen Baselines (Untouched):**
  * **Phase 0–3:** `AuthService`, `Passkey*`, `FaceController`, `FaceBiometricService`, `WebSecurityConfig`, `GlobalExceptionHandler`, `V1`–`V4` — **100% FROZEN**.
  * **Stage 4.1:** PAD SPI records, enums, `PadProvider*`, `PresentationPayload`, `PadProviderRegistry` — **100% FROZEN**.
  * **Stage 4.2:** `ChallengeValidationService`, `ChallengeConsumptionService`, `ChallengeWireCodec`, `ChallengeOriginValidator`, `SignedChallengeToken`, `AuthChallengeRepository`, `PadProvenanceAadCodec`, `PadConsumedAssessmentRepository`, `PadProvenanceKeyRepository`, `V5`–`V8`, and existing `PadProvenanceKeyRegistry` methods/keys/AAD — **100% FROZEN** (except strictly additive `Pattern B-Typed V2` API in `PadProvenanceKeyRegistry.java`).
* **Non-Negotiable Runtime & Cryptographic Invariants:**
  * `allow_face_standalone = false`; zero raw biometric frame storage by default; signed `fencingToken` binding (`Format V2`, `allowStreamFormatV1 = false`); no unsigned caller `fencingToken` overrides; no tenant/project/user/ceremony identity substitution; fail-closed verification & DB errors; single atomic CTE downstream **at-most-once** consumption; max `4` valid DB leases globally per tenant without claiming hard global physical JVM thread bounds; honest uncalibrated Track A claims.
* **Strictly Unauthorized (Excluded from Approval):**
  * **Track B** ML runtime, model weights, calibration assets, or ISO/IEC 30107-3 deployment.
  * **Frontend implementation** (`frontend/*`).
  * **Phase 4 Stage 4.4** (Risk Fusion Engine).
  * **Phase 4 Stage 4.5** (`allow_face_standalone = true`).
  * Production deployment or processing real biometric data without separate authorization.

---

## 3. Incremental Execution Track Authorized

Track A implementation proceeds strictly incrementally in dependency order (`V9` migration -> `Pattern B-Typed V2` -> Pure Java `SOF0` JPEG decoder -> Radix-2 2D FFT -> Passive PAD pipeline -> `CEREMONY_PAD` & stream ingestion -> Distributed concurrency leases & Step 7 fenced CTE -> Downstream CTE verification/consumption -> Runtime configuration/timeout alignment -> Full test/security/concurrency/acceptance verification), tracking progress cleanly in `PHASE_4_STAGE_4_3_IMPLEMENTATION_PROGRESS.md` and closing with one Final Acceptance Package.
