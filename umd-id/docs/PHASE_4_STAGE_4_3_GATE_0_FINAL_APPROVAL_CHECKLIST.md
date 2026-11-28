# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL HUMAN APPROVAL CHECKLIST
## Required Sign-Offs Prior to Stage 4.3 Track A Implementation Authorization

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_APPROVAL_CHECKLIST`  
**Execution Mode:** STRICT READ-ONLY — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Status Verdict:** **GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL**  

---

## 1. Gate 0 Architectural Approval Items (Sign-Off Required — Zero Choices Pre-Selected)

Before any Stage 4.3 source code, Flyway migration, test, or config change may be written, human decision makers must explicitly classify/approve **Items 1 through 6**:

### `[ ]` 1. Human Selection Required (`DEC-G0-01` — Track A Scope & Track B Blocked)
* **Requires Explicit Human Selection** *(do NOT assume default)*:
  * **`[ ]` Option 2A (Pure Java Baseline `SOF0` Decoder):** Strict `0` JNI, cooperative MCU interrupt checkpoints (`Thread.isInterrupted()` + local `nanoTime()` fence), **without claiming hard OS/JVM thread preemption** under STW GC, OS scheduling delays, or VM suspension; requires `~600–900` LOC bespoke codec or vetted pure-Java external JAR.
  * **`[ ]` Option 2B (Explicit Policy Exception for Pinned JDK Native JPEG Decoder):** Permits **only** JDK-bundled `libjavajpeg` pinned directly to `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi` (`IIORegistry` hijackers blocked, `dispose()` in `finally`), accepting uninterruptible native C `readImage()` hang risk and amending `"Zero Native/JNI"` policy.
* Confirm custom Pure Java algorithms for `UMD-STREAM-BURST-V1` parsing, SSIM/NCC, radix-2 2D FFT on fixed $256 \times 256$ ROIs (or separately vetted Pure Java `JTransforms` JAR — Java 21 has NO built-in FFT API), sparse patch optical flow, and $YCbCr$ photometric cues (`calibratedProbability = null`).
* Confirm **Track B** (deep learning ML PAD, `calibratedProbability != null`, ISO `APCER`/`BPCER`) stays **BLOCKED** pending sidecar architecture decision, signed `.onnx` weights, held-out calibration dataset, and ISO/IEC 30107-3 corpus.

### `[ ]` 2. Architecture Exception Required (`DEC-G0-02` — `Pattern B-Typed V2` & Signed Fencing Binding)
* Grant the explicit **narrow Stage 4.2 architecture exception** on `PadProvenanceKeyRegistry.java` (~80 LOC additive `Pattern B-Typed V2`):
  * Deeply immutable `StreamEvidenceSigningPayloadV2` (17 JDK components binding strictly positive `long fencingToken >= 1L` alongside `(streamEvidenceId, tenantId, projectId, userId, ceremonyId)`, eager canonical constructor checks + `-0.0` normalization, zero mutable arrays),
  * Deeply immutable `StreamVerificationSignature` (`clone()` on constructor & `hmacSha256()` accessor, length `32`, `keyVersion >= 1`),
  * Zero raw `byte[]` payload signing oracle, zero Stage 4.3 DTO imports, `"UMD-ID-STREAM-VERIFICATION-V2"` (**29 ASCII bytes**) + `aadFormatVersion = 2` + 20-token canonical BE framing (`min 254 B`, OpenJDK 21 `308`B KAT verified), `allowStreamFormatV1 = false` downstream fail-closed rejection of un-fenced legacy V1, **zero edits to existing Stage 4.2 constructors/methods/behavior**.
* Approve additive Flyway migration `V9__stage_4_3_stream_verification.sql` creating `stream_consumed_evidence` (with `fencing_token BIGINT NOT NULL`) while leaving `V1`–`V8` checksums completely untouched.

### `[ ]` 3. Approve `DEC-G0-03` (`F03`): `CEREMONY_PAD` Adapter & `V9` Millisecond Timing Table
* Approve keeping frozen Stage 4.2 `ChallengeValidationService.java` and `V5` completely unmodified.
* Approve additive `Stage43PadChallengeAdapter` issuing `CEREMONY_PAD` (`0x03`, outer wire `ttlSeconds = 11`) and validating via `ChallengeWireCodec`, `ChallengeOriginValidator`, and `ChallengeConsumptionService.consumeInIndependentTransaction(...)`.
* Approve additive `pad_stream_ceremonies` table inside `V9` using PostgreSQL `clock_timestamp()` to enforce exact $10,000\text{ ms}$ millisecond lifetime (`0 < T_db_receipt - T_issued_db <= 10,000 ms`) across cluster nodes without JVM/NTP clock skew.

### `[ ]` 4. Approve `DEC-G0-04` (`F04`): Unambiguous Binary Stream Contract & `/api/v1/pad/stream/**` Limits
* Approve single streaming binary contract `Content-Type: application/vnd.umd.stream-burst.v1` on `/api/v1/pad/stream/challenge/start` and `/api/v1/pad/stream/evaluate` behind authenticated JWT (`SecurityUser`) + strict tenant verification (`403` on missing tenant provenance in non-dev profiles).
* Confirm **zero `multipart/form-data` temporary `/tmp` disk buffering**.
* Confirm single unambiguous parameter limits:
  - Max compressed payload: **`8,388,608` bytes ($8\text{ MiB}$)** (`HTTP 413`)
  - Frame count: **$N \in [5, 30]$** (`HTTP 400`)
  - Dimensions & pixels: **$[240, 1280] \times [240, 720]$**, **$\le 921,600\text{ pixels/frame}$** (`HTTP 400`)
  - Simultaneous in-flight decoded memory: **$\le 3$ frames ($8,294,400\text{ B}$ raw RGB)** (`1 active + 2 lookahead queue`)
  - Max duration: **$10,000\text{ ms}$** (`clock_timestamp()`)
  - Stacked decompression-bomb defense (baseline `SOF0` pre-scan + fixed raster reuse + abort listener + $1500\text{ ms}$ timeout)
* Keep frozen `/api/v1/face/**`, `/api/v1/auth/**`, `/api/v1/passkeys/**`, `WebSecurityConfig`, and `frontend/components/FaceCameraScanner.tsx` untouched.

### `[ ]` 5. Approve `DEC-G0-05` (`F05`, `F09`–`F22`): `BufferLease`, Monotonic DB Fencing, CTE Rollback & Signed Consumer Binding
* Approve reference-counted `BufferLease` (`AtomicInteger refCount` + idempotent `StreamSlotHandle`) guaranteeing deterministic `Arrays.fill(0)` only when final holder exits (`0` use-after-wipe bugs).
* Approve **V9 PostgreSQL fenced distributed tenant leases, CTE rollback & Format V2 signed downstream CTE acceptance** (`pad_stream_fencing_seq`, `pad_stream_concurrency_leases`: `max 4` valid DB leases globally per `tenantId`, `pg_advisory_xact_lock`, **`3,000 ms` slice TTL + `1,000 ms` heartbeat up to `12,000 ms` `max_expires_at_db`**, secret 256-bit `owner_token_hash`, Step 7 single-statement CTE inside `TransactionTemplate(REQUIRES_NEW)` matching `(challenge_id, tenant_id, project_id, user_id)` and throwing `StaleLeaseFencingException` whenever `rows != 1`, downstream `verifyAndConsumeStreamEvidence` validating Format V2 HMAC first against authenticated `(tenantId, projectId, userId, ceremonyId)`, deriving `:verifiedFencingToken` strictly from the verified signed payload with zero caller override, asserting `tenant_id`, `project_id`, `user_id`, `completion_fencing_token = :verifiedFencingToken`, `30s` TTL, zero newer `(tenant_id, user_id)` ceremony/fence & `insertedRows == 1` or throwing `StreamReplayOrStaleException`, `HTTP 429`/`503` fail-closed; recognizing **at-most-once** semantics rather than exactly-once) + explicit `application-stage43.yml` timeouts + `BufferLease` + `pad-evaluator-pool`.
* Require `BufferLeaseDelayedTimeoutTest`, `BufferLeaseBarrierContentionTest`, `PoolSaturationAndDistributedTenantLeaseTest`, `FencedStep7ZeroRowRollbackIntegrationTest`, and `DownstreamStaleFenceAndAtomicCteTest` (covering signed Format V2 KAT, tamper/cross-tenant/cross-project substitution rejection, and V1 downgrade rejection) alongside Step 8 JFR load profiling.

### `[ ]` 6. Reaffirm Non-Negotiable Security & Scope Invariants
* `allow_face_standalone = false` remains strictly enforced (zero JWT/session issuance from Stage 4.3 endpoints).
* Zero persistent `BYTEA`/`BLOB` raw images/frames in DB, disk, S3, or logs (`BUFFER_MASKED`, `-XX:-HeapDumpOnOutOfMemoryError`, `vm.swappiness = 0`).
* Stage 4.4 (Risk Fusion Engine) and Stage 4.5 (Standalone Face Activation) remain strictly **UNAUTHORIZED**.

---

## 2. Final Readiness Status & Stop Gate

```
================================================================================
         STAGE 4.3 GATE 0 — FINAL DECISION & SECURITY CLOSURE GATE
================================================================================
  Final Verdict:         GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL
  Execution Mode:        STRICT READ-ONLY (Zero Code / SQL / Config Modified)
  Decisions Categorized: DEC-G0-01..05 (Verified | Human Select Opt 2A/2B | Exceptions | Blocked Track B)
  Exceptions Pending:    Pattern B-Typed V2 (~80 LOC) + V9 (3 tables + fencing seq) + Opt 2B (if selected)
  Frozen Baselines:      Phase 0–3 FROZEN, Stage 4.1 FROZEN, Stage 4.2 FROZEN
  Biometric Policy Gate: allow_face_standalone = false (UNCONDITIONALLY ENFORCED)
  Stage 4.4 / Stage 4.5: STRICTLY UNAUTHORIZED
================================================================================
```

**STOP EXECUTION:** Do not implement any code, database migrations, dependency additions, or configuration changes until explicit human approval of Items 1–6 above and explicit Track A implementation authorization are issued.
