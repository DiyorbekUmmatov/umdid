# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL DISTRIBUTED FENCING & EXECUTION BOUNDARY AUDIT
## Independent Verification of `F09`–`F12` Prior to Human Approval

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_DISTRIBUTED_FENCING_AUDIT`  
**Execution Mode:** STRICT READ-ONLY AUDIT — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Final Audit Verdict:** **GATE 0 DISTRIBUTED FENCING VERIFIED — AWAITING HUMAN APPROVAL**  
**Immutable Baselines:** Phase 0–3 (`FROZEN`), Stage 4.1 (`FROZEN`), Stage 4.2 (`FROZEN`; proposed ~75 LOC `Pattern B-Typed` addition NOT YET AUTHORIZED), `V1`–`V8` (`FROZEN`), Stage 4.4 / Stage 4.5 (`UNAUTHORIZED`)  
**Biometric Policy Invariant:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. Audited Source & Specification References

Direct inspection in this audit verified the following frozen code, configuration, schema, and Stage 4.3 Gate 0 contracts:
* [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L63-L92): Stage 4.2 `DOMAIN_SEPARATOR_V1`/`V2`, `KeyEntry(int version, byte[] secretBytes, ...)`, [L630–L745](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L630-L745) provenance verification, and [L978–L997](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L978-L997) `derive256BitKey` (`SHA-256`) & `computeHmac` (`HmacSHA256`).
* [ChallengeConsumptionService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/challenge/ChallengeConsumptionService.java#L59-L100): `Propagation.REQUIRES_NEW` atomic challenge consumption (`auth_challenges`, single-use BEFORE downstream processing).
* [PadAssessmentResult.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadAssessmentResult.java#L24-L44) and [PresentationPayload.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PresentationPayload.java#L12-L57): frozen Stage 4.1 record/payload memory behavior.
* [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml#L1-L72): zero explicit overrides for Hikari `connection-timeout` (Spring Boot default `30,000 ms`), JDBC `socketTimeout`, PostgreSQL `statement_timeout`, or Tomcat connection/body read timeout.
* [GlobalExceptionHandler.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/exception/GlobalExceptionHandler.java#L18-L97): lacks `413`/`429`/`503`/`504` handlers (handled additively via higher-precedence `Stage43PadExceptionHandler`).
* [V6__pad_consumed_assessments.sql](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/db/migration/V6__pad_consumed_assessments.sql#L1-L15) and [V7__pad_provenance_keys.sql](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/db/migration/V7__pad_provenance_keys.sql#L1-L25): frozen Stage 4.2 schemas.
* [GATE_0_FINAL_LEASE_IMMUTABILITY_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_LEASE_IMMUTABILITY_AUDIT.md) and [GATE_0_FINAL_TECHNICAL_VERIFICATION.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_TECHNICAL_VERIFICATION.md): prior Gate 0 verification documents.

---

## 2. `F09` — Lease Expiration, Stale Worker Fencing & Execution Stage Audit

### 2.1 Processing Pipeline & Deadline Checkpoint Inspection

Evaluating a Stage 4.3 stream verification request (`POST /api/v1/pad/stream/evaluate`) traverses eight sequential stages **after** lease acquisition (`T_lease_0`):

| Stage | Execution Context | What Happens at This Stage | Local Deadline Check? | Can Stale Worker Continue/Mutate State After Lease Expiry (`3s` or `12s`)? |
| :---: | :--- | :--- | :--- | :--- |
| **1. Lease Acquire** | Tomcat HTTP Thread (`REQUIRES_NEW`) | Acquires `pad_stream_concurrency_leases` (`pg_advisory_xact_lock`, purge expired, `COUNT < 4`). | `tBeforeNanos` recorded; DB `statement_timeout <= 500 ms` *(if configured)*. | N/A (entry point; fails `429`/`503`). |
| **2. Challenge Verify & Consume** | Tomcat HTTP Thread (`REQUIRES_NEW`) | `Stage43PadChallengeAdapter` validates `CEREMONY_PAD`, checks `pad_stream_ceremonies` (`clock_timestamp() <= expires_at_db`), calls [ChallengeConsumptionService](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/challenge/ChallengeConsumptionService.java#L59-L100) (`auth_challenges`). | Before TX: checks `leaseValidUntilNanos`. | Single-use challenge already consumed once upfront (`updatedRows == 0` blocks replays); however, without a fenced final DB commit, an expired worker resuming after a GC pause before completing could still proceed to decoding unless fenced. |
| **3. Streaming HTTP Body Read (`8 MiB`)** | Tomcat HTTP Thread | Reads `UMD-STREAM-BURST-V1` header & frame chunks from `HttpServletRequest.getInputStream()`. | Checks `leaseValidUntilNanos` between chunks; **TCP `read()` itself blocks**. | **YES:** A slow socket read or STW pause right after reading a chunk leaves the thread blocked/active past `expires_at_db` until `socketTimeout` or TCP EOF! |
| **4. Pool Enqueue (`ArrayBlockingQueue(50)`)** | Hand-off to `pad-evaluator-pool` | `CompletableFuture.supplyAsync(..., padExecutor)` queued with `1,500 ms` caller timeout. | Checked at submit and at worker **dequeue start**. | **YES:** If queued ahead of busy threads, wait consumes budget; STW pause right after dequeue (`TOCTOU`) leaves worker active past lease expiry. |
| **5. Decode & Continuity + DSP** | `pad-evaluator-pool` Worker | Opt 2A (`SOF0` Pure Java MCU decode) or Opt 2B (`JPEGImageReaderSpi`), SHA-256, SSIM, 2D FFT, Optical Flow, Photometric. | Outer loops check `System.nanoTime() > leaseValidUntilNanos`, `isCancelled()`, `isInterrupted()`. | **YES (Physical CPU):** TOCTOU gap after pause/resume or between check & subsequent op; Opt 2B native `readImage()` C call ignores all Java checks completely! |
| **6. In-JVM Provenance Signing** | `pad-evaluator-pool` Worker | `PadProvenanceKeyRegistry.signStreamVerification` computes `HMAC-SHA256` inside JVM memory. | Prior check BEFORE call; zero DB interaction during `Mac.doFinal()`. | **DEFECT IDENTIFIED UNDER F09 PRIOR DESIGN:** A worker waking from a `4s` STW pause *before* `Mac.doFinal()` has zero DB protection; in prior `F05` design, `signStreamVerification` had **zero downstream atomic fencing verification** before returning signed bytes! |
| **7. Protected DB Commit (`F09` Fix)** | `pad-evaluator-pool` Worker (`REQUIRES_NEW`) | **ADDED IN F09:** Atomically verifies `fencing_token` + unexpired lease `FOR UPDATE` alongside marking `pad_stream_ceremonies` completed / recording evidence issuance ledger BEFORE HTTP `200 OK` returns! | Atomic SQL `WHERE expires_at_db > clock_timestamp() AND max_expires_at_db > clock_timestamp()`. | **FENCED ON DB STATE:** Any stale worker whose lease expired/replaced matches **`0` rows** on `FOR UPDATE`, rolls back cleanly, and aborts (`503`)! *(Cannot publish committed DB state or signed HTTP `200` after DB rollback).* |
| **8. HTTP Response & Lease Release** | Tomcat Thread (`finally`) | Writes HTTP `200 OK` / error; `finally` runs `DELETE ... WHERE owner_token_hash = :hash`. | `AtomicBoolean resultPublished` + timeout `504` gate. | Stale old worker's `DELETE` only deletes its own `(lease_id, owner_token_hash)` (`0` rows if already expired — never deletes replacement worker's row!). |

### 2.2 Stale Worker Scenarios & Required Monotonic Fencing Token (`pad_stream_fencing_seq`)

#### Why Per-Row `lease_version` Alone Was Insufficient
Previously, `pad_stream_concurrency_leases.lease_version` restarted at `1` for every new lease row (`INSERT ... lease_version = 1`). Downstream tables had **no monotonically increasing fencing token** to detect whether a pause-resumed worker belonged to an earlier superseded lease generation!

#### Exact `F09` Atomic Downstream Fencing Fix (`V9` Schema Extension — NOT YET AUTHORIZED)
1. **Cluster-Global Sequence:** Add `CREATE SEQUENCE pad_stream_fencing_seq AS BIGINT START WITH 1 INCREMENT BY 1;` and column **`fencing_token BIGINT NOT NULL DEFAULT nextval('pad_stream_fencing_seq')`** on `pad_stream_concurrency_leases`, plus `fencing_token` tracking on `pad_stream_ceremonies` / `stream_consumed_evidence`.
2. **Atomic Protected State Commit:** Before returning any signed `StreamVerificationResult` over HTTP (`POST /api/v1/pad/stream/evaluate`), `StreamProvenanceService` executes an atomic PostgreSQL transaction:
   ```sql
   -- Step A: Lock & verify the worker's lease is STILL active, unexpired, and un-replaced
   SELECT 1
     FROM pad_stream_concurrency_leases
    WHERE lease_id = :leaseId
      AND tenant_id = :tenantId
      AND owner_token_hash = :ownerTokenHash
      AND fencing_token = :fencingToken
      AND expires_at_db > clock_timestamp()
      AND max_expires_at_db > clock_timestamp()
      FOR UPDATE;

   -- Step B (ONLY if Step A returned 1 row): Atomically record ceremony completion with monotonic fence
   UPDATE pad_stream_ceremonies
      SET stream_evidence_id = :evidenceId,
          completion_fencing_token = :fencingToken,
          completed_at_db = clock_timestamp()
    WHERE challenge_id = :challengeId
      AND tenant_id = :tenantId
      AND completed_at_db IS NULL
      AND (completion_fencing_token IS NULL OR completion_fencing_token < :fencingToken);
   ```
   * If **Step A returns `0` rows** (lease expired after `3,000 ms`, exceeded `12,000 ms`, or was deleted) OR **Step B returns `0` rows**: the transaction rolls back immediately, signed bytes are discarded un-returned, and caller receives fail-closed **`HTTP 503`**.
   * **Note on Honest Stale-Worker Scenarios:**
     1) **Stale worker wakes before Step 7:** Fails `Step A` cleanly (`0` rows `FOR UPDATE`); zero protected state modified, zero signed response emitted.
     2) **Stale worker executes slow HTTP upload / decode between check and Step 7:** May transiently consume pod CPU/RAM until reaching Step 7 or loop exit (physical threads `> 4` temporarily), then is fenced cleanly at Step 7.
     3) **Worker paused AFTER Step 7 commits DB TX before writing TCP HTTP bytes:** DB commit ALREADY succeeded while its lease was valid (`<= 4` active fences at commit instant); late TCP delivery does not re-execute protected operations or exceed DB fence validity.

### 2.3 Explicit Four-Tier Concurrency Distinction (Non-Equivalent Guarantees)

Gate 0 **explicitly stops equating** database leases with executing JVM threads:

| Metric | Guaranteed Upper Bound | Actual Enforcement Basis & Explicit Limitations |
| :--- | :--- | :--- |
| **1. Maximum Valid Database Leases (`pad_stream_concurrency_leases`)** | **Strictly `<= 4` per `tenantId` globally** | Enforced atomically in PostgreSQL via `pg_advisory_xact_lock`, expired-row purge, and `COUNT(*) < 4` under `clock_timestamp()`. |
| **2. Maximum Admitted Streams (When DB Reachable)** | **`<= 4` concurrent *currently valid* DB leases** *(when DB down: `0`, fail-closed `503`)* | Every `/evaluate` request must acquire a valid lease before ingestion/evaluation. *(Over time across premature TTL expiry + pauses, total admitted-and-not-yet-exited streams can exceed 4).* |
| **3. Maximum Physically Executing Workers (Cluster CPU/RAM Threads)** | **NOT bounded at `4` globally** *(bounded per pod only by Tomcat max threads & `pad-evaluator-pool` `min(16, 2*cores)` + queue `50`)* | **Explicit Retraction:** Across STW GC pauses (`> 3s`), OS scheduling delays, VM suspension, blocking socket/JDBC calls, DB partitions, or Opt 2B native C hangs, paused/old threads can coexist physically in RAM alongside replacement workers (`4 + k` physical workers!). |
| **4. Maximum Workers Allowed to Commit Protected DB State** | **Gated atomically by active unexpired `(lease_id, owner_token_hash, fencing_token)` (`<= 4` valid active fences)** | Step 7 `FOR UPDATE` + `fencing_token` atomic transaction blocks stale workers from committing authoritative ceremony/evidence records after lease loss. *(Pure in-RAM operations prior to Step 7 cannot be halted atomically by DB TTL).* |

---

## 3. `F10` — Complete Worst-Case Time Budget (`10s` Ceremony / `1.5s` Eval / Queue `50` / `12s` Lease)

### 3.1 Answers to Audit Questions `1`–`6`

1. **Does the `1,500 ms` evaluation deadline include queue waiting?**
   **YES.** Wrapping submission in `CompletableFuture.supplyAsync(..., padExecutor)` with `future.get(1500, MILLISECONDS)` / `orTimeout(1500, MILLISECONDS)` starts the `1,500 ms` timer when the task enters `ArrayBlockingQueue(50)`! Thus $T_{\text{eval\_wall}} = T_{\text{queue\_wait}} + T_{\text{continuity\_and\_dsp}} \le 1,500\text{ ms}$. *(Also note Stage 4.3 targets `<= 200 ms` continuity inside the `1,500 ms` total PAD budget — NOT an additive `200 + 1,500` extension!).*
2. **Does `12,000 ms` `max_expires_at_db` cover upload, validation, queue waiting, evaluation, cancellation, and release?**
   **NOT GUARANTEED WITHOUT EXPLICIT TIMEOUT BOUNDS IN CONFIG (`application-stage43.yml`) — AND STILL NOT GUARANTEED UNDER UNBOUNDED OS/GC/IO STALLS!** Look at observed defaults in [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml#L1-L27):
   * `server.tomcat.connection-timeout`: unset in `application.yml` (default `>= 20,000 ms`).
   * `spring.datasource.hikari.connection-timeout`: unset in `application.yml` (Spring Boot default **`30,000 ms`**!).
   * PostgreSQL `statement_timeout` & driver `socketTimeout`: **unset (`0` = unbounded)**.
   * Under those defaults, slow socket uploads or a stalled DB connection pool easily push `T_acquire + T_challenge + T_upload + T_queue_eval + T_db_commit + T_cancel + T_release` far past `12,000 ms`!
   * Even WITH mandatory `application-stage43.yml` bounds (`httpBodyRead <= min(remainingCeremonyMs, 8,500 ms)`, `jdbc/Hikari <= 500 ms` per TX, `eval <= 1,500 ms`), the nominal envelope sums to `8,500 + 1,500 + (4 x 500 ms DB ceiling) = 12,000 ms` leaving **`0 ms` margin** if all four DB TXs hit `500 ms` plus GC jitter! *(Recommendation for implementation: bound HTTP upload deadline strictly `<= min(remainingCeremonyMs, 8,000 ms)` with `<= 500 ms` DB timeouts -> `8,000 + 1,500 + 1,500 DB/cancel = 11,000 ms < 12,000 ms`, OR align `max_expires_at_db` proportionally with bounded ingestion).*
3. **Can a worker remain active after `max_expires_at_db` (`12,000 ms`)?**
   **YES.** PostgreSQL `max_expires_at_db` only prevents subsequent `UPDATE` renewals and allows other pods to treat the lease as expired; a JVM thread paused in GC/OS suspend, stuck in blocking socket/JDBC I/O, slow to poll `isInterrupted()`, or hung inside Opt 2B C `readImage()` **continues executing physically after `12,000 ms`**.
4. **Can `ArrayBlockingQueue(50)` cause an admitted stream to expire before evaluation begins?**
   **YES.** On a busy pod (e.g. `4` threads on a 2-vCPU container, `ArrayBlockingQueue(50)`), if active requests take `1,500 ms` each, newly admitted queued tasks sit `> 1,500 ms` waiting in queue and trigger `TimeoutException` (`HTTP 504`) **before decoding even 1 frame** — having already consumed their single-use `CEREMONY_PAD` challenge! Mitigation required at implementation: check `remainingEvalMs > 50 ms` on dequeue (`skip immediately`) AND invoke `((ThreadPoolExecutor) executor).remove(runnable)` on timeout so stale queued tasks do not clog queue slots.
5. **Does the system reject or cancel work before lease expiration?**
   **On healthy/lightly loaded JVM threads: YES (best-effort)** via `8,500 ms`/`8,000 ms` upload deadline + `1,500 ms` `CompletableFuture` cancel + `System.nanoTime()` loop fence (`2,500 ms` ahead of `3,000 ms` slice). **Across STW pauses, uninterruptible I/O, or Opt 2B native C calls: NO** (cannot preempt OS threads prior to expiry).
6. **Does every timeout path prevent stale result publication?**
   **YES — via three layered non-publication controls:**
   * Caller timeout sets `AtomicBoolean resultPublished` (only `504` written once on HTTP response) & calls `leaseHandle.markCancelled()` + `future.cancel(true)` + queue `remove(task)`,
   * Worker re-checks `!leaseHandle.isCancelled()` before signing,
   * **Step 7 atomic PostgreSQL `fencing_token` + `expires_at_db > clock_timestamp()` + `max_expires_at_db > clock_timestamp()` `FOR UPDATE` commit check** rejects any late worker trying to finalize ceremony evidence past TTL or `max_expires_at_db`!

### 3.2 Honest Worst-Case Time Budget Breakdown (Zero Unproven Numbers)

| Phase | Proven / Enforced Bound (Current Repo) | Bound Required in `application-stage43.yml` (Unproven Today) | True Worst-Case Reality |
| :--- | :--- | :--- | :--- |
| **`T_acquire` (DB Lease TX)** | **Unbounded (`Hikari` `30s` default + unset `statement_timeout`)** | Config target: `<= 500 ms` (`SET LOCAL statement_timeout`) | Can block up to `30s` under base [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) until Stage 4.3 timeout overrides applied. |
| **`T_challenge` (`REQUIRES_NEW`)** | `<= 10,000 ms` ceremony check (`clock_timestamp()`); DB TX timeout **unbounded** | Config target: `<= 500 ms` TX timeout | Single-use challenge expires at `10,000 ms`; DB wait unbounded without Hikari override. |
| **`T_upload` (`<= 8 MiB` Socket Read)** | **Unbounded in [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml)** (no read deadline) | Must enforce streaming deadline `<= min(remainingCeremonyMs, 8,000 ms)` | Blocking `InputStream.read()` stalls per packet until socket timeout or deadline aborts socket. |
| **`T_queue + T_eval`** | `1,500 ms` `CompletableFuture.orTimeout` (starts at enqueue) | Same: `1,500 ms` hard caller `504` cutoff (`continuity <= 200 ms` inside total `1,500 ms`) | Queue `50` wait *consumes* `1,500 ms` budget -> admitted stream can timeout unstarted. |
| **`T_commit + T_release` (`REQUIRES_NEW`)** | **Unbounded (`Hikari` `30s` / unset `socketTimeout`)** | Config target: `<= 500 ms` each (`1,000 ms` combined) | Fails safely (`503`) if DB errors; lease auto-expires in `<= 3,000 ms` if `DELETE` fails. |
| **`T_cancel_lag` (Worker Stop Latency)** | **Unbounded physically** (depends on GC/OS/Opt 2B C call) | Opt 2A: best-effort poll interval (unmeasured until Step 8); Opt 2B: uninterruptible | **Total worst-case execution duration > `12,000 ms` is possible** — only DB state commit is fenced! |

---

## 4. `F11` — JVM Pause & Option 2A Safety Reassessment

### 4.1 Why Option 2A + `System.nanoTime()` Does NOT Establish Hard Execution Preemption

Prior Gate 0 wording overstated that Option 2A + `System.nanoTime()` fencing provides "provable hard lease compliance under Opt 2A." Direct JVM/OS execution analysis refutes any absolute physical preemption guarantee:

1. **Stop-The-World (STW) GC & Safepoint Pauses:** Both application workers and renewal threads halt completely at JVM safepoints during STW GC pauses (or slow Time-To-Safepoint synchronization). A thread can check `System.nanoTime()` -> freeze for `4,000 ms` -> wake up and perform the next instruction (`Mac.doFinal()` or write) before reaching the next loop check (`TOCTOU`).
2. **OS Process Scheduling Delays & CFS CPU Throttling:** Linux/Kubernetes CFS bandwidth quotas or host overcommit can deschedule runnable JVM threads across multiple seconds *between* passing `nanoTime()` and executing downstream steps.
3. **Thread / Scheduler Starvation:** Under saturated pods (`min(16, 2 * cores)` compute-heavy 2D FFT/optical-flow threads + Tomcat NIO threads), JVM renewal heartbeat threads (`1,000 ms` cadence) can starve and miss renewal windows even while workers remain active, causing healthy leases to expire prematurely (`0` rows updated).
4. **Host VM Suspension / Live Migration:** Hypervisor pause/snapshot jumps monotonic clocks (`CLOCK_MONOTONIC` / `System.nanoTime()`) simultaneously on resume, leaving threads mid-flight past PostgreSQL `expires_at_db`.
5. **Network Partitions:** A JVM pod partitioned from PostgreSQL keeps executing local pure-Java code until its local check detects deadline expiry (which does not rollback operations started just prior to the partition).
6. **Long-Running Unpolled Java Ops & Blocking I/O:** Any blocking `InputStream.read()`, Hikari `getConnection()`, socket `read()`, or large inner array loop executes completely blind to `Thread.isInterrupted()` and `System.nanoTime()` until control returns.
7. **Delayed Cooperative Interruption:** `future.cancel(true)` merely sets an interrupt bit; thread termination latency is strictly non-deterministic until verified empirically and even then bounded only in non-paused runs.

### 4.2 Corrected Evidence-Supported Concurrency Safety Statement

> **Corrected Gate 0 Guarantee (`F11` Replacement Statement):**
> Neither Option 2A (Pure Java `SOF0` cooperative interrupts + `System.nanoTime()`) nor PostgreSQL lease TTLs guarantee hard real-time OS/JVM preemption or enforce a strict global ceiling of `<= 4` physically executing threads across STW GC pauses, OS scheduling delays, host suspension, blocking I/O, or network partitions. Instead:
> 1. PostgreSQL **strictly limits valid concurrent tenant DB leases to `<= 4` globally**;
> 2. Atomic PostgreSQL **`fencing_token` + unexpired lease (`FOR UPDATE`) checks gate all protected DB commits**, blocking stale workers from publishing authoritative evidence or mutating ceremony state after lease loss; and
> 3. **Option 2A eliminates third-party/JDK native C-heap preemption blocks** (`libjavajpeg`), improving cooperative cancellation responsiveness relative to Option 2B under normal operating conditions — while physical overlap under extreme pauses/partitions stays an accepted distributed-systems property rather than an eliminated physical impossibility.

---

## 5. `F12` — Self-Contained Cryptographic KAT Reproducibility (`VERIFIED`)

### 5.1 Audit of Prior Report Coverage
Inspection of [GATE_0_FINAL_LEASE_IMMUTABILITY_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_LEASE_IMMUTABILITY_AUDIT.md#L191-L229) confirmed that while all 19 input values and final hashes were present, it **omitted the full 300-byte canonical hex payload and standalone OpenJDK 21 `jshell` reproducer script** (making that single document reproducible only alongside [GATE_0_FINAL_TECHNICAL_VERIFICATION.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_TECHNICAL_VERIFICATION.md#L93-L113)).

This section supplies the **100% self-contained, independently verified OpenJDK 21 specification**.

### 5.2 Exact Source KDF & HMAC Chain
* In frozen [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L86-L92) & [L978-L997](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L978-L997):
  1. `KeyEntry.secretBytes()` holds the 32-byte key (`byte[32]`) stored after `derive256BitKey` (`SHA-256("UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2:" || rawSecret)`).
  2. **Synthetic KAT Anchor (`entry.secretBytes()`, 32 bytes):**
     `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` *(anchored directly at `entry.secretBytes()` because a 32-byte arbitrary digest pattern has no tractable SHA-256 preimage)*.
  3. **Stream Subkey KDF:** `streamSubkey = HmacSHA256(key = entrySecret, data = "UMD-ID-STREAM-VERIFICATION-V1".getBytes(US_ASCII))` (29 ASCII bytes, NO `:` delimiter).
  4. **Final Signature:** `hmac = HmacSHA256(key = streamSubkey, data = canonical300BytePayload)`.

### 5.3 All 19 Canonical Tokens & Exact Full 300-Byte Hex Payload
1. `domainSeparator`: `"UMD-ID-STREAM-VERIFICATION-V1"` (`4B BE len 29` + `29B` ASCII)
2. `aadFormatVersion`: `1` (`4B BE int`)
3. `streamEvidenceId`: `11111111-2222-3333-4444-555555555555` (`16B BE MSB+LSB`)
4. `tenantId`: `aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee` (`16B BE MSB+LSB`)
5. `projectId`: `12345678-90ab-cdef-1234-567890abcdef` (`16B BE MSB+LSB`)
6. `userId`: `fedcba98-7654-3210-fedc-ba9876543210` (`16B BE MSB+LSB`)
7. `ceremonyId`: `99999999-8888-7777-6666-444444444444` (`16B BE MSB+LSB`)
8. `sessionId`: `"sess-stage43-0001"` (`4B BE len 17` + `17B` UTF-8)
9. `challengeReferenceHash`: `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"` (`4B BE len 64` + `64B` ASCII)
10. `providerId`: `"uz.umd.pad.stream-verifier.v1"` (`4B BE len 29` + `29B` UTF-8)
11. `providerVersion`: `"1.0.0"` (`4B BE len 5` + `5B` UTF-8)
12. `integrityStatusOrdinal`: `0` (`4B BE int`)
13. `verifiedFrameRateFps`: `15.0` (`8B BE IEEE-754 = 402e000000000000`)
14. `exactDuplicateCount`: `0` (`4B BE int`)
15. `maxTimestampGapMs`: `120` (`8B BE long`)
16. `minTimestampDeltaMs`: `62` (`8B BE long`)
17. `perceptualFrozenRatio`: `-0.0` normalized to `+0.0` (`8B BE IEEE-754 = 0000000000000000`)
18. `serverReceiptTimestampMs`: `1764096000123` (`8B BE long = 0000019abc50c07b`)
19. `keyVersion`: `1` (`4B BE int`)

**Full 300-Byte Big-Endian Canonical Payload (Hex):**
```text
0000001d554d442d49442d53545245414d2d564552494649434154494f4e2d56
310000000111111111222233334444555555555555aaaaaaaabbbbccccddddee
eeeeeeeeee1234567890abcdef1234567890abcdeffedcba9876543210fedcba
98765432109999999988887777666644444444444400000011736573732d7374
61676534332d3030303100000040616161616161616161616161616161616161
6161616161616161616161616161616161616161616161616161616161616161
61616161616161616161616161610000001d757a2e756d642e7061642e737472
65616d2d76657269666965722e763100000005312e302e3000000000402e0000
00000000000000000000000000000078000000000000003e0000000000000000
0000019abc50c07b00000001
```

### 5.4 Self-Contained OpenJDK 21 `jshell` Reproducer & Expected Outputs
Pipe directly into `jshell -` on OpenJDK 21:
```java
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import java.util.*;

byte[] domainBytes = "UMD-ID-STREAM-VERIFICATION-V1".getBytes(StandardCharsets.US_ASCII);
byte[] sess = "sess-stage43-0001".getBytes(StandardCharsets.UTF_8);
byte[] chal = "a".repeat(64).getBytes(StandardCharsets.US_ASCII);
byte[] pid = "uz.umd.pad.stream-verifier.v1".getBytes(StandardCharsets.UTF_8);
byte[] pver = "1.0.0".getBytes(StandardCharsets.UTF_8);

int total = (4 + domainBytes.length) + 4 + (5 * 16) + (4 + sess.length) + (4 + chal.length)
          + (4 + pid.length) + (4 + pver.length) + 4 + 8 + 4 + 8 + 8 + 8 + 8 + 4;
ByteBuffer bb = ByteBuffer.allocate(total).order(ByteOrder.BIG_ENDIAN);
bb.putInt(domainBytes.length).put(domainBytes);
bb.putInt(1);
for (String s : List.of(
    "11111111-2222-3333-4444-555555555555",
    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "12345678-90ab-cdef-1234-567890abcdef",
    "fedcba98-7654-3210-fedc-ba9876543210",
    "99999999-8888-7777-6666-444444444444")) {
  UUID u = UUID.fromString(s);
  bb.putLong(u.getMostSignificantBits()).putLong(u.getLeastSignificantBits());
}
bb.putInt(sess.length).put(sess);
bb.putInt(chal.length).put(chal);
bb.putInt(pid.length).put(pid);
bb.putInt(pver.length).put(pver);
bb.putInt(0);
double fps = 15.0; bb.putLong(Double.doubleToRawLongBits(fps == 0.0 ? 0.0 : fps));
bb.putInt(0);
bb.putLong(120L);
bb.putLong(62L);
double frz = -0.0; bb.putLong(Double.doubleToRawLongBits(frz == 0.0 ? 0.0 : frz));
bb.putLong(1764096000123L);
bb.putInt(1);

byte[] payload = bb.array();
if (bb.hasRemaining()) throw new AssertionError("Remaining bytes!");
String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload));

byte[] entrySecret = new byte[32];
for (int i = 0; i < 32; i++) entrySecret[i] = (byte) i;
Mac mac1 = Mac.getInstance("HmacSHA256");
mac1.init(new SecretKeySpec(entrySecret, "HmacSHA256"));
byte[] subkey = mac1.doFinal(domainBytes);
Mac mac2 = Mac.getInstance("HmacSHA256");
mac2.init(new SecretKeySpec(subkey, "HmacSHA256"));
byte[] sig = mac2.doFinal(payload);

System.out.println("JAVA_REMAINING=" + bb.remaining());
System.out.println("JAVA_LEN=" + payload.length);
System.out.println("JAVA_SHA256=" + sha);
System.out.println("JAVA_SUBKEY=" + HexFormat.of().formatHex(subkey));
System.out.println("JAVA_SIG=" + HexFormat.of().formatHex(sig));
/exit
```
**Observed OpenJDK `21.0.13.0.2` Output:**
* `JAVA_REMAINING=0`
* `JAVA_LEN=300`
* `JAVA_SHA256=350ce4b14e91915dabc274c780e68866ef9ca71870d9e68bc4e8c404f8557075`
* `JAVA_SUBKEY=9b6f6d6e4d051290fee38d79bd8dd310711f94cb29fccc0a799dc8f70d9eaca3`
* `JAVA_SIG=dff7db12cf3031bd9daa66898c0b02de0927703eec414eb088fff212b195c206`

---

## 6. Updated Gate 0 Decision Matrix (Zero Pre-Selection)

* **Technically Verified Decisions:** `DEC-G0-01B` (Custom Pure Java DSP / FFT or optional `JTransforms`), `DEC-G0-02-SPEC` (29B / 19-token canonical framing, deeply immutable `StreamEvidenceSigningPayload` & cloned `StreamVerificationSignature`, OpenJDK 21 KAT), `DEC-G0-03` (`Stage43PadChallengeAdapter` + `clock_timestamp()`), `DEC-G0-04` (`/api/v1/pad/stream/**` 8 MiB streaming & `allow_face_standalone = false`).
* **Decisions Requiring Explicit Human Selection (`UNDECIDED`):** `DEC-G0-01A` (**Option 2A** Pure Java `SOF0` vs **Option 2B** pinned JDK `JPEGImageReaderSpi` / `libjavajpeg`), `DEC-G0-01B-FFT` (custom radix-2 FFT vs `JTransforms`).
* **Decisions Requiring Architecture / Policy Exceptions (`UNAUTHORIZED`):** `DEC-G0-02` (`Pattern B-Typed` ~75 LOC inside [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java)), conditional `Opt 2B` policy waiver if selected, `V9` migration (`stream_consumed_evidence`, `pad_stream_ceremonies`, `pad_stream_concurrency_leases`, `pad_stream_fencing_seq`), `DEC-G0-05` (fenced lease lifecycle + explicit `application-stage43.yml` HTTP read & JDBC bounds + `BufferLease`).
* **Still Blocked / Outside Track A:** **Track B ML Passive PAD (`BLK-01`)**; **strict global physical thread preemption across STW GC/OS/partitions or Opt 2B native C hangs**; **Stage 4.4 Risk Fusion**; **Stage 4.5 (`allow_face_standalone`)**.

---

## 7. Read-Only Audit & Final Verdict

* **Production Source / SQL / Config / Dependency / Test Edits:** **0**.

```text
================================================================================
     STAGE 4.3 GATE 0 — FINAL DISTRIBUTED FENCING & EXECUTION BOUNDARY AUDIT
================================================================================
  Final Verdict:          GATE 0 DISTRIBUTED FENCING VERIFIED — AWAITING HUMAN APPROVAL
  Execution Mode:         STRICT READ-ONLY (Zero Code / SQL / Config Modified)
  Audit Coverage:         F09 Fencing Seq | F10 Time Budget | F11 JVM Pauses | F12 KAT
  Pending Human Sign-Off: Opt 2A vs Opt 2B | Pattern B-Typed Waiver | V9 + Fenced Leases
  Blocked Track B / 4.4:  Remains Strictly Excluded & Unauthorized
  Biometric Policy Gate:  allow_face_standalone = false (UNCONDITIONALLY ENFORCED)
================================================================================
```
