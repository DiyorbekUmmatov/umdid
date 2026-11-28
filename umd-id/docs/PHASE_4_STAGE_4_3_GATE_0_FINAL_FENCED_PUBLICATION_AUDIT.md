# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL FENCED COMMIT & RESULT PUBLICATION AUDIT
## Independent Verification of `F13`–`F16` Prior to Human Approval

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_FENCED_PUBLICATION_AUDIT`  
**Execution Mode:** STRICT READ-ONLY AUDIT — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Final Audit Verdict:** **GATE 0 FENCED PUBLICATION VERIFIED — AWAITING HUMAN APPROVAL**  
**Immutable Baselines:** Phase 0–3 (`FROZEN`), Stage 4.1 (`FROZEN`), Stage 4.2 (`FROZEN`; proposed ~75 LOC `Pattern B-Typed` addition NOT YET AUTHORIZED), `V1`–`V8` (`FROZEN`), Stage 4.4 / Stage 4.5 (`UNAUTHORIZED`)  
**Biometric Policy Invariant:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. Inspected Source & Schema Contracts

* [ChallengeConsumptionService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/challenge/ChallengeConsumptionService.java#L59-L100): `@Transactional(propagation = Propagation.REQUIRES_NEW)` calling `challengeRepository.consumeChallengeAutonomous(...)`; throws `BadRequestException` if `updatedRows == 0` (`auth_challenges` consumed upfront before downstream biometric work).
* [AuthChallengeRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/AuthChallengeRepository.java#L51-L78): Native PostgreSQL query evaluating `(SELECT clock_timestamp() AS ts) t`, updating `auth_challenges c SET used_at = t.ts ... WHERE ... AND c.used_at IS NULL AND c.expires_at > t.ts` in one atomic statement. **Does NOT reference or lock `pad_stream_concurrency_leases` (`Stage 4.2` frozen).**
* [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L741-L766) & [PadConsumedAssessmentRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/PadConsumedAssessmentRepository.java#L22-L32): Stage 4.2 `consumedAssessmentIds` + `INSERT INTO pad_consumed_assessments ... ON CONFLICT (assessment_id) DO NOTHING`. Notice `consumedAssessmentRepository` is optional (`!= null`) in Stage 4.2 constructors, whereas Stage 4.3 `StreamProvenanceService` MUST inject `StreamConsumedEvidenceRepository` as a required `@NonNull` bean!
* [V6__pad_consumed_assessments.sql](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/db/migration/V6__pad_consumed_assessments.sql#L1-L15) and [V7__pad_provenance_keys.sql](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/db/migration/V7__pad_provenance_keys.sql#L1-L25): Frozen database contracts.

---

## 2. `F13` — Atomic Fenced Database Commit Verification (Step 7 Audited)

### 2.1 Defect Discovered in Previous Two-Statement Step 7 vs. Hardened Single-Statement CTE Fix
In the earlier [GATE_0_FINAL_DISTRIBUTED_FENCING_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_DISTRIBUTED_FENCING_AUDIT.md#L53-L73), Step 7 ran **two separate SQL round-trips** (`SELECT 1 ... FOR UPDATE` followed by a Java hop before `UPDATE pad_stream_ceremonies`) and left `lease_id` present until `finally`. Even inside one transaction, the Java hop adds latency right near `expires_at_db`.

**Hardened Step 7 Single-Statement Atomic CTE (`Propagation.REQUIRES_NEW`):**
```sql
WITH valid_lease AS (
    DELETE FROM pad_stream_concurrency_leases
     WHERE lease_id = :leaseId
       AND tenant_id = :tenantId
       AND owner_token_hash = :ownerTokenHash
       AND fencing_token = :fencingToken
       AND expires_at_db > clock_timestamp()
       AND max_expires_at_db > clock_timestamp()
    RETURNING fencing_token
)
UPDATE pad_stream_ceremonies c
   SET stream_evidence_id = :evidenceId,
       completion_fencing_token = v.fencing_token,
       completed_at_db = clock_timestamp()
  FROM valid_lease v
 WHERE c.challenge_id = :challengeId
   AND c.tenant_id = :tenantId
   AND c.completed_at_db IS NULL
   AND (c.completion_fencing_token IS NULL OR c.completion_fencing_token < v.fencing_token);
```
If affected row count `== 0`, throw exception -> `REQUIRES_NEW` transaction rolls back cleanly (`0` protected ceremony completion persisted; fail closed `HTTP 503`).

### 2.2 Verification Across All 8 Audit Criteria (`1`–`8`)

| # | Audit Verification Question | Independent Verification Result |
| :-: | :--- | :--- |
| **1** | **Lease validation and protected ceremony completion in the same transaction?** | **YES** under `@Transactional(propagation = Propagation.REQUIRES_NEW)` and **same single SQL CTE** (`DELETE ... RETURNING` + `UPDATE`). |
| **2** | **Locks the exact lease row?** | **YES:** `DELETE` matches Primary Key `lease_id = :leaseId` AND `tenant_id`, `owner_token_hash`, and `fencing_token`, acquiring an exclusive tuple lock on that exact row until `COMMIT`. |
| **3** | **Fencing token compared against authoritative DB values?** | **YES (2 levels):** Verified against both the authoritative lease row (`lease.fencing_token = :fencingToken`) AND the ceremony row (`completion_fencing_token IS NULL OR < v.fencing_token`, with `completed_at_db IS NULL`). *(Note: Up to 4 valid leases coexist concurrently for distinct ceremonies of the same tenant, each with its own `lease_id` and monotonically assigned `fencing_token`.)* |
| **4** | **Expiration checked with PostgreSQL server time?** | **YES:** `expires_at_db > clock_timestamp() AND max_expires_at_db > clock_timestamp()` evaluated inside PostgreSQL. |
| **5** | **Can transaction COMMIT after `expires_at_db` passes despite an earlier check passing?** | **YES (Honest WAL Window Acknowledged):** Between PostgreSQL evaluating `expires_at_db > clock_timestamp()` in the CTE and finalizing WAL flush/`COMMIT` on disk, microseconds to milliseconds elapse (or more under DB I/O stall). Thus `clock_timestamp() <= expires_at_db` is strictly verified **at CTE execution time**, NOT physically at disk fsync completion. |
| **6** | **Can `Acquire` or replacement proceed while Step 7 holds its lock?** | **NO for that `lease_id` row:** `Acquire` scanning `DELETE ... WHERE expires_at_db <= clock_timestamp()` blocks on Step 7's exclusive row lock if `expires_at_db` has already elapsed, preventing concurrent replacement of that same tuple until Step 7 commits (freeing the slot cleanly) or rolls back. |
| **7** | **Can lock ordering cause deadlocks?** | **NO (Strictly Acyclic Lock Hierarchy Across Stage 4.3 Tables):**<br>• `Acquire`: `pg_advisory_xact_lock(tenant)` -> `pad_stream_concurrency_leases` (never touches `pad_stream_ceremonies`).<br>• `Heartbeat`: `pad_stream_concurrency_leases(lease_id)` single row only.<br>• `Step 7 CTE`: `pad_stream_concurrency_leases(lease_id)` -> `pad_stream_ceremonies(challenge_id)` (**fixed direction; never takes `pg_advisory_xact_lock`**).<br>• `Consumer Verify`: `pad_stream_ceremonies(challenge_id)` -> `stream_consumed_evidence(stream_evidence_id)`.<br>No circular wait exists across these four TX types. |
| **8** | **Is EVERY protected DB write covered by the fencing check?** | **NO — One Explicit Frozen Exception Documented:** Step 7 covers `pad_stream_ceremonies` completion & lease retirement, and downstream acceptance (`verifyAndConsumeStreamEvidence`) covers `stream_consumed_evidence` + `used_for_downstream_at_db`. **HOWEVER**, Step 2 `ChallengeConsumptionService.consumeInIndependentTransaction` ([AuthChallengeRepository.java#L52-L67](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/AuthChallengeRepository.java#L52-L67)) updates frozen Stage 4.2 `auth_challenges.used_at` in its own independent `REQUIRES_NEW` TX **without joining `pad_stream_concurrency_leases`**! |

### 2.3 Concrete Transaction-Level Scenarios
1. **Normal Execution:** `T=0` `Acquire` TX inserts `lease_id=L1, fencing_token=101, expires=3s, max=12s`; `T=10ms` Step 2 consumes `auth_challenges` (`used_at`) & marks `received_at_db` in `pad_stream_ceremonies`; heartbeat renews `L1` every `1s`; `T=2.4s` Step 7 CTE atomically deletes `L1` (`returning fencing_token=101`) & sets `completed_at_db`, freeing slot cleanly on `COMMIT`.
2. **Lease Expiration Before Step 7:** Pod 1 freezes `4s` after DSP; at `T=3.0s`, Pod 2 `Acquire` purges expired `L1` and inserts `L2 (fencing_token=102)`; at `T=4.0s`, Pod 1 runs Step 7 CTE -> `valid_lease` deletes `0` rows -> `UPDATE pad_stream_ceremonies` updates `0` rows -> rolls back -> fails closed `503`.
3. **Replacement Acquisition Racing Concurrent Step 7:** At `T=2.999s`, Pod 1 Step 7 CTE evaluates `expires_at_db (3.000s) > clock_timestamp()` (`TRUE`), takes row lock on `L1`, and deletes `L1`; at `T=3.001s`, Pod 2 `Acquire` tries to purge expired rows (`0` deleted or waits briefly for `L1` commit), sees slot freed by `L1`'s delete cleanly upon commit (`COUNT` drops by 1), and inserts `L2` **strictly serialized after Pod 1's commit**.
4. **Worker Crash Mid-Flight:**
   * Before Step 7 commit: DB rolls back uncommitted TXs cleanly; `L1` expires in `<= 3,000 ms` (`clock_timestamp()`); `auth_challenges` remains consumed (`used_at != null`) so crashed request cannot replay same challenge.
   * After Step 7 commit before TCP write: `pad_stream_ceremonies` is committed (`completed_at_db != null`), `L1` already deleted by CTE, HTTP connection closes cleanly without orphan lease!

---

## 3. `F14` — HTTP Result Publication Race & Safe Acceptance Contract

### 3.1 Can an Old Worker Pass Step 7, Lose Lease / Get Replaced, and Return Signed Result Over HTTP?
**YES — Explicitly Verified Race Window:**
1. Worker 1 runs Step 7 CTE and **commits cleanly** at `T = 2,990 ms` (`valid_lease` commits deletion of `L1` and records `stream_evidence_id = E1, completion_fencing_token = 101` on `pad_stream_ceremonies`).
2. **Immediately after `COMMIT` returns** (before Tomcat serializes/flushes HTTP `200 OK` bytes over TCP), Pod 1 hits a `4,000 ms` STW GC pause (`T = 2,990 -> 6,990 ms`)!
3. During that pause, Slot #1 is already free (`L1` deleted) and Worker 2 acquires `L2` (`fencing_token = 102`) for a new request/ceremony!
4. If the HTTP client did not disconnect cleanly, Worker 1 resumes at `T = 6,990 ms` and writes HTTP `200 OK` containing signed `StreamVerificationResult(E1)` while `fencing_token = 102` is already active! *(Note: If the `1,500 ms` HTTP timeout handler ALREADY sent `HTTP 504` using `AtomicBoolean resultPublished`, TCP response cannot be rewritten on that socket; this post-commit race applies when Step 7 ran inside an active un-timed-out servlet dispatch or slow chunked flush).*

### 3.2 Mandatory 5-Way Distinction (`F14`)

| Boundary | Exact Security Meaning & Guarantee |
| :--- | :--- |
| **1. Database Commit Authorization** | Strictly gated at PostgreSQL CTE statement execution by `(lease_id, owner_token_hash, fencing_token, expires_at_db > clock_timestamp())`. Rolled-back/expired workers cannot commit `pad_stream_ceremonies.completed_at_db`. |
| **2. Cryptographic Signature Validity (`Pattern B-Typed`)** | Proves ONLY that an authorized `ACTIVE` key inside `PadProvenanceKeyRegistry` signed those exact 19 immutable tokens (`UMD-ID-STREAM-VERIFICATION-V1`). **Does NOT prove the caller's HTTP response wasn't delayed past lease replacement or already consumed!** |
| **3. HTTP Response Publication** | **Strictly un-atomic with PostgreSQL `COMMIT`** (standard stateless HTTP cannot do two-phase commit over client TCP sockets). Responses can be delivered late after `COMMIT`, or dropped mid-network after DB commit succeeded. |
| **4. Consumer / Downstream Acceptance** | Because HTTP delivery is un-atomic, downstream consumers (e.g., future Stage 4.4 Risk Fusion or internal verifiers) MUST NOT accept a `StreamVerificationResult` solely by HTTP `200` + HMAC! |
| **5. Challenge Consumption & Replay Protection** | Bound 1:1 via `ceremonyId` (`auth_challenges` single-use in Step 2) and `stream_evidence_id` (`stream_consumed_evidence` single-use on consumption). |

### 3.3 Safe Downstream Consumer Acceptance Contract (`F14` Resolution)
Any downstream service accepting `StreamVerificationResult` **MUST** call `StreamProvenanceService.verifyAndConsumeStreamEvidence(request, result, ceremonyId)` (additive `V9` transaction), which enforces ALL three checks atomically:
1. **Cryptographic & Key State Check:** `PadProvenanceKeyRegistry.verifyStreamVerificationSignature(claims, expectedSig, keyVersion)` (`ACTIVE` / valid `OVERLAP_VERIFY_ONLY`; `REVOKED` fails closed).
2. **Authoritative DB Commit Check (`pad_stream_ceremonies`):** Atomically marks downstream consumption ONLY if Step 7 actually committed that exact `(challenge_id = :ceremonyId, stream_evidence_id = :evidenceId)` and it has not been consumed before:
   ```sql
   UPDATE pad_stream_ceremonies
      SET used_for_downstream_at_db = clock_timestamp()
    WHERE challenge_id = :ceremonyId
      AND tenant_id = :tenantId
      AND stream_evidence_id = :evidenceId
      AND completed_at_db IS NOT NULL
      AND used_for_downstream_at_db IS NULL;
   ```
3. **Cross-Node Replay Table Check (`stream_consumed_evidence`):** Executes `INSERT INTO stream_consumed_evidence (...) ON CONFLICT (stream_evidence_id) DO NOTHING` (`1` row inserted required).

**Outcome:** An old/paused worker whose Step 7 rolled back (`completed_at_db IS NULL`), a fabricated UUID never committed in DB, or a late/duplicate HTTP response after `used_for_downstream_at_db != NULL` is **deterministically rejected**.

---

## 4. `F15` — Challenge Consumption & Non-Exactly-Once Verification

Direct inspection of [ChallengeConsumptionService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/challenge/ChallengeConsumptionService.java#L59-L100) and [AuthChallengeRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/AuthChallengeRepository.java#L51-L78) yields the exact audit findings:

1. **Is challenge consumption atomic?** **YES** (`UPDATE auth_challenges SET used_at = t.ts ... WHERE ... AND c.used_at IS NULL AND c.expires_at > t.ts` in single PostgreSQL statement).
2. **Is `fencing_token` checked in the same transaction (`consumeChallengeAutonomous`)?** **NO.** `ChallengeConsumptionService` and `AuthChallengeRepository` belong to frozen **Stage 4.2** and run in `Propagation.REQUIRES_NEW` without touching `pad_stream_concurrency_leases`. Thus, if Worker 1 paused between Step 1 (`Acquire`) and Step 2 (`ChallengeConsumptionService`) past `3,000 ms`, Worker 1 CAN consume that unused `auth_challenges` row after its concurrency lease expired! *(Another concurrent pod still cannot consume that same row twice because `used_at IS NULL` enforces single-use).*
3. **Are duplicate requests idempotently rejected?** **Fail-closed rejected (`401`/`400`), NOT idempotently cached/re-served:** A second request with the same `challengeReference` gets `updatedRows == 0` (`BadRequestException`), and a second verification of `stream_evidence_id` hits `ON CONFLICT DO NOTHING` (`0` rows).
4. **Can a failed response (`504` / `503` / TCP drop) be safely retried with the same challenge?** **NO:** Because `auth_challenges.used_at` was committed autonomously in Step 2, failed/timed-out requests leave the challenge permanently spent; clients MUST initiate a new ceremony (`/challenge/start`).
5. **Does replay protection survive multiple instances?** **YES:** Unlike optional-repo Stage 4.2 tests (`PadProvenanceKeyRegistry.java#L748`), Stage 4.3 requires non-null `StreamConsumedEvidenceRepository` persisting atomically in PostgreSQL `V9` `stream_consumed_evidence` (`PRIMARY KEY stream_evidence_id`), surviving cluster scaling and pod restarts.
6. **Can challenge consumption and evidence persistence diverge?** **YES — EXPLICITLY:** Step 2 (`auth_challenges.used_at` TX) and Step 7 (`pad_stream_ceremonies.completed_at_db` TX) execute in **two distinct `REQUIRES_NEW` transactions** separated by upload, decode, and DSP! Any `400`, `413`, `503`, `504`, crash, or Step 7 fence failure consumes `auth_challenges` permanently while leaving zero completed ceremony evidence.

> **Honest Semantic Classification (`F15`):**
> Stage 4.3 provides **Fail-Closed At-Most-Once Challenge Consumption (`auth_challenges`) + Fenced Single-Completion DB Publication (`pad_stream_ceremonies`) + At-Most-Once Evidence Consumption (`stream_consumed_evidence`)**. **We explicitly do NOT claim end-to-end "exactly-once semantics"** across HTTP/PostgreSQL failures.

---

## 5. `F16` — Updated Gate 0 Decision Matrix (Bounded & Verified Guarantees Only)

| Governance Tier | Decision / Scope | Exact Verified Guarantee & Explicit Unsolved Boundary (No Overclaims) |
| :--- | :--- | :--- |
| **Technically Verified** | • **`DEC-G0-01B`** (Custom Pure Java DSP / FFT or optional `JTransforms`)<br>• **`DEC-G0-02-SPEC`** (`29`B domain, `19`-token BE framing, OpenJDK 21 `jshell` KAT, deeply immutable `StreamEvidenceSigningPayload` & cloned `StreamVerificationSignature`)<br>• **`DEC-G0-03` (`F15` Corrected)** (`Stage43PadChallengeAdapter` + `clock_timestamp()` $10,000\text{ ms}$): **Fail-closed at-most-once** `auth_challenges` consumption (`REQUIRES_NEW` upfront, NOT fenced by `fencing_token` due to frozen Stage 4.2; divergence from Step 7 possible -> not exactly-once).<br>• **`DEC-G0-04` (`F14` Corrected)** (`/api/v1/pad/stream/**` 8 MiB single limit, zero `/tmp`, `allow_face_standalone = false`): **HTTP write un-atomic with DB `COMMIT`**; downstream safety guaranteed via consumer `verifyAndConsumeStreamEvidence` (`HMAC` + `stream_consumed_evidence` + `pad_stream_ceremonies.used_for_downstream_at_db`). | Zero source edits to Stage 4.1 or Stage 4.2 challenge services; `allow_face_standalone = false` strictly intact. |
| **Explicit Human Selection Required (`UNDECIDED`)** | • **`DEC-G0-01A` (JPEG Decoder):** **Option 2A** (Pure Java `SOF0`, `0` JNI, cooperative interrupts, NO hard preemption across GC/OS/partitions) **OR Option 2B** (Pinned JDK `JPEGImageReaderSpi` / `libjavajpeg`, uninterruptible C `readImage()` caveat).<br>• **`DEC-G0-01B-FFT`:** Custom radix-2 2D FFT vs external `JTransforms` JAR. | Approver MUST select `Opt 2A` vs `Opt 2B` and FFT option; zero options pre-selected. |
| **Architecture / Policy Exceptions Required (`UNAUTHORIZED`)** | • **`DEC-G0-02` (`Pattern B-Typed`):** ~75 LOC typed additive capability + immutable records inside [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) (zero `byte[]` payload signing oracle).<br>• **Conditional `DEC-G0-01-Opt2B`:** If Opt 2B chosen, explicit JDK-JNI policy exception.<br>• **`DEC-G0-V9` (`V9` SQL):** Adds `stream_consumed_evidence`, `pad_stream_ceremonies` (with `stream_evidence_id`, `completion_fencing_token`, `used_for_downstream_at_db`), `pad_stream_fencing_seq`, `pad_stream_concurrency_leases` (`owner_token_hash`, `fencing_token`, `max_expires_at_db`).<br>• **`DEC-G0-05` (Fenced DB Leases & Timeouts):** Verifies **`<= 4` valid concurrent DB leases**, **single-statement CTE Step 7 fencing (`clock_timestamp()` at query eval; WAL sync edge noted)**, **acyclic locking**, and **explicit `application-stage43.yml` HTTP (`<= 8,000 ms` / remaining ceremony) & JDBC (`<= 500 ms`) timeouts**. Does NOT guarantee `<= 4` physical JVM threads under STW GC/OS/partition pauses! | Zero edits to Stage 4.2 constructors/methods/AAD/`V1`–`V8`/`GlobalExceptionHandler`. Remaining prerequisites: Step 8 JFR load profiling, `PoolSaturationAndDistributedTenantLeaseTest` (verifying CTE fencing & consumer rejection), and human sign-off. |
| **Blocked / Out of Scope** | • **Track B ML Passive PAD (`BLK-01`)** (missing gRPC decision, signed `.onnx`, calibration, ISO corpus).<br>• **End-to-End Exactly-Once Execution Across Crashes / HTTP-to-DB Atomicity / Physical OS Thread Preemption** (impossible over stateless HTTP + frozen Stage 4.2 + cooperative JVM).<br>• **Stage 4.4 Risk Fusion & Stage 4.5 (`allow_face_standalone`)**. | Strictly excluded and unauthorized. |

---

## 6. Read-Only Compliance & Final Verdict

* **Production Source / Test / Config / SQL / Dependency Edits:** **0**.

```text
================================================================================
     STAGE 4.3 GATE 0 — FINAL FENCED COMMIT & RESULT PUBLICATION AUDIT
================================================================================
  Final Verdict:          GATE 0 FENCED PUBLICATION VERIFIED — AWAITING HUMAN APPROVAL
  Execution Mode:         STRICT READ-ONLY (Zero Code / SQL / Config Modified)
  Audit Coverage:         F13 Step 7 CTE | F14 HTTP Race & Consumer Gate | F15 Challenges | F16 Matrix
  Pending Human Sign-Off: Opt 2A vs Opt 2B | Pattern B-Typed Waiver | V9 (Seq + CTE) + App Timeouts
  Explicit Non-Claims:    No Physical Thread Preemption | No HTTP-to-DB Atomicity | No Exactly-Once
  Biometric Policy Gate:  allow_face_standalone = false (UNCONDITIONALLY ENFORCED)
================================================================================
```
