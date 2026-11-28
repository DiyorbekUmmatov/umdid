# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL DOWNSTREAM FENCING & CTE ROLLBACK AUDIT
## Independent Verification of `F17`–`F19` Prior to Human Approval

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_DOWNSTREAM_ACCEPTANCE_AUDIT`  
**Execution Mode:** STRICT READ-ONLY AUDIT — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Final Audit Verdict:** **GATE 0 DOWNSTREAM ACCEPTANCE VERIFIED — AWAITING HUMAN APPROVAL**  
**Immutable Baselines:** Phase 0–3 (`FROZEN`), Stage 4.1 (`FROZEN`), Stage 4.2 (`FROZEN`; proposed ~75 LOC `Pattern B-Typed` addition NOT YET AUTHORIZED), `V1`–`V8` (`FROZEN`), Stage 4.4 / Stage 4.5 (`UNAUTHORIZED`)  
**Biometric Policy Invariant:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. Audited Source & Prior Gate 0 Contracts

* [ChallengeConsumptionService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/challenge/ChallengeConsumptionService.java#L59-L100): `Propagation.REQUIRES_NEW` autonomous consumption before evaluation.
* [AuthChallengeRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/AuthChallengeRepository.java#L51-L78): native PostgreSQL `clock_timestamp()` single-use consumption on `auth_challenges`.
* [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L741-L766) & [PadConsumedAssessmentRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/PadConsumedAssessmentRepository.java#L22-L32): Stage 4.2 optional-repo `INSERT ... ON CONFLICT (assessment_id) DO NOTHING` pattern (whereas Stage 4.3 `StreamProvenanceService` MUST enforce required non-null DB persistence inside an explicit atomic transaction).
* [V6__pad_consumed_assessments.sql](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/db/migration/V6__pad_consumed_assessments.sql#L1-L15) and [V7__pad_provenance_keys.sql](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/db/migration/V7__pad_provenance_keys.sql#L1-L25): frozen DB contracts.
* [GATE_0_FINAL_FENCED_PUBLICATION_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_FENCED_PUBLICATION_AUDIT.md): prior F13–F16 report whose downstream acceptance SQL (`L99–107`) lacked explicit `completion_fencing_token` comparison, acceptance TTL, same-user supersession rejection, explicit CTE `0`-row Java rollback enforcement (`F18`), and single-transaction/single-CTE `INSERT + UPDATE` coupling (`F19`).

---

## 2. `F17` — Downstream Acceptance vs. Stale Fencing Tokens

### 2.1 Audit of Prior Downstream SQL Against Stale-Response Scenario
Tracing the six-step scenario:
1. Worker A completes Step 7 using fencing token $N$ (ceremony `C1`, evidence `E1`, `completion_fencing_token = N`).
2. Worker A commits successfully (`pad_stream_concurrency_leases(L1)` deleted; `pad_stream_ceremonies(C1)` committed).
3. Worker A pauses before sending HTTP `200 OK`.
4. A later worker B / operation obtains fencing token $N + 1$.
5. Worker A resumes and sends previously signed `StreamVerificationResult(E1)`.
6. Downstream consumer receives `E1` for the first time.

#### Critical Two-Case Distinction (`Why Token N+1 Does or Does Not Supersede E1`)
* **Case A — Distinct User / Independent Ceremony `C2` Receives Token $N + 1$:**
  PostgreSQL concurrency leases (`max 4` per tenant) are **bounded evaluation admission leases**, NOT a serial single-lock bottleneck across different users! `C1` was already atomically committed at Step 7 while lease $N$ was valid and released; therefore an unrelated user `U2` acquiring lease $N + 1$ for ceremony `C2` **cannot logically supersede user `U1`'s validly committed ceremony `C1`**. Intentionally allowing `C1`/`E1` to be accepted *once* by its intended consumer **within a strict bounded acceptance window (`30,000 ms` from `completed_at_db`)** preserves multi-user concurrency.
* **Case B — Same `(tenant_id, user_id)` Progressed to a Newer Ceremony (`N + 1`) After Worker A Stalled:**
  Under prior downstream SQL (`GATE_0_FINAL_FENCED_PUBLICATION_AUDIT.md` lines 99–106), downstream acceptance verified ONLY `(challenge_id, tenant_id, stream_evidence_id, completed_at_db IS NOT NULL, used_for_downstream_at_db IS NULL)` — it did **NOT** inspect `completion_fencing_token`, did **NOT** bound acceptance TTL after `completed_at_db`, and did **NOT** check whether that `(tenant_id, user_id)` had already obtained/completed a newer fencing token $N + 1$! If Client 1 timed out at `1,500 ms` (`504`), ran ceremony `C2` (`N + 1`), and Worker A's stale HTTP `200` (`N`) was subsequently re-presented first, prior SQL could accept stale `E1` even though newer `N + 1` existed for that user!

### 2.2 Hardened Safe Acceptance Predicate & Mandatory Non-Equivalence of HMAC
Valid HMAC proving (`UMD-ID-STREAM-VERIFICATION-V1`) proves ONLY immutable payload integrity under `ACTIVE`/`OVERLAP_VERIFY_ONLY` keys — **it NEVER proves current authorization**. Current authorization is enforced strictly inside `verifyAndConsumeStreamEvidence` by requiring ALL of:
1. Authoritative HMAC & non-`REVOKED` key state check (`Pattern B-Typed` — executed BEFORE DB insert),
2. Optional caller/metadata fencing match if `expectedFencingToken` is provided (`:expectedFencingToken IS NULL OR c.completion_fencing_token = :expectedFencingToken`),
3. Bounded acceptance lifetime (`clock_timestamp() <= c.completed_at_db + INTERVAL '30000 milliseconds'`),
4. **Same-User Newer-Ceremony Supersession Rejection:** ZERO newer completed or issued ceremonies (`completion_fencing_token > c.completion_fencing_token` OR `(newer.challenge_id <> c.challenge_id AND newer.issued_at_db > c.issued_at_db)`) exist for the same `(tenant_id, user_id)` *(rejecting stale Worker A responses once that user progressed to a newer ceremony/token while never blocking unrelated users)*,
5. Single atomic transaction updating `pad_stream_ceremonies.used_for_downstream_at_db = clock_timestamp()` AND inserting `stream_consumed_evidence`.

| Question in `F17` | Verified Result Under Hardened Acceptance Contract |
| :--- | :--- |
| Checks authoritative fencing token / ceremony token? | **YES** (`c.completion_fencing_token` checked against newer `(tenant_id, user_id)` issued or completed ceremonies (`completion_fencing_token > c.completion_fencing_token` or newer `issued_at_db`), and `:expectedFencingToken` if provided). |
| Distinguishes old valid HMAC from current authorization? | **YES** — HMAC check executes first in memory, but authorization exists solely if the atomic PostgreSQL CTE matches and consumes the row. |
| Check & consumption atomic; ceremony update + insert share one DB TX? | **YES** — merged into ONE single PostgreSQL CTE inside `TransactionTemplate(REQUIRES_NEW)` (`F19`). |
| Can concurrent downstream consumers both succeed? | **NO** — `UPDATE pad_stream_ceremonies` locks `challenge_id`; second consumer sees `used_for_downstream_at_db != NULL` (`0` rows). |
| Can stale response be accepted after newer token exists? | **Same `(tenant_id, user_id)` progressed to $N+1$: NO (Deterministically Rejected).** **Unrelated user `U2` acquired $N+1$: YES within `30s` TTL** (intentional distinct-ceremony concurrency semantic, because `U2`'s lease cannot invalidate `U1`'s already-committed ceremony). |

---

## 3. `F18` — Data-Modifying CTE Rollback Semantics (Step 7 Exact Proof)

Audited Step 7 SQL:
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

### 3.1 Verification Across All 7 PostgreSQL / Spring Questions (`1`–`7`)

1. **Can CTE `DELETE` execute while main `UPDATE` affects `0` rows?**
   **YES.** If `valid_lease` deletes `1` unexpired `lease_id` row, yet `pad_stream_ceremonies` has `completed_at_db != NULL`, wrong `tenant_id`, or `completion_fencing_token >= v.fencing_token`, the CTE executes `DELETE` (`1` row) and the main `UPDATE` affects **`0` rows**.
2. **Does PostgreSQL automatically roll back the CTE `DELETE` when the main `UPDATE` returns `0` rows?**
   **NO!** PostgreSQL returns `UPDATE 0` with `SQLSTATE 00000` (zero SQL error!). Without explicit application-tier error raising and rollback, PostgreSQL **WILL COMMIT the `DELETE`** while leaving `pad_stream_ceremonies` unchanged!
3. **Must the Java service check the affected-row count?**
   **MANDATORY:** Execute strictly via programmatic **`TransactionTemplate`** (`PROPAGATION_REQUIRES_NEW`, eliminating Spring `@Transactional` self-invocation proxy-bypass hazards!) and enforce:
   `if (updatedRows != 1) { status.setRollbackOnly(); throw new StaleLeaseFencingException(...); }`
4. **Does `updatedRows == 0` mark the SAME transaction rollback-only?**
   **YES — GUARANTEED ONLY WHEN** executed inside `TransactionTemplate.execute(...)` where throwing unchecked `StaleLeaseFencingException` (plus explicit `status.setRollbackOnly()`) aborts THAT exact `REQUIRES_NEW` transaction before returning.
5. **Can any exception be swallowed before commit?**
   **FORBIDDEN BY CONTRACT:** Zero `try { ... } catch` blocks inside the `TransactionTemplate` callback may catch `Throwable`/`Exception` without calling `status.setRollbackOnly()` and rethrowing cleanly. Any unhandled runtime exception leaves `TransactionTemplate` in `ROLLBACK` -> mapped outside by `Stage43PadExceptionHandler` to **`HTTP 503`**.
6. **Can lease deletion and ceremony completion diverge?**
   * Under compliant `TransactionTemplate` (`status.setRollbackOnly()` + unchecked rethrow on `updatedRows != 1`): **NO** (`updatedRows == 1` commits BOTH `DELETE` + `UPDATE`; `updatedRows != 1` or SQL error rolls back BOTH, preserving the lease row until normal TTL or `finally` cleanup!).
   * Only buggy code (ignoring `updatedRows == 0`, catching exceptions, or running autocommit) could commit `DELETE` without `UPDATE`. Mandatory integration test (`FencedStep7ZeroRowRollbackIntegrationTest`) MUST verify the lease row remains present in DB if `pad_stream_ceremonies` fails the `WHERE` predicate!
7. **Do expected PostgreSQL constraint failures roll back the complete operation?**
   **YES:** Any constraint failure (`UNIQUE(stream_evidence_id)`, `NOT NULL`, `CHECK`, serialization failure, `statement_timeout`) raises a SQL error inside PostgreSQL, placing the TX into aborted state so PostgreSQL refuses `COMMIT` and rolls back the CTE `DELETE` automatically.

### 3.2 Concrete Step 7 Success / Failure Transaction Timelines

* **Timeline A — Success (`updatedRows == 1`):**
  `T0`: `TransactionTemplate(REQUIRES_NEW)` begins -> `T1`: Single CTE locks/deletes `L1` (`returning fencing_token = 101`) & updates `pad_stream_ceremonies(C1)` -> `T2`: `updatedRows == 1` -> `T3`: `COMMIT` atomically releases `L1` and records `C1` completion (`101`).
* **Timeline B — `UPDATE` Predicate Miss (`updatedRows == 0`, Lease Still Valid):**
  `T0`: `TransactionTemplate(REQUIRES_NEW)` begins -> `T1`: CTE deletes `L1` in uncommitted snapshot, outer `UPDATE` matches `0` rows (`completed_at_db` already set), returns `0` (`SQLSTATE 00000`) -> `T2`: Java checks `updatedRows != 1`, calls `status.setRollbackOnly()`, throws `StaleLeaseFencingException` -> `T3`: Spring executes **`ROLLBACK`** -> `L1` restoration + zero `C1` change -> caller `finally` releases `L1` cleanly or TTL expires -> client gets `HTTP 503`.
* **Timeline C — Constraint Error (`UNIQUE(stream_evidence_id)` Violation in CTE):**
  `T0`: `REQUIRES_NEW` begins -> `T1`: CTE deletes `L1` in uncommitted snapshot, outer `UPDATE` hits `23505` unique violation -> `T2`: PostgreSQL aborts entire TX immediately -> `T3`: Spring executes **`ROLLBACK`** -> BOTH `L1` deletion and `C1` update undone atomically.

---

## 4. `F19` — Downstream Transaction Atomicity (Single CTE Verification & Replay)

### 4.1 Hardened Single-Statement Atomic Downstream CTE (`verifyAndConsumeStreamEvidence`)
Replacing two separate downstream statements with ONE single-statement PostgreSQL CTE inside programmatic `TransactionTemplate(Propagation.REQUIRES_NEW)` eliminates any split-statement TX boundary mismatch:

```sql
-- Prerequisite BEFORE TransactionTemplate: Pattern B-Typed constant-time HMAC + REVOKED/OVERLAP key state verified!
-- Inside TransactionTemplate(PROPAGATION_REQUIRES_NEW):
WITH accepted_ceremony AS (
    UPDATE pad_stream_ceremonies c
       SET used_for_downstream_at_db = clock_timestamp()
     WHERE c.challenge_id = :ceremonyId
       AND c.tenant_id = :tenantId
       AND c.stream_evidence_id = :evidenceId
       AND c.completed_at_db IS NOT NULL
       AND c.used_for_downstream_at_db IS NULL
       AND (:expectedFencingToken IS NULL OR c.completion_fencing_token = :expectedFencingToken)
       AND clock_timestamp() <= c.completed_at_db + INTERVAL '30000 milliseconds'
       AND NOT EXISTS (
           SELECT 1
             FROM pad_stream_ceremonies newer
            WHERE newer.tenant_id = c.tenant_id
              AND newer.user_id = c.user_id
              AND (
                  newer.completion_fencing_token > c.completion_fencing_token
                  OR (newer.challenge_id <> c.challenge_id AND newer.issued_at_db > c.issued_at_db)
              )
       )
    RETURNING c.challenge_id
)
INSERT INTO stream_consumed_evidence (
    stream_evidence_id, provider_id, tenant_id, project_id,
    challenge_reference_hash, integrity_status, consumed_at, expires_at
)
SELECT :evidenceId, :providerId, :tenantId, :projectId,
       :challengeRefHash, :integrityStatus, clock_timestamp(), :expiresAt
  FROM accepted_ceremony
ON CONFLICT (stream_evidence_id) DO NOTHING;
```
**Mandatory Java Check Inside `TransactionTemplate`:**
`if (insertedRows != 1) { status.setRollbackOnly(); throw new StreamReplayOrStaleException(...); }`

### 4.2 Conceptual Stress Verification Across All 5 Scenarios (`F19`)

| # | Conceptual Test Scenario | Exact Database & Transaction Outcome | Partial State Possible? |
| :-: | :--- | :--- | :---: |
| **1** | **Ceremony `UPDATE` matches `1` row; `INSERT ... ON CONFLICT DO NOTHING` affects `0` rows** *(pre-existing `stream_evidence_id`)* | CTE runs `UPDATE` (1 row in TX) and `INSERT` (`0` rows, `SQLSTATE 00000`). Java detects `insertedRows != 1`, calls `status.setRollbackOnly()`, throws unchecked exception -> PostgreSQL rolls back `UPDATE pad_stream_ceremonies` (`used_for_downstream_at_db` stays `NULL`!). | **NO** |
| **2** | **`INSERT` succeeds (`1` row), later step in TX fails before commit** | Later step throws runtime exception / marks `setRollbackOnly()` -> single shared `TransactionTemplate` rolls back BOTH `pad_stream_ceremonies` update AND `stream_consumed_evidence` insert. | **NO** |
| **3** | **Two consumers race on SAME `(ceremonyId, evidenceId)`** | Consumer 1 acquires exclusive row lock on `pad_stream_ceremonies(challenge_id)` in CTE and updates `used_for_downstream_at_db`. Consumer 2 blocks on that tuple lock; once Consumer 1 commits, Consumer 2 re-evaluates `WHERE used_for_downstream_at_db IS NULL` (`0` rows) -> `insertedRows == 0` -> throws -> **rolled back cleanly**. | **NO** |
| **4** | **Two different `evidenceId`s (`E1` vs `E2`) race for SAME `challenge_id` (`C1`)** | Step 7 (`completed_at_db IS NULL` + `UNIQUE(stream_evidence_id)`) allows at most ONE `stream_evidence_id` (say `E1`) ever written on `C1`. Consumer presenting `E2` fails `WHERE c.stream_evidence_id = :evidenceId` (`0` rows) -> rolled back. | **NO** |
| **5** | **Database connection is lost during `COMMIT`** | PostgreSQL commits ALL (`UPDATE` + `INSERT`) OR rolls back ALL atomically; partial commit cannot occur. On network loss, caller gets connection error (unknown commit outcome): retry sees `used_for_downstream_at_db != NULL` if committed and fails closed (**at-most-once**, never claiming exactly-once!). | **NO** |

*(Preserved Boundary: `auth_challenges` in Step 2 runs in a separate Stage 4.2 TX upfront — end-to-end **at-most-once**, explicitly NOT end-to-end "exactly-once").*

---

## 5. Updated Gate 0 Decision Matrix (Zero Pre-Selection)

* **Technically Verified:** `DEC-G0-01B` (Custom Pure Java DSP / FFT or optional `JTransforms`), `DEC-G0-02-SPEC` (`29`B / `19`-token framing, deeply immutable `StreamEvidenceSigningPayload` & cloned `StreamVerificationSignature`, self-contained OpenJDK 21 `jshell` KAT), `DEC-G0-03` (`Stage43PadChallengeAdapter` + `clock_timestamp()` — fail-closed at-most-once `auth_challenges`), **`DEC-G0-04` (`/api/v1/pad/stream/**` 8 MiB streaming + `F17`/`F19` single-statement atomic CTE downstream acceptance `TransactionTemplate` asserting `insertedRows == 1`, `30s` TTL & `(tenant_id, user_id)` supersession check; HTTP edge un-atomic; `allow_face_standalone = false`)**.
* **Explicit Human Selection Required (`UNDECIDED`):** `DEC-G0-01A` (**Option 2A** Pure Java `SOF0` vs **Option 2B** pinned JDK `JPEGImageReaderSpi` / `libjavajpeg`), `DEC-G0-01B-FFT` (custom radix-2 FFT vs `JTransforms`).
* **Architecture / Policy Exceptions Required (`UNAUTHORIZED`):** `DEC-G0-02` (`Pattern B-Typed` ~75 LOC on [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java)), conditional `Opt 2B` policy waiver if chosen, `V9` migration (`stream_consumed_evidence`, `pad_stream_ceremonies` + downstream columns, `pad_stream_fencing_seq`, `pad_stream_concurrency_leases`), **`DEC-G0-05` (fenced lease lifecycle + Step 7 CTE inside `TransactionTemplate(REQUIRES_NEW)` throwing unchecked on `rows != 1` + explicit `application-stage43.yml` HTTP/JDBC bounds + `BufferLease`)**.
* **Still Blocked / Impossible Boundaries Preserved:** **Track B ML Passive PAD (`BLK-01`)**, **hard OS/JVM thread preemption**, **HTTP-to-DB commit atomicity**, **end-to-end exactly-once semantics**, **Stage 4.4 Risk Fusion**, **Stage 4.5 (`allow_face_standalone`)**.

---

## 6. Read-Only Compliance & Final Verdict

* **Production Source / Test / Config / SQL / Dependency Edits:** **0**.

```text
================================================================================
     STAGE 4.3 GATE 0 — FINAL DOWNSTREAM FENCING & CTE ROLLBACK AUDIT
================================================================================
  Final Verdict:          GATE 0 DOWNSTREAM ACCEPTANCE VERIFIED — AWAITING HUMAN APPROVAL
  Execution Mode:         STRICT READ-ONLY (Zero Code / SQL / Config Modified)
  Audit Coverage:         F17 Downstream Token/Supersession | F18 CTE 0-Row Rollback | F19 Atomic CTE
  Pending Human Sign-Off: Opt 2A vs Opt 2B | Pattern B-Typed Waiver | V9 (Seq + CTE) + App Timeouts
  Explicit Non-Claims:    No Physical Preemption | No HTTP-to-DB Atomicity | Fail-Closed At-Most-Once
  Biometric Policy Gate:  allow_face_standalone = false (UNCONDITIONALLY ENFORCED)
================================================================================
```
