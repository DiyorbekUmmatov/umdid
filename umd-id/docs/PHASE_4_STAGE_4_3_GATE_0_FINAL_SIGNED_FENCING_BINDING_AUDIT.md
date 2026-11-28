# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL SIGNED FENCING TOKEN BINDING AUDIT
## Independent Verification of `F20`–`F22` Prior to Human Approval

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_SIGNED_FENCING_BINDING_AUDIT`  
**Execution Mode:** STRICT READ-ONLY AUDIT — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Final Audit Verdict:** **GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL**  
**Immutable Baselines:** Phase 0–3 (`FROZEN`), Stage 4.1 (`FROZEN`), Stage 4.2 (`FROZEN`; proposed ~80 LOC `Pattern B-Typed V2` addition NOT YET AUTHORIZED), `V1`–`V8` (`FROZEN`), Stage 4.4 / Stage 4.5 (`UNAUTHORIZED`)  
**Biometric Policy Invariant:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. Audited Source & Specification References

* [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L63-L92): Stage 4.2 `DOMAIN_SEPARATOR_V1`/`V2`, `KeyEntry`, [L630–L769](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L630-L769) (`allowFormatV1`, `formatV1SunsetTimestamp`, `verifyProvenance`), [L775–L818](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L775-L818) (`buildCanonicalBinaryPayload`), and [L978–L997](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L978-L997) (`derive256BitKey` / `computeHmac`).
* [SignedChallengeToken.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/challenge/SignedChallengeToken.java#L7-L38): `CEREMONY_PAD` (`0x03`), `challengeId`, `tenantId`, `projectId`, `userId`, `sessionId`, `origin`, `rpId`.
* [GATE_0_FINAL_TECHNICAL_VERIFICATION.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_TECHNICAL_VERIFICATION.md#L48-L115): prior Format V1 (`UMD-ID-STREAM-VERIFICATION-V1`, `aadFormatVersion = 1`, `19` tokens, `min 246 B`, `300`-byte OpenJDK 21 KAT).
* [GATE_0_FINAL_LEASE_IMMUTABILITY_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_LEASE_IMMUTABILITY_AUDIT.md#L123-L185): compact canonical constructor & `clone()` deep-immutability patterns for signing claims & `StreamVerificationSignature`.
* [GATE_0_FINAL_DOWNSTREAM_ACCEPTANCE_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_DOWNSTREAM_ACCEPTANCE_AUDIT.md#L120-L155): prior `verifyAndConsumeStreamEvidence` CTE containing `:expectedFencingToken IS NULL OR c.completion_fencing_token = :expectedFencingToken` and lacking `c.project_id` / `c.user_id` predicates.
* [GATE_0_API_AND_DATA_CONTRACT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_API_AND_DATA_CONTRACT.md#L104-L195): synchronized Format V2 HTTP response JSON, `20`-token canonical layout, and `V9` schema (`stream_consumed_evidence.fencing_token`).

---

## 2. `F20` — Cryptographic Binding Gap Found & End-to-End Resolution

### 2.1 Exact Gap Discovered in Prior `19`-Token Proposal
Inspecting the prior Gate 0 specifications across `StreamEvidenceSigningPayload`, canonical serialization, `signStreamVerification`, `verifyStreamVerificationSignature`, HTTP response serialization, and `verifyAndConsumeStreamEvidence` SQL established **four concrete binding defects**:
1. **`fencingToken` Omitted from Signed Canonical Payload:** Prior `StreamEvidenceSigningPayload` (`16` Java components -> `19` serialized tokens) omitted `fencingToken` completely. Only identity/timing/continuity fields were HMAC-authenticated.
2. **`fencingToken` Omitted from HTTP Serialization:** `API_AND_DATA_CONTRACT.md` §3.2 omitted `fencingToken`, `ceremonyId`, and `formatVersion` inside `data.streamVerification`.
3. **Caller-Supplied Nullable `:expectedFencingToken` Bypass:** Prior `verifyAndConsumeStreamEvidence` SQL (`GATE_0_FINAL_DOWNSTREAM_ACCEPTANCE_AUDIT.md` L130) used `AND (:expectedFencingToken IS NULL OR c.completion_fencing_token = :expectedFencingToken)`, allowing `null` or caller-controlled unsigned inputs to govern fence equality rather than an authenticated claim extracted strictly from the verified signed payload.
4. **Incomplete Project & User DB Matching:** Prior `accepted_ceremony` CTE checked `(challenge_id, tenant_id, stream_evidence_id)` without explicitly filtering `c.project_id = :verifiedProjectId AND c.user_id = :verifiedUserId` inside the SQL `UPDATE` predicate itself.

### 2.2 Canonical Field List & Exact Byte Encoding (**Format V2 — `20` Tokens**)

Adding `fencingToken` cleanly via **Additive Format V2** (`StreamEvidenceSigningPayloadV2`, `min 254 B`, `max 570 B` under UTF-8 field caps, hard codec ceiling `<= 2048 B`, Big-Endian `ByteBuffer` with `!buffer.hasRemaining()` exact-capacity assertion):

| Order | Token Name | Exact Type & Big-Endian Byte Encoding | Validation Invariant & Bounds | Byte Size |
| :---: | :--- | :--- | :--- | :---: |
| **1** | `domainSeparator` | 4B BE `int` (`29` = `0x0000001D`) + 29B US-ASCII `"UMD-ID-STREAM-VERIFICATION-V2"` | Fixed constant inside `PadProvenanceKeyRegistry`; zero caller override. Hex `554d442d49442d53545245414d2d564552494649434154494f4e2d5632`. | `33` |
| **2** | `aadFormatVersion` | 4B BE `int` (`2` = `0x00000002`) | Fixed Version `2` constant for `StreamEvidenceSigningPayloadV2`. | `4` |
| **3** | `streamEvidenceId` (`evidenceId`) | 16B UUID: `msb` (8B BE `long`) + `lsb` (8B BE `long`) | Non-null `UUID` required. | `16` |
| **4** | `tenantId` | 16B UUID (`msb` + `lsb`, BE) | Non-null `UUID` required. | `16` |
| **5** | `projectId` | 16B UUID (`msb` + `lsb`, BE) | Non-null `UUID` required. | `16` |
| **6** | `userId` | 16B UUID (`msb` + `lsb`, BE) | Nullable (`0L, 0L` when unassigned; **non-null required on JWT Stage 4.3 routes & `pad_stream_ceremonies`**). | `16` |
| **7** | `ceremonyId` (`challengeId`) | 16B UUID (`msb` + `lsb`, BE) | Non-null `UUID`; binds 1:1 with `pad_stream_ceremonies.challenge_id` & `SignedChallengeToken.challengeId`. | `16` |
| **8** | `sessionId` | 4B BE `int` len $L_s$ + $L_s$ UTF-8 bytes | Non-null, $1 \le L_s \le 128$ bytes. | `4 + [1..128]` |
| **9** | `challengeReferenceHash` | 4B BE `int` (`64`) + 64 ASCII bytes | Exact lowercase SHA-256 hex digest of wire token (`^[0-9a-f]{64}$`). | `68` |
| **10** | `providerId` | 4B BE `int` len $L_p$ + $L_p$ UTF-8 bytes | Non-null, $1 \le L_p \le 128$ bytes. | `4 + [1..128]` |
| **11** | `providerVersion` | 4B BE `int` len $L_v$ + $L_v$ UTF-8 bytes | Non-null, $1 \le L_v \le 64$ bytes. | `4 + [1..64]` |
| **12** | `integrityStatusOrdinal` | 4B BE `int` | Frozen enum ordinal `[0..3]`: `0=STREAM_VERIFIED`, `1=STREAM_INTEGRITY_UNVERIFIED`, `2=STREAM_QUALITY_DEGRADED`, `3=STREAM_EXPIRED`. | `4` |
| **13** | `verifiedFrameRateFps` | 8B BE IEEE-754 `double` (`doubleToRawLongBits`) | `Double.isFinite && >= 0.0`; `-0.0` canonicalized to `+0.0`. | `8` |
| **14** | `exactDuplicateCount` | 4B BE `int` | `>= 0`. | `4` |
| **15** | `maxTimestampGapMs` | 8B BE `long` | `>= 0L`. | `8` |
| **16** | `minTimestampDeltaMs` | 8B BE `long` | `>= 0L`. | `8` |
| **17** | `perceptualFrozenRatio` | 8B BE IEEE-754 `double` (`doubleToRawLongBits`) | `Double.isFinite && [0.0, 1.0]`; `-0.0` canonicalized to `+0.0`. | `8` |
| **18** | `serverReceiptTimestampMs` | 8B BE `long` (`Instant.toEpochMilli()`) | Non-null `Instant`, UTC epoch milliseconds `>= 0L`. | `8` |
| **19** | **`fencingToken`** | **8B BE signed 64-bit `long` (two's complement)** | **Strictly positive: `fencingToken >= 1L`** (matches PostgreSQL `pad_stream_fencing_seq AS BIGINT START WITH 1 INCREMENT BY 1`). Zero/negative rejected at construction & decode. | **`8`** |
| **20** | `keyVersion` | 4B BE `int` | `>= 1` resolved from `PadProvenanceKeyRegistry`. | `4` |

### 2.3 Signed-Token Data Flow & HTTP-to-Database Binding Proof

```text
[Step 1: Acquire (REQUIRES_NEW)]
  PostgreSQL nextval('pad_stream_fencing_seq') ---> lease.fencing_token = 101L (strictly >= 1L)
         |
         v
[Step 6: Sign Inside Worker (Pattern B-Typed V2 on PadProvenanceKeyRegistry)]
  StreamEvidenceSigningPayloadV2 claims = (streamEvidenceId, tenantId, projectId, userId,
      ceremonyId, sessionId, challengeReferenceHash, ..., serverReceiptTimestamp, fencingToken=101L)
  StreamVerificationSignature sig = keyRegistry.signStreamVerificationV2(claims)
    |-- Subkey: HMAC-SHA256(entry.secretBytes(), "UMD-ID-STREAM-VERIFICATION-V2")
    |-- MAC:    HMAC-SHA256(subkeyV2, encodeCanonicalStreamPayloadV2(claims, keyVersion)) [20 tokens]
         |
         v
[Step 7: Atomic Fenced Commit CTE Inside TransactionTemplate(REQUIRES_NEW)]
  WITH valid_lease AS (
      DELETE FROM pad_stream_concurrency_leases
       WHERE lease_id = :leaseId AND tenant_id = :tenantId
         AND owner_token_hash = :ownerTokenHash AND fencing_token = :signedFencingToken
         AND expires_at_db > clock_timestamp() AND max_expires_at_db > clock_timestamp()
      RETURNING fencing_token
  )
  UPDATE pad_stream_ceremonies c
     SET stream_evidence_id = :evidenceId,
         completion_fencing_token = v.fencing_token,
         completed_at_db = clock_timestamp()
    FROM valid_lease v
   WHERE c.challenge_id = :ceremonyId AND c.tenant_id = :tenantId
     AND c.project_id = :projectId AND c.user_id = :userId
     AND c.completed_at_db IS NULL
     AND (c.completion_fencing_token IS NULL OR c.completion_fencing_token < v.fencing_token);
  -- if (updatedRows != 1) { status.setRollbackOnly(); throw new StaleLeaseFencingException(...); }
         | (Commits cleanly)
         v
[Step 8: HTTP 200 Serialization (data.streamVerification)]
  Emits signed: streamEvidenceId, ceremonyId, fencingToken=101, domainSeparator="UMD-ID-STREAM-VERIFICATION-V2",
                formatVersion=2, keyVersion, provenanceSignatureBase64 (+ integrity & timing fields).
         |
         v
[Downstream Consumer: verifyAndConsumeStreamEvidence]
  1. Require result.formatVersion() == 2 ("UMD-ID-STREAM-VERIFICATION-V2"); reject V1 if !allowStreamFormatV1 (default false).
  2. Bind authoritative context: verifiedTenantId = authCtx.tenantId, verifiedProjectId = authCtx.projectId,
     verifiedUserId = authCtx.userId, verifiedCeremonyId = authCtx.challengeId, verifiedSessionId, verifiedChallengeRefHash
     (rejecting any discrepancy with HTTP result BEFORE MAC check; NO unsigned caller override parameter allowed!).
  3. Extract signedFencingToken = result.fencingToken() (>= 1L) into reconstructed StreamEvidenceSigningPayloadV2.
  4. Verify KeyState (ACTIVE / non-expired OVERLAP_VERIFY_ONLY) & MessageDigest.isEqual via
     keyRegistry.verifyStreamVerificationSignatureV2(reconstructedPayload, sigBytes, keyVersion) == true.
  5. Inside TransactionTemplate(PROPAGATION_REQUIRES_NEW) execute single-statement CTE:
     -- Mandatory: verifiedFencingToken derived STRICTLY from verifiedPayload.fencingToken() (NON-NULL!)
```

```sql
WITH accepted_ceremony AS (
    UPDATE pad_stream_ceremonies c
       SET used_for_downstream_at_db = clock_timestamp()
     WHERE c.challenge_id = :verifiedCeremonyId
       AND c.tenant_id = :verifiedTenantId
       AND c.project_id = :verifiedProjectId
       AND c.user_id = :verifiedUserId
       AND c.stream_evidence_id = :verifiedEvidenceId
       AND c.completion_fencing_token = :verifiedFencingToken
       AND c.completed_at_db IS NOT NULL
       AND c.used_for_downstream_at_db IS NULL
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
    challenge_reference_hash, integrity_status, fencing_token, consumed_at, expires_at
)
SELECT :verifiedEvidenceId, :verifiedProviderId, :verifiedTenantId, :verifiedProjectId,
       :verifiedChallengeRefHash, :verifiedIntegrityStatus, :verifiedFencingToken, clock_timestamp(), :expiresAt
  FROM accepted_ceremony
ON CONFLICT (stream_evidence_id) DO NOTHING;
-- if (insertedRows != 1) { status.setRollbackOnly(); throw new StreamReplayOrStaleException(...); }
```

### 2.4 Tampering, Unsigned-Override, Cross-Tenant & Cross-Project Substitution Matrix (`F20` Req. 7–10)

| Attack / Substitution Attempt | Application-Layer & HMAC Gate (`PadProvenanceKeyRegistry`) | Database CTE Gate (`pad_stream_ceremonies` + `stream_consumed_evidence`) | Final Result |
| :--- | :--- | :--- | :---: |
| **Alter `fencingToken` (`101 -> 102`, `0`, `-1`, or `null`) in HTTP JSON** | `StreamEvidenceSigningPayloadV2` rejects `<= 0L`; any positive mutation fails constant-time `verifyStreamVerificationSignatureV2` (`MUT_FENCE_EQ=false`). | Never reached (`0` DB writes). | **REJECTED (`401` / `400`)** |
| **Caller supplies unsigned HTTP header/param `expectedFencingToken=102`** | **Ignored / Unsupported:** Method signature takes zero unsigned `expectedFencingToken` override; derives `:verifiedFencingToken` exclusively from verified V2 payload. | DB checks signed `:verifiedFencingToken` only. | **NO BYPASS POSSIBLE** |
| **Cross-Tenant Substitution (`Tenant A` token replayed in `Tenant B` context)** | Consumer binds authenticated `authCtx.tenantId` (`Tenant B`) into `reconstructedPayload` -> MAC fails (`MUT_TENANT_EQ=false`) + pre-check rejects tenant mismatch. | `AND c.tenant_id = :verifiedTenantId` rejects mismatch (`0` rows). | **REJECTED (`401`/`403`)** |
| **Cross-Project Substitution (`Project A` token replayed in `Project B` same tenant)** | Consumer binds authenticated `authCtx.projectId` (`Project B`) into `reconstructedPayload` -> MAC fails (`MUT_PROJECT_EQ=false`) + pre-check rejects project mismatch. | `AND c.project_id = :verifiedProjectId` enforces project match (`0` rows). | **REJECTED (`401`/`403`)** |
| **Cross-Challenge / Cross-Evidence / Cross-User Substitution** | Binds `ceremonyId` (`challengeId`), `streamEvidenceId`, and authenticated `userId` (`MUT_CEREMONY_EQ=false`, `MUT_EVIDENCE_EQ=false`, `MUT_USER_EQ=false`). | `c.challenge_id = :verifiedCeremonyId AND c.stream_evidence_id = :verifiedEvidenceId AND c.user_id = :verifiedUserId` (`0` rows). | **REJECTED (`401`)** |

---

## 3. `F21` — Canonical Schema Compatibility & Additive Format V2 Assessment

### 3.1 Decisions on All 5 Versioning Criteria (`F21`)
1. **New Canonical Payload Version Required?** **YES — `aadFormatVersion = 2`.** Mutating `aadFormatVersion = 1` from `19` to `20` tokens in place would silently corrupt V1 framing and break the verified `300`-byte V1 KAT.
2. **New Token Count?** **YES — `20` ordered tokens** (`2` header tokens + `18` typed evidence fields; minimum `254` bytes, maximum `570` bytes; adding `#19 fencingToken` as 8B BE `long` immediately before `#20 keyVersion`).
3. **New Domain Separator / Subkey Version?** **YES — `"UMD-ID-STREAM-VERIFICATION-V2"` (`29` ASCII bytes).**
   * Derives an isolated 256-bit Format V2 subkey (`HMAC-SHA256(entry.secretBytes(), "UMD-ID-STREAM-VERIFICATION-V2")`) preventing cross-version MAC confusion with Format V1 (`"UMD-ID-STREAM-VERIFICATION-V1"`).
   * **Zero Collision with Frozen Stage 4.2:** Frozen Stage 4.2 uses `"UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2"` (`DOMAIN_SEPARATOR_V2` in [PadProvenanceKeyRegistry.java#L64](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L64)), `17`-field `buildCanonicalBinaryPayload`, and `pad_consumed_assessments` — remaining **100% untouched**.
4. **Legacy 19-Token Format Preserved Untouched:** Existing `19`-token Format V1 (`"UMD-ID-STREAM-VERIFICATION-V1"`, `aadFormatVersion = 1`, `min 246 B`, `300`B KAT `SHA-256=350ce4b1...`, `SIG=dff7db12...`) is preserved intact as an **explicitly un-fenced legacy specification**, NOT silently altered.
5. **Migration & Compatibility Strategy for Previously Generated Evidence:**
   * **Current State (`0` Live Evidence):** Stage 4.3 is unimplemented and `V9` is not deployed — **zero V1 records exist in production**.
   * **Day-1 Cutover Rule:** `signStreamVerificationV2` mints exclusively **Format V2 (`20` tokens)**; downstream `verifyAndConsumeStreamEvidence` defaults to **`allowStreamFormatV1 = false`** (mirroring Stage 4.2's fail-closed `allowFormatV1 = false` pattern at [PadProvenanceKeyRegistry.java#L679-686](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L679-L686)) and **unconditionally rejects Format V1 where fenced verification is required** because V1 lacks a signed `fencingToken`. *(Should any synthetic/pre-release V1 fixture ever exist in non-production testing, its maximum acceptance window would be capped at `10s` ceremony + `30s` acceptance = `40s` before complete expiry/retirement).*

### 3.2 Reproducible OpenJDK 21 Known-Answer Test (KAT) Vector — Format V2 (`308` Bytes)
Verified directly on host OpenJDK 21 (`jshell`) using identical base claim fields to V1 (`fencingToken = 101L`, `keyVersion = 1`, KAT `entry.secretBytes() = 0x00..0x1f`):

* **Format V2 Domain (`29` B ASCII):** `UMD-ID-STREAM-VERIFICATION-V2`
* **Exact Framed Payload Length:** **`308` bytes** (`300 + 8`; `hasRemaining == false`)
* **Full 308-Byte Big-Endian Hex Payload:**
  ```text
  0000001d554d442d49442d53545245414d2d564552494649434154494f4e2d56
  320000000211111111222233334444555555555555aaaaaaaabbbbccccddddee
  eeeeeeeeee1234567890abcdef1234567890abcdeffedcba9876543210fedcba
  98765432109999999988887777666644444444444400000011736573732d7374
  61676534332d3030303100000040616161616161616161616161616161616161
  6161616161616161616161616161616161616161616161616161616161616161
  61616161616161616161616161610000001d757a2e756d642e7061642e737472
  65616d2d76657269666965722e763100000005312e302e3000000000402e0000
  00000000000000000000000000000078000000000000003e0000000000000000
  0000019abc50c07b000000000000006500000001
  ```
* **Observed Format V2 Outputs & Mutation Tests (`OpenJDK 21 jshell`):**
  * `V2_DOMAIN_LEN=29` | `V2_LEN=308`
  * `V2_SHA256=280a5f24fbaee223014de5a479e300bc85f8765941ee7cf7132ab8f47f1840f9`
  * `V2_SUBKEY=0caa4cb00c12b40aa31f59c1fc44b8e38931029bbb2f534f05dae8cfa91db8e5`
  * `V2_SIG=0464d9521f64871b80fa2465e0766a72671bed6cf045ffd9fcfcad86036b1661`
  * **Negative Mutation Verification:** `MUT_FENCE_EQ=false` (`101->102`), `MUT_TENANT_EQ=false`, `MUT_PROJECT_EQ=false`, `MUT_USER_EQ=false`, `MUT_CEREMONY_EQ=false`, `MUT_EVIDENCE_EQ=false`.

---

## 4. `F22` — Final Security Claim Review (`VERIFIED`)

| Security Property Audited | Verified Guarantee & Exact Scope (Zero Overclaims) |
| :--- | :--- |
| **HMAC validity != current authorization** | Valid Format V2 HMAC proves key-holder integrity & immutable signed claims (including `fencingToken`), never current authorization. Stale Worker A responses with valid HMAC still fail `verifyAndConsumeStreamEvidence` once superseded or expired (`> 30s`). |
| **Signed `fencingToken` checked against authoritative DB** | Downstream consumer extracts `:verifiedFencingToken` strictly from HMAC-verified `StreamEvidenceSigningPayloadV2` (`>= 1L`; zero unsigned override) and requires `c.completion_fencing_token = :verifiedFencingToken` in PostgreSQL. |
| **Same-user supersession enforced** | `NOT EXISTS (... newer.tenant_id = c.tenant_id AND newer.user_id = c.user_id ...)` rejects stale token $N$ immediately once that user has issued (`issued_at_db >`) or completed (`completion_fencing_token >`) a newer ceremony $N+1$. |
| **Other users' ceremonies follow documented policy** | Unrelated user `U2` acquiring lease $N + 1$ does NOT supersede user `U1`'s validly committed ceremony (`N`); `U1` remains accepted *at most once* within `30,000 ms` of `completed_at_db`. |
| **Downstream consumption is atomic & at-most-once** | Single-statement CTE (`UPDATE pad_stream_ceremonies` -> `INSERT stream_consumed_evidence ON CONFLICT DO NOTHING`) executes inside `TransactionTemplate(REQUIRES_NEW)` asserting `insertedRows == 1` (`StreamReplayOrStaleException` -> rollback otherwise). Step 2 `auth_challenges` runs in a separate TX upfront -> end-to-end **at-most-once**, explicitly NOT "exactly-once". |
| **Stale HTTP responses cannot bypass signed `fencingToken` check** | Editing `fencingToken` breaks Format V2 HMAC (`401` before DB); replaying an unmodified stale response hits `:verifiedFencingToken` / supersession / `used_for_downstream_at_db` / `stream_consumed_evidence` rejection. |
| **No global physical worker-count guarantee claimed** | PostgreSQL bounds **valid concurrent tenant DB leases to `<= 4` globally**; physical JVM threads can transiently exceed `4` under STW GC pauses, OS scheduling, host stalls, or Opt 2B native C calls. |

---

## 5. Updated Gate 0 Decision Matrix (Zero Pre-Selection)

* **Technically Verified:** `DEC-G0-01B` (Custom Pure Java DSP / FFT or optional `JTransforms`), `DEC-G0-02-SPEC` (`"UMD-ID-STREAM-VERIFICATION-V2"` `29`B / `20`-token `aadFormatVersion = 2`, OpenJDK 21 `308`B KAT, `19`-token Format V1 preserved untouched as legacy), `DEC-G0-03` (`Stage43PadChallengeAdapter` + `clock_timestamp()` — fail-closed at-most-once `auth_challenges`), **`DEC-G0-04` (`/api/v1/pad/stream/**` + Format V2 HTTP `fencingToken` + signed-token downstream CTE `verifyAndConsumeStreamEvidence` asserting `tenant_id`, `project_id`, `user_id`, `completion_fencing_token = :verifiedFencingToken`, `30s` TTL, same-user supersession, `insertedRows == 1`, zero unsigned override; `allow_face_standalone = false`)**.
* **Explicit Human Selection Required (`UNDECIDED`):** `DEC-G0-01A` (**Option 2A** Pure Java `SOF0` vs **Option 2B** pinned JDK `JPEGImageReaderSpi` / `libjavajpeg`), `DEC-G0-01B-FFT` (custom radix-2 FFT vs `JTransforms`).
* **Architecture / Policy Exceptions Required (`UNAUTHORIZED`):** `DEC-G0-02` (`Pattern B-Typed V2` ~80 LOC on [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java)), conditional `Opt 2B` policy waiver if chosen, `V9` migration (`stream_consumed_evidence` with `fencing_token`, `pad_stream_ceremonies`, `pad_stream_fencing_seq`, `pad_stream_concurrency_leases`), **`DEC-G0-05` (fenced lease lifecycle + Step 7 CTE inside `TransactionTemplate(REQUIRES_NEW)` throwing `StaleLeaseFencingException` on `rows != 1` + explicit `application-stage43.yml` HTTP/JDBC bounds + `BufferLease`)**.
* **Still Blocked / Impossible Boundaries Preserved:** **Track B ML Passive PAD (`BLK-01`)**, **hard OS/JVM thread preemption**, **HTTP-to-DB commit atomicity**, **end-to-end exactly-once semantics**, **Stage 4.4 Risk Fusion**, **Stage 4.5 (`allow_face_standalone`)**.

---

## 6. Read-Only Compliance & Final Verdict

* **Production Source / Test / Config / SQL / Dependency Edits:** **0**.

```text
================================================================================
      STAGE 4.3 GATE 0 — FINAL SIGNED FENCING TOKEN BINDING AUDIT
================================================================================
  Final Verdict:          GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL
  Execution Mode:         STRICT READ-ONLY (Zero Code / SQL / Config Modified)
  Audit Coverage:         F20 Signed Fence Binding | F21 Format V2 (20 Tokens) | F22 Claims
  Pending Human Sign-Off: Opt 2A vs Opt 2B | Pattern B-Typed V2 Waiver | V9 + Fenced CTEs
  Explicit Non-Claims:    No Physical Preemption | No HTTP-to-DB Atomicity | Fail-Closed At-Most-Once
  Biometric Policy Gate:  allow_face_standalone = false (UNCONDITIONALLY ENFORCED)
================================================================================
```
