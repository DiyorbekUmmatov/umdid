# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL ARCHITECTURE RECOMMENDATION & DECISION BRIEF
## Consolidated Sign-Off Package for Human Approval Prior to Implementation

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_RECOMMENDATION`  
**Execution Mode:** STRICT READ-ONLY PLANNING — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Gate 0 Package Verdict:** **GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL**

---

## 1. Executive Synthesis

The Gate 0 engineering analysis and audit suite (`F01`–`F22`) have verified all Track A technical mechanisms and corrected overclaimed physical-concurrency, CTE rollback, downstream acceptance, and signed fencing-token binding guarantees without violating frozen baselines or pre-selecting human choices.

Every decision is cleanly categorized by governance status:

| Decision / Work Area | Governance Category | Concrete Options & Engineering Resolution | Required Baseline Exception / Blocking Status |
| :--- | :--- | :--- | :--- |
| **`DEC-G0-01` (`F02`/`F11`)**: JPEG Decoder (`Opt 2A` vs `Opt 2B`) | **Requires Explicit Human Selection** *(+ Exception if 2B chosen)* | **Option 2A:** Bespoke Pure Java baseline `SOF0` decoder (`0` JNI, cooperative MCU interrupt checkpoints; subject to normal STW GC/OS scheduling limits — no false hard preemption claim). **OR Option 2B:** Pinned JDK `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi` (`libjavajpeg` JNI, blocks uninterruptibly in C `readImage()`). | **UNDECIDED — Approver Must Choose Opt 2A or Opt 2B.** (Opt 2B requires JDK-JNI policy waiver). |
| **`DEC-G0-01B` (`F01`/`BLK-01`)**: Classical DSP & 2D FFT Source | **Technically Verified** *(Optional JAR Choice)* | Custom Pure Java radix-2 2D FFT (`0` external JARs) or optional Pure Java `JTransforms` + SSIM/NCC, patch optical flow, $YCbCr$ (`calibratedProbability = null`). | Zero Stage 4.1–4.2 impact. |
| **Track B ML Passive PAD** (`BLK-01`) | **BLOCKED (Unresolved Security / Scope Prerequisites)** | Deep-learning PAD (`ML_PAD`, calibrated posterior probabilities, ISO `APCER`/`BPCER`) remains blocked pending sidecar architecture selection, signed `.onnx` weights, calibration data, and ISO/IEC 30107-3 corpus. | **BLOCKED — Strictly Excluded from Track A.** |
| **`DEC-G0-02` (`BLK-02`, `F03`, `F06`, `F07`, `F12`, `F20`, `F21`)**: Provenance Signing (`Pattern B-Typed V2`) | **Requires Explicit Stage 4.2 Architecture Exception** *(20-Token Format V2, Self-Contained KAT & Immutability Verified)* | `StreamProvenanceService` + **Pattern B-Typed V2** on `PadProvenanceKeyRegistry.java` (~80 LOC additive: deeply immutable `StreamEvidenceSigningPayloadV2` binding `fencingToken >= 1L` + dual-cloning `StreamVerificationSignature`, `29`B `"UMD-ID-STREAM-VERIFICATION-V2"`, `aadFormatVersion = 2`, `20`-token BE framing `min 254 B`, OpenJDK 21 `308`B KAT verified, zero `byte[]` signing oracle; 19-token V1 preserved untouched as legacy `allowStreamFormatV1 = false`) + `V9` `stream_consumed_evidence`. | **REQUIRES STAGE 4.2 ADDITIVE EXCEPTION ON `PadProvenanceKeyRegistry.java`** + `V9` approval. Existing Stage 4.2 methods/tests untouched. |
| **`DEC-G0-03` (`BLK-03`/`F15`)**: `CEREMONY_PAD` (`0x03`), Window & Consumption | **Technically Verified** *(At-Most-Once; + `V9`)* | Additive `Stage43PadChallengeAdapter` + Stage 4.2 `ChallengeWireCodec`, `ChallengeOriginValidator`, `ChallengeConsumptionService` (`REQUIRES_NEW` atomic `auth_challenges`, separate TX without lease join) + `V9` `pad_stream_ceremonies` ($10,000\text{ ms}$ `clock_timestamp()`). Not end-to-end exactly-once (`504`/`503` fails fail-closed). | Zero edits to Stage 4.2 challenge classes or `V5`; requires `V9` table approval. |
| **`DEC-G0-04` (`BLK-04`/`F14`/`F17`/`F19`/`F20`/`F22`)**: Stream API, Signed Downstream CTE Gate & `allow_face_standalone = false` | **Technically Verified** | Additive `/api/v1/pad/stream/**` (exact `8 MiB` `413`, stacked `SOF0` guard, zero `/tmp` disk spill, zero JWT issuance). HTTP `streamVerification` carries `fencingToken`, `formatVersion: 2`, `domainSeparator: "UMD-ID-STREAM-VERIFICATION-V2"`. Consumers validate Format V2 HMAC against authenticated `(tenantId, projectId, userId, ceremonyId)`, derive `:verifiedFencingToken` strictly from verified payload (zero unsigned override), and run single-statement CTE `verifyAndConsumeStreamEvidence` inside `TransactionTemplate` (`tenant_id`, `project_id`, `user_id`, `completion_fencing_token = :verifiedFencingToken`, `30s` TTL, zero newer `(tenant_id, user_id)` ceremony/fence, `stream_consumed_evidence`, asserting `rows == 1`). | Zero edits to `FaceController`, `FaceBiometricService`, `WebSecurityConfig`, or `frontend/*`. |
| **`DEC-G0-05` (`F05`, `F09`–`F18`)**: Monotonic Fenced Leases, CTE Rollback & `BufferLease` | **Requires `V9` & Distributed Quota Approval** | Hardened `pad_stream_concurrency_leases` + `pad_stream_fencing_seq` (`3s` slice TTL, `1s` heartbeat up to `12s`, `owner_token_hash`, Step 7 CTE inside `TransactionTemplate(REQUIRES_NEW)` throwing unchecked on `rows != 1`, `429`/`503`) + explicit `application-stage43.yml` HTTP/JDBC timeouts + `BufferLease` + `pad-evaluator-pool`. | Additive `Stage43PadConfig`, `Stage43PadExceptionHandler`, `BufferLease`, and `V9` schema. *(Prevents partial CTE commits on `UPDATE 0`; does NOT claim HTTP-to-DB atomicity, end-to-end exactly-once, or physical preemption).* |

---

## 2. Explicit Summary of Stage 4.2 Baseline Exception Requested for Implementation

If Pattern B-Typed V2 (`DEC-G0-02`) is approved at Gate 0, **exactly one** frozen Stage 4.2 class requires a strictly scoped additive exception when Stage 4.3 implementation begins:
* **File:** `backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java`
* **Scope of Additive Extension Only:** Add deeply immutable `StreamEvidenceSigningPayloadV2` (17 JDK value components including strictly positive `long fencingToken >= 1L`, eager canonical constructor checks & `-0.0 -> +0.0` normalization), defensively cloned `StreamVerificationSignature(int keyVersion, byte[] hmacSha256)` (`clone()` on constructor & accessor, length `32`, `keyVersion >= 1`), `getActiveStreamKeyVersion()`, `signStreamVerificationV2(StreamEvidenceSigningPayloadV2)`, and `verifyStreamVerificationSignatureV2(StreamEvidenceSigningPayloadV2, byte[] expectedSignature, int keyVersion)` building the exact **20-token Big-Endian Format V2 payload** internally (`min 254 B`, `max 570 B`, `aadFormatVersion = 2`, zero raw `byte[]` payload parameter -> zero signing oracle) locked to `UMD-ID-STREAM-VERIFICATION-V2` (**29 ASCII bytes**) subkey derivation (`HMAC-SHA256(entry.secretBytes(), "UMD-ID-STREAM-VERIFICATION-V2")`), respecting `KeyState` checks and `MessageDigest.isEqual`. *(Legacy 19-token Format V1 remains documented untouched and rejected by default `allowStreamFormatV1 = false` at downstream fenced consumers).*
* **Untouched Guarantees:** Zero edits to constructors, fields, AES-256-GCM envelope logic, `PadProvenanceAadCodec`, `signAssessment`, `verifyProvenance`, `rotateKey`, `revokeKey`, or any `V1`–`V8` Flyway migration.

*(All Phase 0–3, Stage 4.1, and remaining Stage 4.2 classes require zero modifications).*

---

## 3. Conditions Required to Authorize Stage 4.3 Track A Implementation

For Stage 4.3 Track A to transition cleanly into authorized implementation, human reviewers must explicitly confirm **without any option pre-selected**:
1. **Explicit Human Selection (`DEC-G0-01`)**: Select **Option 2A** (bespoke Pure Java baseline `SOF0` JPEG decoder, strict `0` JNI, cooperative MCU interruption without claiming hard OS/GC preemption) **OR Option 2B** (explicit JDK `libjavajpeg` policy exception pinned to `JPEGImageReaderSpi` with native-hang caveat), plus confirm custom radix-2 FFT vs `JTransforms` (`Track B` remains strictly **BLOCKED**).
2. **Stage 4.2 Exception Approval (`DEC-G0-02`)**: Grant the minimal additive exception on `PadProvenanceKeyRegistry.java` (~80 LOC deeply immutable Pattern B-Typed V2 capability binding `fencingToken >= 1L` in 20-token `"UMD-ID-STREAM-VERIFICATION-V2"`, zero raw `byte[]` signing oracle; 19-token V1 kept unmodified as legacy/rejected).
3. **`V9` Migration & Fenced Distributed Quota Approval (`DEC-G0-03`, `DEC-G0-05`)**: Approve additive `V9` Flyway migration creating 3 non-binary tables (`stream_consumed_evidence` including `fencing_token`, `pad_stream_ceremonies`, and `pad_stream_concurrency_leases` + `pad_stream_fencing_seq` monotonic sequence with `owner_token_hash`, `3s` slice / `1s` heartbeat / `12s` cap, Step 7 & downstream single-statement CTEs inside `TransactionTemplate(REQUIRES_NEW)` asserting `rows == 1` with `StaleLeaseFencingException`/`StreamReplayOrStaleException`, explicit `application-stage43.yml` HTTP/JDBC timeouts, and `429`/`503` fail-closed semantics).
4. **Transport & Policy Confirmation (`DEC-G0-04`)**: Confirm authenticated `/api/v1/pad/stream/**` streaming binary payload (`application/vnd.umd.stream-burst.v1`, single `8 MiB` ceiling) with `allow_face_standalone = false` and zero changes to `/api/v1/face/**` or `frontend/`.

---

## 4. Strict Read-Only Compliance Proof

Direct filesystem timestamp and scope verification confirms that during Gate 0 planning:
* **Source Code Files Created or Modified:** 0 (`.java`, `.ts`, `.tsx`).
* **SQL / Flyway Migrations Created or Modified:** 0 (`V1`–`V8` untouched).
* **Dependencies (`pom.xml` / `package.json`) Modified:** 0.
* **Runtime Configuration (`application.yml`) Modified:** 0.
* **Test Files Modified:** 0 (210 existing tests preserved).
* **Policy Gate Preserved:** `allow_face_standalone = false` unconditionally enforced.
* **Subsequent Stages:** Stage 4.4 and Stage 4.5 remain strictly unauthorized.

---

## 5. Gate 0 Final Stop Banner

```
================================================================================
              STAGE 4.3 GATE 0 ARCHITECTURE DECISION PACKAGE
================================================================================
  Gate 0 Status:         GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL
  Implementation Auth:   NOT AUTHORIZED (Strict Read-Only Planning Mode)
  Audit Coverage:        BLK-01..04 | F01..F04 | F05..F08 | F09..F12 | F13..F16 | F17..F19 | F20..F22
  Pending Choices/Waiv.: Opt 2A vs Opt 2B (Human) | Pattern B-Typed V2 Exception | V9 + Fenced CTEs
  Frozen Baselines:      Phase 0–3 FROZEN, Stage 4.1 FROZEN, Stage 4.2 FROZEN
  Biometric Policy Gate: allow_face_standalone = false (UNMODIFIED & ENFORCED)
  Stage 4.4 / Stage 4.5: STRICTLY UNAUTHORIZED
================================================================================
```

**STOPPING EXECUTION:** The Gate 0 Architecture Decision Package is complete and ready for human decision. Zero code, migrations, dependencies, or configurations have been altered. Awaiting explicit human Gate 0 decisions and authorization before any implementation may begin.
