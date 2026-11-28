# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL HUMAN DECISION SHEET

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_HUMAN_DECISION_SHEET`  
**Source Authority:** [PHASE_4_STAGE_4_3_GATE_0_FINAL_CONSOLIDATED_APPROVAL_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_CONSOLIDATED_APPROVAL_PACKAGE.md)  
**Execution Mode:** STRICT READ-ONLY — NO IMPLEMENTATION AUTHORIZED  
**Date:** 2026-11-25  
**Policy Invariant:** `allow_face_standalone = false` unconditionally preserved; Track B ML PAD deferred; Stage 4.4 / 4.5 unauthorized.

---

## 1. Boundary Classification (What Is Decided vs. What Needs Your Sign-Off)

### 1.1 Architecture Decisions Already Accepted (Zero Further Review Required)
Based strictly on [PHASE_4_STAGE_4_3_GATE_0_FINAL_CONSOLIDATED_APPROVAL_PACKAGE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_CONSOLIDATED_APPROVAL_PACKAGE.md), the following design baseline is fixed:
* **Transport & Endpoints:** Additive authenticated `/api/v1/pad/stream/challenge/start` and `/api/v1/pad/stream/evaluate` (`application/vnd.umd.stream-burst.v1`, single exact **`8,388,608` B ($8\text{ MiB}$) `413` cap**, $N \in [5, 30]$, $[240, 1280] \times [240, 720]$, stacked baseline `SOF0` pre-decode checks, zero `multipart/form-data`, zero `/tmp` disk spill).
* **Cryptographic Provenance Format V2 (`20` Tokens):** `"UMD-ID-STREAM-VERIFICATION-V2"` (`29` ASCII bytes), `aadFormatVersion = 2`, binding strictly positive `long fencingToken >= 1L` alongside `(streamEvidenceId, tenantId, projectId, userId, ceremonyId, ...)` (`OpenJDK 21` `308`B KAT verified; `19`-token Format V1 preserved untouched as legacy and rejected downstream via `allowStreamFormatV1 = false`).
* **Ceremony, Fencing & Consumer Atomicity:** `Stage43PadChallengeAdapter` (`CEREMONY_PAD` `0x03`, `ttlSeconds = 11` wire + PostgreSQL `clock_timestamp()` `10,000 ms`), ref-counted `BufferLease` (`Arrays.fill((byte) 0)` when `refCount == 0`), Step 7 single-statement CTE inside `TransactionTemplate(REQUIRES_NEW)` (`rows != 1` -> `StaleLeaseFencingException`), downstream `verifyAndConsumeStreamEvidence` validating Format V2 MAC first + deriving `:verifiedFencingToken` strictly from verified signed claims (zero caller override) + single atomic CTE (`tenant_id`, `project_id`, `user_id`, `completion_fencing_token`, `30s` TTL, same-user supersession, `insertedRows == 1` -> `StreamReplayOrStaleException`), fail-closed **at-most-once** semantics, and global ceiling of `<= 4` **valid DB leases** per tenant (`429`/`503`).
* **Policy & Scientific Honesty:** `allow_face_standalone = false`; Track A emits advisory scores with `calibratedProbability = null` and SHA-256 checks strictly scoped to byte-identical payload equality.

### 1.2 Decisions Requiring Explicit Human Approval (Section 2)
Exactly **five decisions** (`DEC-G0-01A`, `DEC-G0-01B-FFT`, `DEC-G0-02`, `DEC-G0-V9`, `DEC-G0-05-CFG`) require your explicit selection/approval before Track A coding starts. Zero options are pre-selected on your behalf.

### 1.3 Implementation Details Delegated to Engineering Team After Approval
Once Decisions 1–5 are signed, the engineering team resolves internal construction mechanics within the approved specification without further Gate 0 escalation:
* Internal package/class decomposition under `uz.umd.id.biometric.pad.stream.*` and `uz.umd.id.biometric.pad.passive.*` (`Stage43PadProperties`, internal helpers, unit-test fixtures).
* Log redaction wrappers (`BUFFER_MASKED` / correlation UUIDs) and internal SQL index ordering inside `V9`.
* Concrete unit, integration, adversarial (`413`/`429`/`503`/`504`), CTE rollback, downstream stale-fence, and Step 8 JFR load-profiling test harnesses.

---

## 2. Pending Human Decisions (Sign-Off Required)

### Decision 1 (`DEC-G0-01A`): Track A JPEG Decoder (`Option 2A` vs. `Option 2B`)
1. **Exact Decision:** Choose whether Track A decodes baseline `SOF0` JPEGs via **Option 2A** (Pure Java baseline `SOF0` decoder) **OR Option 2B** (explicit policy waiver permitting OpenJDK-bundled JNI `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi`).
2. **Recommended Option:** **Option 2A — Bespoke Pure Java Baseline `SOF0` 8-bit Decoder** *(or separately vetted zero-JNI Pure Java JAR)*.
3. **Why Recommended:** Direct OpenJDK 21 bytecode (`javap`) verification proved default `ImageReader` invokes `System.loadLibrary("javajpeg")`, holds unmanaged C `structPointer`, enforces single-thread `setThreadLock()` (`abort()` throws `IllegalStateException` cross-thread), and ignores `Thread.interrupt()` during C `readImage()`. **Option 2A** is the only choice preserving the project's documented zero-native/JNI authentication JVM boundary and enabling deterministic MCU-block cooperative interruption under the `1,500 ms` timeout. *(Trade-off noted candidly: if avoiding custom `~600–900` LOC Huffman/IDCT authoring risk outweighs strict zero-JNI parity, Option 2B remains preserved below).*
4. **Security Consequences:**
   * **Option 2A:** Eliminates native C memory-corruption/buffer-overflow CVEs inside the auth JVM on untrusted client JPEGs and stops hung decodes cleanly at 8x8 MCU interrupt checks (still bounded by pre-decode marker caps).
   * **Option 2B:** Requires explicitly relaxing the `"Zero Native/JNI"` policy to `"Zero Third-Party Native/JNI — Permit ONLY Pinned JDK libjavajpeg"`; uninterruptible C `readImage()` stalls can leave worker threads pinned past the `3s` DB lease TTL.
5. **Performance & Maintenance Consequences:**
   * **Option 2A:** Higher upfront implementation & ITU-T T.81 compliance test effort (`~600–900` LOC codec), higher per-frame CPU than native C `libjavajpeg` (exact overhead to be profiled at Step 8), clean `1,500 ms` pool recovery.
   * **Option 2B:** Minimal wrapper maintenance (`~120` LOC) and native C decode speed; hung native calls cannot be reclaimed by Java timeout threads, forcing `hungWorkerCounter` pod health degradation (`DEGRADED`/`UNAVAILABLE`) and pod replacement.
6. **What Changes During Implementation:**
   * **Option 2A:** Author `StreamingFrameDecoder` + Pure Java `SOF0` Huffman/IDCT decoder (zero JNI, direct write into fixed `BufferLease` `byte[2_764_800]` buffer, MCU `isInterrupted()` checks) + compliance fuzz tests.
   * **Option 2B:** Implement `StreamingFrameDecoder` using `new com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi().createReaderInstance()` (bypassing global `IIORegistry`), `SOF0` pre-scanner, `ImageReadParam.setDestination(...)`, synchronous `IIOReadProgressListener.abort()`, `finally { reader.dispose(); }`, and pod health degradation metric.
7. **Modifies Frozen Stage 4.2 Baseline?** **NO.**
8. **Blocks Track A?** **YES — Mandatory selection (`Opt 2A` vs `Opt 2B`) before decoder coding.**

---

### Decision 2 (`DEC-G0-01B-FFT`): Track A 2D FFT Implementation Source
1. **Exact Decision:** Choose **Custom Pure Java Radix-2 2D FFT** (`0` new dependencies) **OR** explicitly approve adding Pure Java **`com.github.wendykierp:JTransforms:3.1`** to `backend/pom.xml`.
2. **Recommended Option:** **Custom Pure Java Radix-2 2D FFT**.
3. **Why Recommended:** Direct inspection of `backend/pom.xml` confirms zero DSP/FFT dependencies exist today, and Java 21 has no built-in FFT API. Because Track A FFT operates strictly on fixed power-of-2 Hanning-windowed $256 \times 256$ luminance ROIs, a focused `~150` LOC radix-2 Cooley-Tukey implementation verified against an $O(N^4)$ DFT reference oracle eliminates external supply-chain dependency governance while keeping zero third-party JARs in `pom.xml`.
4. **Security Consequences:** Identical zero-JNI JVM boundary for both (pure Java `double[]` math). Custom FFT carries zero transitive Maven supply-chain exposure (`pom.xml` stays unchanged).
5. **Performance & Maintenance Consequences:**
   * **Custom Radix-2 FFT:** Small, self-contained `~150` LOC class tuned to fixed $256 \times 256$ arrays (`Thread.isInterrupted()` between row/column passes); trivial long-term maintenance.
   * **`JTransforms`:** Mature library supporting arbitrary sizes, at the cost of `pom.xml` dependency governance and an external JAR whose internal loops must still be bounded at slice/frame level.
6. **What Changes During Implementation:**
   * **Custom:** Author `dsp/Fft2DAnalyzer.java` with pure Java radix-2 2D FFT + DFT oracle unit tests (`backend/pom.xml` untouched).
   * **`JTransforms`:** Add `JTransforms` dependency to `backend/pom.xml` + invoke it inside `dsp/Fft2DAnalyzer.java`.
7. **Modifies Frozen Stage 4.2 Baseline?** **NO.**
8. **Blocks Track A?** **YES — Requires `0`-JAR vs `pom.xml` dependency confirmation.**

---

### Decision 3 (`DEC-G0-02`): `Pattern B-Typed V2` Additive API on `PadProvenanceKeyRegistry.java`
1. **Exact Decision:** Grant a strictly scoped additive API exception on [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) (`Pattern B-Typed V2`), **OR** reject adding any lines to `PadProvenanceKeyRegistry.java` (deferring Stage 4.3 until key lookup/HMAC wrapping is redesigned externally).
2. **Recommended Option:** **Authorize `Pattern B-Typed V2` (~80 LOC Strictly Additive Typed Capability on `PadProvenanceKeyRegistry.java`)**.
3. **Why Recommended:** In frozen Stage 4.2 `PadProvenanceKeyRegistry.java`, `KeyEntry`, `resolveKeyEntry`, `revokedKeys`, `derive256BitKey`, and `computeHmac` are `private`. Calling external `decryptKeyMaterial(...)` was rejected because it exports plaintext key bytes out of the registry and bypasses in-memory `revokedKeys` synchronization. `Pattern B-Typed V2` keeps keys encapsulated while eliminating all `byte[]` signing oracle surfaces by accepting only deeply immutable typed `StreamEvidenceSigningPayloadV2`.
4. **Security Consequences:**
   * Raw `secretBytes()`, `masterWrappingKey`, and transient subkeys never leave `PadProvenanceKeyRegistry.java`.
   * Zero raw `byte[]` signing oracle; subkey derives strictly from `"UMD-ID-STREAM-VERIFICATION-V2"` (`29`B), cryptographically isolated from Stage 4.2 `"UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2"` and legacy Format V1.
   * Cryptographically binds `fencingToken >= 1L` alongside `(streamEvidenceId, tenantId, projectId, userId, ceremonyId)` in `20` Big-Endian tokens.
5. **Performance & Maintenance Consequences:** Negligible overhead (single `HmacSHA256` subkey + payload MAC per stream, subkeys zeroized in `finally`); clean decoupling keeps Stage 4.3 DTOs/repositories out of `PadProvenanceKeyRegistry.java`, avoiding Stage 4.2 constructor churn.
6. **What Changes During Implementation:** Add inside [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) ONLY: `DOMAIN_SEPARATOR_STREAM_V2`, immutable JDK-only `StreamEvidenceSigningPayloadV2`, defensively cloned `StreamVerificationSignature`, `getActiveStreamKeyVersion()`, `signStreamVerificationV2(...)`, `verifyStreamVerificationSignatureV2(...)`, and private `encodeCanonicalStreamPayloadV2(...)` (~80 LOC total), plus Stage 4.3 `StreamProvenanceService`.
7. **Modifies Frozen Stage 4.2 Baseline?** **Purely additive file-scope exception ONLY — ZERO modification to frozen Stage 4.2 cryptographic behavior.** Existing constructors, fields, `PadProvenanceAadCodec` (`UMD-ID-KEY-AAD-V2`), `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2`, `signAssessment`, `verifyProvenance`, `rotateKey`, `revokeKey`, and Stage 4.2 tests remain **100% unmodified**.
8. **Blocks Track A?** **YES — Requires explicit Stage 4.2 file-addition authorization.**

---

### Decision 4 (`DEC-G0-V9`): Additive `V9` PostgreSQL Migration (`V9__stage_4_3_stream_verification.sql`)
1. **Exact Decision:** Authorize additive Flyway migration `V9__stage_4_3_stream_verification.sql` (3 non-binary metadata/coordination tables + 1 monotonic fencing sequence), **OR** withhold distributed schema changes (limiting Stage 4.3 to single-pod non-persistent testing without cluster fencing or sub-second ceremony persistence).
2. **Recommended Option:** **Authorize `V9__stage_4_3_stream_verification.sql`**.
3. **Why Recommended:** Direct repository inspection confirms zero Redis infrastructure and confirms frozen Stage 4.2 `auth_challenges` (`V5`) truncates timestamps to whole seconds (`999 ms` skew on $10,000\text{ ms}$ window), while per-JVM semaphores allow $4 \times M$ concurrent streams across $M$ pods. PostgreSQL 16 `V9` closes all three gaps natively via `clock_timestamp()`, `pad_stream_fencing_seq`, and `stream_consumed_evidence`.
4. **Security Consequences:** Enforces global `<= 4` valid DB tenant leases (`pg_advisory_xact_lock`, `owner_token_hash`), exact millisecond `10,000 ms` ceremony expiry, Step 7 CTE stale-worker fencing, and single-CTE atomic downstream replay prevention (`ON CONFLICT DO NOTHING` + `fencing_token` audit column). **Zero `BYTEA`/`BLOB` columns** exist anywhere in `V9`.
5. **Performance & Maintenance Consequences:** Adds 3 indexed metadata tables and 1 `BIGINT` sequence with short single-row/per-tenant indexed queries (`4` brief transactions per stream + `1s` heartbeat); fail-closed `429`/`503` if saturated or DB unavailable; zero impact on `V1`–`V8` Flyway checksums.
6. **What Changes During Implementation:** Create `backend/src/main/resources/db/migration/V9__stage_4_3_stream_verification.sql` defining `stream_consumed_evidence`, `pad_stream_ceremonies`, `pad_stream_fencing_seq`, and `pad_stream_concurrency_leases` + matching Stage 4.3 JPA entities/repositories.
7. **Modifies Frozen Stage 4.2 Baseline?** **NO (`V1`–`V8` checksums and existing entities/repositories remain untouched).**
8. **Blocks Track A?** **YES — Required before any DB integration, fencing, or challenge-window code can run.**

---

### Decision 5 (`DEC-G0-05-CFG`): Explicit Stage 4.3 HTTP / JDBC / Tomcat / PostgreSQL Timeouts
1. **Exact Decision:** Authorize an additive Stage 4.3 configuration profile (`application-stage43.yml` / `@ConfigurationProperties`) enforcing bounded Stage 4.3 HTTP, Hikari, JDBC, and PostgreSQL timeouts, **OR** run on base [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) defaults.
2. **Recommended Option:** **Mandate Explicit Bounded `application-stage43.yml` Timeouts** (`Hikari connection-timeout <= 500 ms`, `PostgreSQL statement_timeout <= 500 ms`, `JDBC socketTimeout <= 1,000 ms`, streaming upload deadline `<= min(remainingCeremonyMs, 8,000 ms)`, evaluation `<= 1,500 ms`, max payload `8,388,608` B).
3. **Why Recommended:** Direct inspection of [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml#L1-L72) confirmed base defaults leave Hikari `connection-timeout` at `30,000 ms` and PostgreSQL `statement_timeout` / socket reads unbounded (`0`). Without Stage 4.3 overrides, stalled DB pools or slow clients easily hold threads far beyond the `3,000 ms` lease slice and `12,000 ms` max cap, defeating fail-closed `503`/`504` bounds.
4. **Security Consequences:** Neutralizes slow-loris upload stalls and DB connection exhaustion from trapping leases past expiry; guarantees fast fail-closed `413`/`503`/`504` without weakening Passkeys or auth login endpoints.
5. **Performance & Maintenance Consequences:** Tighter timeout budgets cause transient DB slowness (`> 500 ms`) or very slow uploads (`> 8,000 ms`) to fail fast (`503`/`504`); clean property isolation preserves existing Phase 0–3 / Stage 4.2 auth connection pool settings unless separately overridden.
6. **What Changes During Implementation:** Create `application-stage43.yml` + `Stage43PadProperties` + `Stage43PadConfig` configuring `pad-evaluator-pool`, Stage 4.3 SQL `SET LOCAL statement_timeout`, dedicated/bounded pool timeouts, and Tomcat streaming upload cutoffs (zero changes to frozen `GlobalExceptionHandler.java`).
7. **Modifies Frozen Stage 4.2 Baseline?** **NO (`application.yml` defaults remain intact unless additive import is approved).**
8. **Blocks Track A?** **YES — Required for safe bounded runtime behavior (`503`/`504`).**

---

## 3. Explicit Human Selection Checklist *(Check & Sign Before Implementation)*

* **`[ ]` Decision 1 (`DEC-G0-01A`):** Select **`[ ]` Option 2A** (Pure Java `SOF0` — `0` JNI) **OR `[ ]` Option 2B** (Waived JDK `JPEGImageReaderSpi` / `libjavajpeg` JNI)
* **`[ ]` Decision 2 (`DEC-G0-01B-FFT`):** Select **`[ ]` Custom Pure Java Radix-2 FFT** (`0` JARs) **OR `[ ]` External `JTransforms`** (`pom.xml` addition)
* **`[ ]` Decision 3 (`DEC-G0-02`):** **`[ ]` APPROVE / `[ ]` REJECT** ~80 LOC strictly additive `Pattern B-Typed V2` on `PadProvenanceKeyRegistry.java`
* **`[ ]` Decision 4 (`DEC-G0-V9`):** **`[ ]` APPROVE / `[ ]` REJECT** additive `V9__stage_4_3_stream_verification.sql`
* **`[ ]` Decision 5 (`DEC-G0-05-CFG`):** **`[ ]` APPROVE / `[ ]` REJECT** explicit `application-stage43.yml` HTTP/Hikari/JDBC/PostgreSQL timeouts
* **`[ ]` Authorization Lock:** Confirm **Track A backend-only** authorization (`allow_face_standalone = false`), keeping Track B ML, `frontend/*`, Stage 4.4, and Stage 4.5 **UNAUTHORIZED**.

---

## 4. Final Summary

* **Number of Remaining Human Decisions:** **`5`** (`DEC-G0-01A`, `DEC-G0-01B-FFT`, `DEC-G0-02`, `DEC-G0-V9`, `DEC-G0-05-CFG`, plus Track A scope lock).
* **Number of Unresolved Technical Blockers:** **`0` in Track A.** *(Previously identified technical gaps `F01`–`F22` are resolved cleanly at specification level; `BLK-01` ML runtime, signed weights, calibration set, and ISO/IEC 30107-3 corpus belong strictly to deferred Track B).*
* **Exact Implementation Scope After Approval:** Track A backend only — JWT-authenticated `/api/v1/pad/stream/**` binary streaming (`<= 8 MiB`, stacked `SOF0` bomb guard), cooperative bounded decoder (`1 + 2` lookahead, `BufferLease`), `CEREMONY_PAD` adapter, classical DSP passive PAD (`2D FFT`, `SSIM/NCC`, patch optical flow, $YCbCr$, `calibratedProbability = null`), Format V2 (`20`-token `UMD-ID-STREAM-VERIFICATION-V2`) signing/verification, `V9` fenced tenant lease lifecycle (`<= 4` valid DB leases), Step 7 atomic CTE + downstream `verifyAndConsumeStreamEvidence` CTE (`TransactionTemplate(REQUIRES_NEW)`), and full unit/PostgreSQL/adversarial/JFR test suites. Zero Stage 4.4, Stage 4.5, Track B, or frontend UI changes.
* **Exact Files and Components Expected to Change:**
  * **Existing Backend File (`1` additive exception if Decision 3 approved; `0` frozen behavior edits):** [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) (~80 LOC additive `Pattern B-Typed V2`).
  * **Conditional Build File (ONLY if `JTransforms` selected in Decision 2):** `backend/pom.xml`.
  * **Net-New Stage 4.3 Files Only:** `uz.umd.id.biometric.pad.stream.*` (`PadStreamController`, `DefaultStreamVerificationProvider`, `StreamingFrameDecoder`, `BufferLease`/`DecodedFrameSlot`, `BoundedCountingInputStream`, `StreamProvenanceService`, `Stage43PadChallengeAdapter`), `uz.umd.id.biometric.pad.passive.*` (`PassivePadOrchestrator`, `SignalPassivePadProvider`, `Fft2DAnalyzer`, `OpticalFlowAnalyzer`, `PhotometricReflectanceAnalyzer`), `Stage43PadConfig`, `Stage43PadProperties`, `Stage43PadDtos`, `Stage43PadExceptionHandler`, `V9` entities/repositories, `backend/src/main/resources/db/migration/V9__stage_4_3_stream_verification.sql`, `application-stage43.yml` (additive profile config), and `backend/src/test/java/uz/umd/id/biometric/pad/**` suites.
  * **Zero Changes Preserved (`Tier 0` / Frozen):** Phase 0–3 core auth (`AuthService`, `Passkey*`, `FaceController`, `FaceBiometricService`, `WebSecurityConfig`), Stage 4.1 SPI (`PadProvider*`, `PresentationPayload`, `PadProviderRegistry`), frozen Stage 4.2 classes (`ChallengeValidationService`, `ChallengeConsumptionService`, `ChallengeWireCodec`, `PadProvenanceAadCodec`, `AuthChallengeRepository`, `PadConsumedAssessmentRepository`, existing `PadProvenanceKeyRegistry` methods), `GlobalExceptionHandler.java`, `V1`–`V8` SQL, and `frontend/*`.
* **Risks That Cannot Be Eliminated:**
  1. **No Physical OS/JVM Thread Preemption:** Cooperative `Thread.isInterrupted()` / `nanoTime()` fencing cannot instantaneously preempt STW GC pauses, OS/CFS scheduling stalls, VM suspension, or Option 2B native C `readImage()` calls — transient `> 4` physical JVM threads remain possible while `<= 4` **valid DB leases** and DB commits stay fenced.
  2. **HTTP Response vs. DB Commit Un-Atomicity:** Stateless HTTP `200` delivery cannot be atomic with PostgreSQL `COMMIT`; stale late HTTP responses are mitigated downstream via verified signed `fencingToken`, `30s` TTL, same-user supersession, and `stream_consumed_evidence`.
  3. **At-Most-Once Challenge Consumption:** Because frozen Step 2 `auth_challenges` consumes upfront in `REQUIRES_NEW`, `413`/`503`/`504`/crash paths spend the challenge (`NOT` end-to-end "exactly-once").
  4. **Best-Effort JVM Heap Wipe:** `Arrays.fill((byte) 0)` cannot erase historical G1/ZGC compacted copies, CPU cache lines, or OS swap without OS swap disabled (`vm.swappiness = 0`).
  5. **Classical Track A Detection Ceilings:** Uncalibrated heuristics (`calibratedProbability = null`) and SHA-256 byte-equality checks do not provide general re-encoded video-replay immunity or ISO/IEC 30107-3 `APCER`/`BPCER` guarantees prior to Track B.
* **Can Track A Begin Immediately After Approval?** **YES — immediately upon explicit signed Gate 0 human sign-off on all 5 decisions and the Track A scope lock above.** *(Execution remains halted until that approval is issued.)*
