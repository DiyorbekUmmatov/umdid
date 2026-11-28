# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — ARCHITECTURE DECISIONS & BLOCKER RESOLUTION
## Technical Evaluation of BLK-01 through BLK-04 & Timeout / Resource Safety

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_ARCHITECTURE_DECISIONS`  
**Execution Mode:** STRICT READ-ONLY PLANNING — IMPLEMENTATION NOT AUTHORIZED  
**Audit Date:** 2026-11-25  
**Gate 0 Status:** **GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL**  
**Frozen Baselines:** Phase 0–3 (FROZEN), Stage 4.1 (FROZEN), Stage 4.2 (FROZEN), Stage 4.4 / 4.5 (UNAUTHORIZED)  
**Policy Invariant:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. Executive Purpose

Following the Stage 4.3 Implementation Readiness Audit verdict (`NOT READY — BLOCKERS IDENTIFIED`), this document evaluates architectural options, security constraints, baseline impacts, and engineering recommendations to resolve blockers **BLK-01 through BLK-04** and **Timeout / Resource-Safety Governance** prior to any implementation authorization.

---

## 2. BLK-01 — Inference Runtime and ML Dependency Boundary

### 2.1 Track A: Classical DSP / Non-ML Passive PAD & Stream Verification
Direct inspection of `backend/pom.xml` confirms the project currently targets **Java 21** on **Spring Boot 3.3.4** with PostgreSQL, Flyway, WebAuthn4J, JJWT, SpringDoc OpenAPI, and Jackson — and zero computer-vision, native video, or deep-learning dependencies.

* **Track A Functional Scope:**
  * Ingestion and pre-decode validation of `IMAGE_JPEG` / `VIDEO_FRAME_STREAM_MJPEG` (and framed JPEG bursts).
  * Producer-consumer incremental frame decoding via either **Option 2A** (bespoke Pure Java ITU-T T.81 baseline `SOF0` JPEG decoder with zero JNI) or **Option 2B** (explicit policy exception permitting *only* JDK-bundled `libjavajpeg` pinned directly to `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi`, noting bytecode inspection proves default `ImageReader` invokes JNI `System.loadLibrary("javajpeg")` and unmanaged `structPointer` — not Pure Java!).
  * SHA-256 byte-identical payload equality check (using JDK `java.security.MessageDigest`), explicitly limited to detecting identical byte arrays without asserting capture origin or general video replay resistance.
  * Perceptual SSIM / NCC near-duplicate similarity heuristics across consecutive frames (custom Pure Java code).
  * 2D FFT high-frequency moiré spectrum heuristics over Hanning-windowed $256 \times 256$ face ROI luminance arrays (custom Pure Java radix-2 FFT — Java 21 has **no** built-in FFT API — or separately approved `JTransforms`).
  * Patch/block optical flow residual heuristics (custom Pure Java grid Lucas-Kanade / block matching) and $YCbCr$ photometric skin/glare heuristics normalized relative to scene illuminants.
  * **No deep-learning inference**; `PadAssessmentResult.calibratedProbability` MUST strictly remain `null` (`ScoreSemantics.HIGHER_IS_BONA_FIDE` or diagnostic `ARBITRARY_DISTANCE_METRIC` raw scores only) because no held-out empirical calibration dataset exists in the repository.

* **Recommended Track A Dependencies:**
  * **Zero third-party Maven JARs required** (`0` third-party libraries) if using custom Pure Java 2D radix-2 Cooley-Tukey FFT ($\sim 150$ LOC validated against exact $O(N^4)$ DFT oracle in unit tests) and either bespoke Pure Java baseline `SOF0` JPEG decoder (**Option 2A**, strictly 0 JNI) or explicitly waived JDK-bundled `libjavajpeg` (**Option 2B**, explicitly barring third-party native JNI).
  * *Optional Pure-Java Math External Library:* `com.github.wendykierp:JTransforms` (pure-Java FFT, external Maven artifact requiring explicit approval if preferred over custom radix-2 FFT).

* **Dependencies Explicitly Unnecessary (Excluded) for Track A:**
  * `org.bytedeco:javacv-platform` / FFmpeg native wrappers (hundreds of MBs of native C/C++ codec shared libraries; unwarranted native CVE and memory-leak surface for Track A).
  * OpenCV JNI bindings (not required for framed JPEG bursts, pixel arrays, SSIM, FFT, or patch optical flow).
  * `com.microsoft.onnxruntime:onnxruntime` or PyTorch LibTorch JNI (no ML model artifact exists).
  * External Python/gRPC Triton/TorchServe sidecar infrastructure.

### 2.2 Track B: ML-Based Passive PAD (Deferred & Gated)
* **Inference Topology Evaluation (ONNX Runtime Embedded vs. Isolated gRPC Inference Sidecar):**

| Architectural Dimension | Embedded ONNX Runtime JNI (`onnxruntime`) | Isolated gRPC Inference Sidecar (Triton / TorchServe) |
| :--- | :--- | :--- |
| **Memory & Crash Containment** | **Weak containment:** Native C++ `OrtSession` segfault or CUDA/C-heap leak crashes the entire Spring Boot auth JVM. | **Strong isolation:** Process/container crash or OOM in ML sidecar leaves Spring auth JVM alive (`PROVIDER_UNAVAILABLE` -> `503`). |
| **Cooperative Interruptibility** | **Low:** `OrtSession.run()` executes in uninterruptible JNI; JVM `future.cancel(true)` cannot stop native tensor ops mid-forward-pass. | **High:** gRPC `withDeadlineAfter(1500, MILLISECONDS)` transmits remote cancellation metadata and closes the HTTP/2 stream cleanly. |
| **GPU & Dependency Surface** | Bundles large C++/CUDA shared objects in backend pod image; locks JVM pods to GPU nodes. | Auth pods remain tiny stateless JVM containers; GPU/CPU inference scales independently in air-gapped network policy namespace. |
| **Network Latency Overhead** | Sub-millisecond local tensor passing via off-heap `ByteBuffer`. | Local loopback/VPC gRPC serialization cost ($\approx 2–10\text{ ms}$ for $256 \times 256 \times 3$ float32 tensors $\approx 0.79\text{ MB}$/frame). |

* **Track B Mandatory Prerequisites Before Authorization:**
  1. Architecture selection between ONNX embedded vs. air-gapped gRPC sidecar (`ARCHITECTURE_REVIEW_REPORT.md` Q9 Decision #2).
  2. Verified, license-cleared model artifact + immutable `modelArtifactSha256` checksum pinned in configuration.
  3. Complete `modelVersion`, `preprocessingVersion`, and `calibrationVersion` provenance metadata + Platt scaling / isotonic coefficients trained on a strictly **held-out calibration partition**.
  4. Subject-disjoint benchmark datasets (`OULU-NPU`, `CASIA-SURF`, `SiW-M`, `CelebA-Spoof`) achieving Rule-of-30 sample sizing ($N_{\text{PAI}} \ge 3,000$ per species for $1\%$ target precision).

* **Recommendation for BLK-01:** Approve **Track A (Explicit Zero-Third-Party-JNI Boundary: Bespoke Pure Java `SOF0` Decoder Option 2A OR Policy-Waived Pinned JDK `libjavajpeg` Option 2B, plus Custom Pure Java 2D Radix-2 FFT)** for Stage 4.3 implementation scope (`calibratedProbability = null`, JPEG/MJPEG streaming), and explicitly defer Track B to a gated follow-on milestone with **Isolated Air-Gapped gRPC Sidecar** as the recommended future topology for crash/memory isolation. Do **not** select or download arbitrary weights now.

---

## 3. BLK-02 — Durable Provenance Registry Integration

Direct inspection of `PadProvenanceKeyRegistry.java` (lines 1–998) establishes:
* AES-256-GCM master wrapping key decryption (`decryptKeyMaterial`, L349/L384) uses Canonical AAD Format V2 (`PadProvenanceAadCodec.DOMAIN_SEPARATOR_V2`).
* The internal key cache `keyStore`, emergency `revokedKeys` set, `resolveKeyEntry(int)` (L487), `derive256BitKey(byte[])` (L978, hardcoding `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2`), and `computeHmac(byte[], byte[])` (L989) are strictly `private`.
* `pad_provenance_keys` (V7 SQL) enforces `key_version INT NOT NULL UNIQUE` and a partial unique index `idx_pad_keys_single_active ON (key_purpose, tenant_scope) WHERE key_state = 'ACTIVE'`.
* Exposing raw key material via `public decryptKeyMaterial` outside the registry is **explicitly rejected** as a key-management violation.

### 3.1 Independent Comparison: Pattern A vs. Pattern B-Typed (Zero-Oracle)

| Evaluation Criterion | Pattern A: High-Level `signStreamEvidence` / `verifyStreamEvidence` Directly on `PadProvenanceKeyRegistry` | Pattern B-Typed: `StreamProvenanceService` Calling Typed Oracle-Free Capability on `PadProvenanceKeyRegistry` |
| :--- | :--- | :--- |
| **Raw Key Exposure Risk** | **Zero:** Master key & derived subkeys remain `private` inside `PadProvenanceKeyRegistry`. | **Zero:** `PadProvenanceKeyRegistry` exposes only typed `signStreamVerificationV2(StreamEvidenceSigningPayloadV2)` and `verifyStreamVerificationSignatureV2(StreamEvidenceSigningPayloadV2, byte[], int)` using fixed `UMD-ID-STREAM-VERIFICATION-V2` (never returns key bytes, never accepts raw `byte[]` payloads, and never accepts arbitrary domain separators; V1 remains isolated & rejected on downstream fenced paths via `allowStreamFormatV1 = false`). |
| **Canonical Binary Framing & Coupling** | **Tight coupling:** Requires importing Stage 4.3 stream DTOs/enums (`StreamVerificationRequest`, `StreamVerificationResult`, `StreamIntegrityStatus`, `StreamConsumedEvidenceRepository`) directly into frozen Stage 4.2 `PadProvenanceKeyRegistry`. | **Clean separation, Deep Immutability & Zero `byte[]` Oracle:** Stage 4.3 types remain in `.stream`; Stage 4.2 registry adds only deeply immutable JDK-only `StreamEvidenceSigningPayloadV2` (eager canonical constructor validation + `fencingToken >= 1L` + `-0.0` normalization) + cloned `StreamVerificationSignature` + internal 20-token exact-capacity encoder (~80 LOC additive, zero raw `byte[]` payload parameter accepted). |
| **Key Derivation & Lifecycle Semantics** | Subkey derived internally as `HMAC-SHA256(key = entry.secretBytes(), msg = "UMD-ID-STREAM-VERIFICATION-V2")`; inherits `ACTIVE`, `OVERLAP_VERIFY_ONLY`, `RETIRED`, `REVOKED`, and cluster `keyRepository` queries identically. | Identical subkey derivation `HMAC-SHA256(key = entry.secretBytes(), msg = "UMD-ID-STREAM-VERIFICATION-V2")` (29 ASCII bytes; distinct from legacy Stage 4.3 Format V1 and Stage 4.2 `DOMAIN_SEPARATOR_V2` at `initDurableKeyStore`) and identical `resolveKeyEntry`/`getKeyState`/`revokedKeys` enforcement inside `PadProvenanceKeyRegistry`. |
| **Replay Protection Isolation** | Uses `pad_consumed_assessments` or injects new `StreamConsumedEvidenceRepository` into `PadProvenanceKeyRegistry` constructors (risking constructor churn across Stage 4.2 unit tests). | `StreamProvenanceService` injects `StreamConsumedEvidenceRepository` (`V9` `stream_consumed_evidence`) directly, zero changes to `PadProvenanceKeyRegistry` constructors or Stage 4.2 tests! |
| **Exact Impact on Frozen Stage 4.2 Baseline** | Requires additive methods + constructor dependency changes inside `PadProvenanceKeyRegistry.java` (higher blast radius on existing Stage 4.2 tests). | Requires **minimal additive exception** inside `PadProvenanceKeyRegistry.java` (~80 LOC typed helper + immutable records; **zero** edits to existing constructors, fields, `signAssessment`, `verifyProvenance`, `rotateKey`, or `revokeKey`). Zero edits to `PadProvenanceAadCodec` or V7/V8 SQL. |

### 3.2 Canonical 20-Token Format V2 Serialization & Replay Contract (`F20`–`F21`, Preserving V1 Untouched)
1. **Domain Separation:** `UMD-ID-STREAM-VERIFICATION-V2` (**29 ASCII bytes**) derives the independent Format V2 stream subkey from `KeyEntry.secretBytes()` via `HMAC-SHA256(key = entry.secretBytes(), msg = "UMD-ID-STREAM-VERIFICATION-V2")` (distinct from legacy 19-token Format V1 `"UMD-ID-STREAM-VERIFICATION-V1"` AND distinct from Stage 4.2 `DOMAIN_SEPARATOR_V2` `"UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2"`), keeping frozen Stage 4.2 `signAssessment` HMAC format untouched.
2. **20-Token Big-Endian Format V2 Framing (Inside Trust Boundary / `StreamProvenanceBinaryCodec`):** Exact ordered binary layout (`min 254` bytes, `max 570` B; zero trailing bytes asserted via `!buffer.hasRemaining()`) binding `UMD-ID-STREAM-VERIFICATION-V2` (4B `29` + 29B ASCII), `formatVersion=2` (4B BE int), `streamEvidenceId` (16B BE UUID), `tenantId` (16B), `projectId` (16B), `userId` (16B or 16 zero bytes if unassigned), `ceremonyId` (16B == `challenge_id`), `sessionId` (4B len + UTF-8 `[1..128]`), `challengeReferenceHash` (4B `64` + 64 lowercase hex ASCII bytes `^[0-9a-f]{64}$`), `providerId` (4B len + UTF-8 `[1..128]`), `providerVersion` (4B len + UTF-8 `[1..64]`), `integrityStatus.ordinal()` (4B int `[0..3]`), `verifiedFrameRateFps` (`Double.isFinite`, `-0.0 -> +0.0`, `doubleToRawLongBits`), `exactDuplicateCount` (4B int `>= 0`), `maxTimestampGapMs` (8B long `>= 0`), `minTimestampDeltaMs` (8B long `>= 0`), `perceptualFrozenRatio` (`Double.isFinite`, `[0.0, 1.0]`, `-0.0 -> +0.0`), `serverReceiptTimestamp.toEpochMilli()` (8B long `>= 0`), **`fencingToken` (8B BE signed 64-bit `long >= 1L`)**, and `keyVersion` (4B int `>= 1`). *(Legacy 19-token Format V1 `aadFormatVersion=1`, `min 246 B`, is NOT silently modified and fails closed via `allowStreamFormatV1 = false` on downstream fenced verification).*
3. **Verification & Atomic Consumption:** Enforce `formatVersion == 2`, validate authoritative `(tenantId, projectId, userId, ceremonyId)` context and constant-time `MessageDigest.isEqual` BEFORE touching DB; reject `REVOKED`/`RETIRED`/unknown keys (`fail-closed`); extract `:verifiedFencingToken` strictly from the verified V2 payload (ignoring any unsigned caller parameter); execute single-statement CTE `verifyAndConsumeStreamEvidence` inside `TransactionTemplate(REQUIRES_NEW)`.

* **Recommendation for BLK-02:** **Adopt Pattern B-Typed (`StreamProvenanceService` + Typed Oracle-Free Capability on `PadProvenanceKeyRegistry`)** with explicit Gate 0 waiver for the strictly additive typed capability on `PadProvenanceKeyRegistry.java`. Eliminating caller `byte[]` payload signing removes all residual prefix-oracle surface while preserving key encapsulation, Stage 4.2 test compatibility, and package decoupling.

---

## 4. BLK-03 — `CEREMONY_PAD` and Challenge Lifecycle

Direct inspection of `ChallengeValidationService.java`, `ChallengeConsumptionService.java`, `ChallengeWireCodec.java`, `ChallengeKeyRegistry.java`, and `AuthChallengeRepository.java` proves:

1. **Issuance Already Works for `CEREMONY_PAD`:** Calling `ChallengeValidationService.issueChallenge(..., "PAD_STREAM", ...)` hits `else { ceremonyByte = SignedChallengeToken.CEREMONY_PAD; }` (`0x03`, L140), encodes an HMAC-SHA256 SEC-02 wire token via `ChallengeWireCodec`, and persists `AuthChallenge` in PostgreSQL (`challenge_type = "PAD_STREAM"`, `tenant_id`, `project_id`, `user_id`, `session_id`, `origin`, `rp_id`, `expires_at`, `issued_at`). Notice `ttlSeconds = 10` avoids `Math.min(60, ...)` clamping (L127).
2. **Validation Bug in Frozen `ChallengeValidationService.verifyAndConsume` (Lines 241–243):**
   `verifyAndConsume` hardcodes `"FACE_ENROLL".equalsIgnoreCase(expectedCeremonyType) ? CEREMONY_FACE_ENROLL : CEREMONY_FACE_AUTH`. Thus, verifying any `CEREMONY_PAD` (`0x03`) token via `verifyAndConsume` deterministically fails with `400 Bad Request ("Challenge ceremony type mismatch")`!
3. **Why an Additive `Stage43PadChallengeAdapter` Resolves This Without Touching Stage 4.2:**
   All underlying Stage 4.2 verification primitives are already public Spring beans:
   * `ChallengeWireCodec.decodeAndVerify(String)` — performs Step 1–6 (token bounds `[182, 1195]`, `UMD-ID-CHALLENGE-V2` tag, constant-time `ChallengeKeyRegistry.verifyHmac` respecting `ACTIVE`/`OVERLAP_VERIFY_ONLY`/`REVOKED`/`RETIRED`, cursor trailing-byte invariant).
   * `ChallengeOriginValidator.isValidOrigin` & `isLabelBoundaryMatch` — enforces RFC 6454 origin canonicalization and label-boundary RP ID checks.
   * `ChallengeConsumptionService.consumeInIndependentTransaction(9 args)` — runs in `Propagation.REQUIRES_NEW` executing PostgreSQL `consumeChallengeAutonomous` (`UPDATE auth_challenges ... FROM (SELECT clock_timestamp() AS ts) t WHERE ...`) enforcing `id`, `tenant_id`, `project_id`, `user_id`, `challenge_type`, `session_id`, `origin`, `rp_id`, `used_at IS NULL`, and `expires_at > t.ts`.
   * **Important Constraint Discovered in `ChallengeConsumptionService` (L74) & `AuthChallengeRepository` (L60):** `userId` MUST be non-null! Anonymous pre-login ceremonies without an identified/bootstrapped `userId` cannot pass SQL `AND c.user_id = :userId`. With authenticated `/api/v1/pad/stream/**` (or resolved target user prior to issuance), `userId` is always populated and cryptographically bound.
4. **Timestamp Precision Impact on the $10,000\text{ ms}$ Ceremony Window:**
   * Inspecting `ChallengeValidationService.java` L126–130 confirms `issuedAt` is truncated to **whole seconds** (`Instant.ofEpochSecond(Instant.now().getEpochSecond())`).
   * Meanwhile, Stage 4.3 §4.2 Step 3 enforces `SERVER_ENFORCED_CEREMONY_WINDOW`: $0 < (T_{\text{received}} - T_{\text{issued}}) \le 10,000\text{ ms}$.
   * **Arithmetic Skew Effect:** If a challenge is issued at `12:00:00.990Z`, `issued_at` records `12:00:00.000Z`. Even `500 ms` later (`12:00:01.490Z`), `(T_received - issued_at) = 1,490 ms`, silently consuming up to **999 ms** of the client's 10-second window (reducing real usable window to as low as `9,001 ms`)! Conversely, negative `(T_received - T_issued) <= 0` cannot happen on a monotonic single host unless NTP steps back, though across cluster nodes small NTP drift (<100 ms) could produce `T_received < T_issued` unless PostgreSQL `clock_timestamp()` is queried as the unified monotonic clock for both `T_issued` and `T_received`!
   * **Resolution Design:** Keeping Stage 4.2 L126 immutable means Stage 4.3 MUST either:
     (a) Apply a documented `1,000 ms` whole-second floor tolerance on the $10,000\text{ ms}$ check (or enforce `expiresAt` strictly via PostgreSQL `clock_timestamp()` when `ttlSeconds = 10` during `issueChallenge`, where `used_at` / arrival against `expires_at` naturally includes the floor quantization!), **OR**
     (b) Record an exact PostgreSQL sub-second `stream_ceremony_issued_at` timestamp in an additive Stage 4.3 challenge-metadata lookup / request a targeted Stage 4.2 exception later if millisecond audit precision is strictly mandated.
     *(Crucially: `ChallengeValidationService` remains completely untouched under Option (a); Step 3 evaluates `(T_received - T_issued) >= 0 && (T_received - T_issued) <= 10_000L + 999L` OR enforces the strict 10,000 ms ceiling conservatively accepting that whole-second truncation yields a [9.0s, 10.0s] effective client window!)*

* **Recommendation for BLK-03 (`F03` Finalized Resolution):** Implement additive **`Stage43PadChallengeAdapter`** using existing `ChallengeValidationService.issueChallenge(..., "PAD_STREAM", ..., ttlSeconds = 11)` + `ChallengeWireCodec` + `ChallengeOriginValidator` + `ChallengeConsumptionService.consumeInIndependentTransaction`, preserving 100% frozen Stage 4.2 code (including existing `FACE_AUTH`/`FACE_ENROLL` login & enrollment flows) while enforcing exact sub-second $10,000\text{ ms}$ expiration via `pad_stream_ceremonies` (`V9`, PostgreSQL `clock_timestamp()` — Option (b) finalized under `F03`, superseding Option (a)). Note: direct edits to `ChallengeValidationService.java` L241 remain excluded.

---

## 5. BLK-04 — Stream API (`/api/v1/pad/stream/**`) & Frontend Boundary

A complete API and transport contract is specified in `PHASE_4_STAGE_4_3_GATE_0_API_AND_DATA_CONTRACT.md`. Key Gate 0 decisions:
1. **Endpoint Namespace & Isolation:** Strictly additive `/api/v1/pad/stream/challenge/start` and `/api/v1/pad/stream/evaluate` (`PadStreamController`), completely separate from frozen `/api/v1/face/enrollment/*`, `/api/v1/face/verification/*`, and `/api/v1/passkeys/*`.
2. **Client Authentication & Authorization:** Keep `WebSecurityConfig` frozen (`anyRequest().authenticated()`). Callers to `/api/v1/pad/stream/**` MUST authenticate with a valid JWT (`SecurityUser` via `JwtAuthenticationFilter`) AND present verified tenant/project context (rejecting `TenantSecurityFilter`'s silent `DEFAULT_PROJECT_ID` fallback when explicit tenant headers/API keys are expected in production). Zero JWT or login sessions are returned by `/api/v1/pad/stream/**` (`allow_face_standalone = false`).
3. **Distinction Between Multipart Limits & Streaming Request-Body Limits:**
   * **Multipart Servlet Problem Identified:** Spring Boot's default `StandardServletMultipartResolver` defaults `max-file-size = 1 MB` and `file-size-threshold = 0 B` — which writes raw uploaded frames to `/tmp` disk before controller execution, violating Privacy Governance `AC-21` ("Zero persistent raw sensory media on local filesystem")!
   * **Gate 0 Architecture Decision (`F04` Finalized):** Use a single dedicated **streaming binary frame envelope (`Content-Type: application/vnd.umd.stream-burst.v1`)** parsed incrementally directly from `HttpServletRequest.getInputStream()` through `BoundedCountingInputStream` enforcing a **single unambiguous ceiling of `8,388,608` bytes ($8\text{ MiB}$ exact -> immediate `abort + HTTP 413`, zero `/tmp` disk spill)**. `multipart/form-data` is **prohibited for Track A** to eliminate temp-disk exposure.
4. **Frontend Immutability:** `FaceCameraScanner.tsx` (`frontend/components/FaceCameraScanner.tsx`) remains **100% untouched** during backend Gate 0 / Track A. Future frontend stream capture belongs to a separate companion UI task consuming `/api/v1/pad/stream/**`.

---

## 6. Timeout and Resource-Safety Review (1500 ms Deadline)

Stage 4.3 mandates a $1500\text{ ms}$ overall evaluator deadline ($200\text{ ms}$ target budget for stream continuity checks). Rigorous concurrency engineering dictates the following constraints (no claim of instantaneous forced termination is made):

1. **Cooperative Cancellation Limitations:**
   * `CompletableFuture.orTimeout` / `future.cancel(true)` invokes `Thread.interrupt()` on the worker thread. Java threads **do not** preemptively stop upon `interrupt()`.
   * Pure-Java signal processing loops (`Fft2DAnalyzer`, SSIM loops, `OpticalFlowAnalyzer`, frame decode loops) MUST poll `Thread.currentThread().isInterrupted()` at every scanline batch, FFT row/column pass, and frame boundary, throwing `InterruptedException` cleanly.
2. **Decoder Interruption Limitations (JDK `JPEGImageReader` vs. Pure Java `SOF0`):**
   * Bytecode inspection (`javap`) of OpenJDK 21 `com.sun.imageio.plugins.jpeg.JPEGImageReader` establishes that `ImageIO` uses JDK-bundled JNI (`libjavajpeg` + C `structPointer`) and enforces single-thread locking (`setThreadLock()`): calling `reader.abort()` from an external timeout thread throws `IllegalStateException`; only synchronous `abort()` inside `IIOReadProgressListener` on the decoding thread works, while blocking native calls ignore `Thread.interrupt()`.
   * Mitigation: Under **Option 2A**, a bespoke Pure Java `SOF0` decoder checks `Thread.currentThread().isInterrupted()` per 8x8 MCU block with zero JNI; under **Option 2B**, pinned `JPEGImageReaderSpi` wraps `ImageInputStream` with interrupt checks, attaches `IIOReadProgressListener`, calls `dispose()` in `finally`, and caps resolution ($\le 1280 \times 720$). Track B uses isolated gRPC network deadlines rather than in-process JNI.
3. **Per-Instance Executor Isolation & Bounded Queues:**
   * Per-application-instance `ThreadPoolExecutor` (`pad-evaluator-pool`, daemon threads): `corePoolSize = maxPoolSize = min(16, 2 * availableProcessors)`, `workQueue = ArrayBlockingQueue<>(50)`, `RejectedExecutionHandler = AbortPolicy` mapped to **HTTP `503 Service Unavailable`** (each JVM instance independently bounds local CPU/RAM; never borrows Tomcat HTTP threads).
4. **Cluster-Wide Per-Tenant Lease & Monotonic Fencing (`F05`/`F09`–`F11`):**
   * An in-memory `ConcurrentHashMap<UUID, Semaphore(4)>` is **per JVM instance only** ($4 \times M$ across $M$ pods).
   * **Hardened `V9` Lease + Global Fencing Protocol (`pad_stream_concurrency_leases` + `pad_stream_fencing_seq`):**
     1) **Database Lease Ceiling (`<= 4` Valid DB Leases):** `pg_advisory_xact_lock(43, hashtext(tenant_id::text))`, purge expired rows (`expires_at_db <= clock_timestamp()`), verify `COUNT(*) < 4`, insert with `fencing_token = nextval('pad_stream_fencing_seq')`, secret 256-bit `owner_token_hash`, `3,000 ms` slice TTL, `12,000 ms` `max_expires_at_db`.
     2) **Atomic Heartbeat Renewal & Bounded Time Budget (`F10`):** `1,000 ms` atomic `UPDATE` (`clock_timestamp()`); Stage 4.3 config MUST bound streaming HTTP read (`<= min(remainingCeremonyMs, 8,500 ms)`), JDBC `statement_timeout`/`connectionTimeout` (`<= 500 ms` — unconfigured in base `application.yml`), and queue+eval (`1,500 ms` `CompletableFuture.orTimeout` **includes queue wait** in `ArrayBlockingQueue(50)`).
     3) **Atomic Protected-State Fencing (`F09`/`F13`/`F18`):** Step 7 protected PostgreSQL completion commits atomically verify and delete `(lease_id, tenant_id, owner_token_hash, fencing_token, expires_at_db > clock_timestamp(), max_expires_at_db > clock_timestamp())` inside a single-statement PostgreSQL CTE updating `pad_stream_ceremonies` within programmatic `TransactionTemplate(REQUIRES_NEW)`, explicitly calling `status.setRollbackOnly()` and throwing unchecked `StaleLeaseFencingException` whenever `rows != 1` (preventing PostgreSQL from committing a CTE `DELETE` when the outer `UPDATE` matches `0` rows -> `HTTP 503`). Downstream consumers similarly execute single-statement CTE `verifyAndConsumeStreamEvidence` inside `TransactionTemplate(REQUIRES_NEW)` (`StreamReplayOrStaleException` if `insertedRows != 1`).
     4) **No Hard Physical Preemption Claim (`F11`):** Cooperative `Thread.isInterrupted()` + `System.nanoTime()` fencing is best-effort only; STW GC pauses, OS scheduling delays, VM suspension, thread starvation, blocking I/O, or native C calls (Opt 2B) **can** allow transient `> 4` physically executing threads or work remaining active after `max_expires_at_db`. Global safety rests on DB lease uniqueness (`<= 4` valid DB leases) + atomic `fencing_token` commit gating, NOT OS/JVM hard preemption!
5. **Cleanup Guarantees & Race-Safe Buffer Reclamation:**
   * **Critical Concurrency Risk:** If the HTTP caller thread catches `TimeoutException` at $1500\text{ ms}$ and blindly calls `payload.close()` (`Arrays.fill(0)`) inside a caller `finally` block *while* an uninterruptible worker thread is still reading `sensoryBuffer`, the background worker suffers race corruption (NPE or reading zeroed `0x00` bytes).
   * **Required Reference-Counting Cleanup Pattern:** Wrap every sensory buffer in a reference-counted lease (`BufferLease` extending `AutoCloseable` with `AtomicInteger refCount` initialized to `1`, incremented `retain()` on worker handoff, decremented `release()` in **both** caller `finally` and worker `finally`). Actual `Arrays.fill((byte) 0)` and buffer nullification execute **atomically when `refCount` reaches `0`**. Result: **zero use-after-wipe bugs**, and **guaranteed cleanup** the instant the last holder (either caller or stalled worker) exits.
6. **Behavior When an Evaluator Ignores Interruption:**
   * Caller receives HTTP **`504 Gateway Timeout` (`PROVIDER_TIMEOUT`)** strictly at $1500\text{ ms}$ and logs a high-severity stuck-worker metric.
   * The underlying worker slot stays pinned until native return; if all pool slots become pinned by hung tasks, new requests fail closed fast (`503`) without exhausting JVM heap, and health probes (`PadProviderHealth`) degrade `HealthState.DEGRADED` / `UNAVAILABLE` to trigger Kubernetes pod recycling.

---

## 7. Formal Gate 0 Architecture Decision Matrix (`F08` 4-Tier Governance Split)

| Decision ID | Issue & Governance Category | Options / Choices Preserved (Zero Auto-Selection) | Security & Baseline Impact | Approval Requirement / Blocking Status |
| :--- | :--- | :--- | :--- | :--- |
| **DEC-G0-01A** (`BLK-01`/`F02`) | JPEG Decoder (`Opt 2A` vs `Opt 2B`)<br>**Category: Explicit Human Selection** *(+ Exception if 2B)* | • **Option 2A:** Bespoke Pure Java Baseline `SOF0` Decoder (`0` JNI, cooperative MCU interrupt checkpoints; best-effort latency/cleanup without claiming hard preemption across GC/OS pauses)<br>• **Option 2B:** Explicit Policy Exception for pinned JDK `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi` (`libjavajpeg` JNI, blocks uninterruptibly inside native C `readImage()`) | Opt 2A removes native JNI C-crash surface and enables MCU-level cooperative interrupts (still subject to GC/OS pauses); Opt 2B avoids codec authoring but requires policy exception & native-hang pod degradation. | **AWAITING EXPLICIT HUMAN SELECTION (`Opt 2A` or `Opt 2B`)** |
| **DEC-G0-01B** (`F01`/`BLK-01`) | Track A Classical DSP & FFT Source<br>**Category: Technically Verified** *(Optional JAR Choice)* | Custom Pure Java radix-2 2D FFT (`0` JARs) **or** optional Pure Java `JTransforms` JAR + SSIM/NCC, patch optical flow, $YCbCr$ (`calibratedProbability = null`) | Zero ML fabrication; zero third-party native C/C++ libraries. | Verified technically; optional `JTransforms` approval only if preferred. |
| **DEC-G0-01-ML** (`BLK-01`) | Track B Deep-Learning Passive PAD (`ML_PAD`)<br>**Category: BLOCKED** | Isolated air-gapped gRPC inference sidecar + verified `.onnx` weights + held-out calibration + ISO/IEC 30107-3 corpus | Uncalibrated / unpinned weights pose high biometric & native-crash risk. | **BLOCKED — Unresolved Security & Corpus Prerequisites** *(Excluded from Track A)* |
| **DEC-G0-02** (`BLK-02`/`F03`/`F06`/`F07`/`F20`/`F21`) | Durable Stream Provenance (`Pattern B-Typed V2`)<br>**Category: Architecture Exception Required** *(20-Token Format V2, KAT & Deep Immutability Technically Verified)* | `StreamProvenanceService` + **~80 LOC additive `Pattern B-Typed V2`** on `PadProvenanceKeyRegistry.java` (deeply immutable `StreamEvidenceSigningPayloadV2` binding `fencingToken >= 1L` + dual-cloning `StreamVerificationSignature`, `29`B `"UMD-ID-STREAM-VERIFICATION-V2"`, `aadFormatVersion = 2`, `20`-token BE `min 254 B`, OpenJDK 21 `308`B KAT verified, zero `byte[]` signing oracle; 19-token V1 untouched as legacy `allowStreamFormatV1 = false`) + `V9` `stream_consumed_evidence` | Zero raw key leak; zero `byte[]` signing oracle; tamper-proof `fencingToken` binding; atomic `V9` replay check. Stage 4.2 existing methods/AAD/`V1`–`V8` untouched. | **REQUIRES EXPLICIT STAGE 4.2 ARCHITECTURE EXCEPTION + `V9` APPROVAL** |
| **DEC-G0-03** (`BLK-03`/`F15`) | `CEREMONY_PAD` (`0x03`), Window & Consumption<br>**Category: Technically Verified** *(At-Most-Once Only; `+ V9`)* | Additive `Stage43PadChallengeAdapter` + `ChallengeWireCodec` + `ChallengeConsumptionService` (`auth_challenges`, `REQUIRES_NEW` atomic clock update without lease join) + `V9` `pad_stream_ceremonies` (`clock_timestamp()`, $10,000\text{ ms}$) | Fail-closed single-use consumption; Step 2 `auth_challenges` and Step 7 completion execute in separate TXs (**NOT exactly-once end-to-end** — failures forfeit challenge). | Technically verified; requires `V9` migration approval. |
| **DEC-G0-04** (`BLK-04`/`F14`/`F17`/`F19`/`F20`/`F22`) | Stream API `/api/v1/pad/stream/**` & Signed Downstream CTE Gate<br>**Category: Technically Verified** | Additive JWT-authenticated streaming binary transport (`8 MiB` exact cap `413`, stacked `SOF0` bomb guard, zero `/tmp` disk spill); HTTP `streamVerification` emits signed `fencingToken`, `formatVersion: 2`, `domainSeparator: "UMD-ID-STREAM-VERIFICATION-V2"`; consumers validate Format V2 HMAC against authenticated `(tenantId, projectId, userId, ceremonyId)` first, derive `:verifiedFencingToken` strictly from verified payload (zero unsigned override), and run single-statement CTE `verifyAndConsumeStreamEvidence` (`tenant_id`, `project_id`, `user_id`, `completion_fencing_token = :verifiedFencingToken`, `30s` TTL, zero newer same-user fence, `INSERT stream_consumed_evidence`, asserting `rows == 1`) | Prevents uncommitted, late, tampered-fence, cross-tenant/project, superseded same-user, or duplicate HTTP `200` acceptance; `allow_face_standalone = false` immutable. | Technically verified; awaiting Gate 0 sign-off. |
| **DEC-G0-05** (`Timeout`/`F05`/`F09`–`F18`) | Fenced DB Leases, Explicit CTE Rollback & `BufferLease`<br>**Category: Architecture Approval Required** | `V9` `pad_stream_fencing_seq` + `pad_stream_concurrency_leases` (`<= 4` valid DB leases, `3s` slice, `1s` heartbeat up to `12s`, `owner_token_hash`, acyclic Step 7 single-statement CTE inside `TransactionTemplate(REQUIRES_NEW)` throwing unchecked on `rows != 1`, `429`/`503`) + explicit `application-stage43.yml` bounds + `BufferLease` + `pad-evaluator-pool` | Guarantees `<= 4` valid DB leases & rollback on `0`-row CTE (`UPDATE 0` does NOT auto-rollback in PostgreSQL -> mandatory Java `rows != 1` exception); does NOT claim physical preemption or HTTP-to-DB atomicity. | **REQUIRES `V9` + DISTRIBUTED QUOTA APPROVAL** *(Zero changes to `GlobalExceptionHandler`)* |
