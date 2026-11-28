# UMD ID — PHASE 4 / STAGE 4.3
# IMPLEMENTATION READINESS & EXECUTION PLAN
## Passive Anti-Spoofing & Stream Verification

**Document ID:** `PHASE_4_STAGE_4_3_IMPLEMENTATION_READINESS_PLAN`  
**Execution Mode:** STRICT PLANNING ONLY — NO IMPLEMENTATION  
**Readiness Verdict:** **NOT READY — BLOCKERS IDENTIFIED** *(Conditional Readiness on Prerequisite Gate 0 Sign-Off for Track A)*  
**Target:** UMD ID Biometric Platform — Stage 4.3 Backend Engineering Plan  
**Baseline State:** Phase 0–3 (FROZEN), Stage 4.1 (FROZEN), Stage 4.2 (FROZEN), Stage 4.3 Docs (VERIFIED), Stage 4.4 / 4.5 (STRICTLY UNAUTHORIZED)  
**Security Invariant:** `allow_face_standalone = false` unconditionally preserved; passive PAD and stream signals are strictly advisory.

---

## 1. Executive Summary

This document defines the end-to-end engineering readiness assessment, technical architecture blueprint, integration contract boundaries, resource-governance controls, test requirements, and gated execution sequence for implementing **Phase 4 / Stage 4.3 (Passive Anti-Spoofing & Stream Verification)**.

Direct source inspection of the UMD ID repository (`pom.xml`, `application.yml`, Flyway migrations `V1`–`V8`, `uz.umd.id.biometric.*`, `uz.umd.id.security.challenge.*`, `uz.umd.id.exception.*`, and `frontend/*`) alongside the verified Stage 4.3 architecture specifications confirms that while **core foundational contracts already exist** in Stage 4.1 (`PadProvider`, `PadCapability`, `MediaFormat`, `PresentationPayload`, `PadAssessmentResult`) and Stage 4.2 (`ChallengeValidationService`, `ChallengeConsumptionService`, `PadProvenanceKeyRegistry`, `PadProvenanceAadCodec`), **concrete technical and architectural blockers prohibit immediate coding without prior resolution**:

1. **Missing ML Runtime, Model Weights, Calibration Data & Codecs (`BLK-01`):** `pom.xml` has no video/container codec (`H.264`/FFmpeg), raw-bitmap facial landmark detector, or deep-learning inference runtime (`ONNX Runtime` vs. sidecar gRPC decision remains unresolved). Zero `.onnx` weights, SHA-256 weight pins, calibration coefficients, or ISO/IEC 30107-3 evaluation corpora exist in the repository.
2. **Frozen Baseline vs. Provenance Signing Tension (`BLK-02`):** Stage 4.3 specs place `signStreamEvidence` / `verifyStreamEvidence` inside `PadProvenanceKeyRegistry` (a frozen Stage 4.2 class), where `resolveKeyEntry`, `derive256BitKey`, and `computeHmac` are `private` and `pad_provenance_keys` (`V7`) enforces `UNIQUE(key_version)`. Coding requires an explicit Gate 0 sign-off between an authorized minimal additive key-derivation/signing hook vs. a delegated registry adapter.
3. **Challenge Validation `CEREMONY_PAD` & Quantization Mismatch (`BLK-03`):** Frozen `ChallengeValidationService.verifyAndConsume` (lines 241–243) rejects `SignedChallengeToken.CEREMONY_PAD` (`0x03`) via a two-branch `FACE_ENROLL` / `FACE_AUTH` ternary, `issueChallenge` truncates `issued_at` to whole seconds (`nowEpochSec`), and `application.yml` omits Spring multipart overrides (defaulting to `1 MB` vs. the documented `8 MB` cap).
4. **Ceremony Wiring & Frontend Capture Gap (`BLK-04`):** `FaceController` / `FaceBiometricService` accept only JSON 128-d vectors (`FaceCameraScanner.tsx` transmits vectors, not camera burst frames), and `verifyAuthentication` immediately consumes `challengeReference`, precluding a naive two-call split without dedicated challenge/evidence binding before Stage 4.4 Risk Fusion.

Accordingly, this plan defines a **two-track gated execution model**:
* **Prerequisite Gate 0:** Resolve architectural boundary waivers, dependency approvals, and runtime profile settings.
* **Track A (Deterministic Stream Verification & Classical Signal Heuristics):** Executable in Java 21 + pure-Java/approved codecs after Gate 0 sign-off, without fabricating ML metrics.
* **Track B (Model-Based Deep Learning PAD & ISO/IEC 30107-3 Calibration):** Strictly blocked pending inference engine selection, verified model artifact + SHA-256 hash, calibration dataset, and subject-disjoint evaluation corpus.

---

## 2. Verified Baseline Contract Inventory

Direct inspection of existing files establishes the exact baseline contracts that Stage 4.3 must preserve:

| Baseline Stage | Inspected Source Artifacts | Exact Verified Contracts & Invariants | Status |
| :--- | :--- | :--- | :--- |
| **Phase 0–3 Core & Biometric Pipeline** | `AuthenticationPolicy.java`, `FaceBiometricService.java`, `FaceController.java`, `FaceDtos.java`, `LocalBiometricEngineAdapter.java`, `FaceDetector.java`, `FaceAligner.java`, `FeatureExtractor.java`, `FaceVerifier.java`, `GlobalExceptionHandler.java`, `V1`–`V4` | `allowFaceStandalone = false` default in DB (`V4`) and `FaceBiometricService` (lines 479, 543–546); `FaceProfile` AES-GCM encrypted vectors; JSON `/api/v1/face/*` endpoints; 400/401/403/404/422/500 exception mapping. | **FROZEN** |
| **Stage 4.1 PAD SPI** | `PadProvider.java`, `PadAssessmentRequest.java`, `PadAssessmentResult.java`, `PresentationPayload.java`, `PadCapability.java`, `MediaFormat.java`, `PadStatus.java`, `FailureReasonCategory.java`, `ScoreSemantics.java`, `SignalAvailability.java`, `QualityLimitation.java`, `ConsentAssertion.java`, `EvaluationMode.java`, `PadProviderDescriptor.java`, `PadProviderHealth.java`, `PadProviderRegistry.java` | `PadProvider` (`getDescriptor`, `checkHealth`, `evaluate`); `PadCapability` already defines `PASSIVE_TEXTURE_2D` & `STREAM_INTEGRITY_ATTESTATION`; `MediaFormat` already defines `IMAGE_JPEG`, `IMAGE_PNG`, `IMAGE_RAW_RGB24`, `VIDEO_BURST_H264`, `VIDEO_FRAME_STREAM_MJPEG`; `PresentationPayload` implements `AutoCloseable` with `Arrays.fill(sensoryBuffer, (byte) 0)` and masked `toString()`. | **FROZEN** |
| **Stage 4.2 Challenge & Provenance** | `ChallengeValidationService.java`, `ChallengeConsumptionService.java`, `ChallengeWireCodec.java`, `ChallengeKeyRegistry.java`, `ChallengeOriginValidator.java`, `SignedChallengeToken.java`, `AuthChallengeRepository.java`, `PadProvenanceKeyRegistry.java`, `PadProvenanceAadCodec.java`, `PadProvenanceKeyEntity.java`, `PadConsumedAssessment.java`, `PadConsumedAssessmentRepository.java`, `PadProvenanceKeyRepository.java`, `V5`–`V8` | Autonomous `REQUIRES_NEW` challenge consumption with PostgreSQL `clock_timestamp()` (`consumeChallengeAutonomous`); `PadProvenanceKeyRegistry` AES-256-GCM envelope encryption + Format V2 AAD (`UMD-ID-KEY-AAD-V2`) + 17-field HMAC (`UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2`) + `pad_consumed_assessments` atomic `INSERT ON CONFLICT DO NOTHING`. | **FROZEN** |

---

## 3. Exact Implementation Scope & Explicit Exclusions

### 3.1 Authorized Scope (Once Gate 0 Unblocked)

#### Track A — Stream Verification & Signal-Processing Passive PAD Heuristics
1. **Bounded Multipart / Stream Ingestion & Resource Guard (`Stage43StreamIngestionFilter` / `PadStreamController`):**
   * Enforces $\le 8\text{ MB}$ compressed request payload policy boundary (HTTP `413` above hard ceiling $15\text{ MB}$), dimensions $\in [240 \times 240, 1280 \times 720]$ (minimum operational target $480 \times 360$), frame count $N \in [5, 30]$, and format checks *before* full frame decoding.
   * Records authoritative `SERVER_RECEIPT_TIME` upon HTTP payload completion and enforces $\Delta T_{\text{max\_ceremony}} = 10,000\text{ ms}$ (accounting for sub-second vs. whole-second challenge issuance skew once resolved).
2. **Bounded Streaming Frame Decoder & Worker Pool (`StreamingFrameDecoder`, `PadExecutionIsolationExecutor`):**
   * Producer-consumer incremental frame decoder capping in-flight raw bitmaps at **1 active decoding frame + up to 2 queued lookahead frames (max 3 in flight)**.
   * Enforces per-instance `pad-evaluator-pool` thread isolation ($2 \times \text{CPU cores}$ max 16 threads, bounded queue capacity 50, excess rejected `503 Service Unavailable`) backed by distributed PostgreSQL tenant concurrency leases (`pad_stream_concurrency_leases` in `V9`, max 4 globally per tenant -> `429`), plus hard timeouts (`1500 ms` overall PAD evaluation, `200 ms` stream continuity check).
3. **Stream Verification Engine (`StreamVerificationProvider` Implementation):**
   * Implements untrusted `CLIENT_SELF_CONSISTENCY_CHECK` for `sequenceIndex` continuity ($f_i.\text{sequenceIndex} = i$) and `clientTimestampMs` progression ($\Delta t > 0$, gap $\le 2000\text{ ms}$, zero-jitter synthetic uniformity detection).
   * Implements server-verifiable SHA-256 payload equality auditing (`EXACT_DUPLICATE_FRAME_DETECTED` — strictly scoped as byte-identical payload equality check, not general replay detection), resolution/aspect invariance, and perceptual SSIM/NCC frozen-frame heuristics ($>30\%$ frames $\text{SSIM} > 0.998$).
4. **Canonical Stream Provenance Extension (`UMD-ID-STREAM-VERIFICATION-V1`):**
   * Implements the 19-token length-prefixed Big-Endian binary serializer (domain separator + format version + 17 stream evidence fields) with 29-byte domain separator `UMD-ID-STREAM-VERIFICATION-V1`, oracle-free typed capability methods (`StreamEvidenceSigningPayload`), constant-time `MessageDigest.isEqual` verification, key lifecycle checks (`ACTIVE` / `OVERLAP_VERIFY_ONLY`), and atomic single-use DB consumption.
5. **Classical Multi-Modal Passive Signal Pipelines (Advisory Risk Outputs):**
   * **2D FFT Spatial Frequency Pipeline:** Hanning-windowed $256 \times 256$ ROI 2D FFT evaluating high-frequency moiré peaks and spectral cutoffs (with explicit blur/high-DPI/compression limitations logged as `QualityLimitation`).
   * **Optical Flow & Motion Consistency Pipeline:** Dense/sparse motion vector residuals distinguishing rigid 2D planar homography vs. non-rigid motion parallax (scoped to extracted landmarks/ROIs).
   * **Photometric & Specular Reflectance Pipeline:** $YCbCr$ luminance/chrominance separation and corneal glare spatial differentials respecting Fitzpatrick I–VI relative normalization and graceful degradation for eyewear/cosmetics (`INSUFFICIENT_QUALITY`).
   * All signals populate `PadAssessmentResult` with `ScoreSemantics`, `rawScore`, `calibratedProbability = null` (until empirically calibrated), `SignalAvailability`, and `QualityLimitation`.

#### Track B — Model-Based Deep Learning PAD & Empirical Benchmarking *(Gated on `BLK-01`)*
1. Spatio-temporal neural network execution engine (`ONNX Runtime` Java bindings or isolated local gRPC inference sidecar).
2. Immutable `modelArtifactSha256` verification at startup, model revocation enforcement (`REVOKED` -> `PROVIDER_ERROR`), and Platt scaling / isotonic probability calibration parameters sourced from an independent held-out calibration dataset.
3. ISO/IEC 30107-3 benchmark evaluation harness calculating `APCER` per PAI species, `BPCER`, `BPCER @ APCER`, and `IAPMR` with Wilson Score and Clopper-Pearson exact intervals.

### 3.2 Explicit Exclusions (Strictly Forbidden in Stage 4.3)
1. **NO Stage 4.4 Risk Fusion Engine:** No cross-factor score aggregation, adaptive step-up policy engine, or multi-provider Bayesian ensemble authentication decision logic.
2. **NO Stage 4.5 Standalone Face Activation:** `authentication_policies.allow_face_standalone` MUST remain `false`; zero new paths may invoke `AuthService.loginWithVerifiedUser` or issue JWT/refresh cookies solely from Face + Passive PAD.
3. **NO Passkey / WebAuthn Changes:** Zero modifications to `PasskeyController`, `PasskeyService`, or FIDO2 flows.
4. **NO Persistent Raw Sensory Storage:** Zero `BYTEA`/`BLOB` database columns, local disk scratch files, S3 uploads, core dumps, or log dumps containing video clips, frames, or unmasked pixel arrays.
5. **NO Fictional Client Hardware Attestation:** Zero reliance on `MediaDeviceInfo.label`, canvas pixel checks, or browser UA strings as security proof.
6. **NO Frontend Camera Capture Rewrite Without Explicit Companion Scope:** Modifying `FaceCameraScanner.tsx` (`frontend/components/FaceCameraScanner.tsx`) to record/upload multi-frame MJPEG/JPEG bursts is deferred unless explicitly authorized alongside Stage 4.3 API activation.

---

## 4. Non-Breaking Stage 4.1 SPI Integration Architecture

Direct inspection of `uz.umd.id.biometric.pad.*` confirms Stage 4.3 can integrate **without altering any Stage 4.1 interface, enum, or record**:

1. **Extension via Specialized Interfaces:**
   * Create additive interface `PassivePadProvider extends PadProvider` in package `uz.umd.id.biometric.pad.passive` adding `Set<PassiveSignalCapability> getPassiveCapabilities()`.
   * Create standalone additive interface `StreamVerificationProvider` in package `uz.umd.id.biometric.pad.stream` (`verifyStream(StreamVerificationRequest)`, `getDescriptor()`).
2. **Automatic Spring Registry Discovery Without Editing `PadProviderRegistry.java`:**
   * `PadProviderRegistry` injects `List<PadProvider> initialProviders`. Because `PassivePadProvider extends PadProvider`, any Spring `@Component` passive provider automatically registers in `PadProviderRegistry` for descriptor inspection and health reporting.
   * For Stage 4.3 routing, introduce a **new additive service** `PassivePadOrchestrator` (in `uz.umd.id.biometric.pad.passive`) that injects `List<PassivePadProvider>` and `List<StreamVerificationProvider>` via Spring DI, leaving frozen Stage 4.1 `PadProviderRegistry.java` completely unmodified.
3. **Multi-Frame Payload Delivery Compatibility via Immutable `PresentationPayload`:**
   * Stage 4.1 `PresentationPayload` holds a single `byte[] sensoryBuffer`, `MediaFormat`, `width`, `height`, and `captureTimestampMs`.
   * **Design Solution:** Serialize bounded raw burst frames into `MediaFormat.VIDEO_FRAME_STREAM_MJPEG` (or canonical length-prefixed frame burst binary container with explicit frame headers `frameCount`, per-frame `width`, `height`, `clientTimestampMs`, `sequenceIndex`, `imageBytes`) inside `PresentationPayload` for `PassivePadProvider.evaluate(PadAssessmentRequest)` calls, enforcing total raw encoded byte cap $\le 8\text{ MB}$ at deserialization! Alternatively, pass an `AutoCloseable` `StreamFrameSource` directly into `StreamVerificationRequest` and feed decoded/downsampled ROIs incrementally into `PassivePadProvider` sub-pipelines.

---

## 5. Additive Stream Provenance Signing & Verification (`UMD-ID-STREAM-VERIFICATION-V1`)

### 5.1 Cryptographic Design & Stage 4.2 Boundary Resolution
Per `PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION.md` §6.2–6.3 and `PROVIDER_CONTRACTS.md` §4.3, stream provenance signatures must NOT reuse `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2` or overload `PadStatus` onto `signAssessment`.

1. **Canonical Binary Layout (`StreamProvenanceBinaryCodec`):**
   Allocates an exact-sized `ByteBuffer` (`ByteOrder.BIG_ENDIAN`, asserting `!hasRemaining()`, rejecting trailing/malformed buffers, and enforcing explicit field max bounds) encoding all 19 ordered canonical tokens (2 header tokens + 17 stream evidence fields):
   1. Length-prefixed UTF-8 domain separator: `"UMD-ID-STREAM-VERIFICATION-V1"` (`29` ASCII bytes)
   2. 4-byte int format version: `1`
   3. 16-byte UUID `streamEvidenceId` (non-null)
   4. 16-byte UUID `tenantId` (non-null)
   5. 16-byte UUID `projectId` (non-null)
   6. 16-byte UUID `userId` (or 16 zero-bytes `0L, 0L` if null pre-auth)
   7. 16-byte UUID `ceremonyId` (non-null)
   8. Length-prefixed UTF-8 `sessionId`
   9. Length-prefixed UTF-8 `challengeReference`
   10. Length-prefixed UTF-8 `providerId`
   11. Length-prefixed UTF-8 `providerVersion`
   12. 4-byte int ordinal of `StreamIntegrityStatus` (verified deterministic enum mapping or length-prefixed enum `.name()` — note: §6.3 specifies 4-byte int ordinal, so `StreamIntegrityStatus` enum constant order MUST be frozen once released and documented with stability warning!)
   13. 8-byte double IEEE-754 `verifiedFrameRateFps` (`Double.doubleToRawLongBits`)
   14. 4-byte int `exactDuplicateCount`
   15. 8-byte long `maxTimestampGapMs`
   16. 8-byte long `minTimestampDeltaMs`
   17. 8-byte double IEEE-754 `perceptualFrozenRatio` (`Double.doubleToRawLongBits`)
   18. 8-byte long `serverReceiptTimestamp.toEpochMilli()` (Note: explicitly milliseconds per §6.3 #17, distinct from Stage 4.2 assessment second-precision timestamp)
   19. 4-byte int `keyVersion`

   *(Implementation Note: Reject `NaN` / `Infinite` doubles prior to serialization via `Double.isFinite`, preventing canonical framing ambiguity).*

2. **Key Derivation & Stage 4.2 Registry Integration Conflict (Requires Gate 0 Decision):**
   Inspecting `PadProvenanceKeyRegistry.java` (lines 487, 978, 989) reveals `resolveKeyEntry`, `derive256BitKey`, and `computeHmac` are `private`, and `V7` (`pad_provenance_keys`) enforces `key_version INT NOT NULL UNIQUE`. Two clean architectural patterns exist:
   * **Pattern A (Authorized Purely Additive Methods on `PadProvenanceKeyRegistry.java` — Matches Stage 4.3 Spec §6.2 & Audit F04):** Add `signStreamEvidence(...)` and `verifyStreamEvidence(...)` inside `PadProvenanceKeyRegistry` using domain-separated subkey derivation `SHA256("UMD-ID-STREAM-VERIFICATION-V1:" || entry.secretBytes())`, leaving every existing Stage 4.2 method (`signAssessment`, `verifyProvenance`, `rotateKey`, `revokeKey`) untouched. Reuses active/overlap key caching and instant revocation checks atomically.
   * **Pattern B (Zero-Diff Stage 4.2 Delegation Adapter — Strict `AC-01` File Immutability):** Keep `PadProvenanceKeyRegistry.java` 100% untouched. Create `StreamProvenanceService` in `uz.umd.id.biometric.pad.stream` that queries `PadProvenanceKeyRepository` + `PadProvenanceKeyRegistry.getKeyState(ver)` + public `PadProvenanceKeyRegistry.decryptKeyMaterial(...)` + derives subkey with `"UMD-ID-STREAM-VERIFICATION-V1"`. *Caveat:* Requires duplicating local key cache cleanly and checking `PadProvenanceKeyRegistry.getKeyState(ver)` on every call so revocations propagate even in DB-less unit tests.
   * **Decision Required at Gate 0:** Authorize either Pattern A (explicit addendum permitting two additive methods in `PadProvenanceKeyRegistry.java`) or Pattern B (zero-diff Stage 4.2 file constraint).

3. **Replay Protection:**
   * Perform constant-time verification (`MessageDigest.isEqual`), reject `keyState == REVOKED` or `RETIRED` or `null`, enforce `tenantId`/`projectId` equality against `TenantContext`, and atomically persist `streamEvidenceId` into `stream_consumed_evidence` (via additive `V9` migration, cleanly isolating stream evidence nonces from `pad_consumed_assessments` in `V6` while using identical `INSERT ... ON CONFLICT DO NOTHING` semantics).

---

## 6. Stream Ingestion, Bounded Buffering, Backpressure, Timeout & Cleanup

To prevent Out-Of-Memory exhaustion (Finding `SEC-4.3-F05`), all runtime ingestion pipelines MUST enforce the following layered architecture:

### 6.1 Ingestion Size & Header Pre-Checks
1. **Multipart & HTTP Body Guards:** Configure Servlet multipart limits (`max-file-size = 8MB`, `max-request-size = 15MB` via Stage 4.3 config) and enforce an explicit `Content-Length` / streaming byte-counter cutoff (`> 8 MB` soft policy rejection / `> 15 MB` HTTP `413 Payload Too Large` via `Stage43PadExceptionHandler`).
2. **Pre-Decode Image Header Inspection:** Inspect JPEG SOF0/SOF2 markers / container dimensions **before** allocating pixel raster buffers:
   * Reject dimensions $> 1280 \times 720$ (`HTTP 400 RESOLUTION_OUT_OF_BOUNDS`).
   * Reject dimensions $< 240 \times 240$ (`HTTP 400`). Dimensions between $240 \times 240$ and $480 \times 360$ trigger `QualityLimitation` / `INSUFFICIENT_QUALITY` if landmarking degrades.
   * Enforce $5 \le N \le 30$ frames (`HTTP 400 FRAME_LIMIT_EXCEEDED`).
   * Reject decompression bombs (e.g., compressed payload $< 8\text{ MB}$ claiming $> 1280 \times 720$ uncompressed bounds or corrupt Huffman tables).

### 6.2 Incremental Decoding, Lookahead Semantics & Memory Model
1. **Producer-Consumer Lookahead Semantics:**
   * A dedicated bounded `ArrayBlockingQueue<DecodedFrameSlot>(2)` buffers **at most 2 pre-decoded lookahead frames**, **excluding** the 1 active frame currently undergoing processing.
   * Maximum simultaneous uncompressed frames in flight: **$1\text{ active} + 2\text{ lookahead} = 3\text{ frames}$**.
   * **Immediate Discard/Zeroize:** As soon as optical flow, 2D FFT (on $256 \times 256$ ROI), and photometric metrics complete for frame $f_i$, the $1280 \times 720$ RGB buffer ($2.7648\text{ MB}$) is zeroized (`Arrays.fill`) or returned to a bounded fixed slot/released prior to dequeuing $f_{i+1}$.
2. **Memory Sizing & Metric Classification:**
   * **Calculated Values:** 3 raw $720\text{p}$ RGB frames = $3 \times 1280 \times 720 \times 3 = \mathbf{8,294,400\text{ bytes}} \approx \mathbf{8.2944\text{ MB}}$ decimal ($7.91\text{ MiB}$); $256 \times 256 \times 3$ tensors = $\mathbf{0.20\text{ MB}}$ (`uint8`) to $\mathbf{0.79\text{ MB}}$ (`float32`).
   * **Estimated Assumptions:** Native decoder contexts ($\approx 1.00–2.00\text{ MB}$); JVM object headers & coordinate arrays ($\approx 0.50–1.00\text{ MB}$).
   * **Calculated Working-Set Projection:** **$\approx 9.99–12.08\text{ MB}$ per thread**, representing a **calculated theoretical reduction of $\approx 85.4\%–88.0\%$** ($90.0\%$ on raw bitmaps alone) relative to forbidden 30-frame full-burst retention ($82.944\text{ MB}$). **Unmeasured:** Real heap and native off-heap footprints MUST be measured empirically under load profiling before claiming production capacity targets.

### 6.3 Backpressure, Thread Isolation, Cancellation & Cleanup
1. **Backpressure:** Decoder thread blocks on bounded `queue.put(...)` (with timeout awareness) whenever 2 lookahead frames await processing, halting network/compressed frame decoding naturally without OOM heap accumulation.
2. **Isolated Executor (`pad-evaluator-pool`, Per-Instance) & Distributed Tenant Quota:** Per-instance core/max pool size = `min(16, 2 * Runtime.getRuntime().availableProcessors())`, work queue capacity = `50`, `AbortPolicy` mapped to HTTP `503 Service Unavailable`. Cluster-wide per-tenant concurrency limit (max `4` globally across pods) is enforced atomically via PostgreSQL `pad_stream_concurrency_leases` (`V9`, `429`/`503`). Never executes blocking decode/DSP workloads on Tomcat HTTP NIO worker threads past ingestion handoff (except async coordination timeout).
3. **Hard Synchronous Timeout & Cancellation:**
   * Wrap stream verification (`200 ms` budget) and passive evaluation (`1500 ms` total hard cutoff) in `CompletableFuture.supplyAsync(..., padExecutor)`.
   * On timeout (`TimeoutException`): invoke `future.cancel(true)` (thread interrupt checked between every scanline/pixel loop and FFT stage!), close `PresentationPayload` and native direct `ByteBuffer` handles cleanly inside `finally` blocks, and fail closed returning `PadStatus.TIMED_OUT` / `PROVIDER_TIMEOUT` (HTTP `504`).

---

## 7. Privacy & Ephemeral Data Governance Controls

1. **Zero Persistent Raw Sensory Media:** Zero `BYTEA`/`BLOB` columns for raw frames, crops, or video streams in PostgreSQL (`FaceProfile` only holds AES-GCM ciphertext of 128/512-d vectors; `FaceVerificationLog` & `stream_consumed_evidence` hold scalar telemetry, `assessment_id`/`stream_evidence_id`, timestamps, and status enums only).
2. **Explicit Zeroization & Residual Risk Controls:**
   * All byte buffers and pixel arrays live inside `try-with-resources` `AutoCloseable` wrappers (`PresentationPayload`, `DecodedFrameSlot`).
   * `close()` executes `Arrays.fill(buffer, (byte) 0)` and clears array references idempotently.
   * Deployment profile documentation mandates `-XX:-HeapDumpOnOutOfMemoryError`, Linux swap disabled (`vm.swappiness = 0`), `/dev/null` core dumps, and local air-gapped execution (no external network egress from inference workers).
   * Documentation/code comments explicitly preserve engineering honesty: `Arrays.fill()` is best-effort and does not guarantee physical erasure from G1/ZGC compacted pages, OS swap, or CPU caches.
3. **Strict Log Sanitization:** `PresentationPayload.toString()` outputs `BUFFER_MASKED`; `DecodedFrameSlot`, DTOs, and controller advice log ONLY correlation UUIDs, byte counts, frame counts, duration, status, and failure categories — zero pixel arrays, base64 strings, or coordinates.
4. **GDPR Art. 17 Continuity:** Existing `FaceBiometricService.deleteFaceProfile` remains unaffected because Stage 4.3 adds zero raw sensory storage to purge.

---

## 8. Comprehensive Test & Empirical Evaluation Requirements

Stage 4.3 implementation cannot be marked complete until all four automated verification tiers pass **with observed tool execution outputs**:

| Test Tier | Mandatory Test Suites & Assertions | Target Tools / Environments |
| :--- | :--- | :--- |
| **1. Unit Tests (Pure JUnit 5)** | • `StreamProvenanceBinaryCodecTest`: Exact 19-token serialization (2 header + 17 evidence fields), UTF-8 length bounds, `NaN`/`Infinity` rejection, `-0.0` normalization, bit-flip tamper rejection, key state (`REVOKED`/`RETIRED`) fail-closed verification.<br>• `StreamConsistencyAuditTest`: Non-monotonic `sequenceIndex`, negative/zero/uniform $\Delta t_i$, `deltaT > 2000ms`, exact SHA-256 duplicate identification (and verification that distinct 1-bit flipped frames yield distinct hashes without crashing or misclassifying as replay proof), SSIM freeze threshold boundaries.<br>• `PassiveDspSignalTest`: Deterministic synthetic sinusoid/checkerboard FFT moiré spectrum detection, planar homography residual math vs. synthetic non-rigid perturbations, $YCbCr$ glare check across simulated light/dark skin luminance bands.<br>• `PresentationPayload` / `DecodedFrameSlot` `close()` memory zeroization & idempotency. | JUnit 5, Mockito (in-memory only) |
| **2. PostgreSQL Integration Tests** | • `PostgresStreamProvenanceIntegrationTest`: Real PostgreSQL 16 verification of `PadProvenanceKeyRegistry` / `StreamProvenanceService` key rotation overlap (`ACTIVE` + `OVERLAP_VERIFY_ONLY`), instant multi-node revocation, and atomic single-use `stream_consumed_evidence` (`INSERT ON CONFLICT DO NOTHING`) replay rejection across 2+ registry instances.<br>• Autonomous challenge consumption isolation verifying downstream `STREAM_INTEGRITY_UNVERIFIED` or `ATTACK_DETECTED` exceptions NEVER roll back consumed challenge rows in `auth_challenges`.<br>• Verification that `allow_face_standalone = false` rejects session creation / JWT issuance even when passive PAD and stream verification return `BONA_FIDE` + `STREAM_VERIFIED`. | Spring Boot `@SpringBootTest` + Real PostgreSQL 16 + Flyway `V1`–`V9` |
| **3. Adversarial & Negative Security Tests** | • Cross-tenant token/challenge transplantation (`403` / `401`).<br>• Expired ceremony window $> 10,000\text{ ms}$ (`STREAM_EXPIRED`).<br>• Oversized frames ($1920 \times 1080$, $4\text{K}$ decompression bombs, compressed $\le 1\text{ MB}$ claiming $4000 \times 4000$ header) rejected before full raster allocation (`400`).<br>• Frame burst $> 30$ frames (`400`) & HTTP body $> 8\text{ MB} / 15\text{ MB}$ (`413`).<br>• Static repeated frame loops (`EXACT_DUPLICATE_FRAME_DETECTED`), near-frozen SSIM $> 0.998$ (`FROZEN_FRAME_SUSPICION`), uniform synthetic clock deltas (`33.33ms`), 1-bit flipped evasion documented behavior, timeout interruption (`PROVIDER_TIMEOUT` / `504`), and worker pool saturation (`503`).<br>• Non-disruptive failure isolation verifying repeated PAD rejections on victim email do **not** break victim's FIDO2 Passkey login. | MockMvc / Spring Boot Integration + Concurrency Executor |
| **4. Load Testing & Heap Profiling** *(Prerequisite for Claiming Memory Targets)* | • 8–16 concurrent threads submitting max-size ($720\text{p}$, 30 frames) streams simultaneously under continuous load.<br>• Measure actual JVM live heap delta, GC pause time, off-heap direct buffer allocation, stream verification p95 latency (design target $\le 50\text{ ms}$, cap $\le 200\text{ ms}$), and PAD inference p95 latency (design target $\le 400\text{ ms}$, cap $\le 1500\text{ ms}$).<br>• Empirically confirm no heap exhaustion (`OutOfMemoryError`) or native leaks over 1,000+ iterations, validating whether true working set matches the $\approx 9.99–12.08\text{ MB}$ projection. | JMH / Gatling / k6 + JDK Flight Recorder (JFR) / VisualVM |

*Note on Track B Empirical ISO/IEC 30107-3 Evaluation:* `APCER`, `BPCER`, and demographic parity across Fitzpatrick I–VI require held-out subject-disjoint datasets (`OULU-NPU`, `CASIA-SURF`, `SiW-M`, `CelebA-Spoof`) sized per `EVALUATION_FRAMEWORK.md` §5.2–5.4 ($N_{\text{PAI}} \ge 3,000$ per species for Rule of 30 at $1.0\%$). Track A code MUST NOT report calibrated posterior probabilities or claim ISO/IEC 30107-3 error rates.

---

## 9. Ordered Implementation Sequence & Acceptance Criteria

Execution MUST proceed strictly in sequence after explicit **Prerequisite Gate 0** resolution and user authorization:

| Step | Work Package | Concrete Deliverables | Objective Exit Acceptance Criteria |
| :---: | :--- | :--- | :--- |
| **Gate 0** | **Blocker Resolution & Scope Sign-Off** | Formal architecture decisions for `BLK-01..04`: Track A-only vs. Track A+B (`ONNX` weights & deps), Pattern A vs. B provenance extension, ceremony binding strategy, `pom.xml` codec whitelist. | Signed architectural sign-off resolving `PadProvenanceKeyRegistry` extension strategy, challenge binding, and dependency approvals; zero unverified assumptions. |
| **Step 1** | **Config, Build & Additive DB Schema** | Approve minimal `pom.xml` Track A libraries (if needed), multipart config (`8MB`/`15MB`), `pad-evaluator-pool` properties, additive `V9` migration (`stream_consumed_evidence` + JPA entity/repo). | Maven compiles cleanly; Flyway `V1`–`V9` migrate cleanly against PostgreSQL 16; `allow_face_standalone = false` verified in DB & `application.yml`; V1–V8 checksums untouched. |
| **Step 2** | **Core Stage 4.3 Domain Contracts & Codec** | Additive interfaces/records in `uz.umd.id.biometric.pad.stream` & `.passive` (`PassivePadProvider`, `StreamVerificationProvider`, `StreamVerificationRequest`/`Result`, `StreamIntegrityStatus`, `StreamProvenanceBinaryCodec`). | Zero diffs to Stage 4.1 classes; `StreamProvenanceBinaryCodecTest` passes 100% including endianness, 19-token framing, delimiter immunity, and invalid double checks. |
| **Step 3** | **Stream Provenance Extension (`UMD-ID-STREAM-VERIFICATION-V1`)** | Implement `signStreamEvidence` / `verifyStreamEvidence` (Pattern A or B) + PostgreSQL single-use consumption (`stream_consumed_evidence`). | Real PostgreSQL integration tests pass for active signing, `OVERLAP_VERIFY_ONLY` rotation verification, immediate `REVOKED` failure, and distributed replay rejection. |
| **Step 4** | **Bounded Streaming Decoder & Pool** | Implement `StreamingFrameDecoder`, pre-decode header/bomb validation, `DecodedFrameSlot` (`AutoCloseable` zeroization), `ArrayBlockingQueue(2)` backpressure, `pad-evaluator-pool` (`1500ms` cancel). | Adversarial unit/concurrency tests reject $>720\text{p}$, $<240\text{px}$, $>30$ frames, decompression bombs before raster allocation; timeout interrupts trigger cleanup with zero unreleased buffers. |
| **Step 5** | **Stream Verification Provider** | Implement `DefaultStreamVerificationProvider`: `CLIENT_SELF_CONSISTENCY_CHECK` (`sequenceIndex`, `clientTimestampMs`), `SERVER_ENFORCED_CEREMONY_WINDOW` ($\le 10\text{s}$), SHA-256 byte-equality, SSIM freeze ratio. | All unit + adversarial stream tests pass (static duplicate loop, 1-bit diff boundary verification, negative/uniform clock deltas, sequence gap, expired window). |
| **Step 6** | **Track A Classical Passive PAD Signals** | Implement 2D FFT moiré analyzer, optical flow planar-homography analyzer (on extracted ROIs/landmarks), photometric $YCbCr$/corneal glare analyzer, and `SignalPassivePadProvider` (`calibratedProbability = null`). | Synthetic signal unit tests + demographic/eyewear degradation tests (`INSUFFICIENT_QUALITY` vs false attack triggers) pass; provider registers automatically in `PadProviderRegistry`. |
| **Step 7** | **Stage 4.3 Controller, Orchestrator & Exception Handler** | Implement `PassivePadOrchestrator`, additive endpoint controller (`PadStreamController`), `Stage43PadExceptionHandler` (`413`, `503`, `504`), masked audit logging (`SecurityEvent` metadata only). | MockMvc & Postgres tests verify fail-closed routing, non-disruptive Passkey isolation, masked logs (zero pixel/base64 leaks), and unconditional `allow_face_standalone = false` enforcement. |
| **Step 8** | **Load Testing & JFR Memory Profiling** | Execute concurrent burst test suite (8–16 threads, $720\text{p} \times 30$ frames) with JFR/heap profiling, latency measurement, and native cleanup verification. | Empirically recorded heap delta, p95 latency, zero OOM/buffer leaks under 1,000 bursts; measured figures documented candidly without extrapolation. |
| **Step 9** | **Track B Deep Learning PAD *(Gated)*** | Only after `BLK-01` cleared: ONNX/sidecar runtime, `modelArtifactSha256` lock, Platt calibration, and ISO/IEC 30107-3 subject-disjoint test report ($N_{\text{PAI}} \ge 3,000$). | Calibration model and ISO/IEC 30107-3 Wilson/Clopper-Pearson report independently audited; revoked models rejected (`PROVIDER_ERROR`). |

---

## 10. Strict Planning Boundary Confirmation & Stop Banner

```
================================================================================
            STAGE 4.3 IMPLEMENTATION READINESS PLANNING GATE
================================================================================
  Planning Verdict:      NOT READY — BLOCKERS IDENTIFIED (Gate 0 Required)
  Execution Mode:        STRICT PLANNING ONLY (Zero Code / SQL / Config Edited)
  Frozen Baselines:      Phase 0–3 FROZEN, Stage 4.1 FROZEN, Stage 4.2 FROZEN
  Biometric Policy Gate: allow_face_standalone = false (UNMODIFIED & ENFORCED)
  Stage 4.4 / Stage 4.5: STRICTLY UNAUTHORIZED
================================================================================
```

**EXECUTION STOPPED:** Planning documentation is complete. Zero source, migration, configuration, or dependency files were modified. Implementation remains halted pending explicit Gate 0 resolution and authorization.
