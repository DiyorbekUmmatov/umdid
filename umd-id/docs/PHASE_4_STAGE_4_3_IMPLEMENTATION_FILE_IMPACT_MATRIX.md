# UMD ID — PHASE 4 / STAGE 4.3
# IMPLEMENTATION FILE IMPACT MATRIX
## Complete Frozen Baseline Catalog, Additive File Inventory & Integration Touchpoints

**Document ID:** `PHASE_4_STAGE_4_3_IMPLEMENTATION_FILE_IMPACT_MATRIX`  
**Execution Mode:** STRICT PLANNING ONLY — NO IMPLEMENTATION  
**Baseline Scope:** Inspected UMD ID Repository (`backend/` & `frontend/`)  
**Invariant:** Zero modifications executed during readiness planning.

---

## 1. Purpose & Impact Classification Legend

This matrix catalogs every file in the repository affected by or adjacent to **Stage 4.3 (Passive Anti-Spoofing & Stream Verification)**, classified into four operational tiers:
* **TIER 0 — STRICTLY FROZEN (ZERO MODIFICATIONS):** Phase 0–3, Stage 4.1, Stage 4.2, and historical migrations `V1`–`V8`. Must not change.
* **TIER 1 — ADDITIVE STAGE 4.3 PRODUCTION FILES (CREATE NEW):** New packages (`uz.umd.id.biometric.pad.stream.*`, `uz.umd.id.biometric.pad.passive.*`), controllers, entities/repositories, configuration, and `V9` migration.
* **TIER 2 — CONTESTED INTEGRATION TOUCHPOINTS (REQUIRES GATE 0 WAIVER):** Existing Phase 3 / Stage 4.2 / build files where Stage 4.3 specification assumptions create boundary friction with strict immutability.
* **TIER 3 — DEFERRED / OUT-OF-SCOPE FILES:** Frontend UI (`FaceCameraScanner.tsx`), Passkeys, Stage 4.4 Risk Fusion, and Stage 4.5 Standalone Activation.

---

## 2. Tier 0 — Strictly Frozen Files (Zero Touch Allowed)

| File / Path | Stage | Verified Symbols Preserved Immutable | Protection Rationale |
| :--- | :---: | :--- | :--- |
| `backend/src/main/java/uz/umd/id/biometric/pad/PadProvider.java` | 4.1 | `getDescriptor()`, `checkHealth()`, `evaluate(PadAssessmentRequest)` | Core PAD SPI contract (`AC-01`, `AC-16`). |
| `backend/src/main/java/uz/umd/id/biometric/pad/PadCapability.java` | 4.1 | Already declares `PASSIVE_TEXTURE_2D`, `STREAM_INTEGRITY_ATTESTATION` | No enum change needed. |
| `backend/src/main/java/uz/umd/id/biometric/pad/MediaFormat.java` | 4.1 | Already declares `IMAGE_JPEG`, `IMAGE_PNG`, `IMAGE_RAW_RGB24`, `VIDEO_BURST_H264`, `VIDEO_FRAME_STREAM_MJPEG` | All Stage 4.3 formats already present. |
| `backend/src/main/java/uz/umd/id/biometric/pad/PresentationPayload.java` | 4.1 | `AutoCloseable`, `getBufferReadOnly()`, `Arrays.fill()`, `BUFFER_MASKED` | Ephemeral ownership contract frozen. |
| `backend/src/main/java/uz/umd/id/biometric/pad/PadAssessmentRequest.java`<br>`PadAssessmentResult.java`<br>`PadProviderDescriptor.java`<br>`PadProviderHealth.java`<br>`PadStatus.java`<br>`FailureReasonCategory.java`<br>`ScoreSemantics.java`<br>`SignalAvailability.java`<br>`QualityLimitation.java`<br>`ConsentAssertion.java`<br>`EvaluationMode.java` | 4.1 | Immutable records and enums supporting `rawScore`, `calibratedProbability`, `QualityLimitation`, `TIMED_OUT`, `TIMEOUT_EXCEEDED`, `PROVENANCE_CHECK_FAILED` | Existing contract sufficient for passive PAD (`AC-10`, `AC-16`). |
| `backend/src/main/java/uz/umd/id/biometric/pad/PadProviderRegistry.java` | 4.1 | Spring `List<PadProvider>` injection (`registerProvider`, `getProvider`, `listDescriptors`) | `PassivePadProvider extends PadProvider` auto-registers cleanly via Spring DI. |
| `backend/src/main/java/uz/umd/id/biometric/pad/ActiveGesturePadProvider.java`<br>`ActiveGesturePayload.java`<br>`ActiveGesturePrompt.java`<br>`ActiveGestureAction.java` | 4.2 | Stage 4.2 active gesture challenge verification | Frozen active liveness baseline. |
| `backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceAadCodec.java` | 4.2 | `FORMAT_V1`, `FORMAT_V2`, `buildAadV2` (`UMD-ID-KEY-AAD-V2`) | Enforces AES-GCM AAD canonicalization; frozen. |
| `backend/src/main/java/uz/umd/id/entity/PadProvenanceKeyEntity.java`<br>`PadConsumedAssessment.java`<br>`AuthChallenge.java`<br>`AuthenticationPolicy.java`<br>`FaceProfile.java`<br>`FaceVerificationLog.java` | 0–4.2 | Durable entity mappings, `allowFaceStandalone = false`, template encryption | Zero binary sensory columns permitted (`AC-21`). |
| `backend/src/main/java/uz/umd/id/repository/PadProvenanceKeyRepository.java`<br>`PadConsumedAssessmentRepository.java`<br>`AuthChallengeRepository.java` | 4.2 | `findActiveKey`, `insertIfUnconsumed`, `consumeChallengeAutonomous` (`clock_timestamp()`) | Frozen PostgreSQL security queries. |
| `backend/src/main/java/uz/umd/id/security/challenge/ChallengeConsumptionService.java`<br>`ChallengeWireCodec.java`<br>`ChallengeKeyRegistry.java`<br>`ChallengeOriginValidator.java`<br>`SignedChallengeToken.java` | 4.2 | `Propagation.REQUIRES_NEW` autonomous consumption & HMAC challenge codec | Frozen SEC-02 wire & consumption guarantees. |
| `backend/src/main/java/uz/umd/id/auth/AuthService.java`<br>`PasskeyController.java`<br>`PasskeyService.java` | 0–3 | Primary session creation & WebAuthn FIDO2 | Primary credentials & login isolation preserved. |
| `backend/src/main/resources/db/migration/V1__*.sql` through `V8__*.sql` | 0–4.2 | Applied schema & partial unique index `idx_pad_keys_single_active` | Flyway checksums strictly immutable. |

---

## 3. Tier 1 — Proposed New Additive Files (Stage 4.3 Creation Inventory)

### 3.1 Stream Verification & Ingestion Package (`uz.umd.id.biometric.pad.stream`)
1. `StreamVerificationProvider.java` — Additive SPI interface (`verifyStream(StreamVerificationRequest)`, `getDescriptor()`).
2. `StreamProviderDescriptor.java` — Immutable record describing supported codecs, max resolution ($1280 \times 720$), max burst frames ($30$), and limitations.
3. `StreamVerificationRequest.java` — Immutable record holding `streamEvidenceId`, `tenantId`, `projectId`, `userId`, `ceremonyId`, `sessionId`, `challengeReference`, `serverReceiptTimestamp`, `challengeIssuedTimestamp`, `consentAssertion`, and bounded frame source / payload bytes.
4. `StreamVerificationResult.java` — Immutable canonical record matching `STREAM_VERIFICATION_SPECIFICATION.md` §5.1 (`streamEvidenceId`, `integrityStatus`, `verifiedFrameRateFps`, `exactDuplicateCount`, `maxTimestampGapMs`, `minTimestampDeltaMs`, `perceptualFrozenRatio`, `detectedAnomalies`, `serverReceiptTimestamp`, `keyVersion`, `provenanceSignature`).
5. `StreamIntegrityStatus.java` — Frozen-order enum (`STREAM_VERIFIED`, `STREAM_INTEGRITY_UNVERIFIED`, `STREAM_QUALITY_DEGRADED`, `STREAM_EXPIRED`).
6. `StreamAnomalyCategory.java` — Enum categorizing transport vs. verified anomalies (`SEQUENCE_GAP`, `NEGATIVE_OR_ZERO_TIMESTAMP_DELTA`, `SYNTHETIC_UNIFORM_TIMESTAMP_JITTER`, `EXCESSIVE_TIMESTAMP_GAP`, `EXACT_BYTE_DUPLICATE_FRAME`, `PERCEPTUAL_FROZEN_LOOP`, `RESOLUTION_DRIFT`, `CHALLENGE_WINDOW_EXPIRED`).
7. `StreamFrameDescriptor.java` — Metadata + ephemeral SHA-256 hex digest + untrusted `sequenceIndex` + `clientTimestampMs` per frame (never serialized with pixel bytes).
8. `StreamingFrameDecoder.java` — Incremental header pre-validator (`width`, `height`, frame count bounds, bomb rejection) & producer-consumer decoder feeding bounded lookahead `ArrayBlockingQueue<DecodedFrameSlot>(2)` + immediate downsample to $256 \times 256$ tensor buffers.
9. `DecodedFrameSlot.java` — `AutoCloseable` wrapper holding single uncompressed RGB buffer (`1280x720x3` max) + downsampled $256 \times 256$ ROI buffer with explicit `Arrays.fill((byte) 0)` wipe on close and masked `toString()`.
10. `DefaultStreamVerificationProvider.java` — `@Component` executing `CLIENT_SELF_CONSISTENCY_CHECK`, `SERVER_ENFORCED_CEREMONY_WINDOW` ($\le 10,000\text{ ms}$), SHA-256 byte equality hashing, perceptual SSIM/NCC sliding comparison, and signing via `UMD-ID-STREAM-VERIFICATION-V1`.
11. `StreamProvenanceBinaryCodec.java` — Canonical Big-Endian 19-token binary framing serializer (`UMD-ID-STREAM-VERIFICATION-V1` 29 ASCII bytes + formatVersion + 17 evidence fields, `Double.isFinite` checks, IEEE-754 doubles, epoch-ms timestamps).
12. `StreamProvenanceService.java` — (Pattern B-Typed chosen at Gate 0) Non-invasive oracle-free stream provenance orchestrator delegating typed `StreamEvidenceSigningPayload` signing/verification to `PadProvenanceKeyRegistry` (zero `byte[]` signing oracle) and enforcing atomic `V9` replay protection.

### 3.2 Passive PAD Signals & Provider Package (`uz.umd.id.biometric.pad.passive`)
13. `PassivePadProvider.java` — Additive SPI (`extends PadProvider`) declaring `Set<PassiveSignalCapability> getPassiveCapabilities()`.
14. `PassiveSignalCapability.java` — Enum (`FREQUENCY_MOIRE_ANALYSIS`, `OPTICAL_FLOW_HOMOGRAPHY`, `PHOTOMETRIC_REFLECTANCE`, `DEEP_LEARNING_MULTI_SCALE`).
15. `PassivePadOrchestrator.java` — `@Service` managing bounded `ExecutorService` (`pad-evaluator-pool`), hard synchronous timeouts (`200 ms` stream / `1500 ms` total PAD), `future.cancel(true)` resource teardown, `AutoCloseable` lifecycle cleanup, challenge binding validation, and version-pinned provider routing.
16. `SignalPassivePadProvider.java` — Track A `@Component` implementing `PassivePadProvider` (`PadCapability.PASSIVE_TEXTURE_2D`, `STREAM_INTEGRITY_ATTESTATION`) synthesizing 2D FFT, optical flow residuals, and photometric cues into signed `PadAssessmentResult` (`calibratedProbability = null`).
17. `dsp/Fft2DAnalyzer.java` — Hanning window + radix-2 2D FFT spectral energy & radial moiré peak detector on $256 \times 256$ luminance patches.
18. `dsp/OpticalFlowAnalyzer.java` — Dense/sparse motion vector tracking & 2D projective homography residual variance computation across decoded frame pairs.
19. `dsp/PhotometricReflectanceAnalyzer.java` — $YCbCr$ chrominance/luminance differential & specular hotspot analyzer with skin-tone-agnostic relative thresholds and quality limitation flags.
20. `model/OnnxPassivePadProvider.java` *(Track B Only — Deferred on `BLK-01`)* — Model loader verifying `modelArtifactSha256`, executing bounded off-heap ONNX Runtime inference (`AutoCloseable`), checking model revocation state, and applying calibrated Platt/isotonic mapping.

### 3.3 API Controller, Config, Persistence & Schema (Additive)
21. `uz/umd/id/biometric/pad/Stage43PadProperties.java` — `@ConfigurationProperties(prefix = "app.security.pad.stage43")` declaring timeouts (`1500ms`/`200ms`), `maxFrameWidth = 1280`, `maxFrameHeight = 720`, `maxFrames = 30`, `minFrames = 5`, `lookaheadCapacity = 2`, `maxPayloadBytes = 8_388_608`, `workerQueueSize = 50`.
22. `uz/umd/id/biometric/pad/Stage43PadConfig.java` — Bean wiring isolated per-instance `ThreadPoolExecutor` (`pad-evaluator-pool`, daemon threads, `2 * cores` capped at `16`, queue `50`, `AbortPolicy`) alongside PostgreSQL distributed tenant concurrency lease repository (`max 4` global active leases per tenant).
23. `uz/umd/id/biometric/pad/stream/PadStreamController.java` — Additive REST endpoints (e.g., `/api/v1/pad/stream/verify`, `/api/v1/pad/passive/evaluate`, gated strictly behind policy & authenticated context; NEVER issuing JWT sessions).
24. `uz/umd/id/dto/Stage43PadDtos.java` — Request/response DTOs exposing advisory status, raw score, explicit `calibratedProbability` (nullable), quality limitations, and signed evidence ID/signature — strictly no raw image strings or login tokens.
25. `uz/umd/id/exception/Stage43PadExceptionHandler.java` — Additive `@RestControllerAdvice` handling `MaxUploadSizeExceededException` / payload overflow -> HTTP `413`, worker rejection -> HTTP `503`, `TimeoutException` -> HTTP `504`, `StreamVerificationException` -> HTTP `400`/`401` (fail-closed, non-lockout).
26. `uz/umd/id/entity/StreamConsumedEvidence.java` & `uz/umd/id/repository/StreamConsumedEvidenceRepository.java` — Distributed single-use stream evidence nonce consumption entity/repository (`INSERT ... ON CONFLICT DO NOTHING`).
27. `backend/src/main/resources/db/migration/V9__stage_4_3_stream_verification.sql` — Additive migration creating `stream_consumed_evidence`, `pad_stream_ceremonies` (sub-second `clock_timestamp()` window), and `pad_stream_concurrency_leases` (cluster-wide tenant quota) with zero binary/BLOB columns.

### 3.4 Test & Profiling Inventory (`backend/src/test/java/uz/umd/id/biometric/pad/...`)
28. `StreamProvenanceBinaryCodecTest.java` (19-token serialization, 29-byte domain header, KAT vector check, delimiter-safety, endianness, float NaN checks).
29. `StreamingFrameDecoderTest.java` (header bounds, 720p cap, bomb rejection, `lookahead=2` backpressure, `AutoCloseable` byte zeroization).
30. `DefaultStreamVerificationProviderTest.java` (sequence continuity, timestamp jitter/uniformity, SHA-256 byte equality vs. 1-bit diff limits, SSIM frozen frames).
31. `PassiveSignalAnalyzersTest.java` (2D FFT synthetic moiré spectrum, rigid homography vs. parallax motion, photometric luminance tolerance & `QualityLimitation`).
32. `PostgresStreamProvenanceIntegrationTest.java` (real PostgreSQL 16 key rotation overlap, immediate revocation, atomic single-use `stream_consumed_evidence`, rollback-proof challenge consumption).
33. `Stage43AdversarialAndTimeoutIntegrationTest.java` (`413`/`503`/`504`, HTTP multipart overflow, cross-tenant replay `403`/`401`, expired ceremony window $>10,000\text{ ms}$, Passkey non-lockout, immutable `allow_face_standalone = false`).
34. `Stage43BurstLoadAndHeapProfilingTest.java` (`@Tag("load")`, 8–16 threads concurrent $720\text{p} \times 30$-frame bursts validating JFR heap delta, GC, latency p95, and zero leaks).

---

## 4. Tier 2 — Contested Integration Touchpoints (Requires Explicit Gate 0 Waiver)

These existing files CANNOT be touched under strict immutability, yet present concrete architectural decisions that Gate 0 MUST resolve before coding:

| Existing Repository File | Current Frozen Role | Why Touched / Tension Observed | Gate 0 Resolution Options |
| :--- | :--- | :--- | :--- |
| `PadProvenanceKeyRegistry.java` | Stage 4.2 Provenance Key Registry | Spec §6.2 defines additive `signStreamEvidence` / `verifyStreamEvidence` inside this class; `resolveKeyEntry`, `derive256BitKey`, and `computeHmac` are `private`. | **Gate 0 Recommendation (`Pattern B-Typed` Waiver):** Authorize purely additive typed capability methods (`signStreamVerification(StreamEvidenceSigningPayload)` / `verifyStreamVerificationSignature(...)`) with zero `byte[]` oracle and zero edits to Stage 4.2 methods. Exposing `decryptKeyMaterial` outside registry is rejected. |
| `ChallengeValidationService.java` | Stage 4.2 Challenge Service | Line 241–242 maps `verifyAndConsume` with binary ternary (`FACE_ENROLL ? ... : FACE_AUTH`), rejecting `CEREMONY_PAD (0x03)`; Line 126 quantizes `issued_at` to whole seconds (`nowEpochSec`) creating up to $999\text{ ms}$ skew against $10,000\text{ ms}$ ceiling. | **Option A (Zero Diff):** Stage 4.3 validates via `ChallengeWireCodec` + `ChallengeOriginValidator` + `ChallengeConsumptionService` directly (`consumeInIndependentTransaction` accepts any ceremony string!) and accounts for $1\text{s}$ issuance floor.<br>**Option B (Waiver):** Fix `CEREMONY_PAD` branch at line 241 cleanly. |
| `FaceBiometricService.java` & `FaceController.java` | Phase 0–3 / Stage 4.2 Face Auth | Currently JSON-only (`@RequestBody`) and `verifyAuthentication` immediately consumes `challengeReference`. Cannot host multipart 8 MB frames without modification. | **Stage 4.3 Recommendation (Zero Diff):** Keep JSON Face endpoints frozen; expose standalone additive Stage 4.3 `PadStreamController` endpoints for Track A verification, deferring unified multi-factor orchestration to Stage 4.4 Risk Fusion (or Gate 0 explicit integration scope). |
| `WebSecurityConfig.java` | Phase 0–3 HTTP Security | Permits `/api/v1/face/verification/**`; any unauthenticated pre-login Stage 4.3 challenge-bound endpoint (`/api/v1/pad/stream/verify`) would return 401/403 by Spring Security `.anyRequest().authenticated()` unless mapped. | **Option A:** Restrict Stage 4.3 verification in dev/pre-Stage 4.4 strictly to authenticated enrollment/playground users (`/api/v1/pad/**` requires JWT!).<br>**Option B (Waiver):** Authorize additive permit matcher if pre-auth verification calls it. |
| `backend/pom.xml` | Build Manifest | Lacks H.264/FFmpeg codec, OpenCV/landmark detector, ONNX Runtime, and FFT dependency. Also JDK `JPEGImageReader` relies on JDK-bundled JNI `libjavajpeg`. | Authorize Track A choice (`F02`: bespoke Pure Java baseline `SOF0` JPEG decoder OR explicit JDK-bundled `libjavajpeg` policy exception, plus custom Pure Java radix-2 FFT / optional `JTransforms`) and defer Track B (`onnxruntime`, FFmpeg/JavaCV). |
| `backend/src/main/resources/application.yml` | Runtime Config | Missing `spring.servlet.multipart.max-file-size` (Spring Boot defaults to `1 MB`, blocking $8\text{ MB}$ payloads) and `app.security.pad.stage43.*`. | Load properties via an additive `application-stage43.yml` / `@PropertySource` or authorize additive YAML block in `application.yml`. |

---

## 5. Tier 3 — Deferred / Out-of-Scope Files (Strictly Excluded in Stage 4.3)

* `frontend/components/FaceCameraScanner.tsx` & `frontend/lib/faceRecognition.ts` & `frontend/lib/api.ts`: Frontend multipart burst recording UI updates remain out of scope unless separately authorized after Track A endpoints stabilize.
* `PasskeyController.java`, `PasskeyService.java`, `AuthController.java`, `AuthService.java`: Strictly untouched.
* Any hypothetical Stage 4.4 (`RiskFusionEngine`) or Stage 4.5 (`allowFaceStandalone = true`) policy classes or switches: Strictly forbidden.
