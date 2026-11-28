# UMD ID — PHASE 4 / STAGE 4.1
# PAD PROVIDER SPI & CORE CONTRACTS
## Formal Interface & Data Contract Specification

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Phase**: PHASE 4 — Advanced Liveness & Presentation Attack Detection  
> **Stage**: STAGE 4.1 — PAD Provider SPI & Core Contracts  
> **Document Status**: **CANONICAL CONTRACT SPECIFICATION (DESIGN-ONLY — ZERO IMPLEMENTATION)**  
> **Execution Boundary**: Strict documentation-only mode. No Java source, TypeScript/JavaScript source, database schema, Flyway migrations, or AWS operations.  
> **Notice**: All code examples in this document are **ILLUSTRATIVE PSEUDOCODE** for architectural specification purposes only. No production or test source code has been created or modified.

---

## 1. Architectural Principles of Core Contracts

The presentation attack detection contracts are governed by five non-negotiable architectural axioms:

1. **Advisory Evidence Invariant**: The `PadProvider` interface evaluates physical and digital characteristics of presented media to estimate presentation attack probability. The provider contract **MUST NOT** decide authentication success, issue access tokens, or alter user account states.
2. **Score Semantics Disambiguation**: A raw scalar output produced by a PAD algorithm is an abstract metric, not a mathematical posterior probability. Scores must be accompanied by explicit `ScoreSemantics` and calibration metadata before being interpreted.
3. **Absence of Signal Invariant**: The absence or degradation of a sensory signal (e.g., occluded face, missing depth map, corrupted video frame) **MUST NEVER** be interpreted as a bona fide presentation. Missing data fails closed.
4. **Zero-Trust Input Boundary**: Providers must not be supplied with database credentials, cryptographic keys, user session tokens, or raw biometric template vectors unless explicitly authorized and architecturally isolated.
5. **Caller Buffer Ownership**: All input payloads (`PresentationPayload`) are transient memory references owned by the caller. Providers must not retain references to buffers beyond the synchronous execution of `evaluate()`.

---

## 2. Core SPI Interface: `PadProvider`

The primary SPI contract defining a Presentation Attack Detection provider. Pluggable engines (passive texture, active gesture, hardware attestation, external cloud proxies) implement this interface.

```java
/**
 * ILLUSTRATIVE PSEUDOCODE - NOT COMPILED / NOT IMPLEMENTED IN STAGE 4.1
 * 
 * Defines the vendor-agnostic Service Provider Interface (SPI) for
 * Presentation Attack Detection (PAD) engines within UMD ID.
 */
public interface PadProvider {

    /**
     * Returns the static, immutable descriptor describing the provider's
     * identity, supported capabilities, input formats, model versions,
     * and declared operational limitations.
     *
     * @return immutable PadProviderDescriptor
     */
    PadProviderDescriptor getDescriptor();

    /**
     * Executes an active health probe to evaluate whether the provider,
     * its underlying models, native libraries, and external resources
     * are operational and ready to process evaluations.
     *
     * @param context operational context for health inspection
     * @return structured health status metadata
     */
    PadProviderHealth checkHealth(PadHealthContext context);

    /**
     * Evaluates a sensory presentation payload against presentation attack
     * heuristics, neural models, or challenge-response verification.
     *
     * INVARIANT: This method must return purely descriptive biometric assessment
     * metadata. It MUST NOT perform user session authorization or access control.
     *
     * @param request the bounded assessment request containing sensory data and context
     * @return structured assessment result containing scores and metadata
     * @throws PadExecutionException if an unrecoverable provider failure occurs
     */
    PadAssessmentResult evaluate(PadAssessmentRequest request) throws PadExecutionException;
}
```

---

## 3. Provider Descriptor Contract: `PadProviderDescriptor`

The descriptor exposes the immutable identity, algorithmic capabilities, and operational limits of the provider.

### 3.1 Contract Fields

| Field Name | Type | Mandatory? | Description |
|---|---|---|---|
| `providerId` | `String` | Yes | Unique canonical identifier (e.g., `uz.umd.pad.active-gesture.v1`). |
| `providerVersion` | `String` | Yes | Semantic version of the provider wrapper code (`1.0.0`). |
| `algorithmVersion` | `String` | Yes | Identifier of the specific detection algorithm or architecture. |
| `modelVersion` | `String` | Conditional | Version of neural weights or model files (required for ML engines). |
| `calibrationVersion` | `String` | Conditional | Version of empirical threshold calibration table. |
| `providerConfigurationVersion` | `String` | Yes | Version of platform/tenant configuration schema governing provider execution. |
| `supportedCapabilities` | `Set<PadCapability>` | Yes | Declared capabilities (e.g., `PASSIVE_TEXTURE_2D`, `ACTIVE_GESTURE`). |
| `supportedInputFormats` | `Set<MediaFormat>` | Yes | Formats accepted by provider (`JPEG`, `PNG`, `H264_STREAM`). |
| `supportedEvaluationModes`| `Set<EvaluationMode>`| Yes | Modes supported (`SYNCHRONOUS_INLINE`, `ASYNCHRONOUS_BURST`). |
| `declaredLimitations` | `List<String>` | Yes | Explicit limitations (e.g., `UNSUPPORTED_UNDER_50_LUX`, `NO_INFRARED`). |

### 3.2 Illustrative Record Definition

```java
/**
 * ILLUSTRATIVE PSEUDOCODE - NOT COMPILED / NOT IMPLEMENTED IN STAGE 4.1
 */
public record PadProviderDescriptor(
        String providerId,
        String providerVersion,
        String algorithmVersion,
        String modelVersion,
        String calibrationVersion,
        String providerConfigurationVersion,
        Set<PadCapability> supportedCapabilities,
        Set<MediaFormat> supportedInputFormats,
        Set<EvaluationMode> supportedEvaluationModes,
        List<String> declaredLimitations
) {
    public PadProviderDescriptor {
        Objects.requireNonNull(providerId, "providerId must not be null");
        Objects.requireNonNull(providerVersion, "providerVersion must not be null");
        Objects.requireNonNull(algorithmVersion, "algorithmVersion must not be null");
        Objects.requireNonNull(providerConfigurationVersion, "providerConfigurationVersion must not be null");
        supportedCapabilities = Set.copyOf(supportedCapabilities);
        supportedInputFormats = Set.copyOf(supportedInputFormats);
        supportedEvaluationModes = Set.copyOf(supportedEvaluationModes);
        declaredLimitations = List.copyOf(declaredLimitations);
    }
}
```

---

## 4. Assessment Request Contract: `PadAssessmentRequest`

The request envelope bundles the sensory payload and contextual metadata required to execute an assessment.

### 4.1 Data Minimization and Privacy Boundaries

To prevent cross-layer contamination and comply with data minimization requirements:
- **PROHIBITED in Request**:
  - Raw cryptographic keys (KMS keys, data encryption keys).
  - Database credentials or connection objects.
  - Raw biometric template vectors (512-d feature vectors from `FeatureExtractor.java`).
  - Cleartext session tokens, JWTs, or passwords.
  - Raw unhashed challenge tokens (only cryptographic challenge reference hashes are permitted).

### 4.1.1 Cryptographic Request Binding vs. DTO Containment

The architecture strictly distinguishes between five conceptual levels of request security:

1. **DTO Field Containment (Non-Cryptographic)**: Merely placing `tenantId`, `projectId`, `ceremonyId`, or `userId` in a Java record envelope does NOT cryptographically bind those parameters. Any party with network access could alter or substitute unauthenticated fields.
2. **Server-Side Cryptographic Request Binding**: To enforce integrity, the server constructs a canonical representation of the request envelope and computes an authenticated binding (e.g., HMAC-SHA256 or digital signature) using a server-controlled key. This ensures the request parameters cannot be modified in flight between the application service and an out-of-process PAD engine.
3. **Authenticated Challenge References**: The `challengeReference` is not a plaintext nonce; it is the cryptographic digest (SHA-256) of an authoritative, server-generated single-use challenge tracked in PostgreSQL `auth_challenges`. The server verifies that the challenge reference matches the active ceremony context.
4. **Assessment Result Provenance**: The provider returns a `provenanceSignature` (or HMAC) computed over the normalized tuple `(assessmentId || requestId || tenantId || projectId || ceremonyId || challengeReference || status || rawScore)` using the provider's private signing key or registered shared secret. The server verifies this signature using the provider's registered public key.
5. **Replay Prevention & Single-Use Consumption**: Replay resistance is NOT delegated to the provider or client. It is enforced exclusively by the server executing an atomic in-database conditional transition (`consumeChallengeAtomically`), ensuring any challenge or derived assessment cannot be reused.

### 4.2 Metadata Requirement Matrix by Evaluation Mode

| Field Name | Type | Passive Inline | Active Challenge | Hardware Attestation | Offline Benchmark |
|---|---|---|---|---|---|
| `requestId` | `UUID` | Mandatory | Mandatory | Mandatory | Mandatory |
| `tenantId` | `UUID` | Mandatory | Mandatory | Mandatory | Mandatory |
| `projectId` | `UUID` | Mandatory | Mandatory | Mandatory | Mandatory |
| `userId` | `UUID` | Optional (Pseudonym) | Optional (Pseudonym) | Optional (Pseudonym) | Prohibited |
| `ceremonyId` | `UUID` | Mandatory | Mandatory | Mandatory | Prohibited |
| `sessionId` | `String` | Optional | Mandatory | Mandatory | Prohibited |
| `evaluationTimestamp` | `Instant` | Mandatory | Mandatory | Mandatory | Mandatory |
| `challengeReference`| `String` (Hash) | Prohibited | Mandatory | Mandatory | Prohibited |
| `consentAssertion` | `ConsentAssertion` | Mandatory | Mandatory | Mandatory | Mandatory |
| `requestedMode` | `EvaluationMode` | Mandatory | Mandatory | Mandatory | Mandatory |
| `presentationPayload`| `PresentationPayload`| Mandatory | Mandatory | Mandatory | Mandatory |

### 4.3 Illustrative Record Definition

```java
/**
 * ILLUSTRATIVE PSEUDOCODE - NOT COMPILED / NOT IMPLEMENTED IN STAGE 4.1
 */
public record PadAssessmentRequest(
        UUID requestId,
        UUID tenantId,
        UUID projectId,
        UUID userId,
        UUID ceremonyId,
        String sessionId,
        Instant evaluationTimestamp,
        String challengeReference,
        ConsentAssertion consentAssertion,
        EvaluationMode requestedMode,
        PresentationPayload presentationPayload
) {
    public PadAssessmentRequest {
        Objects.requireNonNull(requestId, "requestId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(evaluationTimestamp, "evaluationTimestamp must not be null");
        Objects.requireNonNull(consentAssertion, "consentAssertion must not be null");
        Objects.requireNonNull(requestedMode, "requestedMode must not be null");
        Objects.requireNonNull(presentationPayload, "presentationPayload must not be null");
    }
}
```

---

## 5. Assessment Result Contract: `PadAssessmentResult`

The result envelope conveys the structured, auditable outcome of the PAD assessment.

### 5.1 Result Fields & Invariants

| Field Name | Type | Mandatory? | Description & Invariant Rules |
|---|---|---|---|
| `assessmentId` | `UUID` | Yes | Unique ID identifying this specific assessment execution. |
| `providerId` | `String` | Yes | Matching the provider descriptor `providerId`. |
| `providerVersion` | `String` | Yes | Version of provider code executing assessment. |
| `algorithmVersion` | `String` | Yes | Version of algorithm used. |
| `modelVersion` | `String` | Conditional | Neural weights version (mandatory if ML-based). |
| `status` | `PadStatus` | Yes | Primary outcome status (`BONA_FIDE`, `ATTACK_DETECTED`, `INSUFFICIENT_QUALITY`, etc.). |
| `rawScore` | `Double` | Conditional | Raw scalar output from engine. **INVARIANT: NOT a probability.** |
| `scoreSemantics` | `ScoreSemantics` | Yes | Definition of score axis (e.g. `HIGHER_IS_BONA_FIDE`). |
| `calibratedProbability`| `Double` | Optional | Posterior $P(\text{bona fide})$ on $[0.0, 1.0]$. **Only valid if calibrated.** |
| `signalAvailability` | `SignalAvailability`| Yes | Assessment of sensory signal completeness. |
| `qualityLimitations` | `List<QualityLimitation>`| Yes | Identified sensory deficiencies (lighting, motion blur, occlusion). |
| `failureCategory` | `FailureReasonCategory`| Yes | Standardized error category if evaluation failed or rejected. |
| `evaluationTimestamp`| `Instant` | Yes | Server timestamp of completion. |
| `provenanceSignature`| `byte[]` | Optional | Cryptographic signature over result fields by provider HSM/key. |

### 5.2 Mandatory Mathematical & Semantic Invariants

1. **Non-Probability Rule**: A `rawScore` of `0.85` from an uncalibrated SVM or convolutional backbone **MUST NOT** be interpreted as an 85% probability of genuine liveness. The policy engine must map raw scores through validated calibration curves.
2. **Missing Signal Rule**: If `signalAvailability` is `INSUFFICIENT` or `MISSING`, `status` **MUST NOT** be `BONA_FIDE`. It must be classified as `INSUFFICIENT_QUALITY` or `ATTACK_DETECTED`.
3. **Fail-Closed Default**: If an internal error occurs during processing, `status` must be `PROVIDER_ERROR` and `failureCategory` set appropriately. It must never return a default passing score.

### 5.3 Illustrative Record Definition

```java
/**
 * ILLUSTRATIVE PSEUDOCODE - NOT COMPILED / NOT IMPLEMENTED IN STAGE 4.1
 */
public record PadAssessmentResult(
        UUID assessmentId,
        String providerId,
        String providerVersion,
        String algorithmVersion,
        String modelVersion,
        PadStatus status,
        Double rawScore,
        ScoreSemantics scoreSemantics,
        Double calibratedProbability,
        SignalAvailability signalAvailability,
        List<QualityLimitation> qualityLimitations,
        FailureReasonCategory failureCategory,
        Instant evaluationTimestamp,
        Map<String, String> evidenceMetadata,
        byte[] provenanceSignature
) {
    public PadAssessmentResult {
        Objects.requireNonNull(assessmentId, "assessmentId must not be null");
        Objects.requireNonNull(providerId, "providerId must not be null");
        Objects.requireNonNull(status, "status must not be null");
        Objects.requireNonNull(scoreSemantics, "scoreSemantics must not be null");
        Objects.requireNonNull(signalAvailability, "signalAvailability must not be null");
        Objects.requireNonNull(failureCategory, "failureCategory must not be null");
        Objects.requireNonNull(evaluationTimestamp, "evaluationTimestamp must not be null");
        qualityLimitations = qualityLimitations != null ? List.copyOf(qualityLimitations) : List.of();
        evidenceMetadata = evidenceMetadata != null ? Map.copyOf(evidenceMetadata) : Map.of();
    }
}
```

---

## 6. Supporting Enumerations & Data Structures

### 6.1 `PadCapability`
Defines specific presentation attack detection modalities supported by providers:
```java
public enum PadCapability {
    PASSIVE_TEXTURE_2D,           // High-frequency skin texture and moiré pattern analysis
    PASSIVE_DEPTH_ESTIMATION,     // Monocular or stereoscopic depth gradient estimation
    PASSIVE_INFRARED_SPECTRUM,    // Active NIR / shortwave IR reflectance
    ACTIVE_GESTURE_CHALLENGE,     // Random yaw, pitch, roll, eye blink prompts
    ACTIVE_COLOR_FLASH,           // Controlled screen photometric illumination reflection
    STREAM_INTEGRITY_ATTESTATION, // Client video stream frame rate and timestamp jitter analysis
    DEVICE_HARDWARE_ATTESTATION   // FIDO2 / Secure Enclave hardware sensor attestation
}
```

### 6.2 `MediaFormat`
Defines supported sensory payload encodings:
```java
public enum MediaFormat {
    IMAGE_JPEG,                   // Single compressed RGB frame
    IMAGE_PNG,                    // Single lossless RGB frame
    IMAGE_RAW_RGB24,              // Uncompressed interleaved 8-bit RGB byte buffer
    DEPTH_MAP_16BIT,              // 16-bit linear depth image (millimeter units)
    VIDEO_BURST_H264,             // Short temporal video sequence (e.g., 1.5s @ 30fps)
    VIDEO_FRAME_STREAM_MJPEG,     // Sequence of sequential JPEG frames with timestamps
    LANDMARK_COORDINATE_SERIES    // Temporal series of 68-point or 468-point facial meshes
}
```

### 6.3 `EvaluationMode`
Defines the execution paradigm for the assessment:
```java
public enum EvaluationMode {
    SYNCHRONOUS_INLINE,           // Fast passive check executed inline during auth request (<500ms)
    ASYNCHRONOUS_BURST,           // Multi-frame active challenge evaluated via streaming (<2000ms)
    OFFLINE_BENCHMARK             // Offline batch evaluation for ISO/IEC 30107 dataset calibration
}
```

### 6.4 `ScoreSemantics`
Eliminates ambiguity regarding the mathematical direction, scaling, and meaning of raw scores:

```java
public enum ScoreSemantics {
    HIGHER_IS_BONA_FIDE,          // Bounded [0.0, 1.0]: 1.0 = highly bona fide (genuine); 0.0 = severe presentation attack
    HIGHER_IS_ATTACK,             // Bounded [0.0, 1.0]: 1.0 = severe presentation attack; 0.0 = bona fide (genuine)
    LOG_ODDS_RATIO,               // Unbounded [-inf, +inf]: ln(P(bona fide) / P(attack))
    ARBITRARY_DISTANCE_METRIC     // Custom metric requiring provider calibration curve
}
```

#### Detailed Mathematical Specification of `LOG_ODDS_RATIO`

1. **Event Represented**: The log-odds ratio represents the natural logarithm of the odds of the presentation being a **bona fide presentation** versus a **presentation attack**:
   $$\text{score}_{\text{LOR}} = \ln \left( \frac{P(\text{bona fide} \mid \mathbf{x})}{P(\text{attack} \mid \mathbf{x})} \right) = \ln \left( \frac{P(\text{bona fide} \mid \mathbf{x})}{1 - P(\text{bona fide} \mid \mathbf{x})} \right)$$
2. **Sign Convention**:
   - $\text{score}_{\text{LOR}} > 0$: The sensory evidence favors a bona fide presentation ($P(\text{bona fide}) > 0.5$). Large positive values represent high confidence bona fide.
   - $\text{score}_{\text{LOR}} = 0$: Indifference threshold ($P(\text{bona fide}) = 0.5$). The model cannot distinguish between genuine presentation and attack.
   - $\text{score}_{\text{LOR}} < 0$: The sensory evidence favors a presentation attack ($P(\text{bona fide}) < 0.5$). Large negative values represent high confidence attack.
3. **Calibration Status**: A provider reporting `LOG_ODDS_RATIO` must declare whether the value is:
   - *Raw Logits*: Uncalibrated output from the final linear layer of a neural network before softmax/sigmoid.
   - *Calibrated Log-Odds*: Empirically calibrated using temperature scaling, Platt scaling, or isotonic regression against a held-out benchmark dataset.
4. **Prohibition of Direct Cross-Provider Comparison**: Scores (whether raw, distance, or log-odds) originating from different PAD providers **MUST NEVER** be directly compared, averaged, or fused without a validated common calibration procedure executed against the same reference dataset.
5. **Missing Calibration Metadata Fail-Closed Rule**: If calibration metadata (`calibrationVersion`) is missing, corrupted, or unverified for a provider, the platform **MUST NOT** silently generate a positive authentication result. The assessment must be flagged as uncalibrated and fail closed to `INSUFFICIENT_QUALITY` or `PROVIDER_ERROR`.

### 6.5 `PadStatus`
Primary discrete assessment state:
```java
public enum PadStatus {
    BONA_FIDE,                    // Evaluation completed: Presentation indicates genuine human
    ATTACK_DETECTED,              // Evaluation completed: Presentation attack instrument detected
    INSUFFICIENT_QUALITY,         // Evaluation aborted: Image quality too degraded to analyze
    PROVIDER_ERROR,               // Evaluation failed: Internal provider exception or crash
    TIMED_OUT                     // Evaluation failed: Execution exceeded latency budget
}
```

### 6.6 `FailureReasonCategory`
Standardized categorization of failure causes:
```java
public enum FailureReasonCategory {
    NONE,                         // Assessment succeeded without failure
    TIMEOUT_EXCEEDED,             // Provider latency budget exhausted
    PROVIDER_UNAVAILABLE,         // Engine offline, uninitialized, or circuit breaker tripped
    UNSUPPORTED_MEDIA_FORMAT,     // Submitted media format not accepted by provider
    POOR_LIGHTING_CONDITION,      // Under-exposed (<50 lux) or over-exposed (>10,000 lux)
    SEVERE_MOTION_BLUR,           // Frame velocity exceeds algorithmic blur tolerance
    PARTIAL_FACE_OCCLUSION,       // Face mask, hand, or object obscures critical landmarks
    MULTIPLE_FACES_PRESENT,       // More than one face detected in evaluation frame
    CHALLENGE_SEQUENCE_MISMATCH,  // Active challenge response out of temporal sequence
    PROVENANCE_CHECK_FAILED,      // Client signature or attestation token invalid
    INTERNAL_SYSTEM_EXCEPTION     // Unhandled exception caught by provider isolation sandbox
}
```

### 6.7 `PadProviderHealth`
Structured health status returned by health probes:
```java
public record PadProviderHealth(
        String providerId,
        HealthState state,
        long averageLatencyMs,
        double recentErrorRate,
        Instant lastEvaluatedAt,
        String operationalMessage
) {
    public enum HealthState {
        READY,                    // Fully functional, model weights loaded, ready for traffic
        DEGRADED,                 // Operational but experiencing elevated latency or partial error rate
        UNAVAILABLE,              // Offline, disconnected, or circuit breaker tripped
        MISCONFIGURED,            // Invalid configuration, missing model file, or license invalid
        UNSUPPORTED               // Hardware acceleration (GPU/NPU) or OS dependencies missing
    }
}
```

---

## 7. Presentation Payload & Ephemeral Memory Management

Raw video frames and sensory images are encapsulated in `PresentationPayload`:

### 7.1 Buffer Ownership & Lifecycle Governance

1. **Caller Ownership Invariant**: The caller (e.g., ingestion service or ceremony orchestrator) creates the underlying byte buffer and retains exclusive ownership throughout the evaluation lifecycle.
2. **Prohibition of Ownership Transfer**: Transfer of buffer ownership from caller to provider is **strictly prohibited** unless explicitly documented through an isolated asynchronous handoff contract. Providers receive read-only views for the synchronous duration of `evaluate()`. Providers MUST NOT retain references to the buffer after `evaluate()` returns.
3. **Derived Buffers & Intermediate Copies**: Any intermediate structures allocated during evaluation—such as native C++ OpenCV `cv::Mat` objects, decoded RGB24 raster bitmaps, resized image thumbnails, or normalized float tensors—are considered **derived biometric buffers**. Providers are strictly required to track, free, and best-effort zeroize all derived buffers before completing execution.
4. **Best-Effort Characterization of `Arrays.fill()`**: The zeroization performed in `PresentationPayload.close()` via `Arrays.fill(sensoryBuffer, (byte) 0)` is explicitly characterized as **best-effort zeroization within JVM heap boundaries**.
5. **JVM & Native Memory Realities**: The specification formally acknowledges that:
   - JVM garbage collection mechanics (object relocations across generational survivor spaces, Eden/Tenured promotion, and heap compaction) may leave transient memory remnants outside the current buffer reference.
   - Native off-heap allocations (direct NIO buffers, JNI native heap) reside outside standard JVM garbage collection and require explicit native deallocation (`free()` / `munmap()`).
   - OS-level virtual memory paging and CPU L1/L2/L3 cache lines may mirror sensory bytes temporarily.
6. **Zero Physical Erasure Claim**: **No guarantee of physical hardware erasure or forensic-grade sanitization is claimed or implied.** The memory lifecycle mitigates common software-level leaks (heap dumps, dirty memory reads, uninitialized buffer reuse), but does not defend against low-level physical memory acquisition attacks.

### 7.2 Illustrative Payload Class Definition

```java
/**
 * ILLUSTRATIVE PSEUDOCODE - NOT COMPILED / NOT IMPLEMENTED IN STAGE 4.1
 */
public final class PresentationPayload implements AutoCloseable {
    private final MediaFormat format;
    private final int width;
    private final int height;
    private final long captureTimestampMs;
    private byte[] sensoryBuffer;
    private boolean closed = false;

    public PresentationPayload(MediaFormat format, int width, int height, long timestamp, byte[] buffer) {
        this.format = format;
        this.width = width;
        this.height = height;
        this.captureTimestampMs = timestamp;
        this.sensoryBuffer = Objects.requireNonNull(buffer);
    }

    public synchronized byte[] getBufferReadOnly() {
        if (closed) throw new IllegalStateException("Payload buffer already closed and zeroized");
        return sensoryBuffer;
    }

    /**
     * Best-effort memory wipe to prevent plain-text biometric remnants in JVM heap.
     * Note: This does not guarantee physical hardware erasure.
     */
    @Override
    public synchronized void close() {
        if (!closed && sensoryBuffer != null) {
            Arrays.fill(sensoryBuffer, (byte) 0);
            sensoryBuffer = null;
            closed = true;
        }
    }
}
```

### 7.3 Caller Lifecycle Pattern
Every consumer of `PadProvider` must execute within a `try-with-resources` block:

```java
// ILLUSTRATIVE PATTERN:
try (PresentationPayload payload = new PresentationPayload(format, w, h, ts, rawBytes)) {
    PadAssessmentRequest request = new PadAssessmentRequest(..., payload);
    PadAssessmentResult result = padProvider.evaluate(request);
    // Process assessment result...
} // Payload buffer is guaranteed zeroized upon exiting block
```

---

## 8. Idempotency & Retry Contracts

1. **Strict Non-Retry on Attack Detection**: If a provider returns `PadStatus.ATTACK_DETECTED`, the caller **MUST NOT** retry the assessment with the same or modified frames within the same challenge ceremony. The ceremony challenge is burned immediately.
2. **Transient Infrastructure Retries**: Retries are permitted **ONLY** on infrastructure-level transport timeouts (`PadStatus.TIMED_OUT` or `PROVIDER_UNAVAILABLE`), provided the server-side challenge expiration window has not elapsed.
3. **Idempotency Key**: An assessment request is uniquely identified by the tuple `(tenantId, ceremonyId, requestId)`. Providers that cache intermediate state must ensure that submitting the exact same tuple produces an identical result without re-evaluating native models.
