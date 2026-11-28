# UMD ID — PHASE 4 / STAGE 4.3
# PROVIDER CONTRACTS & SPI INTEGRATION SPECIFICATION
## Service Provider Interfaces, Memory Lifecycles & Failure Semantics

**Document ID:** `PHASE_4_STAGE_4_3_PROVIDER_CONTRACTS`  
**Execution Mode:** STRICT ARCHITECTURE SPECIFICATION (DOCUMENTATION-ONLY)  
**Status:** **DESIGN PROPOSAL — PENDING INDEPENDENT ARCHITECTURE AUDIT**  
**Target:** UMD ID Biometric Platform — PAD Provider SPI Integration  
**Baseline Dependencies:** Stage 4.1 `PadProvider` SPI, Stage 4.2 Durable Provenance Key Registry  
**Mandatory Invariant:** Provider outputs are advisory only; zero authority to authorize sessions or issue tokens.

---

## 1. Executive Summary & SPI Compatibility Evaluation

### 1.1 Compatibility Assessment of Stage 4.1 SPI
The Stage 4.1 platform established the foundation for presentation attack detection via:
* `PadProvider`: Minimal evaluation SPI (`getDescriptor()`, `checkHealth()`, `evaluate()`).
* `PadAssessmentRequest`: Context-bound evaluation request (tenant, project, user, ceremony, session, challenge reference, consent, mode, payload).
* `PresentationPayload`: Ephemeral sensory buffer (`AutoCloseable`, best-effort zeroization).
* `PadAssessmentResult`: Comprehensive signed outcome record with raw score, calibrated probability, status, quality limitations, and HMAC provenance token.

**Compatibility Verdict: FULLY COMPATIBLE WITH NON-BREAKING SPECIALIZATION**
The existing Stage 4.1 SPI can support Stage 4.3 passive anti-spoofing and stream verification **without breaking existing contracts or requiring breaking changes**. 

Stage 4.3 achieves this by:
1. Retaining `PadProvider` as the unified base SPI.
2. Introducing specialized capability markers (`PadCapability.PASSIVE_TEXTURE_2D`, `STREAM_INTEGRITY_ATTESTATION`).
3. Designing domain-specific evaluation sub-interfaces (`PassivePadProvider`, `StreamVerificationProvider`) that extend or compose with `PadProvider`.
4. Utilizing `PresentationPayload` and typed media formats (`MediaFormat.VIDEO_FRAME_BURST`, `MediaFormat.STREAM_CHUNKS_H264`) for sensory input delivery.

---

## 2. Conceptual Contract Designs

> [!NOTE]
> The contracts presented below represent architectural design specifications for future Stage 4.3 implementation. In accordance with strict documentation mode, no Java source files are created or modified during this architecture phase.

### 2.1 Passive PAD Provider Contract (`PassivePadProvider`)
A specialized SPI contract for passive liveness and presentation attack analysis:

```java
public interface PassivePadProvider extends PadProvider {

    /**
     * Evaluates passive presentation attack indicators on facial media.
     * Guaranteed to execute within configured timeout (default 1500ms).
     *
     * @param request authoritative context and sensory payload
     * @return signed, immutable assessment result
     */
    @Override
    PadAssessmentResult evaluate(PadAssessmentRequest request);

    /**
     * Declares the specific passive sub-capabilities provided.
     */
    Set<PassiveSignalCapability> getPassiveCapabilities();
}
```

#### Supported Passive Signal Capabilities:
* `FREQUENCY_MOIRE_ANALYSIS`: 2D FFT, screen grid, and halftone raster analysis.
* `OPTICAL_FLOW_HOMOGRAPHY`: Dense motion vectors, planar rigid homography detection.
* `PHOTOMETRIC_REFLECTANCE`: Specular corneal glare and diffuse skin albedo consistency.
* `DEEP_LEARNING_MULTI_SCALE`: Convolutional or Vision Transformer spatio-temporal inference.

---

### 2.2 Stream Verification Provider Contract (`StreamVerificationProvider`)
A dedicated SPI contract for assessing video stream sequence, timing, and continuity:

```java
public interface StreamVerificationProvider {

    /**
     * Evaluates sequence numbering, server arrival timing, and frame duplication.
     *
     * @param request authoritative stream evidence and challenge context
     * @return verified stream integrity result
     */
    StreamVerificationResult verifyStream(StreamVerificationRequest request);

    /**
     * Returns provider descriptor including supported stream codecs and transport modes.
     */
    StreamProviderDescriptor getDescriptor();
}
```

---

### 2.3 Comprehensive Outcome & Status Taxonomies

To prevent ambiguous security interpretations, Stage 4.3 establishes a unified, strongly typed outcome taxonomy:

```
+---------------------------------------------------------------------------------------------------+
| PAD & STREAM ASSESSMENT OUTCOME TAXONOMY                                                          |
+-----------------------------+-----------------------------------+---------------------------------+
| BONA FIDE OUTCOMES          | ATTACK & SPOOF DETECTIONS         | DEGRADATION & SYSTEM FAILURES   |
| - PASSIVE_SIGNAL_ACCEPTED   | - SUSPICIOUS_PRESENTATION         | - INSUFFICIENT_EVIDENCE         |
| - STREAM_VERIFIED           | - STREAM_INTEGRITY_UNVERIFIED     | - PROVIDER_UNAVAILABLE          |
|                             | - EXPIRED_CHALLENGE_LIFETIME      | - PROVIDER_TIMEOUT              |
|                             | - DUPLICATE_ASSESSMENT_REPLAY     | - MALFORMED_PAYLOAD_FORMAT      |
+-----------------------------+-----------------------------------+---------------------------------+
```

#### Detailed Outcome Semantics:
1. `PASSIVE_SIGNAL_ACCEPTED`:
   * **Semantics:** Passive analysis observed expected anatomical and optical characteristics; no spoof artifacts were detected above threshold.
   * **Security Meaning:** Advisory signal indicating low passive attack risk. **Does not prove physical human life.**
2. `SUSPICIOUS_PRESENTATION`:
   * **Semantics:** Clear indicators of presentation attack detected (e.g., moiré peaks, planar homography, deep-model spoof classification).
   * **Security Meaning:** Strong evidence of presentation attack. Immediately rejected by biometric authentication policy.
3. `STREAM_INTEGRITY_UNVERIFIED`:
   * **Semantics:** Temporal or sequence invariants violated (e.g., non-monotonic sequence indices, identical bitwise frame duplication, negative time deltas).
   * **Security Meaning:** High probability of virtual camera injection, pre-recorded replay, or frame splicing.
4. `INSUFFICIENT_EVIDENCE`:
   * **Semantics:** Image quality, lighting, or resolution is too degraded to make an informed determination (e.g., severe underexposure, blur, face out of frame).
   * **Security Meaning:** Fail closed with user-actionable quality feedback.
5. `PROVIDER_UNAVAILABLE`:
   * **Semantics:** Configured provider daemon, microservice, or ONNX engine is offline or unreachable.
6. `PROVIDER_TIMEOUT`:
   * **Semantics:** Provider exceeded hard execution budget ($1500\text{ ms}$). Evaluation aborted.
7. `ASSESSMENT_EXPIRED`:
   * **Semantics:** Elapsed time between challenge issuance and evaluation exceeded maximum allowed window ($\Delta T > 10\text{s}$).

---

## 3. Resource Management, Memory Lifecycle & Execution Isolation

Biometric media processing involves substantial memory buffers and compute workloads. Strict operational boundaries are mandatory:

```
+---------------------------------------------------------------------------------------------------+
| RESOURCE LIFECYCLE & EXECUTION BOUNDARY                                                           |
+---------------------------------------------------------------------------------------------------+
| Caller (FaceBiometricService)                                                                     |
|   |                                                                                               |
|   | 1. Allocates PresentationPayload (Caller Retains Ownership)                                   |
|   | 2. Submits to Provider via CompletableFuture.supplyAsync(ExecutorService)                    |
|   v                                                                                               |
| Provider Sandbox (Isolated Thread Pool)                                                           |
|   | - Enforces Hard Execution Timeout (1500 ms)                                                   |
|   | - Accesses Buffer via getBufferReadOnly()                                                     |
|   | - Allocates Native/Direct Tensors in try-with-resources blocks                                |
|   | - Closes Native Inference Sessions (ORT Session / TensorRT Handle)                            |
|   v                                                                                               |
| Caller Cleanup                                                                                    |
|   | - Calls PresentationPayload.close() (Best-effort JVM byte-zeroization)                        |
|   | - Enforces GC Release of Ephemeral Buffers                                                    |
+---------------------------------------------------------------------------------------------------+
```

### 3.1 Input Ownership, Memory Zeroization & Bounded Streaming Decoding
* **Caller Ownership:** The calling service (`FaceBiometricService`) retains exclusive ownership of sensory memory buffers.
* **Ephemeral Scope:** Providers must never store persistent in-memory or on-disk references to input buffers.
* **Immediate Zeroization:** Upon completion or failure of the evaluation call, the caller invokes `payload.close()`, which executes `Arrays.fill(buffer, (byte) 0)`.
* **Zero Persistent Raw Storage:** Raw sensory frames, video clips, and decoded bitmaps are **never** persisted to the PostgreSQL database, object storage, or local filesystem.

### 3.2 Memory Sizing & Bounded Streaming Decoding (SEC-4.3-F05)
The platform establishes strict proposed architectural memory boundaries:
1. **Explicit Memory Tier Differentiation:**
   * **Encoded Payload Size:** Bounded to $\le 8\text{ MB}$ HTTP multipart body.
   * **Decoded Frame Memory:** Decoded $720\text{p}$ RGB bitmap ($1280 \times 720 \times 3\text{ bytes} = 2,764,800\text{ bytes} \approx \mathbf{2.76\text{ MB}}$ per frame). A 30-frame burst consumes $\approx \mathbf{82.94\text{ MB}}$ decimal before object headers and copies.
   * **Temporary Processing Buffers:** Downsampled $256 \times 256 \times 3$ model input tensors ($\approx 196.6\text{ KB}$ per frame).
   * **Provider Copies & Off-Heap Allocations:** Native direct ByteBuffers allocated for ONNX Runtime / TensorRT sessions.
   * **GPU VRAM Allocations:** GPU tensor memory managed within model execution handles.
   * **Concurrent Memory Budget:** Bounded worker pool ($2 \times \text{CPU cores}$, max 16 threads) with bounded queue (50 requests), preventing unbounded heap expansion.
2. **Mandatory Bounded Streaming Decoding:**
   * **Incremental Decoding:** Implementations must decode one frame at a time rather than holding all 30 decoded $720\text{p}$ bitmaps in memory simultaneously.
   * **Bounded Frame Queues:** Lookahead queue is capped at $\le 2$ frames.
   * **Backpressure & Cancellation:** If downstream inference is delayed, decoding halts. On $1500\text{ ms}$ timeout, worker threads are interrupted and uncompressed buffers are unreferenced.
   * **Safe Handling of Oversized Payloads:** Payloads containing frames $> 1280 \times 720$ or count $> 30$ are rejected at the HTTP gateway before full image decoding commences.
   * *Status Note:* These limits are proposed architecture constraints until implemented and load-tested.

### 3.3 Native Off-Heap Memory & Deep Learning Engine Cleanup
Model-based inference engines (e.g., ONNX Runtime, libtorch, TensorRT) allocate unmanaged off-heap memory:
* All direct memory buffers, native tensor handles, and inference contexts must be wrapped in `AutoCloseable` structures.
* Direct buffers must be explicitly released using platform cleaners or engine-specific allocators.
* In the event of a worker thread crash or timeout, the engine must release native GPU/CPU allocations without leaking memory.

### 3.4 Provider Timeout, Thread Isolation & Cancellation
* **Dedicated Worker Pool:** Provider evaluations execute within a dedicated, bounded thread pool (`pad-evaluator-pool`, max threads = $2 \times \text{CPU cores}$, bounded queue = 50).
* **Hard Synchronous Timeout:** If a provider does not return within $1500\text{ ms}$, the future is canceled (`future.cancel(true)`), triggering thread interruption.
* **Timeout Result:** The calling pipeline handles the timeout gracefully by returning `PadStatus.TIMED_OUT` and `FailureReasonCategory.TIMEOUT_EXCEEDED`, failing closed without hanging backend HTTP threads.

---

## 4. Provider Version Pinning, Duplicate Protection & Stream Provenance

### 4.1 Strict Version Pinning
To prevent silent configuration drift or untested algorithm changes:
* Tenant authentication policies pin authoritative provider versions:
  * `providerId`: e.g., `"uz.umd.pad.passive-multimodal.v1"`
  * `providerVersion`: e.g., `"1.0.0"`
  * `algorithmVersion`: e.g., `"spatiotemporal-moire-v1"`
  * `modelVersion`: e.g., `"vit-pad-2026.1"`
* If a provider instance registers with mismatched version numbers, the registry marks the provider as `UNAVAILABLE_VERSION_MISMATCH` and refuses routing.

### 4.2 Duplicate Assessment & Replay Protection
An attacker who observes a valid, signed `PadAssessmentResult` must never be able to replay that token in another session or ceremony:
1. **Cryptographic Binding:** The HMAC-SHA256 signature binds `tenantId`, `projectId`, `userId`, `ceremonyId`, `sessionId`, `challengeReference`, and `assessmentId`.
2. **Database Nonce Consumption (`pad_consumed_assessments`):**
   * Before accepting an assessment token, the backend executes an atomic database check against `pad_consumed_assessments`:
     ```sql
     INSERT INTO pad_consumed_assessments (assessment_id, provider_id, tenant_id, project_id, consumed_at, expires_at)
     VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, ?);
     ```
   * If a duplicate `assessment_id` is encountered, the unique primary key constraint triggers a collision, and the request is immediately aborted as `DUPLICATE_ASSESSMENT_REPLAY`.

### 4.3 Future Additive Stream Provenance Contract Design (SEC-4.3-F04)
The Stage 4.2 `PadProvenanceKeyRegistry` natively supports `signAssessment` with domain separator `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2`. As identified in Finding SEC-4.3-F04, a dedicated, strongly typed stream evidence contract is designed as a **future additive enhancement** for Stage 4.3 implementation:

1. **Proposed Additive SPI Signatures:**
   ```java
   // Future additive contract for PadProvenanceKeyRegistry in Stage 4.3 implementation:
   public byte[] signStreamEvidence(
           String providerId,
           String providerVersion,
           UUID tenantId,
           UUID projectId,
           UUID userId,
           UUID ceremonyId,
           String sessionId,
           String challengeReference,
           UUID streamEvidenceId,
           StreamIntegrityStatus integrityStatus,
           double verifiedFrameRateFps,
           int exactDuplicateCount,
           long maxTimestampGapMs,
           long minTimestampDeltaMs,
           double perceptualFrozenRatio,
           Instant serverReceiptTimestamp,
           int keyVersion);

   public boolean verifyStreamEvidence(StreamVerificationRequest request, StreamVerificationResult result);
   ```
2. **Design Specifications:**
   * **Domain Separation:** Explicit domain separator `UMD-ID-STREAM-VERIFICATION-V1` (29 ASCII bytes).
   * **Context Binding:** Full cryptographic binding of `tenantId`, `projectId`, `userId`, `sessionId`, `ceremonyId`, and `challengeReference`.
   * **Stream Metrics Bound:** Binds `streamEvidenceId`, `integrityStatus`, `verifiedFrameRateFps`, `exactDuplicateCount`, `maxTimestampGapMs`, `minTimestampDeltaMs`, `perceptualFrozenRatio`, and `serverReceiptTimestamp`.
   * **Key Lifecycle Reuse:** Reuses the Stage 4.2 AES-256-GCM envelope-wrapped master key infrastructure, key versioning, and overlapping rotation lifecycle.
   * **Replay & Cross-Tenant Defense:** Atomic single-use consumption in PostgreSQL; cross-tenant rejection enforced cryptographically via tenant-scoped HMAC.
   * **Non-Breaking Baseline Guarantee:** Does **not** modify existing Stage 4.2 classes or historical Flyway migrations. This design represents a future additive implementation dependency.

---

## 5. Failure Semantics & Fail-Closed Policy Matrix

| Scenario | System Behavior | HTTP Response | Audit Action | Security Outcome |
| :--- | :--- | :--- | :--- | :--- |
| **Bona Fide Presentation** | Returns `PASSIVE_SIGNAL_ACCEPTED` | `200 OK` (Proceeds to multi-factor policy) | Logged as Bona Fide | Success (Advisory signal passed) |
| **Spoof / Attack Detected** | Returns `SUSPICIOUS_PRESENTATION` | `401 Unauthorized` | Security Event: `PRESENTATION_ATTACK_DETECTED` | **Blocked** (Ceremony terminated) |
| **Frame Duplication / Splicing** | Returns `STREAM_INTEGRITY_UNVERIFIED` | `401 Unauthorized` | Security Event: `STREAM_INTEGRITY_VIOLATION` | **Blocked** (Ceremony terminated) |
| **Insufficient Quality / Blur** | Returns `INSUFFICIENT_EVIDENCE` | `400 Bad Request` | Quality Feedback to User | **Blocked** (User prompted to retry) |
| **Provider Timeout ($>1500\text{ms}$)** | Returns `PROVIDER_TIMEOUT` | `504 Gateway Timeout` | System Alert: Provider Latency | **Blocked** (Fail closed) |
| **Provider Daemon Down** | Returns `PROVIDER_UNAVAILABLE` | `503 Service Unavailable` | Critical Alert: PAD Provider Offline | **Blocked** (Fail closed) |
| **Forged Provenance Token** | Tag mismatch in `PadProvenanceKeyRegistry` | `401 Unauthorized` | Security Incident: Tampered Token | **Blocked** (Ceremony terminated) |
| **Replayed Assessment Token** | Primary key collision in `pad_consumed_assessments` | `401 Unauthorized` | Security Incident: Assessment Replay | **Blocked** (Ceremony terminated) |
| **Cross-Tenant Attack Attempt** | Tenant ID mismatch in challenge/token | `403 Forbidden` | Security Incident: Tenant Context Mismatch | **Blocked** (Immediate termination) |

### Non-Disruptive Fail-Closed Principle
> [!IMPORTANT]
> A presentation failure or provider error must terminate the **current ceremony session**, but must **never** trigger global account lockout across other factors (such as WebAuthn/FIDO2). An attacker sending spoofed video to a victim's account cannot cause a Denial of Service on the victim's primary credentials.
