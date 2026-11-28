# UMD ID — PHASE 4 / STAGE 4.3
# STREAM VERIFICATION SPECIFICATION
## Video Stream Continuity, Integrity & Client Trust Boundaries

**Document ID:** `PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION`  
**Execution Mode:** STRICT ARCHITECTURE SPECIFICATION (DOCUMENTATION-ONLY)  
**Status:** **DESIGN PROPOSAL — PENDING INDEPENDENT ARCHITECTURE AUDIT**  
**Target:** UMD ID Biometric Platform — Video Stream Ingestion & Verification Engine  
**Baseline Dependencies:** Phase 0–3 (Frozen), Stage 4.1 (Accepted), Stage 4.2 (Accepted)  
**Security Invariant:** Client-reported metadata is strictly untrusted. `allow_face_standalone = false` enforced.

---

## 1. Executive Summary & Core Objective

The **Stream Verification Subsystem** evaluates the continuity, temporal coherence, sequence integrity, and server-side correlation of video frames or frame bursts submitted during biometric enrollment or authentication ceremonies.

Its objective is to detect and reject:
1. Virtual camera software injection (e.g., OBS Virtual Camera, ManyCam, v4l2loopback).
2. Synthetic video stream piping and deepfake stream injection.
3. Pre-recorded video replays.
4. Frame duplication, reordering, truncation, and splicing attacks.
5. Inconsistent temporal progression and timestamp fabrication.

---

## 2. Browser Trust Boundaries & The Hardware Attestation Reality

### 2.1 The Untrusted Client Boundary
In modern client-server architectures, the client environment (web browser, mobile webview, or desktop container) must be modeled as **fully compromised or adversarial**:

```
+---------------------------------------------------------------------------------------------------+
| UNTRUSTED CLIENT DOMAIN (Attacker Controlled)                                                     |
| - Browser JavaScript Execution Engine (V8, SpiderMonkey)                                          |
| - Document Object Model (DOM) & Canvas Rendering Context                                         |
| - WebRTC MediaStream API & getUserMedia() Pipeline                                                |
| - Operating System Virtual Device Drivers (OBS, v4l2loopback, DirectShow Filters)                 |
| - System Clock & High-Resolution Timestamps (performance.now(), Date.now())                       |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  | Untrusted Network Transport (TLS)
                                                  v
+---------------------------------------------------------------------------------------------------+
| TRUSTED SERVER DOMAIN (Authoritative Backend)                                                     |
| - Spring Backend API Gateway & Request Context Filters                                            |
| - Challenge Validation Service (SEC-02 Signed Token Verification)                                 |
| - Stream Verification Engine (Temporal & Sequence Invariant Auditing)                             |
| - PadProvenanceKeyRegistry (Authoritative Provenance Signing)                                     |
| - PostgreSQL Database Clock (Authoritative Monotonic Clock)                                       |
+---------------------------------------------------------------------------------------------------+
```

### 2.2 Rejection of False Client-Side "Attestations"
> [!CRITICAL]
> **Biometric Security Reality:** A standard web browser running on commodity hardware **cannot** establish cryptographic provenance or physical authenticity for a video capture stream.

The following client-reported signals are **strictly advisory heuristics** and must **never** be treated as cryptographic proof of physical camera authenticity:
* **`MediaDeviceInfo.deviceId` & `label`:** Readily forged by browser extensions, modified Chromium builds, or virtual camera drivers mimicking hardware strings (e.g., reporting `"FaceTime HD Camera"`).
* **`MediaStreamTrack.getSettings()`:** Capabilities such as frame rate, resolution, and exposure can be trivially mocked in JavaScript.
* **Canvas Pixel Inspection:** Canvas operations execute entirely within user-space memory and can be fed pre-recorded or synthetic pixels.
* **Client Capture Timestamps (`captureTimestampMs`):** Subject to fabrication, skew, and manipulation.
* **HTTP `User-Agent` & Client Hints:** Trivial to spoof via standard HTTP request modifications.

**Hardware Attestation Stance:** Unlike WebAuthn/FIDO2—where hardware security modules (YubiKey, Apple Secure Enclave, Android Titan) possess factory-fused private keys for cryptographic attestation—standard consumer webcams and browser APIs have **no universal hardware-rooted attestation mechanism**. The UMD ID architecture strictly acknowledges this physical boundary and does **not** invent fictional client-side attestation claims.

---

## 3. Taxonomy of Evidence: Untrusted vs. Verifiable

To prevent security conflation, all evidence processed by the stream verification engine is formally categorized into four trust classes:

| Evidence Class | Source | Authority | Verification Mechanism | Example Data Fields |
| :--- | :--- | :--- | :--- | :--- |
| **Class I: Client-Reported** | Browser JS / Mobile App | **Zero Trust** (Untrusted) | `CLIENT_SELF_CONSISTENCY_CHECK` | `sequenceIndex`, `clientTimestampMs`, `clientReportedFps`, `deviceLabel`, `canvasResolution` |
| **Class II: Server-Observed** | Backend Network & Transport | **High Trust** (Authoritative) | `SERVER_RECEIPT_TIME` & OS metrics | `serverReceiptTimestamp`, `payloadByteSize`, `networkTransportProtocol`, `clientIpAddress` |
| **Class III: Independently Verifiable** | Mathematical & Signal Analysis | **Full Verification** | Algorithmic audit on server | `frameHashCollisions`, `temporalGaps`, `opticalFlowResiduals`, `ssimStructuralFreezing` |
| **Class IV: Cryptographically Authenticated** | Cryptographic Tokens | **Cryptographic Proof** | Key verification (HMAC / AES-GCM) | `challengeReference` (SEC-02 token), `provenanceSignature` (Stage 4.2 / 4.3 Key) |

### 3.1 Fundamental Trust Boundary Rules
1. **`sequenceIndex` is Untrusted:** Sequential client indices establish only client-submission consistency (`CLIENT_SELF_CONSISTENCY_CHECK`). An attacker piping synthetic video can trivially emit sequential integers ($0, 1, 2, \dots, N-1$). It does not prove physical capture sequence.
2. **`clientTimestampMs` is Untrusted:** Client timestamps cannot prove physical capture timing or camera exposure intervals. An attacker or virtual camera can fabricate arbitrary timestamps.
3. **`serverReceiptTimestamp` is Server-Observed:** `SERVER_RECEIPT_TIME` records the arrival time of the HTTP request payload at the backend API gateway. In burst mode (multipart batch submission), it establishes when the batch arrived; it does **not** establish when individual frames were physically captured by the image sensor.
4. **`SERVER_ENFORCED_CEREMONY_WINDOW` is Authoritative:** The server enforces a hard lifetime window ($\Delta T \le 10,000\text{ ms}$) between challenge issuance and payload receipt using the authoritative database/server clock.
5. **No Proof of Camera Authenticity:** Server-observed arrival ordering and client sequential indices do **not** prove physical camera authenticity or exclude virtual camera / synthetic stream piping.

---

## 4. Stream Evidence Specification & Frame Validation

### 4.1 Conceptual Stream Frame Data Model
A submitted stream burst consists of an ordered sequence of $N$ frames ($N \in [5, 30]$):

$$\mathcal{S} = \{ f_0, f_1, f_2, \dots, f_{N-1} \}$$

Each frame $f_i$ encapsulates:
* `sequenceIndex`: Integer $i \in [0, N-1]$ (**Client-generated, untrusted metadata**; audited via `CLIENT_SELF_CONSISTENCY_CHECK`).
* `clientTimestampMs`: Client-reported timestamp in milliseconds (**Client-generated, untrusted metadata**; audited via `CLIENT_SELF_CONSISTENCY_CHECK`).
* `frameDigest`: Cryptographic SHA-256 digest of the raw image bytes: $\mathcal{H}(f_i.\text{bytes})$ (Audited on server for exact byte-identical frame-holding).
* `frameWidth`, `frameHeight`: Frame dimensions in pixels (Restricted to maximum $1280 \times 720$).
* `imageBytes`: Ephemeral raw image buffer (e.g., JPEG, PNG, or raw NV21/YUV; subject to streaming decoding).

### 4.2 Server-Side Verification Checks

```mermaid
flowchart TD
    A["Receive Stream Evidence Payload"] --> B["Validate Structure & Resource Bounds"]
    B -->|Size Exceeded / Dim > 720p / N > 30| C["Reject: BAD_REQUEST (400)"]
    B -->|Structurally Valid| D["Step 1: Challenge Context Binding"]
    
    D --> E["Step 2: Sequence Number Monotonicity (CLIENT_SELF_CONSISTENCY_CHECK)"]
    E --> F["Step 3: Server Receipt & Lifetime Window (SERVER_ENFORCED_CEREMONY_WINDOW)"]
    F --> G["Step 4: Frame Duplication & Frozen-Frame Audit (Exact Hash vs SSIM)"]
    G --> H["Step 5: Timestamp Progression & Jitter Bounds (CLIENT_SELF_CONSISTENCY_CHECK)"]
    H --> I["Step 6: Resolution & Aspect Stability"]
    
    I -->|Any Hard Invariant Violated| J["Stream Status: STREAM_INTEGRITY_UNVERIFIED"]
    I -->|All Invariants Satisfied| K["Stream Status: STREAM_VERIFIED"]
    
    J --> L["Construct Server Evidence Record"]
    K --> L
    L --> M["Cryptographic Stream Provenance Signing (Additive Contract)"]
```

#### Step 1: Challenge Context Binding
The stream payload must be bound to a valid, unconsumed Stage 4.2 `challengeReference`:
* The challenge token must be validated against `ChallengeValidationService`.
* The challenge must match the active `tenantId`, `projectId`, `userId`, `ceremonyId`, and `sessionId`.
* The stream evidence must be rejected immediately if the challenge token has expired or has already been consumed.

#### Step 2: Sequence Number Monotonicity (`CLIENT_SELF_CONSISTENCY_CHECK`)
Frames must arrive with strictly increasing, gapless sequence indices:
$$f_{i}.\text{sequenceIndex} = i \quad \forall i \in [0, N-1]$$
* If $f_{i+1}.\text{sequenceIndex} \ne f_{i}.\text{sequenceIndex} + 1$, the stream is rejected (`FRAME_SEQUENCE_DISCONTINUITY`).
* **Security Scope:** This check verifies *internal client-submission consistency*. It confirms that the client transport layer did not drop or reorder packets in transit. It does **not** prove that physical camera frames were captured in that sequence or that frames were not pre-recorded.

#### Step 3: Server Receipt Lifetime & Ingestion Window (`SERVER_ENFORCED_CEREMONY_WINDOW`)
* Let $T_{\text{issued}}$ be the server database timestamp when the challenge was created.
* Let $T_{\text{received}}$ be the authoritative `SERVER_RECEIPT_TIME` recorded upon full receipt of the payload.
* The total elapsed duration must satisfy:
  $$0 < (T_{\text{received}} - T_{\text{issued}}) \le \Delta T_{\text{max\_ceremony}}$$
  Where $\Delta T_{\text{max\_ceremony}}$ is configured per policy (default: 10,000 ms).
* If $T_{\text{received}} - T_{\text{issued}} > \Delta T_{\text{max\_ceremony}}$, the stream is rejected as `EXPIRED_CHALLENGE_LIFETIME`.
* **Security Scope:** `SERVER_RECEIPT_TIME` establishes the arrival time of the batch request. It bounds the total time an attacker has to compute or synthesize a response, but does not measure individual frame sensor exposure intervals.

#### Step 4: Frame Duplication & Frozen-Frame Audit (Exact Hash vs. Perceptual Similarity)
Adversarial injection tools frequently replay static loops or stall on single frames when synthetic generators cannot render in real-time. The server distinguishes exact bitwise duplication from perceptual similarity:

1. **Exact Bitwise Duplication via SHA-256 Hashing:**
   $$\mathcal{H}(f_i) == \mathcal{H}(f_j) \implies \text{EXACT\_DUPLICATE\_FRAME\_DETECTED}$$
   * **What it Detects (Exact Payload Equality):** SHA-256 equality establishes only byte-identical payload equality. It does not establish why the payloads are identical; identical payloads may result from repeated client submissions, cached frames, static scenes, or software generator stalls. Sensor noise may make independently captured physical camera frames differ, but this is not an unconditional guarantee.
   * **What it CANNOT Detect (Replay Limitations):**
     * **Re-encoded Video Replay:** When an attacker replays a recorded video file (e.g., MP4/WebM of a victim), every frame naturally exhibits distinct image content, sensor noise patterns, and video codec compression macroblocks. Consequently, $f_0, f_1, \dots, f_{N-1}$ will typically yield distinct SHA-256 digests. Crucially, different payload hashes do not establish that frames are live or authentic. Therefore, SHA-256 frame hashing alone is not a reliable general video replay detector, as it cannot differentiate between authentic live continuous motion and re-encoded multi-frame video replays.
     * **Cropped, Resized, or Recompressed Frames:** Any spatial transform or re-encoding alters pixel values, producing a completely different digest.
     * **Trivial Evasion:** A single-bit payload change (e.g. flipping 1 bit in a corner pixel or injecting random pseudo-noise) produces a completely different digest with overwhelming probability ($1 - 2^{-256}$).
     * **No Proof of Authenticity:** Cryptographic hash inequality does **not** prove physical capture authenticity.
2. **Perceptual Near-Duplication (Structural Similarity):**
   * Compute Normalized Cross-Correlation (NCC) or Structural Similarity Index (SSIM) across consecutive frames.
   * If $> 30\%$ of frames exhibit $\text{SSIM} > 0.998$ under non-static facial positions, flag as `FROZEN_FRAME_SUSPICION`.
   * **Limitation:** Cooperative users sitting very still under dim lighting may exhibit high SSIM; treated as an advisory risk signal, not an absolute cutoff.
3. **Temporal Motion Consistency:**
   * Optical flow and landmark tracking evaluate non-rigid micro-motion (involuntary blinks, saccades) to distinguish living motion from static planar holds.
4. **Summary of Detection Boundaries:**
   * Exact hash comparison = **Byte-identical frame-holding / stall detector**.
   * Perceptual SSIM = **Structural freeze / loop heuristic**.
   * Optical flow = **Non-rigid vs. planar rigid motion heuristic**.
   * Universal Replay Prevention = **Impossible with passive stream checks alone; replay mitigation relies on a multi-layered defense combining Stage 4.2 active challenge-response correlation and multi-modal passive PAD, though no single technique provides an unconditional guarantee**.

#### Step 5: Timestamp Progression and Jitter Bounds (`CLIENT_SELF_CONSISTENCY_CHECK`)
Although client timestamps are untrusted, their internal delta characteristics can reveal synthetic injection:
* Let $\Delta t_i = f_{i}.\text{clientTimestampMs} - f_{i-1}.\text{clientTimestampMs}$.
* **Negative or Zero Delays:** $\Delta t_i \le 0$ violates arrow-of-time physics ($\text{TIMESTAMP\_RETROGRESSION}$).
* **Excessive Gaps:** $\Delta t_i > 2,000\text{ ms}$ indicates catastrophic transmission stall or video splicing.
* **Synthetic Precision Artifacts:** Real hardware capture timers exhibit natural clock jitter ($5–15\text{ ms}$). Exactly uniform timestamps ($\Delta t_i = 33.3333\text{ ms}$ across all 30 frames with zero jitter) strongly indicate pre-rendered video file playback.

#### Step 6: Resolution and Aspect Ratio Stability
Every frame in the sequence must maintain identical pixel width, height, and color encoding:
$$\{f_i.\text{width}, f_i.\text{height}\} = \{f_0.\text{width}, f_0.\text{height}\} \quad \forall i \in [1, N-1]$$
Mid-stream resolution or aspect changes indicate scene switching, virtual camera reconfiguration, or video concatenation attacks.
Maximum allowed frame resolution is bounded to $1280 \times 720$ (720p).

---

## 5. Canonical Server-Side Evidence Record

To ensure non-repudiation, auditability, and tamper-evident storage, the Stream Verification engine produces a canonical, structured evidence record.

### 5.1 Evidence Record Schema
```
CanonicalStreamEvidenceRecord:
  - recordId: UUID (Authoritative Database Key)
  - tenantId: UUID (Strict Tenant Scope)
  - projectId: UUID (Strict Project Scope)
  - userId: UUID (Nullable for Pre-Auth Ceremonies)
  - sessionId: String (Bound Session Context)
  - ceremonyId: UUID (Biometric Ceremony Reference)
  - challengeReference: String (SEC-02 Signed Token Hash)
  - serverReceiptTimestamp: Instant (PostgreSQL Authoritative Clock)
  - frameCount: Integer (Total Frames Evaluated)
  - verifiedFrameRateFps: Double (Calculated Server Ingestion Rate)
  - streamIntegrityStatus: StreamIntegrityStatus (Enum)
  - detectedAnomalies: List<StreamAnomalyCategory>
  - exactDuplicateCount: Integer
  - maxTimestampGapMs: Long
  - minTimestampDeltaMs: Long
  - perceptualFrozenRatio: Double
  - provenanceSignature: byte[] (HMAC-SHA256 from Stage 4.2 Registry)
```

### 5.2 Stream Integrity Status Outcomes
* **`STREAM_VERIFIED`:** All structural, temporal, and sequence checks passed. Evidence is considered consistent and forwarded to PAD inference.
* **`STREAM_INTEGRITY_UNVERIFIED`:** Fatal anomaly detected (e.g., bitwise duplicate frames, sequence index gaps, negative time delta). Evidence rejected; PAD evaluation aborted.
* **`STREAM_QUALITY_DEGRADED`:** High network jitter or frame drops detected, but no malicious tampering proven. Advisory flag passed to risk engine.
* **`STREAM_EXPIRED`:** Server receipt timestamp exceeded ceremony lifetime window.

---

## 6. Cryptographic Provenance Integration (Future Additive Contract Design)

### 6.1 Architectural Context & Stage 4.2 Baseline
The Stage 4.2 Durable PAD Provenance Key Registry (`PadProvenanceKeyRegistry`) manages envelope-wrapped HMAC-SHA256 signing keys and provides authoritative provenance signatures for `PadAssessmentResult` using domain separator `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2`.

As confirmed during the Stage 4.3 Independent Architecture Audit (Finding SEC-4.3-F04), `PadProvenanceKeyRegistry` does **not** currently expose a native stream verification signing method. During Stage 4.3 implementation, an **additive, backward-compatible extension** will be introduced to support typed stream verification without modifying frozen Stage 4.2 logic.

### 6.2 Future Additive Method Specification
```java
// Future additive method to be added to PadProvenanceKeyRegistry in Stage 4.3 implementation:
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

### 6.3 Dedicated Domain Separation & Canonical Binary Serialization
* **Domain Separator:** `UMD-ID-STREAM-VERIFICATION-V1` (29 ASCII bytes).
* **Cryptographic Binding (19 Ordered Big-Endian Framing Elements: 2 Header Tokens + 17 Evidence Fields):**
  1. 4-byte int length (`29`) + 29-byte ASCII domain separator (`"UMD-ID-STREAM-VERIFICATION-V1"`).
  2. 4-byte int AAD format version (`1`).
  3. 16-byte raw Big-Endian UUID `streamEvidenceId`.
  4. 16-byte raw Big-Endian UUID `tenantId`.
  5. 16-byte raw Big-Endian UUID `projectId`.
  6. 16-byte raw Big-Endian UUID `userId` (or 16 zero-bytes if unassigned).
  7. 16-byte raw Big-Endian UUID `ceremonyId`.
  8. 4-byte length-prefixed `sessionId` UTF-8 string.
  9. 4-byte length-prefixed `challengeReference` SHA-256 hex digest string (64 lowercase hex chars).
  10. 4-byte length-prefixed `providerId` UTF-8 string.
  11. 4-byte length-prefixed `providerVersion` UTF-8 string.
  12. 4-byte int ordinal for `StreamIntegrityStatus`.
  13. 8-byte double IEEE-754 `verifiedFrameRateFps` (`Double.isFinite`, `-0.0` normalized to `+0.0`).
  14. 4-byte int `exactDuplicateCount`.
  15. 8-byte long `maxTimestampGapMs`.
  16. 8-byte long `minTimestampDeltaMs`.
  17. 8-byte double IEEE-754 `perceptualFrozenRatio` (`Double.isFinite`, `-0.0` normalized to `+0.0`).
  18. 8-byte long epoch-millisecond `serverReceiptTimestamp`.
  19. 4-byte int `keyVersion`.
* **Replay Protection:** Atomic single-use insertion into PostgreSQL table `pad_consumed_assessments` (or dedicated `stream_consumed_evidence`) ensures single-use nonce consumption.
* **Cross-Tenant Isolation:** Enforced cryptographically by binding `tenantId` and `projectId` directly into the HMAC digest.
* **Stage 4.2 Compatibility:** Existing Stage 4.2 `signAssessment` remains untouched. Existing Flyway migrations V1–V8 remain frozen.

---

## 7. Operational Limits, Memory Sizing & Bounded Streaming Decoding

### 7.1 Proposed Operational Constraints
To prevent denial-of-service and memory exhaustion vulnerabilities (Finding SEC-4.3-F05), Stage 4.3 enforces strictly bounded resource parameters:

| Parameter | Proposed Architectural Constraint | Absolute Rejection Boundary | Rationale |
| :--- | :--- | :--- | :--- |
| **Maximum Frame Resolution** | $1280 \times 720\text{ (720p)}$ | $> 1280 \times 720$ (Rejected 400) | Limits per-frame uncompressed memory to $2.76\text{ MB}$ |
| **Minimum Frame Resolution** | $480 \times 360$ | $< 240 \times 240$ (Rejected 400) | Ensures sufficient spatial resolution for landmarking |
| **Burst Frame Count ($N$)** | $15–30\text{ frames}$ | $> 30\text{ frames}$ (Rejected 400) | Caps total burst decoded memory to $\le 82.94\text{ MB}$ |
| **Encoded Payload Size** | $\le 8\text{ MB}$ | $> 15\text{ MB}$ (HTTP 413) | Bounded HTTP multipart request body |
| **Max Ceremony Window ($\Delta T$)** | $10,000\text{ ms}$ | $> 15,000\text{ ms}$ (Rejected 400) | Limits pre-recorded replay computation window |
| **Max Evaluation Timeout** | $1500\text{ ms}$ | $1500\text{ ms}$ (Hard cancel) | Prevents thread pool starvation |

### 7.2 Explicit Memory Distinction & Sizing Calculations
The architecture strictly distinguishes the memory tiers involved in stream evaluation:
1. **Encoded Request Payload Size:** Maximum $8\text{ MB}$ compressed (JPEG/H.264/WebM bytes transferred over HTTP).
2. **Decoded Frame Memory (Raw Uncompressed RGB Bitmap):**
   * Single $720\text{p}$ frame: $1280 \times 720 \times 3\text{ bytes} = 2,764,800\text{ bytes} \approx \mathbf{2.76\text{ MB}}$ (decimal).
   * 30 frames ($N=30$): $30 \times 2,764,800\text{ bytes} = 82,944,000\text{ bytes} \approx \mathbf{82.94\text{ MB}}$ (decimal), before object headers and buffer copies.
   * *(Note: In contrast, $1080\text{p}$ at 60 frames would consume $> 373.2\text{ MB}$ per request, which under 8 concurrent threads would consume $\approx 3.0\text{ GB}$ of heap, risking OOM crashes).*
3. **Temporary Processing Buffers:** Downsampled $256 \times 256 \times 3$ normalized neural network input tensors ($\approx 196.6\text{ KB}$ per frame).
4. **Provider Copies & Off-Heap Allocations:** Native direct ByteBuffers allocated for ONNX Runtime / TensorRT sessions.
5. **GPU VRAM Memory:** Dedicated GPU tensor buffers managed by the inference runtime.
6. **Concurrent Request Budget:** Bounded worker pool ($2 \times \text{CPU cores}$, max 16 threads) with bounded queue (50 requests), limiting total peak concurrency heap allocation.

### 7.3 Bounded Streaming Decoding Architecture
> [!CRITICAL]
> **Streaming Decoding Mandate:** Implementations must **not** decode all 30 frames into memory simultaneously. Full-burst retention of 30 raw $720\text{p}$ frames would consume $30 \times 2,764,800\text{ bytes} \approx 82.94\text{ MB}$ of heap per thread, which is strictly prohibited.

The stream processing pipeline enforces:
1. **Incremental Streaming Decoding:** The decoder processes one frame at a time from the multipart stream.
2. **Immediate Downsampling & Feature Extraction:** Each frame is decoded, evaluated for optical flow / landmarking, downsampled to model input tensor dimensions ($256 \times 256 \times 3 \approx 0.20\text{ MB}$), and its raw $720\text{p}$ bitmap ($2.76\text{ MB}$) is immediately unreferenced or zeroized.
3. **Bounded Frame Queues & Lookahead Semantics:**
   * Decoders operate with a maximum lookahead buffer queue of $\le 2$ frames.
   * *Queue Semantics:* The lookahead queue (up to 2 pre-decoded frames) **excludes** the currently processed active frame. Therefore, at any instant, at most **3 uncompressed frames are in flight** simultaneously (1 active decoding/inference frame + up to 2 queued lookahead frames).
   * *Working Memory Derivation & Classification:*
     - **Calculated:** 3 raw $720\text{p}$ RGB bitmaps: $3 \times 1280 \times 720 \times 3\text{ bytes} = 8,294,400\text{ bytes} \approx \mathbf{8.29\text{ MB}}$ decimal ($7.91\text{ MiB}$). (Even 2 raw frames require $5.53\text{ MB}$, precluding any sub-5 MB raw bitmap guarantee).
     - **Calculated:** Downsampled model input tensors ($256 \times 256 \times 3 \times [1 \dots 4]\text{ bytes}$ uint8/float32): $\approx \mathbf{0.20–0.79\text{ MB}}$ ($0.19–0.75\text{ MiB}$).
     - **Estimated Assumption:** Native decoder contexts (scanline buffers, color conversion arrays): estimated at $\approx \mathbf{1.00–2.00\text{ MB}}$ per thread (unmeasured estimate pending runtime profiling).
     - **Estimated Assumption:** JVM object overhead, coordinate landmark arrays, and GC headroom: estimated at $\approx \mathbf{0.50–1.00\text{ MB}}$ per thread (unmeasured estimate pending runtime profiling).
     - **Calculated Working-Set Range:** Under these assumptions, the arithmetic working-set sum is $\approx \mathbf{9.99–12.08\text{ MB}}$ per thread (lower: $8.29 + 0.20 + 1.00 + 0.50 = 9.99\text{ MB}$; upper: $8.29 + 0.79 + 2.00 + 1.00 = 12.08\text{ MB}$).
   * *Projected Memory Reduction:* Compared to theoretical full-burst retention of 30 raw frames ($82.94\text{ MB}$), this bounded streaming architecture provides a calculated theoretical reduction of $\approx \mathbf{85.4\%–88.0\%}$ (and $90.0\%$ on raw in-flight bitmaps alone). These figures represent architectural projections and engineering estimates; actual heap usage must be empirically verified via memory profiling during load testing.
4. **Backpressure & Flow Control:** If downstream inference or landmarking is delayed, backpressure halts decoding at the 2-frame lookahead queue boundary.
5. **Cancellation on Timeout:** If execution exceeds $1500\text{ ms}$, the worker thread is interrupted, uncompressed buffers are unreferenced, and native tensor sessions are closed.
6. **Oversized Payload Rejection:** Any stream containing frames $> 1280 \times 720$ or count $> 30$ is rejected at the HTTP gateway before full image decoding commences.
