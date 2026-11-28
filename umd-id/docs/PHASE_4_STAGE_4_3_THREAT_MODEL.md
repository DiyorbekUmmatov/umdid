# UMD ID — PHASE 4 / STAGE 4.3
# PASSIVE PAD & STREAM VERIFICATION THREAT MODEL
## Attack Surface Analysis, Threat Catalog & Mitigation Matrix

**Document ID:** `PHASE_4_STAGE_4_3_THREAT_MODEL`  
**Execution Mode:** STRICT ARCHITECTURE SPECIFICATION (DOCUMENTATION-ONLY)  
**Status:** **DESIGN PROPOSAL — PENDING INDEPENDENT ARCHITECTURE AUDIT**  
**Target:** UMD ID Biometric Platform — Security Architecture  
**Baseline Dependencies:** Phase 0–3 (Frozen), Stage 4.1 (Accepted), Stage 4.2 (Accepted)  
**Security Invariant:** Defense-in-depth posture. `allow_face_standalone = false` strictly enforced.

---

## 1. Threat Modeling Methodology & Attacker Profiles

### 1.1 Methodology
This threat model applies the **STRIDE** methodology (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) tailored to biometric Presentation Attack Detection (ISO/IEC 30107) and streaming video ingestion.

### 1.2 Attacker Profiles & Capabilities
* **Attacker A — Remote Script Kiddie / Casual Attacker:** Uses commodity software (OBS Virtual Camera, pre-recorded webcam MP4s, printed photos held up to camera) over standard web interfaces.
* **Attacker B — Sophisticated Fraudster / Commercial Presentation Attacker:** Possesses high-resolution 4K screens, professional 3D latex/silicone masks, modified browser binaries (Chromium fork hooking `getUserMedia`), and real-time deepfake pipelines (e.g., DeepFaceLive).
* **Attacker C — Malicious Tenant / Insider Threat:** Controls a legitimate tenant environment on the UMD ID SaaS platform; attempts cross-tenant record transplantation, credential harvesting, or model poisoning.
* **Attacker D — Network-Positioned Adversary (Man-in-the-Middle):** Controls network transport (e.g., public Wi-Fi, malicious proxy) to inject, reorder, delay, or replay video packets.

---

## 2. Threat Catalog & Detailed Analysis

---

### THREAT 01: Pre-Recorded Video Replay via Physical Display
* **STRIDE:** Spoofing
* **Attacker Capability:** High-resolution digital display (iPad Pro, 4K OLED monitor) held in front of the camera, replaying a victim's recorded video.
* **Preconditions:** Attacker possesses a video recording of the legitimate user.
* **Security Impact:** False acceptance of unauthorized user (Impersonation).
* **Mitigation:**
  1. Multi-modal 2D FFT detects screen subpixel harmonics, moiré interference, and refresh rate banding.
  2. Photometric reflection analysis detects unnatural specular screen glare and absence of 3D facial subsurface scattering.
  3. Optical flow detects rigid planar motion homography when the screen is moved.
  4. Server-controlled active challenges (Stage 4.2) require dynamic micro-responses that pre-recorded videos cannot easily fulfill.
  5. *Crucial Distinction (SEC-4.3-F01):* SHA-256 frame hashing alone is not a reliable general video replay detector, as replayed frames typically have distinct image compositions and distinct hashes; different hashes do not prove authenticity. Replay mitigation relies on multi-layered defense combining Stage 4.2 active challenges, optical flow, and photometric analysis.
* **Detection Limitations:** High-DPI screens ($>450\text{ PPI}$) viewed from $>60\text{ cm}$ minimize moiré; ambient lighting can wash out specular glare.
* **Residual Risk:** Low when active challenges (Stage 4.2) are combined with passive PAD; Moderate if passive PAD is evaluated in isolation.

---

### THREAT 02: Virtual Camera & Software Stream Injection
* **STRIDE:** Spoofing / Tampering
* **Attacker Capability:** Software virtual camera driver (e.g., OBS Virtual Camera, v4l2loopback, DirectShow filter) pipes synthetic video directly into the browser's `getUserMedia()` API.
* **Preconditions:** Attacker executes software on the local client machine.
* **Security Impact:** Bypasses physical camera requirements entirely; injects synthetic or edited video.
* **Mitigation:**
  1. Server audits frame sequence continuity, timestamp jitter, and bitwise duplicate hashes.
  2. Sensor noise characteristics: Sensor noise may make independently captured physical camera frames differ, but this is not an unconditional guarantee; software streams or stalls may output identical frames.
  3. Server enforces active challenge response within tight execution windows ($\Delta T \le 10\text{s}$).
* **Detection Limitations:** A normal web browser cannot cryptographically verify physical camera authenticity (no hardware-rooted attestation). High-end injection tools can simulate synthetic camera noise.
* **Residual Risk:** Moderate. Virtual camera detection is heuristic; absolute mitigation relies on server active challenges and out-of-band passkey factors (FIDO2).

---

### THREAT 03: Real-Time Deepfake / Neural Face Reenactment Injection
* **STRIDE:** Spoofing
* **Attacker Capability:** GPU-accelerated neural face swap (e.g., DeepFaceLive, SimSwap, LivePortrait) driving an avatar in real time to respond to challenges.
* **Preconditions:** Attacker possesses source facial imagery of the victim and high-end consumer GPU hardware (NVIDIA RTX 3080+).
* **Security Impact:** Generates novel facial poses and expressions in real time, attempting to defeat both active challenges and passive PAD.
* **Mitigation:**
  1. Deep learning passive models trained on boundary blending artifacts, temporal warping distortions, and GAN/diffusion noise spectra.
  2. Latency bound enforcement: Real-time neural reenactment introduces significant pipeline latency ($150–500\text{ ms}$ per frame), causing total round-trip ceremony times to exceed server limits ($\Delta T_{\text{ceremony}}$).
  3. Photometric corneal reflection: Neural models struggle to render geometrically consistent 3D corneal specular reflections of the ambient scene.
* **Detection Limitations:** Rapid advancement in generative AI models reduces rendering artifacts and inference latency.
* **Residual Risk:** High over multi-year horizons; necessitates continuous model retraining, dataset provenance governance, and multi-factor enforcement.

---

### THREAT 04: Frame Duplication & Frozen-Frame Injection
* **STRIDE:** Tampering / Spoofing
* **Attacker Capability:** Freezing a single valid frame or replaying a short 3-frame loop to simulate a live video stream.
* **Preconditions:** Ability to control stream pipeline or network packets.
* **Security Impact:** Low-effort spoof attempts to pass stream requirements with static imagery.
* **Mitigation:**
  1. **Exact Bitwise Hash Comparison (SEC-4.3-F01):** SHA-256 hash comparison across frames in a burst establishes byte-identical payload equality. It does not establish why payloads are identical (which may result from repeated submissions, cached frames, static scenes, or software generator stalls). Different payload hashes do not establish that frames are live or authentic.
  2. **Perceptual Near-Duplication:** Normalized Cross-Correlation (NCC) / SSIM tracking across the frame sequence. If structural similarity exceeds $0.998$ across $>30\%$ of frames, stream is flagged as frozen.
  3. **Optical Flow Motion Continuity:** Verifies non-zero non-rigid facial motion.
* **Detection Limitations (SEC-4.3-F01 & C):** SHA-256 hashing only establishes byte-identical payloads; an attacker flipping 1 bit in a corner pixel or adding synthetic noise creates distinct hashes without proving authenticity. Furthermore, cooperative genuine users sitting very still under dim lighting can exhibit high SSIM and low motion, creating false rejection risks.
* **Residual Risk:** Low for crude freezes; Moderate for animated/warped static attacks.

---

### THREAT 05: Frame Reordering & Splicing Attacks
* **STRIDE:** Tampering
* **Attacker Capability:** Reordering captured frames or splicing fragments from different video sessions to forge a gesture sequence.
* **Preconditions:** Interception of client video buffer prior to transmission.
* **Security Impact:** Fabrication of active or passive motion signatures.
* **Mitigation:**
  1. Server audits sequence numbers via `CLIENT_SELF_CONSISTENCY_CHECK` ($f_{i+1}.\text{seq} == f_i.\text{seq} + 1$).
  2. Optical flow motion continuity detects abrupt boundary transitions (discontinuous jump in motion vectors between spliced frames).
  3. Challenge token binding links all frames to a single, ephemeral server session.
* **Detection Limitations:** Highly sophisticated frame blending might smooth optical flow transitions.
* **Residual Risk:** Low.

---

### THREAT 06: Client-Side Timestamp Fabrication & Clock Manipulation
* **STRIDE:** Tampering / Repudiation
* **Attacker Capability:** Manipulating JavaScript `performance.now()` or system clock to fabricate synthetic timestamp progressions or bypass latency checks.
* **Preconditions:** Local client execution control.
* **Security Impact:** Attempts to conceal processing latency or simulate hardware frame rates.
* **Mitigation:**
  1. **Zero Trust for Client Timestamps (SEC-4.3-F02):** `clientTimestampMs` and `sequenceIndex` are strictly untrusted `CLIENT_SELF_CONSISTENCY_CHECK` values.
  2. **Authoritative Server Time:** Total ceremony lifetime is enforced exclusively via `SERVER_RECEIPT_TIME` and `SERVER_ENFORCED_CEREMONY_WINDOW` against the PostgreSQL database clock.
  3. Client timestamps are evaluated solely for internal consistency (rejecting negative deltas $\Delta t \le 0$ or extreme gaps $>2000\text{ ms}$).
* **Detection Limitations:** None. Server clock is independent and authoritative.
* **Residual Risk:** Negligible.
* **Detection Limitations:** None. Server clock is independent and authoritative.
* **Residual Risk:** Negligible.

---

### THREAT 07: Slow-Drip / Network Delay Attack
* **STRIDE:** Denial of Service / Tampering
* **Attacker Capability:** Intentionally delaying frame transmission to afford offline human operators or deepfake models extra time to compute responses.
* **Preconditions:** Network control or custom client script.
* **Security Impact:** Circumvents real-time interaction guarantees.
* **Mitigation:**
  1. Server initiates an immutable timer upon challenge issuance (`issuedAt`).
  2. Total ceremony completion deadline strictly enforced ($\Delta T_{\text{max}} = 10,000\text{ ms}$).
  3. Payloads arriving after deadline are rejected with `ASSESSMENT_EXPIRED` without running inference.
* **Detection Limitations:** High network latency on mobile devices could occasionally trigger false timeouts.
* **Residual Risk:** Low.

---

### THREAT 08: Provider Daemon Compromise / Malicious Third-Party Provider
* **STRIDE:** Elevation of Privilege / Tampering
* **Attacker Capability:** A compromised third-party PAD provider binary returns forged `BONA_FIDE` status for all presentations.
* **Preconditions:** Vulnerability or supply-chain compromise in provider container.
* **Security Impact:** Presentation attack detection is bypassed.
* **Mitigation:**
  1. **Stage 4.2 Durable Provenance Key Isolation:** The HMAC-SHA256 provenance key is managed exclusively by the core backend (`PadProvenanceKeyRegistry`) and database. Third-party providers do not hold the master key.
  2. Multi-provider consensus / ensemble architecture: Platform can route evaluation across multiple independent providers.
  3. Provider outputs are strictly advisory; biometric match and passkey policies remain enforced.
* **Detection Limitations:** If a compromised provider is the sole registered provider, its false positive will reach the risk engine.
* **Residual Risk:** Low to Moderate; mitigated by vetting, container sandboxing, and policy multi-factor enforcement.

---

### THREAT 09: Model Weight Substitution / Adversarial Downgrade
* **STRIDE:** Tampering
* **Attacker Capability:** Replacing model weights file with an unvetted, corrupted, or backdoored model version.
* **Preconditions:** Local filesystem or configuration access on inference host.
* **Security Impact:** Model classification accuracy degraded or backdoored.
* **Mitigation:**
  1. Registry pins immutable `modelArtifactSha256`.
  2. Model loader verifies SHA-256 hash against registry configuration prior to initializing inference sessions.
  3. Hash mismatch triggers immediate `PROVIDER_ERROR` and halts provider startup.
* **Detection Limitations:** None for static weights files.
* **Residual Risk:** Negligible.

---

### THREAT 10: Cross-Tenant Evidence Reuse & Record Transplantation
* **STRIDE:** Spoofing / Elevation of Privilege
* **Attacker Capability:** A malicious tenant captures a valid biometric payload or assessment result in Tenant A and submits it to authenticate in Tenant B.
* **Preconditions:** Access to Tenant A sensory payload or token.
* **Security Impact:** Unauthorized cross-tenant identity compromise.
* **Mitigation:**
  1. Strict context binding: All Stage 4.2 challenges and Stage 4.2 provenance tokens cryptographically bind `tenantId` and `projectId`.
  2. PostgreSQL queries enforce `tenant_id = ?` in all consumption and lookup operations.
  3. Mismatched tenant IDs trigger immediate `403 Forbidden` and security incident logging.
* **Detection Limitations:** None. Cryptographically enforced via HMAC-SHA256 and SQL constraints.
* **Residual Risk:** Zero.

---

### THREAT 11: Assessment Token Replay Attack
* **STRIDE:** Repudiation / Spoofing
* **Attacker Capability:** Eavesdropping on a previously signed `PadAssessmentResult` and submitting the same token in a subsequent authentication attempt.
* **Preconditions:** Intercepted network token.
* **Security Impact:** Replay of past bona fide assessment to bypass PAD evaluation.
* **Mitigation:**
  1. Atomic single-use nonce consumption in PostgreSQL table `pad_consumed_assessments`.
  2. Primary key constraint on `assessment_id` guarantees that any replayed token throws a unique constraint violation and is rejected immediately.
  3. Token is bound to a single-use `challengeReference` which is consumed in an independent transaction before inference.
* **Detection Limitations:** None.
* **Residual Risk:** Zero.

---

### THREAT 12: Resource Exhaustion & Denial of Service (DoS)
* **STRIDE:** Denial of Service
* **Attacker Capability:** Submitting massive frame resolutions ($4\text{K}/8\text{K}$), gigantic frame counts ($1,000$ frames), or decompression bombs to exhaust server heap memory or GPU compute.
* **Preconditions:** Unauthenticated or authenticated API access.
* **Security Impact:** Out-of-Memory (OOM) crashes, GPU compute starvation, platform downtime.
* **Mitigation (SEC-4.3-F05):**
  1. **Strict Resolution Caps:** Frames exceeding $1280 \times 720$ are rejected at the HTTP gateway before full image decoding commences.
  2. **Burst Frame Count Limit:** Maximum permitted frame count is strictly bounded to $N \le 30$ frames (limiting decoded RGB memory to $\approx 82.94\text{ MB}$ decimal).
  3. **Bounded Streaming Decoding:** Frames are decoded incrementally with bounded lookahead queues ($\le 2$ frames) and backpressure, rather than buffering all 30 full-resolution bitmaps in heap.
  4. **Payload Size Limit:** HTTP body parser enforces a hard $8\text{ MB}$ limit (absolute ceiling $15\text{ MB}$).
  5. **Worker Pool Isolation:** Evaluations run in a bounded worker pool ($2 \times \text{CPU cores}$) with hard $1500\text{ ms}$ timeouts.
* **Detection Limitations:** Distributed volumetric network floods require edge CDN/WAF rate limiting.
* **Residual Risk:** Low.

---

### THREAT 13: Malformed Payloads & Memory Corruption
* **STRIDE:** Tampering / Denial of Service
* **Attacker Capability:** Corrupted JPEG headers, truncated bitstreams, or floating-point anomalies (NaN, Inf) designed to crash native image decoders (libjpeg-turbo, OpenCV) or neural runtimes.
* **Preconditions:** Network submission capability.
* **Security Impact:** Native segmentation faults, JVM crash.
* **Mitigation:**
  1. Java-managed image pre-validation before passing buffers to native inference sessions.
  2. Strict bounds checking and validation on all deserialized coordinates and vectors (e.g., rejecting non-finite floats).
  3. Native inference sessions executed with crash-containment wrappers.
* **Detection Limitations:** Zero-day vulnerabilities in native image decoding libraries.
* **Residual Risk:** Low.

---

## 3. Operational Resource Budgets & Safe Limits (SEC-4.3-F05)

To guarantee deterministic, safe runtime performance and prevent memory exhaustion, the Stage 4.3 architecture enforces the following proposed operational constraints (subject to implementation load-testing):

| Resource Metric | Safe Operational Target | Maximum Permitted Limit | Enforcement Action on Breach |
| :--- | :--- | :--- | :--- |
| **Max Image Resolution** | $1280 \times 720\text{ (720p)}$ | $1280 \times 720\text{ (720p)}$ | Reject HTTP 400 (`RESOLUTION_OUT_OF_BOUNDS`) |
| **Max Frame Count ($N$)** | $15–30\text{ frames}$ | $30\text{ frames}$ | Reject HTTP 400 (`FRAME_LIMIT_EXCEEDED`) |
| **Single Frame Decoded RGB** | $2.76\text{ MB}$ | $2.76\text{ MB}$ ($1280 \times 720 \times 3$) | Bounded frame buffer |
| **Burst Decoded Memory ($N=30$)**| $\le 82.94\text{ MB}$ | $82.94\text{ MB}$ (before object overhead)| Incremental streaming decoding required |
| **Max Encoded Payload Size** | $\le 2.5\text{ MB}$ | $8.0\text{ MB}$ (hard limit: $15\text{ MB}$) | Reject HTTP 413 (`PAYLOAD_TOO_LARGE`) |
| **Min Image Resolution** | $480 \times 360$ | $240 \times 240$ | Return `INSUFFICIENT_QUALITY` |
| **Synchronous PAD Latency** | $\le 400\text{ ms}$ | $1500\text{ ms}$ | Hard interrupt, return `PROVIDER_TIMEOUT` |
| **Stream Verification Latency** | $\le 50\text{ ms}$ | $200\text{ ms}$ | Reject with `STREAM_VERIFICATION_TIMEOUT` |
| **Worker Thread Pool Size** | $2 \times \text{CPU cores}$ | $2 \times \text{CPU cores}$ (max 16) | Bounded queue (50) rejects excess with 503 |
