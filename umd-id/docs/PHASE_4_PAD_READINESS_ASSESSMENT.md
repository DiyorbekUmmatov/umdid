# UMD ID — PHASE 4 READINESS ASSESSMENT (HARDENED)
## Presentation Attack Detection (PAD), Trust Boundaries & Threat Model Analysis

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Topic**: Technical Readiness & Architectural Feasibility Assessment for Phase 4 (UMD PAD)  
> **Status**: **HARDENED DESIGN-ONLY ASSESSMENT — NO PHASE 4 IMPLEMENTATION PERFORMED**  
> **Standards Reference**: ISO/IEC 30107-1/3 (Presentation Attack Detection Principles & Testing), NIST SP 800-63B, FIDO Alliance Biometric Certification  

---

## 1. Executive Summary & Objective

In Phase 3, UMD ID established a decoupled 1:1 facial biometric verification pipeline (`FaceDetector`, `FaceAligner`, `FeatureExtractor`, `FaceVerifier`). However, in accordance with production safety boundaries, standalone biometric authentication remains disabled (`allow_face_standalone = false`).

The objective of **Phase 4 (UMD PAD)** is to design and integrate an auditable, multi-layered Presentation Attack Detection (PAD) subsystem capable of evaluating physical and digital presentation attacks prior to biometric matching.

> [!WARNING]
> **Fundamental Security Limitation & Scientific Realism**:
> No biometric liveness detection or PAD algorithm can guarantee 100% prevention against all presentation attacks. Attack tools constantly evolve alongside generative AI and specialized physical fabrication.
> 
> Presentation Attack Detection must be understood as an **attack surface reduction and risk mitigation technology**, evaluated by statistical error rates (**APCER** and **BPCER**), and deployed as part of a **defense-in-depth architecture** (combining server-driven cryptographic challenge-response, calibrated score fusion, and step-up passkey authentication).

---

## 2. Camera Capture Trust Boundaries & Evidence Classification

In web-based client applications, the client runtime environment (DOM, JavaScript runtime, virtual webcam drivers, operating system) is untrusted and assumed to be under potential adversary control.

```mermaid
flowchart TD
    subgraph UntrustedClient ["UNTRUSTED CLIENT ENVIRONMENT (Adversary Controlled)"]
        Sensor["Physical Camera Sensor & Lens"]
        KernelDriver["OS Kernel & Camera Drivers"]
        VirtualDriver["Virtual Webcam Driver (OBS, v4l2loopback)"]
        BrowserSandbox["Browser Engine & JavaScript Runtime (DOM)"]
        ClientAPIs["navigator.mediaDevices / Canvas / WebRTC"]
    end

    subgraph Boundary ["TLS 1.3 Transport Boundary"]
        Payload["Client Submission Payload\n(Frames, Coordinates, Heuristics, Signed Challenge Token)"]
    end

    subgraph TrustedServer ["TRUSTED SERVER (UMD ID Core)"]
        Verifier["Server Challenge Validator\n(Atomic Single-Use Guard)"]
        Broker["Dedicated Biometric Key Broker\n(Authoritative Tombstone Gated)"]
        PADRouter["PresentationAttackDetector SPI Router"]
        FusionGate["Calibrated Risk Fusion & Policy Gate"]
    end

    Sensor -.-> KernelDriver --> BrowserSandbox
    VirtualDriver -->|Injected synthetic video| BrowserSandbox
    BrowserSandbox --> ClientAPIs --> Payload
    Payload --> Verifier --> Broker --> PADRouter --> FusionGate

    style UntrustedClient fill:#fff2f0,stroke:#ff4d4f,stroke-width:2px
    style TrustedServer fill:#f6ffed,stroke:#52c41a,stroke-width:2px
```

### 2.1 Four-Tier Evidence Classification
1. **Physical Sensor Evidence**: Ambient photon arrival, lens optical distortion, Bayer filter CFA sensor noise.
   - *Trust Reality*: **Strictly unverifiable remotely** across standard web browsers without hardware-rooted, cryptographically signed sensor attestation (e.g. Android StrongBox camera keys or Apple Secure Enclave).
2. **Browser-Reported Device Metadata**: `navigator.mediaDevices.enumerateDevices()`, device labels (`"OBS Virtual Camera"`), `MediaTrackCapabilities`.
   - *Trust Reality*: **UNTRUSTED RISK SIGNAL**. Readily spoofed via DevTools overrides, extension monkey-patching, or launching Chromium with `--use-fake-device-for-media-stream`. Provides zero cryptographic proof of physical hardware.
3. **Client-Side Heuristic Signals**: Canvas pixel context tamper checks, frame timestamp micro-jitter, client-side landmark tracking.
   - *Trust Reality*: **UNTRUSTED ADVISORY SIGNAL**. Can detect uncoordinated anomalies from low-effort scripts, but cannot withstand an adversary who reverse-engineers the client bundle or hooks browser APIs.
4. **Server-Verifiable Evidence**: Server-issued cryptographic challenge nonces, server-measured round-trip latency, temporal frame sequence consistency across server-received payloads.
   - *Trust Reality*: **SERVER-VERIFIABLE TIMING & NONCE BINDING**. Verifies that the client submitted data in response to an unpredictable challenge within a tight time window. **Round-trip network timing does NOT prove physical camera authenticity**; an injection tool on localhost can synthesize frames in < 10ms. Frame continuity is an advisory anomaly indicator, not proof of authentic capture.

> [!IMPORTANT]
> **Architecture Invariants**:
> 1. Browser-reported metadata and client-side heuristics are untrusted risk indicators.
> 2. Round-trip network timing bounds the interaction window, but **does not prove physical camera presence**.
> 3. **No production security policy may rely exclusively on client-side camera checks.** All access decisions must incorporate server-evaluated challenge responses and cryptographic credential bindings.

---

## 3. Active Liveness Security Architecture & Signed Challenge Token Semantics

Active liveness tests whether the presentation subject responds dynamically to unpredictable server instructions. Naive implementations (e.g. accepting client-reported blinks or arbitrary head turns) are trivial to bypass using recorded video clips or interactive digital puppeteering.

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Subject
    participant Client as Browser Client (Playground/SDK)
    participant Core as UMD ID Biometric Service
    participant Repo as AuthChallengeRepository (DB)
    participant Broker as Dedicated Biometric Key Broker
    participant S3 as S3 WORM Tombstone Ledger
    participant BKCS as DynamoDB BKCS Table
    participant PAD as PresentationAttackDetector (SPI)

    User->>Client: Initiate Facial Authentication
    Client->>Core: POST /api/v1/face/pad/challenge (userId, projectId, ceremony=FACE_AUTH)
    Core->>Core: Generate CSPRNG Nonce & Action Prompts [A_1, A_2]
    Core->>Core: Assemble 11-field CanonicalChallengeBytes
    Core->>Core: Compute HMAC-SHA256 Token (Server-Only Signing Key)
    Core->>Core: Build Signed Challenge Token: Base64Url(CanonicalBytes) || "." || Base64Url(HMAC)
    Core->>Repo: Store Challenge with single-use guard (used_at = NULL, expires_at = NOW + 4s)
    Core-->>Client: Return Signed Challenge Token + Action Prompts (e.g. "TURN_LEFT_20_DEG", "BLINK_TWICE")

    Note over Client,User: Client displays visual prompts; captures 15-30 fps video stream
    Note over Client: Browser does NOT compute HMAC; echoes token unchanged
    Client->>Core: POST /api/v1/face/pad/evaluate (signedChallengeToken, timeSeriesPayload, frames)
    
    rect rgb(240, 248, 255)
        Note over Core: 1. Pre-Consumption Checks: 5-Tuple Rate Limit, Origin, RP ID
        Note over Core: 2. Unpack Token & Verify HMAC via MessageDigest.isEqual
        Note over Core: 3. Verify session, user, and project ownership
    end

    rect rgb(255, 245, 245)
        Note over Core,Repo: 4. ATOMIC CHALLENGE CONSUMPTION (REQUIRES_NEW Commit)
        Core->>Repo: UPDATE auth_challenges SET used_at = NOW WHERE id = :id AND used_at IS NULL ...
        alt rowsAffected == 0
            Repo-->>Core: 0 rows updated
            Core-->>Client: 400 Bad Request ("Challenge already consumed or expired")
        else rowsAffected == 1
            Repo-->>Core: 1 row updated (Challenge Burned)
            Note over Core,Repo: Transaction COMMITS IMMEDIATELY before key retrieval!
        end
    end

    rect rgb(255, 250, 240)
        Note over Core,Broker: 5. RETRIEVE CUSTODY SHARE (Key Broker Boundary)
        Core->>Broker: Request K_Custody (userId, consumedChallengeProof)
        Broker->>S3: Check Authoritative S3 Tombstone Ledger for userId
        alt Active Tombstone Exists
            S3-->>Broker: Tombstone Found (Profile Erased)
            Broker-->>Core: 410 Gone (ProfileRevokedException)
            Core-->>Client: 410 Gone ("Biometric profile has been erased")
        else No Tombstone (Active Profile)
            Broker->>BKCS: GetItem(user_id)
            BKCS-->>Broker: Return K_Custody
            Broker-->>Core: Return Ephemeral K_Custody
        end
    end

    rect rgb(240, 255, 240)
        Note over Core,PAD: 6. BIOMETRIC PROCESSING & PAD EVALUATION
        Core->>Core: Reconstruct DEK = K_KMS ⊕ K_Custody
        Core->>PAD: Dispatch Sensory Payload & evaluatePresentation
        PAD-->>Core: PadEvaluationResult (score, outcome, diagnostics)
        Core->>Core: Defensive Memory Hygiene: Arrays.fill(dek, 0), Arrays.fill(kCustody, 0)
    end

    Note over Core,Client: 7. Record Final Outcome in security_events & Return Result
    Core-->>Client: Return Authentication & Liveness Result
```

### 3.1 Security Invariants of Active Liveness & Token Semantics:
1. **Unpredictable Challenges**: Sequences are generated server-side using `java.security.SecureRandom`. The client cannot predict the prompt sequence prior to ceremony initiation.
2. **Signed Challenge Token Semantics & Confidentiality Reality**:
   - The token format is:
     $$\text{SignedChallengeToken} = \text{Base64Url}(\text{CanonicalChallengeBytes}) \parallel \text{"."} \parallel \text{Base64Url}(\text{HMAC})$$
   - Base64URL is **strictly an encoding scheme, NOT encryption**. All canonical challenge fields are plaintext and visible.
   - **Confidentiality Evaluation**: Token confidentiality is **NOT required**. The token carries public identifiers and nonces; it contains zero private keys, passwords, or biometrics. Signing provides **authenticity, integrity, and domain separation**.
   - **Server-Side Key Invariant**: The HMAC signing key is strictly server-side (stored in AWS KMS / HSM or secure keystore). The browser client **NEVER receives the HMAC key and never generates or verifies the authoritative HMAC**.
3. **Canonical Binary Challenge Encoding & Wire Format (SEC-02 Gap Closure Reconciled)**:
   > [!IMPORTANT]
   > **Canonical Specification Reference**: The authoritative normative specification for the Signed Challenge Token wire format, verification sequence, key lifecycle, and canonicalization rules is defined in [`SEC-02_CANONICAL_SECURITY_SPECIFICATION.md`](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/SEC-02_CANONICAL_SECURITY_SPECIFICATION.md).
   ```
   CanonicalChallengeBytes = 
     "UMD-ID-CHALLENGE-V2" (19 bytes ASCII domain tag) || 0x00 ||
     keyVersion (4 bytes Big-Endian uint32) ||
     challengeVersion (4 bytes Big-Endian uint32) ||
     ceremonyType (1 byte: 0x01=FACE_AUTH, 0x02=FACE_ENROLL, 0x03=PAD) ||
     expiryEpochSeconds (8 bytes Big-Endian int64) ||
     challengeId (16 bytes raw UUID Big-Endian) ||
     nonce (32 bytes raw CSPRNG bytes) ||
     len(tenantId) (2 bytes Big-Endian uint16) || tenantId (ASCII bytes) ||
     len(projectId) (2 bytes Big-Endian uint16) || projectId (ASCII bytes) ||
     len(userId) (2 bytes Big-Endian uint16) || userId (ASCII bytes) ||
     len(sessionId) (2 bytes Big-Endian uint16) || sessionId (ASCII bytes) ||
     len(origin) (2 bytes Big-Endian uint16) || origin (RFC 6454 ASCII bytes) ||
     len(rpId) (2 bytes Big-Endian uint16) || rpId (RFC 5890 ASCII bytes)
   ```
   - **Wire Token**: $\text{SignedChallengeToken} = \text{Base64Url}(\text{CanonicalChallengeBytes}) \parallel \text{"."} \parallel \text{Base64Url}(\text{HMAC})$
   - **Fixed Framing**: Exactly **97 bytes** (85B fixed fields + 12B length prefixes).
   - **Sequential Recurrence**: $\text{nextFieldOffset}(i) = \text{valueOffset}(i) + L_i$, starting with $\text{prefixOffset}(1) = 85$.
   - **Maximum Binary Payload**: Exactly **863 bytes** (Min: **103 bytes**).
   - **Maximum Complete Textual Token**: Exactly **1,195 characters** (Min: **182 characters**).
   - **Tenant Context Assertion (SEC-02-I)**: Ingress Gateway strips incoming client `X-Tenant-ID`. Backend asserts $\text{token.tenantId} == \text{SecurityContext.getTenantId()}$.
   - **Origin & RP ID Rules (SEC-02-H)**: Strict `https://`, port range $1..65535$, no leading zeros, default-port omission, no trailing dots, IDNA A-labels, lowercase representation, and PSL-validated suffix match.
   - **Key Rotation Lifecycle (SEC-02-F & SEC-02-K)**: Active key $N$ with multi-key 15-minute overlap window. Emergency revocation four-state model (`REVOCATION_COMMITTED`, `PENDING`, `UNKNOWN`, `CONFIRMED`); TTL expiration never substitutes for signed node ACK.
   - **Expiry Validation (SEC-02-G)**: Whole-second floor normalization before persistence, defensive `FLOOR(EXTRACT(EPOCH FROM ...))::BIGINT`, authoritative server clock, $\Delta_{\text{skew}} = 5.0\text{s}$ applied after nominal expiry, exact equality with stored `expires_at`.
   - **Domain Separation & Constant Time**: Domain tag `"UMD-ID-CHALLENGE-V2"` prevents cross-protocol transplantation. Verification strictly uses `java.security.MessageDigest.isEqual`.

4. **SEC-02-E: Corrected 11-Step Verification & Atomic Challenge Consumption Workflow**:
   - *Step 1*: Enforce outer token size ($182..1195$) and alphabet (`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`).
   - *Step 2*: Strictly decode Base64URL (no padding, zero unused trailing bits).
   - *Step 3*: Read bounded fixed header and `keyVersion` (unparsed claims).
   - *Step 4*: Resolve permitted signing key in `KeyRegistry` (active or overlap).
   - *Step 5*: Verify HMAC using constant-time comparison (`MessageDigest.isEqual`).
   - *Step 6*: Parse authenticated claims via recurrence formula; assert cursor == totalBytes.
   - *Step 7*: Verify tenant against independently authenticated server context (`SecurityContext.getTenantId()`).
   - *Step 8*: Verify expiry (with $\le 5.0\text{s}$ skew), ceremony, Origin, RP ID, user, project, and session context.
   - *Step 9*: Compare every claim against stored challenge in PostgreSQL (`auth_challenges`) and assert `used_at IS NULL`.
   - *Step 10*: Atomically consume challenge in isolated transaction (`Propagation.REQUIRES_NEW`, `Isolation.READ_COMMITTED`, Stage 4.2 future spec) and **commit immediately**.
     - SQL uses materialized CTE capturing `clock_timestamp()` for `used_at` and expiry recheck (`expires_at + INTERVAL '5 seconds' >= evaluated_at`).
     - Binds 12 explicit invariant attributes: `id`, `tenant_id`, `project_id`, `user_id`, `session_id`, `ceremony_type`, `challenge_version`, `issued_at`, `expires_at`, `origin`, `rp_id`, `nonce`, and `used_at IS NULL`.
     - If 0 rows updated $\implies$ abort immediately with HTTP 400 (`ChallengeAlreadyConsumedException`).
     - Pre-consumption semantic failure (Steps 1-9) aborts BEFORE Step 10; challenge remains unburned.
   - *Step 11*: Retrieve custody share ($K_{\text{Custody}}$) from Key Broker and begin biometric inference and PAD evaluation only after Step 10 commits.

5. **Burn-on-Failure & Renewal Workflow**:
   - Once consumed in Step 4, the challenge is permanently burned regardless of subsequent inference or network failure.
   - Custody share retrieval in Step 5 cannot be re-triggered using a burned challenge.
   - Any retry requires calling `POST /api/v1/face/pad/challenge` to obtain a fresh signed challenge token.
6. **Factor-Specific Anti-DoS Architecture**:
   - Failed biometric verifications lock **ONLY the facial factor** (`biometric_locked_until = NOW + 15m`).
   - Primary user accounts and FIDO2 Passkeys remain 100% operational, eliminating user DoS.
   - Progressive delays (0s, 1.5s, 3.0s, 6.0s) enforced via asynchronous scheduling (`Thread.sleep()` is forbidden) with fair CGNAT composite tracking.
7. **Realistic Limitations**:
   - Active challenge-response detects static photos, static masks, and uncoordinated video loops.
   - It **does NOT** detect real-time generative deepfakes driven by a live operator (neural face swapping puppeteered to follow prompts in real time), nor high-end 3D silicone masks worn by living impostors.

---

## 4. Passive Presentation Attack Detection Matrix

| Passive Technique | Target PAI Species (What it Helps Detect) | Blind Spots (What it Cannot Detect) | Environmental & Hardware Dependencies | Required Evaluation Corpora | Risk Profile (APCER vs BPCER) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Fourier / 2D FFT Moiré Analysis** | Digital screens (smartphones, tablets, LCDs) displaying pixel grids and refresh interference. | Matte paper prints, photographic cutouts, curved photo masks, 3D silicone/latex masks, digital stream injections. | Highly sensitive to camera sensor resolution and focus. Low-res webcams (< 720p) blur Moiré frequencies; high-res sensors (> 1080p) create optical aliasing mimicking Moiré. | Multi-display benchmark corpora (IPS, OLED, AMOLED, Retina) across diverse camera sensor qualities. | **High BPCER** on genuine users wearing patterned/striped clothing or with textured backgrounds. **High APCER** against high-resolution paper prints. |
| **Optical Flow & Micro-Motion** | Static 2D paper photographs, motionless digital displays, rigid photo cutouts. | Video replay on displays, animated puppeteered deepfakes, 3D silicone masks worn by living individuals. | Impaired by low frame rates (< 15 fps), packet drop, camera auto-focus hunting, and aggressive video compression (H.264 block quantization). | Video datasets with controlled natural micro-expressions vs robotic display pans. | **High BPCER** on stoic users holding still in poor lighting. **High APCER** on dynamic video replays. |
| **Photometric Color Reflection** | Matte paper masks, basic video replays where screen reflection does not alter ambient skin tones. | Glossy paper prints reflecting screen illumination, high-brightness displays altering backlight dynamically, translucent silicone masks, synthetic injection simulating lighting shaders. | **Requires dark or dim ambient lighting**. Completely ineffective in bright sunlight or direct office fluorescent lighting (> 500 lux). | Corpora with varying ambient lux levels (10 lux to 1500 lux) and diverse Fitzpatrick skin types (I–VI). | **Severe Usability & Accessibility Limitations**: Flashing colors can trigger photosensitive discomfort/seizures; high BPCER on darker skin tones if flash intensity is uncalibrated. |
| **Deep Learning Vision Models (MiniFASNet, Silent-Face)** | Known physical print/screen artifacts, color palette compression, edge specularities. | Unseen presentation attack materials (new silicone formulations, unknown display types), hyper-realistic deepfakes, stream injections. | Dependent on training data distribution. Suffers significant domain shift across different camera ISPs and ethnic demographics. | Vast, demographically balanced, multi-ethnicity datasets with physical presentation attack instruments (e.g. CASIA-SURF, CelebA-Spoof). | Risk of **demographic bias** (higher BPCER on minority populations) and **high APCER** on zero-day attack instruments not present in training data. |

---

## 5. Biometric Risk Decision Engine & Calibration Architecture

### 5.1 Probabilistic Calibration & Non-Independence Reality
- **Raw Cosine Similarity**: Geometric proximity measure, not posterior probability.
- **Raw PAD Score**: Heuristic rule score, not calibrated probability.
- **Signal Cross-Correlation**: Illumination, motion blur, and capture distance simultaneously degrade face match score $s$, texture score $p$, and optical flow $c$. Multiplying uncalibrated scores severely underestimates joint error rates.

### 5.2 Joint Calibration Models
1. **Multivariate Logistic Regression (Joint Platt Scaling)**: Models joint posterior log-odds on vector $\mathbf{x} = [s, p, c]^T$ including second-order interaction terms.
2. **Copula-Based Dependency Modeling**: Captures non-linear dependencies via parametric copulas.
3. **Missing & OOD Signal Invariant**: Missing signals are NEVER imputed as $1.0$; inputs outside calibration bounds (Mahalanobis distance $D_M(\mathbf{x}) > \tau_{\text{OOD}}$) are marked `UNCERTAIN` and fail closed to mandatory step-up.

---

## 6. Threat Taxonomy & Standards Terminology Alignment

- **ISO/IEC 30107-1/3**: Defines conceptual framework and error metrics (**APCER**, **BPCER**).
- **"Level 1 / Level 2" Attacks**: Laboratory test specifications (e.g. iBeta testing protocols), NOT part of base ISO definitions.
- **Certification Claims**: UMD ID is **NOT certified** by iBeta, FIDO Alliance, or BSI. All references must state: *"Architecturally designed to align with ISO/IEC 30107-3 evaluation principles; formal certification requires accredited third-party laboratory assessment."*

---

## 7. Provider Abstraction & Dedicated Key Broker Architecture

```java
public interface PresentationAttackDetector {
    String getProviderId();
    PadCapabilities getCapabilities();
    PadEvaluationResult evaluatePresentation(PresentationPayload payload, PadMode mode, double apcerThresholdTolerance);
    ActiveChallenge generateChallenge(int actionCount, Duration validityWindow);
}
```

### Dedicated Biometric Key Broker & Authoritative Tombstone Gating:
- To eliminate the IAM `dynamodb:LeadingKeys` tenant-wide access vulnerability, all access to custody key shares ($K_{\text{Custody}}$) in BKCS is mediated by an isolated **Biometric Key Broker Service**.
- **Authoritative S3 Tombstone Check**: Before retrieving any share, the Key Broker queries the authoritative S3 WORM tombstone ledger. If an active tombstone exists for `userId`, it fails closed (HTTP 410 Gone), preventing stale replica reads or backup resurrection from exposing the key.
- **Prior Presence & Deletion Proof**: The Key Broker verifies that the replica region acknowledged the specific `share_generation_id` during enrollment; deletions are not marked `ERASURE_CONFIRMED` until verified across all configured regions.
- **Cloud Provider Physical Storage Limitation**: UMD ID explicitly acknowledges that physical NAND flash removal cannot be verified across multi-tenant AWS hardware; it guarantees authoritative access revocation, Shannon perfect secrecy on surviving shares, and multi-region best-effort storage deletion.

---

## 8. Failure Handling & Failsafe Policies

1. **Informed Consent**: Raw video frames are discarded immediately after feature extraction and PAD scoring; zero video streams or photographs are stored on server disks.
2. **Fail-Closed Policy**: Any PAD timeout, provider connection failure, or anomalous frame sequence causes evaluation to fail closed (`PadOutcome.REJECTED_ERROR`). Standalone face authentication never falls back to an unverified state.
3. **Graceful Step-Up**: Borderline confidence triggers a seamless step-up ceremony to a registered Passkey (`WebAuthn`).
