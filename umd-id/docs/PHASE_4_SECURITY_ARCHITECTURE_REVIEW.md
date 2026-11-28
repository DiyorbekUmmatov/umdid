# UMD ID — PHASE 4 SECURITY ARCHITECTURE REVIEW
## Technical Security Audit, Trust Boundaries, Threat Modeling & Scientific Realism

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Topic**: Security Architecture Review of Phase 4 (Presentation Attack Detection & Advanced Liveness)  
> **Status**: **FORMAL SECURITY DESIGN REVIEW — DESIGN-ONLY (NO CODE IMPLEMENTED)**  
> **Target Standards**: ISO/IEC 30107-1/3 (PAD Framework & Testing), NIST SP 800-63B, FIDO Alliance Biometric Certification  

---

## 1. Executive Summary & Review Objectives

This document provides a rigorous, adversarial security review and technical correction of the proposed Phase 4 Presentation Attack Detection (PAD) architecture for UMD ID. 

### Core Audit Principles:
1. **Adversarial Trust Realism**: The client browser, runtime environment, webcam drivers, and DOM are under the adversary's direct control. Client-side heuristic signals (e.g. canvas checks, device labels, frame arrival jitter) are untrusted risk indicators, never cryptographic proofs of physical reality.
2. **Scientific Rigor**: Blinking, head movement, or passive texture analysis do not guarantee presentation attack prevention. No biometric PAD system achieves 100% spoof immunity. PAD is strictly an attack-surface reduction layer evaluated via statistical error trade-offs (**APCER** vs. **BPCER**).
3. **Probabilistic Integrity**: Raw Cosine similarities and heuristic PAD scores are geometric proximity and heuristic metrics, not calibrated Bayesian probabilities. Score fusion must use empirical calibration (e.g. Isotonic Regression, Platt Scaling) with disjoint subject splits.
4. **Standards Terminology Precision**: Standards-defined terminology (ISO/IEC 30107-1/3) must be strictly distinguished from commercial testing laboratory tiers (e.g. iBeta Level 1/2) and internal software threat categories.
5. **Phase Boundary & Freeze Enforcement**: Phase 0, 1, 2, and 3 baselines remain frozen. Standalone face authentication remains strictly disabled (`allow_face_standalone = false`). No Phase 4 implementation code is authorized.

---

## 2. Camera Capture Trust Boundaries & Evidence Classification

In web-based biometric authentication, establishing camera integrity requires defining explicit trust boundaries. An adversary can manipulate browser binaries, hook OS media APIs, inject virtual webcam drivers, or manipulate the network stream.

```mermaid
flowchart TD
    subgraph UntrustedZone ["UNTRUSTED CLIENT ENVIRONMENT (Adversary Controlled)"]
        HardwareCam["Physical Camera Sensor & Lens"]
        OSDriver["OS Kernel & Camera Drivers (e.g. UVC)"]
        VirtualCam["Virtual Webcam Driver (OBS, v4l2loopback)"]
        BrowserCore["Browser Engine & JavaScript Runtime (V8, DOM)"]
        WebRTC["MediaStreamTrack / Canvas / MediaDevices APIs"]
    end

    subgraph TrustBoundary ["TLS / Network Boundary"]
        Payload["Client HTTP Payload\n(Frames, Coordinates, Heuristics, Signed Challenge Token)"]
    end

    subgraph TrustedServerZone ["TRUSTED SERVER ENVIRONMENT (UMD ID Core)"]
        Validator["Server Challenge & Context Validator"]
        PADRouter["PAD Evaluation & Risk Fusion Engine"]
        PolicyGate["Authentication Policy & Step-Up Gate"]
    end

    HardwareCam -.->|Photon capture| OSDriver
    OSDriver --> BrowserCore
    VirtualCam -->|Synthetic Frames| BrowserCore
    BrowserCore --> WebRTC --> Payload
    Payload -->|Over TLS 1.3| Validator --> PADRouter --> PolicyGate

    style UntrustedZone fill:#fff2f0,stroke:#ff4d4f,stroke-width:2px
    style TrustedServerZone fill:#f6ffed,stroke:#52c41a,stroke-width:2px
```

### 2.1 Classification of Capture Evidence

| Evidence Tier | Data Source | Adversary Spoofing Vector | Trust Level & Server Verifiability |
| :--- | :--- | :--- | :--- |
| **Physical Sensor Evidence** | Ambient photons, Bayer filter CFA artifacts, sensor thermal noise, lens optical distortion. | Physically authentic scene simulation, high-end display projection, 3D masks. | **Unverifiable remotely** across standard WebRTC/HTTP without hardware-rooted cryptographically signed camera attestation (e.g. Android StrongBox camera keys, Apple Secure Enclave, or C2PA hardware certificates). |
| **Browser-Reported Device Metadata** | `navigator.mediaDevices.enumerateDevices()`, device labels (`"FaceTime HD Camera"`), `MediaTrackCapabilities`. | Overriding JavaScript prototype (`navigator.mediaDevices.enumerateDevices = ...`), launching Chromium with `--use-fake-device-for-media-stream`, patching virtual driver names in OS registry. | **UNTRUSTED RISK SIGNAL**. Useful solely as an opportunistic heuristic to filter low-effort script attacks. Provides zero cryptographic proof of physical hardware. |
| **Client-Side Heuristic Signals** | Canvas pixel context checks, frame timestamp micro-jitter, client-side MediaPipe landmark curves. | Hooking `CanvasRenderingContext2D.prototype.getImageData`, injecting pre-recorded landmark streams via DevTools, synthesizing monotonic timestamps in software. | **UNTRUSTED ADVISORY SIGNAL**. Can detect uncoordinated anomalies, but cannot withstand an adversary who reverse-engineers the client bundle. Frame continuity is an advisory anomaly signal, never a proof of bona fide presence. |
| **Server-Verifiable Evidence** | Server-issued cryptographically bound nonces, server-calculated challenge-response latency, temporal frame sequence consistency across server-received payloads. | Deepfakes driven by real-time puppeteering, low-latency synthetic video generation. | **SERVER-VERIFIABLE TIMING & NONCE BINDING**. Verifies that the client submitted data in response to an unpredictable challenge within a tight time window. **Round-trip timing does NOT prove physical camera presence**; an injection tool on localhost can synthesize frames in < 10ms. |

> [!IMPORTANT]
> **Architecture Invariants**:
> 1. UMD ID explicitly rejects any claim that browser-reported constraints, OBS detection, canvas checks, or timestamp jitter prove camera authenticity. All browser-side signals are classified as **untrusted risk indicators**.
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

### 3.1 SEC-02: Signed Challenge Token Specification & Confidentiality Reality
1. **Token Designation & Encoding**:
   - Formally designated as the **Signed Challenge Token**.
   - Structure:
     $$\text{SignedChallengeToken} = \text{Base64Url}(\text{CanonicalChallengeBytes}) \parallel \text{"."} \parallel \text{Base64Url}(\text{HMAC})$$
   - Base64URL is **strictly an encoding format, NOT encryption**. All canonical challenge fields are plaintext and visible upon Base64URL decoding.
2. **Confidentiality Evaluation**:
   - Token confidentiality is **NOT required**. The token carries public identifiers, ceremony routing parameters, and a CSPRNG nonce. It contains zero passwords, zero private keys, and zero biometric template vectors.
   - Adding token encryption (e.g. JWE or AES-GCM wrapping) would introduce needless CPU latency, key rotation complexity, and architectural overhead without offering security benefits.
   - **Authenticity and Integrity** (provided by HMAC-SHA256 with a server-only signing key) are the critical cryptographic properties. They guarantee that an adversary cannot forge challenges, tamper with timestamps, or transplant tokens across users, projects, or origins.
3. **Server-Side Only HMAC Key Invariant**:
   - The HMAC signing key is strictly server-side (stored in AWS KMS / HSM or secure keystore).
   - **The browser client NEVER receives the HMAC key and never generates or verifies the authoritative HMAC**. The client receives the signed challenge token and echoes it back unchanged.

### 3.2 SEC-02: Signed Challenge Token Wire Format, Verification Sequence & Gap Closures

> [!IMPORTANT]
> **Canonical Specification Reference**: The authoritative normative specification for the Signed Challenge Token wire format, verification sequence, key lifecycle, and canonicalization rules is defined in [`SEC-02_CANONICAL_SECURITY_SPECIFICATION.md`](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/SEC-02_CANONICAL_SECURITY_SPECIFICATION.md). The section below provides a synchronized architectural summary.

#### Complete Reconciled Wire Format (SEC-02-B):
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

- **Fixed Framing Total**: Exactly **97 bytes** (85B fixed header + 12B length prefixes).
- **Sequential Recurrence**: $\text{nextFieldOffset}(i) = \text{valueOffset}(i) + L_i$, starting with $\text{prefixOffset}(1) = 85$.
- **Universal Sizing**:
  - Maximum binary payload: Exactly **863 bytes** (Min: **103 bytes**).
  - Maximum outer textual token: Exactly **1,195 characters** (Min: **182 characters**).
  - Concrete worked sample: 190 bytes binary payload $\implies$ 298 characters textual token.

#### SEC-02-E: Corrected 11-Step Verification Sequence & Atomic Consumption:
1. Enforce outer token size ($182..1195$) and alphabet (`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`).
2. Strictly decode Base64URL without padding and assert zero unused bits.
3. Read bounded fixed header and `keyVersion` (do not parse claims yet).
4. Resolve permitted signing key in `KeyRegistry` (must be `ACTIVE` or `OVERLAP_VERIFY_ONLY`).
5. Verify HMAC using constant-time comparison (`java.security.MessageDigest.isEqual`).
6. Parse authenticated claims using recurrence formula and assert final cursor == totalBytes.
7. Verify tenant against independently authenticated server context (`token.tenantId == SecurityContext.getTenantId()`).
8. Verify expiry (with $\le 5.0\text{s}$ skew), ceremony, Origin, RP ID, user, project, and session context.
9. Query stored challenge in PostgreSQL and assert exact equality on all claims and `used_at IS NULL`.
10. Atomically consume challenge in separate committed transaction (`Propagation.REQUIRES_NEW`) binding:
    - `challengeId`, `tenantId`, `projectId`, `userId`, `sessionId`, `ceremonyType`, `challengeVersion`, `expires_at`, `used_at IS NULL`.
    - If 0 rows updated $\implies$ abort immediately (`ChallengeAlreadyConsumedException`).
    - If 1 row updated $\implies$ commit immediately before inference.
11. Begin biometric inference only after Step 10 transaction commits.

#### SEC-02-F: Key Rotation Lifecycle:
- Multi-key coexistence in `OVERLAP_VERIFY_ONLY` state supported during rapid rotations.
- Verification eligibility bounded by absolute timestamp: $\text{verification\_expires\_at} = \text{deactivated\_at} + 15\text{ minutes}$.
- Emergency revocation immediately overrides all overlap allowances; four-state lifecycle (`REVOCATION_COMMITTED`, `PENDING`, `UNKNOWN`, `CONFIRMED`); TTL expiration never substitutes for signed node ACK.

#### SEC-02-G: Expiry & Clock Skew Validation:
- Authoritative clock: host server NTP-synchronized against stratum-1 source.
- Whole-second normalization sequence before persistence; defensive SQL conversion via `FLOOR(EXTRACT(EPOCH FROM ...))::BIGINT`.
- Permitted clock skew: $\Delta_{\text{skew}} = 5.0\text{s}$ applied after nominal expiry.
- Token lacks `issuedAt`; max TTL ($1 \le \text{TTL} \le 60.0\text{s}$) enforced by server-side challenge record. Exact equality asserted at Step 9.

#### SEC-02-H: Origin & RP ID Canonicalization:
- Origin: scheme strictly `https://` (dev `http://localhost` only), port range $1..65535$, leading zeros rejected, default ports (443/80) omitted, trailing dots prohibited, IPv4/IPv6 prohibited in production.
- RP ID: valid DNS hostname, IDNA2008 A-labels, strictly lowercase, trailing dots prohibited, registrable suffix of Origin host, not a Public Suffix (pinned PSL snapshot).

#### SEC-02-I: Trusted Tenant Context Flow:
- Ingress Gateway strips client-supplied `X-Tenant-ID` headers.
- Gateway derives tenant identity via mTLS, OAuth credentials, or authenticated route mapping.
- Gateway injects `X-Authenticated-Tenant-ID` over internal mTLS to backend.
- Backend verifies `token.tenantId == SecurityContext.getTenantId()` using constant-time comparison.

### 3.3 SEC-04: Broker and Atomic Challenge Consumption Workflow

#### Exact 7-Step Sequence:
1. **Receive Signed Challenge Token**: Client submits sensory payload accompanied by the `Signed Challenge Token`.
2. **Validate HMAC and Origin/RP ID**: Reconstruct `CanonicalChallengeBytes`, compute HMAC with server signing key, and verify using `MessageDigest.isEqual`. Verify RFC 6454 Origin and RP ID matching.
3. **Verify Session and Ownership**: Confirm session cookie matches `sessionId`, `userId`, and `projectId` in token.
4. **Atomically Consume Challenge**:
   - Executed with Spring `@Transactional(propagation = Propagation.REQUIRES_NEW)`.
   - SQL:
     ```sql
     UPDATE auth_challenges 
     SET used_at = :now 
     WHERE id = :id 
       AND used_at IS NULL 
       AND expires_at > :now 
       AND project_id = :projectId 
       AND user_id = :userId 
       AND session_id = :sessionId 
       AND challenge_version = :version;
     ```
   - **COMMITS IMMEDIATELY**: This database transaction commits *before* any Key Broker RPC is dispatched.
   - **Outer Rollback Isolation**: If the outer HTTP request subsequently aborts, times out, or throws an exception, the outer rollback CANNOT restore the consumed challenge; `used_at = :now` remains permanently committed on disk.
   - **Concurrency Guarantee**: Multiple parallel requests presenting the identical token race at Step 4. Exactly one transaction commits (`rowsAffected == 1`). All concurrent contenders fail closed and **never invoke the Key Broker or retrieve the custody share**.
5. **Retrieve Custody Share via Key Broker**: Only after Step 4 commits, invoke the Dedicated Biometric Key Broker. The Key Broker checks the authoritative S3 WORM tombstone ledger; if a tombstone exists for `userId`, it fails closed (HTTP 410 Gone). Otherwise, it retrieves $K_{\text{Custody}}$ from BKCS.
6. **Perform Biometric Processing**: Reconstruct $\text{DEK} = K_{\text{KMS}} \oplus K_{\text{Custody}}$, decrypt template, perform 1:1 matching and PAD evaluation.
7. **Record Final Outcome**: Write immutable audit records and evaluate factor-specific lockout.

#### Ambiguity Resolution Between Local DB ACID and Key Broker Network RPC:
- The database update at Step 4 is a **local, synchronous ACID transaction commit**.
- The Key Broker call at Step 5 is an **out-of-process network RPC**.
- Because the local DB commit happens *before* the network RPC, a network timeout or crash during the Key Broker call leaves the challenge permanently consumed (`used_at IS NOT NULL`).
- This is an intentional **fail-closed burn-on-failure invariant**: it prevents replay attacks under all failure modes. The client must start a fresh ceremony handshake by calling `POST /api/v1/face/pad/challenge`.

---

### 3.4 Account Lockout Safety & Anti-DoS Architecture
1. **Factor-Specific Lockout**: Consecutive failed biometric attempts lock **ONLY the facial factor** (`biometric_locked_until = NOW + 15m`). Primary user accounts and FIDO2 Passkeys **remain 100% operational**, preventing attacker DoS against legitimate users.
2. **Non-Blocking Progressive Delays**: Progressive backoff (0s $\implies$ 1.5s $\implies$ 3.0s $\implies$ 6.0s) enforced via asynchronous scheduling (`CompletableFuture.delayedExecutor()` or HTTP 429 `Retry-After: N`). `Thread.sleep()` is strictly forbidden.
3. **5-Tuple Composite Rate Limiting**: Evaluated across $\langle \text{clientIp}, \text{tenantId}, \text{projectId}, \text{sessionId}, \text{account/userId} \rangle$. Carrier-Grade NAT (CGNAT) shared IPs trigger interactive step-ups (proof-of-work or passkey user verification) rather than hard-locking shared egress addresses.

---

## 4. Passive Presentation Attack Detection Matrix

| Passive Technique | Target PAI Species (What it Helps Detect) | Blind Spots (What it Cannot Detect) | Environmental & Hardware Dependencies | Required Evaluation Corpora | Risk Profile (APCER vs BPCER) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Fourier / 2D FFT Moiré Analysis** | Digital screens (smartphones, tablets, LCDs) displaying pixel grids and refresh interference. | Matte paper prints, photographic cutouts, curved photo masks, 3D silicone/latex masks, digital stream injections. | Highly sensitive to camera sensor resolution and focus. Low-res webcams (< 720p) blur Moiré frequencies; high-res sensors (> 1080p) create optical aliasing mimicking Moiré. | Multi-display benchmark corpora (IPS, OLED, AMOLED, Retina) across diverse camera sensor qualities. | **High BPCER** on genuine users wearing patterned/striped clothing or with textured backgrounds. **High APCER** against high-resolution paper prints. |
| **Optical Flow & Micro-Motion** | Static 2D paper photographs, motionless digital displays, rigid photo cutouts. | Video replay on displays, animated puppeteered deepfakes, 3D silicone masks worn by living individuals. | Impaired by low frame rates (< 15 fps), packet drop, camera auto-focus hunting, and aggressive video compression (H.264 block quantization). | Video datasets with controlled natural micro-expressions vs robotic display pans. | **High BPCER** on stoic users holding still in poor lighting. **High APCER** on dynamic video replays. |
| **Photometric Color Reflection** | Matte paper masks, basic video replays where screen reflection does not alter ambient skin tones. | Glossy paper prints reflecting screen illumination, high-brightness displays altering backlight dynamically, translucent silicone masks, synthetic injection simulating lighting shaders. | **Requires dark or dim ambient lighting**. Completely ineffective in bright sunlight or direct office fluorescent lighting (> 500 lux). | Corpora with varying ambient lux levels (10 lux to 1500 lux) and diverse Fitzpatrick skin types (I–VI). | **Severe Usability & Accessibility Limitations**: Flashing colors can trigger photosensitive discomfort/seizures; high BPCER on darker skin tones if flash intensity is uncalibrated. |
| **Deep Learning Vision Models (MiniFASNet, Silent-Face)** | Known physical print/screen artifacts, color palette compression, edge specularities. | Unseen presentation attack materials (new silicone formulations, unknown display types), hyper-realistic deepfakes, stream injections. | Dependent on training data distribution. Suffers significant domain shift across different camera ISPs and ethnic demographics. | Vast, demographically balanced, multi-ethnicity datasets with physical presentation attack instruments (e.g. CASIA-SURF, CelebA-Spoof). | Risk of **demographic bias** (higher BPCER on minority populations) and **high APCER** on zero-day attack instruments not present in training data. |

---

## 5. Risk Fusion Mathematical Validation & Joint Calibration

### 5.1 Failure of Naive Independence Assumptions
In real-world facial biometrics, **Face Similarity ($s$), PAD Liveness ($p$), and Optical Flow ($c$) are strongly correlated**:
1. Sub-optimal illumination, severe backlighting, or optical defocus simultaneously degrades feature match score $s$, suppresses frequency cues in $p$, and corrupts flow vectors $c$.
2. Physical presentation attack instruments (curved paper masks) alter both facial depth geometry and surface reflectance simultaneously.
3. Multiplying uncalibrated or marginal probabilities ($P(s) \cdot P(p)$) ignores cross-correlations and **severely underestimates error rates**.

### 5.2 Joint Calibration & Multi-Dimensional Fusion Models
To eliminate false independence assumptions, Phase 4 evaluates **Joint Calibration**:
1. **Multivariate Logistic Regression (Joint Platt Scaling)**:
   $$P(\text{BonaFideGenuine} \mid \mathbf{x}) = \frac{1}{1 + \exp(-(\mathbf{w}^T \mathbf{x} + \mathbf{x}^T \mathbf{W}_{\text{inter}} \mathbf{x} + b))}$$
2. **Copula-Based Dependency Modeling**: Models marginal CDFs separately while capturing non-linear dependency via parametric Copula functions.
3. **Missing & OOD Signal Invariant**: Missing signals are NEVER imputed as $1.0$; inputs outside the calibration hull (Mahalanobis distance $D_M(\mathbf{x}) > \tau_{\text{OOD}}$) are marked `UNCERTAIN` and fail closed to mandatory passkey step-up.

---

## 6. Threat Taxonomy & Standards Terminology Alignment

- **ISO/IEC 30107-1/3**: Defines conceptual framework and error metrics (**APCER**, **BPCER**).
- **"Level 1 / Level 2" Attacks**: Laboratory test specifications (e.g. iBeta testing protocols), NOT part of base ISO definitions.
- **Certification Claims**: UMD ID is **NOT certified** by iBeta, FIDO Alliance, or BSI. All references must state: *"Architecturally designed to align with ISO/IEC 30107-3 evaluation principles; formal certification requires accredited third-party laboratory assessment."*

---

## 7. KMS Key Lifecycle, Cryptographic Shredding & Biometric Data Restore Safety

### 7.1 Dual-Split DEK Architecture (Split-Key Secret Sharing)
1. Effective $\text{DEK} = K_{\text{KMS}} \oplus K_{\text{Custody}}$.
2. $K_{\text{KMS}}$ wrapped under Tenant KEK in KMS and stored in PostgreSQL.
3. $K_{\text{Custody}}$ stored in independent **Biometric Key Custody Store (BKCS)** (DynamoDB Global Tables, PITR disabled, backups denied).
4. Shannon Perfect Secrecy proof: Without $K_{\text{Custody}}$, $H(\text{DEK} \mid K_{\text{KMS}}) = 256\text{ bits}$. Decryption from restored database backups is mathematically impossible.

### 7.2 SEC-01: Multi-Region Replication Proof, Orphan Reconciliation & Storage Realities
- **The 404 False-Verification Fallacy**: A 404 in an eventual-consistency replica does NOT prove deletion propagation; it could indicate the original enrollment write has not yet replicated.
- **Independent Replica Signing Keys**: Each replica region possesses an independent, region-specific asymmetric signing key ($K_{\text{ReplicaSign}}^{\text{region}}$) held exclusively within that region's KMS/HSM. Region A cannot sign an acknowledgement on behalf of Region B.
- **Independently Verifiable Readback Digest**: Replicas execute an immediate, strongly consistent readback from local storage and compute $\text{readbackDigest} = \text{SHA-256}(K_{\text{Custody}})$. The ACK binds:
  $$\text{ReplicaACK} = \text{Sign}_{K_{\text{ReplicaSign}}^{\text{region}}}(\text{"UMD-REPLICA-ACK-V2"} \parallel \text{tenantId} \parallel \text{projectId} \parallel \text{userId} \parallel \text{share\_generation\_id} \parallel \text{region} \parallel \text{readbackDigest} \parallel \text{ackNonce} \parallel \text{ackTimestamp})$$
- **SEC-01-B & SEC-01-G: ACK Replay Protection — Single Authoritative Region Architecture (Option A)**:
  - *Accurate DynamoDB Consistency Terminology*: DynamoDB is a **regional managed service with multi-AZ resilience**. Conditional writes provide **atomic condition evaluation within the addressed Region**. DynamoDB Global Tables (MREC) replicate **asynchronously**; conditional writes do not provide global cross-Region uniqueness. Multi-Region Strong Consistency (MRSC) provides multi-Region strong consistency under documented constraints, including exactly three Regions.
  - *Selected Architecture (Option A)*: All ACK nonce conditional writes go to a **single authoritative Region: `us-east-1`** (co-located with the authoritative S3 WORM tombstone bucket) targeting dedicated table `replica_ack_dedup`.
  - *SEC-01-G: Strict Identifier Validation & Canonical Length-Prefixed Encoding*:
    - Whitelist regex validation: `tenantId`, `projectId`, `userId` match `^[a-zA-Z0-9_-]{1,64}$` (no `/`, `\`, `#`); `sessionId` matches `^[a-zA-Z0-9_-]{1,64}$`; `share_generation_id`, `challengeId` match RFC 4122 UUID v4 lowercase hex; `ackNonce` matches `^[0-9a-f]{64}$`. Path traversal tokens (`..`, `/`, `\`), delimiter characters (`#`, `:`, `|`), and Unicode homoglyphs are strictly rejected.
    - Unambiguous composite partition key:
      $$\text{PK} = \text{"ACK_DEDUP"} \parallel L_2(\text{tenantId}) \parallel \text{tenantId} \parallel L_2(\text{projectId}) \parallel \text{projectId} \parallel L_2(\text{userId}) \parallel \text{userId} \parallel L_2(\text{sessionId}) \parallel \text{sessionId} \parallel L_2(\text{challengeId}) \parallel \text{challengeId} \parallel L_2(\text{ackNonce}) \parallel \text{ackNonce}$$
      Executed with: `ConditionExpression = "attribute_not_exists(PK)"`.
  - *Evaluation Ordering*: Timestamp drift $|\text{serverNow} - \text{ackTimestamp}| \le 30.0\text{s}$ is validated **before** contacting storage. Dedup items carry a 60s DynamoDB TTL (`TTL = 60s`) solely for automatic pruning.
  - *No Split-Brain Failover*: Failover must not silently create a second independent deduplication authority in `us-west-2`. If `us-east-1` is unreachable, verification fails closed immediately (`AuthoritativeDedupUnavailableException`).
  - *Redis Disqualification*: Redis replication is asynchronous; ungraceful master crash/failover loses buffered keys, permitting replay. `WAIT 1 1000` does not guarantee global consistency or failover durability without `appendfsync always` (severe performance penalty). Redis is disqualified.
- **Delayed ACKs & Terminal State Invariant**: If a replica ACK arrives after the 5.0s enrollment timeout, it is permanently discarded; an `ORPHAN_REPLICA_ACK_RECEIVED` audit event is logged. State transitions in PostgreSQL `face_profiles` are monotonic and terminal (`ENROLLMENT_FAILED_REPLICA_UNAVAILABLE`); delayed replication packets cannot reactivate an aborted profile (`is_active = false`).
- **SEC-01-A, SEC-01-D, SEC-01-E, SEC-01-H & SEC-01-J: Permanent Revocation vs. Finite S3 Retention & Authoritative MREC Reads**:
  - *SEC-01-D: Finite S3 Retention vs. Permanent Revocation*: S3 Object Lock in Compliance Mode protects an object version **only for its configured retention period**; it must **NOT be described as permanent or indefinite protection**. Permanent logical revocation is enforced indefinitely by the authoritative generation revocation registry in BKCS (`PK = REVOKED_GEN#{share_generation_id}` with **NO TTL**). S3 tombstones provide an additional immutable evidence and restore-safety layer during their configured retention period. Survives database restoration (Key Broker queries BKCS permanent registry in `us-east-1`), backup recovery (pre-flight reconciliation hook restores BKCS markers from S3), and regional recovery.
  - *SEC-01-E: Authoritative Revocation Reads under MREC*: In DynamoDB Global Tables (MREC), replication is asynchronous. Generation revocation records must **NOT be read from an arbitrary local MREC replica**. `us-east-1` is the **single authoritative Region** for all revocation reads and writes. All Key Brokers globally must query `us-east-1` directly. A local replica returning "not found" is **never authorization evidence**. If `us-east-1` is unavailable, Key Brokers fail closed immediately. An enrollment abort or erasure must create and verify its generation tombstone in `us-east-1` before any key release can occur. Delayed MREC writes cannot reactivate an aborted generation.
  - *SEC-01-H: Long-Term Revocation Recovery Beyond Finite Retention*:
    1. *Database Snapshot Resilience*: Restoring an old DB snapshot resurrects `share_generation_id_old`. The Key Broker checks the authoritative BKCS revocation registry in `us-east-1` (no TTL) and denies key release.
    2. *Do Not Claim Permanent Durability Merely Because DynamoDB Items Have No TTL*: No TTL is merely the absence of scheduled expiration, not positive proof of permanent durability against table drops or regional destruction.
    3. *Genesis Manifest Definition*: Anchored by `"manifest-0000000000-genesis"`, $seq = 0$, $H(M_{-1}) = 32 \times 0x00$, empty Merkle root.
    4. *Strict Monotonic Sequence Numbers*: Contiguous integers $seq_i = seq_{i-1} + 1$.
    5. *Detection of Missing, Duplicated, or Reordered Manifests*: Verified via $seq$ check and parent hash chaining $parentManifestHash_i = \text{SHA-256}(M_{i-1})$. Gaps or mismatches fail closed.
    6. *Canonical Serialization & Deterministic Merkle Root*: RFC 8785 JCS, lexicographically sorted generation IDs, binary Merkle tree with `0x00` leaf and `0x01` interior domain separation.
    7. *Independent Signature Verification*: ECDSA P-256 / RSA-PSS 4096-bit signature verified via pinned root public key certificate outside AWS KMS/DynamoDB.
    8. *Offline CMK Escrow & DR*: Shamir 3-of-5 key custodian ceremony for offline disaster recovery.
    9. *Admin Role Separation*: `sec-audit-account` isolation; BKCS admins have ZERO archive access; audit admins have ZERO BKCS write access.
    10. *Fail-Closed Completeness Gate*: Missing or corrupt manifest throws `RevocationHistoryIncompleteException`, permanently blocking all key releases.
    11. *Annual DR Verification Rehearsals*: Isolated staging DR test verifies 100% revocation detection without S3 Object Lock dependencies.
  - *SEC-01-J: S3 Retention Date Semantics, Exact Version Verification & Expiration Realities*:
    1. *Date-Based Retention Calculation*: $\text{RetainUntilDate} = \text{ZonedDateTime.now(ZoneOffset.UTC).plusYears(7).toInstant()}$. Spans 2,556 or 2,557 days depending on leap years; Feb 29 maps to Feb 28 per ISO 8601.
    2. *Exact Object Version ID Verification*: Captures `putResult.versionId()` and executes `s3Client.getObjectRetention` explicitly targeting that version ID, verifying `mode == COMPLIANCE` and `retainUntilDate >= target`.
    3. *Bucket Configuration Check*: `s3:GetObjectLockConfiguration` verifies bucket-level default retention is `COMPLIANCE` and Object Lock is enabled.
    4. *Post-Expiration Realities*: When retain-until date passes, S3 lock lapses; permanent revocation falls back on BKCS permanent table and archival Merkle manifests. S3 Object Lock does NOT guarantee permanent retention.
  - *Three Distinct Conceptual Layers*:
    1. *Permanent Authorization Revocation*: Logical invalidation enforced by permanent revocation records in `us-east-1` and S3 WORM tombstones. Immediate, immutable, and fail-closed.
    2. *Physical Orphan-Share Cleanup*: Best-effort background deletion of physical storage items across regions via SQS workers and sweepers. `DeleteItem` only deletes in the addressed region.
    3. *Eventual Replica Convergence*: Asynchronous convergence across Global Table regions under MREC.
- **Two-Tier Orphan-Share Cleanup (Correct SQS Terminology)**:
  1. *Immediate Compensation*: Main Work Queue (`umd-orphan-cleanup-queue`) processed by Worker Consumer. If deletes fail, messages route to Dead-Letter Queue (`umd-orphan-cleanup-dlq`), followed by an administrative SQS redrive process.
  2. *Hourly Background Sweeper*: Scans BKCS and deletes shares missing an active PostgreSQL parent.
- **Fail-Closed Activation Rule**: If any replica is unavailable or fails to return a valid ACK within 5.0s, enrollment fails closed immediately, rolls back the primary BKCS share, and marks the profile `ENROLLMENT_FAILED_REPLICA_UNAVAILABLE`.
- **SEC-01-I: Separation of Revocation from Cryptographic Erasure & Terminal State Hierarchy**:
  1. `ACCESS_REVOKED`: Key Broker refuses key release based on permanent `REVOKED_GEN#{id}` in BKCS / S3 tombstone (authorization denial only; not physical deletion of $K_{\text{Custody}}$).
  2. `CRYPTOGRAPHIC_ERASURE_CONFIRMED`: Destruction of $K_{\text{Custody}}$ confirmed across primary and all configured replica regions such that DEK cannot be reconstructed from PostgreSQL backup ($H(\text{DEK} \mid K_{\text{KMS}}) = 256\text{ bits}$).
  3. `PHYSICAL_ORPHAN_CLEANUP_PENDING`: Authorization revoked, but replica cleanup is pending or delayed writes enqueued for compensation sweeper.
  4. `PHYSICAL_CLEANUP_CONFIRMED`: Verified absent across all application-accessible storage tables across all regions via strongly consistent readbacks and sweeper verification (bounded by AWS API boundaries).
  *Rule*: Prohibit claiming cryptographic erasure merely because the Key Broker refuses to release a key.
- **Single Authoritative Tombstone Decision Source**: Primary S3 bucket (`s3://umd-biometric-tombstones-us-east-1`) is the SINGLE authoritative source. Secondary CRR buckets in `us-west-2` are strictly cold-standby for DR and cannot authorize key release.
- **Re-enrollment Semantics & Compliance Mode Lock Conflict Resolution**:
  - Erased generation (`share_generation_id_old`) has a 7-year Compliance Mode tombstone that is never deleted or altered. Restoring an old database snapshot leaves `share_generation_id_old` permanently unrecoverable.
  - Legitimate re-enrollment generates a completely new, unique CSPRNG `share_generation_id_new`.
  - Key Broker performs generation-specific revocation checks on `share_generation_id_new`.
  - Re-enrollment is permitted only after terminal state `CRYPTOGRAPHIC_ERASURE_CONFIRMED`, mandatory 24-hour cool-off, and FIDO2 Passkey re-authentication.
- **Erasure Status Invariant**: Profile status is NEVER marked `CRYPTOGRAPHIC_ERASURE_CONFIRMED` while any configured region or copy remains unverified or unreachable.
- **Access Revocation vs. Physical Storage Boundaries**: UMD ID guarantees authoritative access revocation via the Key Broker and S3 WORM tombstones, and Shannon perfect secrecy ($H = 256\text{ bits}$) on surviving shares. Because third-party cloud hardware is opaque, UMD ID does not claim physical bit erasure across AWS flash media or internal replication journals.

### 7.3 SEC-01-C, SEC-01-F & SEC-01-J: S3 Object Lock Version Safety, Complete Pagination & Delete Marker DENY Policy
- **Generation-Scoped Tombstone Key Identity**:
  $$\text{expectedKey} = \text{"tenants/"} + \text{tenantId} + \text{"/users/"} + \text{userId} + \text{"/generations/"} + \text{share\_generation\_id} + \text{"/tombstone.json"}$$
- **Exact Object-Key Matching**: Key Broker enforces exact character-for-character matching against `expectedKey`; prefix-only matching is strictly rejected.
- **Required IAM Permission**: Key Broker execution IAM roles require explicit permission:
  - `s3:ListBucketVersions` on `arn:aws:s3:::umd-biometric-tombstones-us-east-1`
  - `s3:GetObjectVersion` / `s3:GetObjectRetention`
- **S3 Bucket Configuration**: S3 Bucket Versioning permanently active; default retention set to `COMPLIANCE` mode for 7 years (`RetainUntilDate = ZonedDateTime.now(ZoneOffset.UTC).plusYears(7).toInstant()`). Explicit per-object retention applied on `PutObject` and verified via `s3:GetObjectRetention`.
- **SEC-01-F: Absolute DENY Evaluation Policy for Expected Key**:
  1. *Any Object Version Matches `expectedKey`* $\implies$ **DENY (HTTP 410 ProfileRevokedException)**.
  2. *Any Delete Marker Matches `expectedKey`* $\implies$ **DENY (HTTP 410 ProfileRevokedException)**. Under Compliance Mode, `DeleteObject` without `versionId` merely creates a delete marker as the newest version, but underlying versions remain locked. A delete marker proves an erasure record existed; inferring profile activity from a delete marker is strictly forbidden.
  3. *Incomplete Pagination (`isTruncated == true` and next page fails)* $\implies$ **DENY (HTTP 503 / 410 IncompleteTombstoneListingException)**.
  4. *Malformed XML, Truncated Payload, or Parsing Error* $\implies$ **DENY (HTTP 503 AuthoritativeTombstoneSourceUnavailableException)**.
  5. *Any Authorization or Service Error (401, 403, 5xx, timeout)* $\implies$ **DENY (HTTP 503 AuthoritativeTombstoneSourceUnavailableException)**.
- **Zero-Inference Rule**: A simple `GetObject` 404 NEVER proves the absence of a tombstone.
- **Complete Verification Requirement**: Key release is authorized ONLY after complete pagination loop (using `keyMarker` and `versionIdMarker`) confirms that exactly 0 versions and 0 delete markers match `expectedKey`, with zero errors across all pages.

### 7.4 SEC-02: Token and Identifier Compatibility Verification (Reconciled Wire Format)
- **Binary Challenge Token Compatibility with SEC-01-G Validation Rules**:
  1. *Tenant Isolation Semantics (Option A)*: `tenantId` is cryptographically signed inside `CanonicalChallengeBytes`. After HMAC verification, the server asserts `token.tenantId.equals(authenticatedContext.tenantId)`.
  2. *Sequential Dynamic Offsets*: Interleaved `[L_2][value]` sequential encoding governed by overflow-safe recurrence formula $\text{nextFieldOffset}(i) = \text{valueOffset}(i) + L_i$, with final cursor matching `totalBytes`.
  3. *Origin & RP ID Canonicalization*: Strict `https://` scheme, default-port omission, no path/query/fragment, IDNA A-labels, lowercase representation, no trailing dots, and registrable suffix binding.
  4. *10-Step Verification Sequence*: Strict verification ordering enforcing length bounds, Base64URL canonicality, keyVersion allowlist resolution, constant-time HMAC check, tenant context assertion, and single-use atomic DB consumption.
  5. *Recalculated Framing & Invariants*:
     - Fixed framing: Exactly **97 bytes** (85B fixed fields + 12B length prefixes).
     - Maximum binary payload: **863 bytes** ($97 + 256 + 510 = 863$).
     - Maximum complete textual token: **1,195 characters** ($1151 + 1 + 43 = 1195$).
  6. *Two-Part Outer Token*: `Base64Url(CanonicalChallengeBytes) + "." + Base64Url(HMAC)`. Signature field is strictly excluded from signed payload. Padding (`=`) is forbidden.
  7. *Constant-Time Verification*: Enforced via `java.security.MessageDigest.isEqual(expectedHmac, presentedHmac)`.
  8. *Canonical Equivalence*: Serializer and parser form a strict byte-for-byte bijection. Parser fuzzing and boundary tests are listed as pending runtime verification for Stage 4.2.

### 7.5 SEC-05: Audited Component Cost Model & Qualification

| Cost Component | Published Unit Price (`us-east-1`) | Usage Assumption | Free-Tier Allowance & Applied Rule | Estimated Monthly Charge (10 Tenants) | Cost / Tenant / Month |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AWS KMS Tenant CMKs** | \$1.00 / Customer Managed Key / month | 10 Tenant CMKs (1 per tenant) | None (CMKs not covered by free tier) | **\$10.000** | \$1.0000 |
| **AWS KMS Key Rotation** | \$0.00 (included with CMK) | 10 Tenant CMKs | Annual rotation included | **\$0.000** | \$0.0000 |
| **AWS KMS Decrypt API Requests** | \$0.03 / 10,000 requests | 500,000 requests / month | 20,000 free requests/mo ($500\text{k} - 20\text{k} = 480\text{k}$ billed) | **\$1.440** | \$0.1440 |
| **AWS KMS Encrypt API Requests** | \$0.03 / 10,000 requests | 1,000 enrollment wraps / month | Billed after free tier exhausted | **\$0.003** | \$0.0003 |
| **DynamoDB BKCS Storage** | \$0.25 / GB-month | $100,000 \text{ items} \times 0.2 \text{ KB} = 20 \text{ MB}$ | First 25 GB free under AWS Free Tier ($0.02\text{ GB} < 25\text{ GB}$) | **\$0.000** *(Free Tier)* | \$0.0000 |
| **DynamoDB Pay-Per-Request Reads** | \$0.25 / million Read Request Units (RRU) | 500,000 strongly consistent reads ($0.2\text{ KB} \le 4\text{ KB} \implies 1\text{ RRU/read}$) | Conservatively billed in full | **\$0.125** | \$0.0125 |
| **DynamoDB Pay-Per-Request Writes** | \$1.25 / million Write Request Units (WRU) | 2,000 writes ($0.2\text{ KB} \le 1\text{ KB} \implies 1\text{ WRU/write}$) | Billed at $2,000 \times 1\text{ WRU} = 0.002\text{ M WRU}$ | **\$0.003** | \$0.0003 |
| **DynamoDB Global Table Replicated Writes** | \$1.875 / million Replicated WRU (rWRU) | 2,000 replicated writes to `us-west-2` ($1\text{ rWRU/write}$) | Billed at $2,000 \times 1\text{ rWRU} = 0.002\text{ M rWRU}$ | **\$0.004** | \$0.0004 |
| **DynamoDB Backups & Restores** | Standard backup rates | Backups & PITR explicitly disabled on BKCS | PITR = false, manual snapshots denied via SCP | **\$0.000** | \$0.0000 |
| **S3 Object Lock PUT Requests** | \$0.005 / 1,000 `s3:PutObject` requests | 1,000 deletion tombstones / month | No free tier for S3 PUT requests | **\$0.005** | \$0.0005 |
| **S3 WORM Primary Storage (168 MB)** | \$0.023 / GB-month (S3 Standard) | 1,000 tombstones/mo @ 2 KB, 84-mo retention = 168 MB | $0.164\text{ GB} \times \$0.023/\text{GB} = \$0.00377 \approx \$0.004$ | **\$0.004** | \$0.0004 |
| **S3 WORM CRR Secondary Storage (168 MB)** | \$0.023 / GB-month (S3 Standard `us-west-2`) | 1,000 replica tombstones/mo @ 2 KB = 168 MB | $0.164\text{ GB} \times \$0.023/\text{GB} = \$0.00377 \approx \$0.004$ | **\$0.004** | \$0.0004 |
| **S3 Storage Engineering Contingency** | N/A (Internal Engineering Estimate) | Lifecycle markers, versioning variance, churn | Labeled explicitly as internal contingency estimate | **\$0.006** | \$0.0006 |
| **S3 Cross-Region Replication (CRR)** | \$0.005 / 1k PUTs + \$0.02 / GB transfer | 1,000 replica PUTs + 0.002 GB inter-region transfer | Inter-region data transfer billed | **\$0.005** | \$0.0005 |
| **RDS Automated Snapshots (Base Allowance)** | Free up to 100% of allocated DB storage | 50 GB base DB snapshot storage | 50 GB snapshot storage covered 100% by free RDS allowance | **\$0.000** *(Free Allowance)* | \$0.0000 |
| **RDS Differential Snapshots (> Free)** | \$0.095 / GB-month | 100 GB differential snapshot retention (30 days) | Exceeds base storage allowance; billed at standard EBS rate | **\$9.500** | \$0.9500 |
| **S3 WAL Archives (Point-in-Time)** | \$0.023 / GB-month (S3 Standard) | $\approx 20 \text{ GB}$ WAL transaction logs / month | Standard S3 Standard storage rate | **\$0.460** | \$0.0460 |
| **AWS CloudTrail Data Events** | \$0.10 / 100,000 data events | 603,000 data events ($502\text{k DynamoDB} + 1\text{k S3 Put} + 100\text{k DR Get}$) | Management events free; Data events billed in full | **\$0.603** | \$0.0603 |
| **CloudWatch Metrics & Alarms** | \$0.30/metric/mo (4 metrics) + \$0.10/alarm/mo (2 alarms) | 4 custom metrics + 2 CloudWatch alarms | Conservatively budgeted in full | **\$1.400** | \$0.1400 |
| **CloudWatch Log Ingestion** | \$0.50 / GB ingested | $\approx 2 \text{ GB}$ security audit logs / month | Conservatively budgeted in full | **\$1.000** | \$0.1000 |
| **DR Annual Rehearsal Operations** | S3 `ListObjectsV2` (\$0.005/1k) + `GetObject` (\$0.0004/1k) | 1 rehearsal/mo: 100k S3 Object Reads for sweeper test | Standard S3 request rates | **\$0.041** | \$0.0041 |
| **AUDITED COMPONENT RUN-RATE TOTAL** | **Key Custody, Storage & Reconciliation** | **Itemized mathematical sum** | **Audited Run-Rate Total** | **\$24.603 / mo** | **\$2.4603 / mo** |

#### Detailed Reconciliation of S3 Storage & Removal of Unsupported Metadata Assumptions:
- **Application Stored Object Bytes vs. Billable Storage**:
  - Monthly tombstone writes: $1,000\text{ objects/month} \times 2\text{ KB/object} = 2,000\text{ KB/month} = 2.0\text{ MB/month}$.
  - Over the full 7-year (84-month) retention horizon, steady-state physical stored data in the primary bucket is:
    $$\text{Primary Data} = 84 \times 2.0\text{ MB} = 168.0\text{ MB} = 0.16406\text{ GB} \implies 0.16406 \times \$0.023 = \mathbf{\$0.00377 \approx \$0.004/\text{mo}}$$
  - Every tombstone version is replicated via S3 Cross-Region Replication (CRR) to the secondary disaster recovery bucket in `us-west-2`:
    $$\text{CRR Secondary Data} = 168.0\text{ MB} = 0.16406\text{ GB} \implies 0.16406 \times \$0.023 = \mathbf{\$0.00377 \approx \$0.004/\text{mo}}$$
  - Total physical stored data across primary and replica buckets: $168.0\text{ MB} + 168.0\text{ MB} = 336.0\text{ MB} = 0.328125\text{ GB} \implies \mathbf{\$0.00755 \approx \$0.008/\text{mo}}$.
- **Removal of Unsupported 8 KB Metadata Charges**:
  - The earlier report assumed 8 KB of internal metadata storage per object version. That assumption is **unsupported for S3 Standard** (it derives from Amazon S3 Glacier storage class rules, where Glacier charges 8 KB of S3 Standard storage + 32 KB of Glacier storage per object for index tracking; S3 Standard itself has no such 8 KB per-object billable line item).
  - This unsupported metadata assumption is **completely removed**.
- **Engineering Storage Contingency Allocation**:
  - To account for non-data S3 billables (delete marker records, lifecycle tracking headers, object tags, and tenant churn variance), an explicit **Engineering Storage Contingency Estimate** of **\$0.006 / month** is budgeted.
  - Combined steady-state S3 WORM storage estimate: $\$0.008 + \$0.006 = \mathbf{\$0.014 / \text{month}}$.

> [!NOTE]
> **Component Math Reconciliation & Qualification**:
> Summing all listed line items with 3-decimal rounding yields exactly:
> $$\$10.000 + \$1.440 + \$0.003 + \$0.125 + \$0.003 + \$0.004 + \$0.005 + \$0.004 + \$0.004 + \$0.006 + \$0.005 + \$9.500 + \$0.460 + \$0.603 + \$1.400 + \$1.000 + \$0.041 = \mathbf{\$24.603/\text{month}}$$
> Across 10 enterprise tenants, the cost is **\$2.4603 / tenant / month** ($\approx \$2.46$).
> This is an **Audited Component Run-Rate Estimate, NOT a guaranteed commercial Total Cost of Ownership (TCO)**. Baseline platform infrastructure (EC2/ECS compute, Aurora instance hours, ALB, WAF, Redis, Route 53, and SRE staffing) is strictly excluded.

---

## 8. Hardened Phase 4 Architecture Directives

1. **Explicit Security Objectives**: Each stage defines measurable adversarial threat boundaries.
2. **Untrusted Boundary Rules**: Browser signals are classified as untrusted risk indicators.
3. **Rigorous Evaluation Corpora**: Disjoint benchmark splits required for validation.
4. **Permanent Standalone Gate**: Standalone face authentication (`allow_face_standalone = true`) remains permanently disabled until all 5 stages of Phase 4 are completed and independently evaluated.
