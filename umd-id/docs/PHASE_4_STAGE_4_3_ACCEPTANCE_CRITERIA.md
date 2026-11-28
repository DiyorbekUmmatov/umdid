# UMD ID — PHASE 4 / STAGE 4.3
# PASSIVE PAD & STREAM VERIFICATION ACCEPTANCE CRITERIA
## Architecture Acceptance Gates, Verification Invariants & Implementation Prerequisites

**Document ID:** `PHASE_4_STAGE_4_3_ACCEPTANCE_CRITERIA`  
**Execution Mode:** STRICT ARCHITECTURE SPECIFICATION (DOCUMENTATION-ONLY)  
**Status:** **DESIGN PROPOSAL — PENDING INDEPENDENT ARCHITECTURE AUDIT**  
**Target:** UMD ID Biometric Platform — Quality & Security Acceptance Gates  
**Baseline Dependencies:** Phase 0–3 (Frozen), Stage 4.1 (Accepted), Stage 4.2 (Accepted)  
**Mandatory Invariant:** `allow_face_standalone = false` strictly enforced across all policies.

---

## 1. Executive Summary & Acceptance Gate Structure

Stage 4.3 establishes the engineering, architectural, and security acceptance gates required to govern the design and subsequent implementation of the Passive Presentation Attack Detection (PAD) and Stream Verification subsystem.

The acceptance framework is organized into six formal acceptance domains:
1. **Architectural & Baseline Invariant Preservation (AC-01 to AC-05)**
2. **Passive PAD Signal & Analytical Integrity (AC-06 to AC-10)**
3. **Stream Verification & Client Trust Boundaries (AC-11 to AC-15)**
4. **Provider SPI Integration & Resource Safety (AC-16 to AC-20)**
5. **Privacy, Memory Hygiene & Data Governance (AC-21 to AC-25)**
6. **Empirical Evaluation, Statistical Methodology & Metrics (AC-26 to AC-30)**

---

## 2. Formal Acceptance Criteria Catalog

### Domain 1: Architectural & Baseline Invariant Preservation
* **AC-01: Frozen Baseline Immutability:**
  * The Stage 4.3 architecture must integrate with Phase 0–3, Stage 4.1, and Stage 4.2 as strictly immutable baselines.
  * Zero modifications to accepted files, migrations (V1–V8), or contracts are permitted.
* **AC-02: Mandatory Standalone Face Prohibition:**
  * The security configuration invariant `allow_face_standalone = false` must remain unconditionally enforced across all application profiles and tenant authentication policies.
* **AC-03: Advisory Status of Biometric & PAD Signals:**
  * No passive PAD score, stream verification outcome, or combination thereof may independently authorize an authentication session, create a security context, or issue an access token.
* **AC-04: Non-Authorization of Subsequent Stages:**
  * Stage 4.4 (Risk Fusion Engine) and Stage 4.5 (Standalone Face Activation) must remain strictly UNAUTHORIZED and unexecuted.
* **AC-05: Strict Documentation Execution Mode:**
  * Stage 4.3 architecture work is strictly documentation-only. Zero Java, TypeScript, Flyway SQL, test, or configuration code may be created or modified.

---

### Domain 2: Passive PAD Signal & Analytical Integrity
* **AC-06: No False Proof-of-Life Claims:**
  * Architecture specifications must explicitly reject the claim that passive PAD can conclusively prove that a living human being is physically present. Passive signals are advisory risk indicators.
* **AC-07: Multi-Modal Analytical Diversity:**
  * The design must incorporate orthogonal analytical pipelines: 2D FFT spatial frequency moiré analysis, optical flow motion homography, photometric corneal reflection, and model-based deep learning inference.
* **AC-08: Explicit Environmental & Hardware Limitations:**
  * Documentation must comprehensively state the physical limitations of each signal: high-DPI OLED screens defeating FFT, motion blur attenuating high frequencies, video compression deblocking, and dark/bright lighting extremes.
* **AC-09: Demographic & Physiological Inclusivity:**
  * Photometric and skin albedo models must avoid hardcoding a universal skin reflectance profile. Models must explicitly account for Fitzpatrick skin types I–VI, eyewear, and cosmetics.
* **AC-10: Decoupling of Raw Scores and Calibrated Probabilities:**
  * Raw model logits or distance metrics must remain explicitly typed (`ScoreSemantics.HIGHER_IS_BONA_FIDE`). Uncalibrated outputs must never be represented as probabilities. Calibrated probabilities must declare their empirical calibration dataset version.

---

### Domain 3: Stream Verification & Client Trust Boundaries
* **AC-11: Zero Trust for Client-Reported Metadata (SEC-4.3-F02):**
  * Client-side attributes (`sequenceIndex`, `clientTimestampMs`, `MediaDeviceInfo`, camera labels, `canvas` inspects, User-Agent) must be modeled as attacker-controlled heuristics evaluated exclusively via `CLIENT_SELF_CONSISTENCY_CHECK`, never cryptographic proof.
* **AC-12: Absence of Fictional Hardware Attestation:**
  * Specifications must acknowledge that standard browser environments lack hardware-rooted camera attestation, explicitly avoiding the invention of non-standard client attestation mechanisms.
* **AC-13: Server-Observed & Independent Algorithmic Auditing (SEC-4.3-F01, F02):**
  * The server must independently audit:
    1. Sequence index contiguity via `CLIENT_SELF_CONSISTENCY_CHECK` ($f_{i+1}.\text{seq} = f_i.\text{seq} + 1$).
    2. Exact bitwise duplicate frame rejection via SHA-256 collision auditing (detecting exact frame repeats and stalls only; not re-encoded video replays).
    3. Perceptual frame-holding audit via Structural Similarity (SSIM).
    4. Positive timestamp delta verification via `CLIENT_SELF_CONSISTENCY_CHECK` ($\Delta t > 0$).
    5. Frame dimension and aspect ratio invariance bounded to $\le 1280 \times 720$.
* **AC-14: Ephemeral Challenge Context Binding:**
  * Every stream payload must be bound to a single-use Stage 4.2 signed challenge token (`challengeReference`) that is consumed in PostgreSQL via `ChallengeConsumptionService` in an independent transaction prior to inference.
* **AC-15: Server Clock Monotonicity:**
  * Total ceremony duration and arrival intervals must be measured exclusively using `SERVER_RECEIPT_TIME` and `SERVER_ENFORCED_CEREMONY_WINDOW` against authoritative PostgreSQL and backend server clocks ($\Delta T_{\text{max}} \le 10,000\text{ ms}$).

---

### Domain 4: Provider SPI Integration & Resource Safety
* **AC-16: Stage 4.1 `PadProvider` Backward Compatibility:**
  * Passive PAD and stream verification contracts must extend or compose with the existing Stage 4.1 `PadProvider` SPI without introducing breaking changes to existing providers.
* **AC-17: Caller Buffer Ownership & Memory Zeroization:**
  * The caller (`FaceBiometricService`) retains exclusive ownership of sensory memory buffers. Ephemeral buffers must implement `AutoCloseable` with immediate byte-zeroization upon close.
* **AC-18: Execution Isolation, Concurrency & Memory Budget (SEC-4.3-F05):**
  * Provider evaluations must execute in an isolated thread pool with a hard synchronous timeout of $1500\text{ ms}$. Timeouts must fail closed gracefully (`PROVIDER_TIMEOUT`).
  * Decoded RGB memory is strictly capped at $\le 82.94\text{ MB}$ decimal (maximum 30 frames at $1280 \times 720$). Implementations must mandate incremental streaming decoding and bounded frame queues.
* **AC-19: Additive Stream Provenance Contract Design (SEC-4.3-F04):**
  * Stream evidence signing must be specified as a future additive contract (`signStreamEvidence` / `verifyStreamEvidence`) with dedicated domain separator `UMD-ID-STREAM-VERIFICATION-V1`, reusing Stage 4.2 key infrastructure without modifying Stage 4.2 classes.
* **AC-20: Replay Protection via Atomic Consumption:**
  * Assessment tokens must be protected against replay attacks via atomic single-use nonce consumption in PostgreSQL (`pad_consumed_assessments`).

---

### Domain 5: Privacy, Memory Hygiene & Data Governance
* **AC-21: Zero Persistent Raw Sensory Storage:**
  * Raw video frames, image crops, and decoded bitmaps must never be written to persistent database tables, object storage, or local filesystems.
* **AC-22: Truthful Documentation of Physical Memory Limits:**
  * Technical documentation must explicitly acknowledge the residual memory risks of `Arrays.fill()` (JVM GC compaction copies, OS swap files, GPU VRAM caching, CPU cache lines).
* **AC-23: Strict Log and Core Dump Sanitization:**
  * Application logging must never output raw sensory data, base64 images, or facial coordinates. Production worker nodes must disable automatic crash core dumps and heap dumps.
* **AC-24: On-Premises / Air-Gapped Provider Isolation:**
  * All third-party PAD inference runtimes must execute locally within the tenant security perimeter without outbound internet connectivity. Third-party training on client data is strictly barred.
* **AC-25: GDPR Article 17 Erasure Compliance:**
  * Deletion requests must permanently purge biometric face templates and revoke consent, while retaining only pseudonymized, tamper-evident cryptographic event hashes in audit logs.

---

### Domain 6: Empirical Evaluation, Statistical Methodology & Metrics
* **AC-26: ISO/IEC 30107-3 Standard Metrics & Statistical Intervals (SEC-4.3-F03):**
  * Evaluation protocols must measure APCER across individual PAI species, BPCER, BPCER @ target APCER thresholds ($1.0\%$ and $0.1\%$), and IAPMR.
  * Reporting must mandate Wilson Score Intervals or Clopper-Pearson Exact Intervals. The Wald normal approximation is strictly prohibited for near-boundary error rates.
* **AC-27: Subject-Disjoint Partitioning & Cluster Correlation:**
  * Datasets must strictly enforce zero subject overlap across training, validation, calibration, and test partitions:
    $$\mathcal{S}_{\text{Train}} \cap \mathcal{S}_{\text{Val}} \cap \mathcal{S}_{\text{Calib}} \cap \mathcal{S}_{\text{Test}} = \emptyset$$
  * Repeated presentations from the same subject must account for intra-subject clustering.
* **AC-28: Per-PAI Species Statistical Sizing (SEC-4.3-F03):**
  * Measuring an individual PAI species $\text{APCER}_{\text{PAI}} \le 1.0\%$ with Rule of 30 precision ($N \ge 30/p$) requires $N_{\text{PAI}} \ge 3,000$ independent trials per species.
  * Where smaller species partitions ($N_{\text{PAI}} \approx 500$) are tested, results must be explicitly designated as exploratory partition bounds with exact Clopper-Pearson 95% upper bounds reported ($\approx 0.60\%$).
* **AC-29: Derivation of Zero-Error Upper Bounds:**
  * Under $k=0$ errors, specifications must calculate both one-sided 95% Clopper-Pearson bounds ($1 - 0.05^{1/N} \approx 3/N$) and two-sided 95% Clopper-Pearson upper endpoints ($1 - 0.025^{1/N}$).
* **AC-30: Separation of Design Targets from Measured Claims:**
  * Specifications must maintain a strict, unambiguous distinction between architectural target metrics and empirically measured laboratory results. No false certification claims are permitted.

---

## 3. Summary of Acceptance Verification Gates

| Gate ID | Domain | Criteria Covered | Verification Method | Enforcement Status |
| :---: | :--- | :---: | :--- | :---: |
| **GATE-1** | Baseline Invariants | AC-01 to AC-05 | Architecture Inspection & Diff Audit | **MANDATORY PASS** |
| **GATE-2** | Signal Architecture | AC-06 to AC-10 | Epistemic Review & Signal Modeling | **MANDATORY PASS** |
| **GATE-3** | Stream Trust Boundaries | AC-11 to AC-15 | Threat Modeling & Invariant Auditing | **MANDATORY PASS** |
| **GATE-4** | Provider SPI Contracts | AC-16 to AC-20 | Interface Compatibility Verification | **MANDATORY PASS** |
| **GATE-5** | Privacy & Data Governance | AC-21 to AC-25 | GDPR & Memory Hygiene Review | **MANDATORY PASS** |
| **GATE-6** | Empirical Evaluation Plan | AC-26 to AC-30 | Statistical Protocol Verification | **MANDATORY PASS** |
