# UMD ID — PHASE 4 / STAGE 4.3
# INDEPENDENT ARCHITECTURE SECURITY AUDIT REPORT
## Passive Anti-Spoofing & Stream Verification Architecture Evaluation

**Document ID:** `PHASE_4_STAGE_4_3_INDEPENDENT_ARCHITECTURE_SECURITY_AUDIT`  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**Audit Status:** **COMPLETE**  
**Final Verdict:** **ACCEPTED WITH DOCUMENTED LIMITATIONS**  
**Target:** Phase 4 / Stage 4.3 Architecture Package & Integration Specifications  
**Baseline Dependencies:** Phase 0–3 (Frozen), Stage 4.1 (Accepted & Frozen), Stage 4.2 (Accepted & Frozen)  
**Security Invariant:** `allow_face_standalone = false` unconditionally verified and enforced across all policies.

---

## 1. Executive Summary & Audit Verdict

An independent, rigorous security and architectural audit of the Stage 4.3 Passive Anti-Spoofing (PAD) and Stream Verification architecture package was conducted in strict read-only execution mode.

### 1.1 Formal Verdict: ACCEPTED WITH DOCUMENTED LIMITATIONS
The proposed Stage 4.3 architecture satisfies the foundational security, structural integrity, and cryptographic integration criteria required for presentation attack detection. It rigorously respects the immutable project baselines:
* Phase 0–3, Stage 4.1, and Stage 4.2 remain strictly frozen and unmodified.
* The mandatory security invariant $\texttt{allow\_face\_standalone} = \mathbf{false}$ is preserved without exception.
* Stage 4.4 (Risk Fusion Engine) and Stage 4.5 (Standalone Face Activation) remain **strictly unauthorized**.
* Passive PAD and stream verification signals are correctly designated as **advisory risk evidence**, possessing zero authority to authenticate sessions or issue security credentials.

However, the audit identified **five technical and statistical limitations** within the Stage 4.3 specification package that must be formally documented and corrected prior to or during implementation:
1. **Frame Hashing Overstatement:** Cryptographic SHA-256 frame hashing was characterized as a general replay defense, whereas mathematically it only detects exact bitwise-identical frame repeats or static frame freezes. It provides zero protection against re-encoded, cropped, or multi-frame video replays.
2. **Client-Side Sequence & Timestamp Trust Conflation:** Sequence numbers ($f_i.\text{seq}$) and capture timestamps ($f_i.\text{clientTimestampMs}$) are client-generated fields. Checking their monotonicity verifies *client internal self-consistency*, not physical sensor capture truth.
3. **Statistical Interval Formula & Per-Species Sample Size:** The evaluation specification misattributed the Wald normal approximation formula to Clopper-Pearson / Wilson intervals. Furthermore, while an aggregate sample size of $M \ge 5,000$ attack presentations is adequate overall, individual PAI species partitions ($N_{\text{PAI}} \approx 500$) do not satisfy the Rule of 30 for low target error rates ($1\%$).
4. **Stage 4.2 Provenance Contract Typing:** The Stage 4.2 `PadProvenanceKeyRegistry` is currently typed exclusively for `PadAssessmentResult` and `PadStatus`. Direct signing of stream verification records requires an additive contract rather than native out-of-the-box support.
5. **Uncompressed Memory Sizing for High-Resolution Bursts:** Permitting bursts of up to 60 frames at $1080\text{p}$ presents significant memory exhaustion risks ($>370\text{ MB}$ uncompressed bitmap memory per evaluation thread), requiring strict bounding to $\le 720\text{p}$ and $\le 30$ frames.

---

## 2. Audit Scope & Evidence Inspected

### 2.1 Stage 4.3 Documentation Package
1. `PHASE_4_STAGE_4_3_PASSIVE_PAD_ARCHITECTURE.md`
2. `PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION.md`
3. `PHASE_4_STAGE_4_3_PROVIDER_CONTRACTS.md`
4. `PHASE_4_STAGE_4_3_THREAT_MODEL.md`
5. `PHASE_4_STAGE_4_3_PRIVACY_AND_DATA_GOVERNANCE.md`
6. `PHASE_4_STAGE_4_3_EVALUATION_FRAMEWORK.md`
7. `PHASE_4_STAGE_4_3_ACCEPTANCE_CRITERIA.md`
8. `PHASE_4_STAGE_4_3_ARCHITECTURE_REVIEW_REPORT.md`

### 2.2 Existing Codebase & Contract Inspection (Read-Only)
* **Stage 4.1 SPI & Payloads:** `PadProvider.java`, `PadAssessmentRequest.java`, `PadAssessmentResult.java`, `PresentationPayload.java`, `ScoreSemantics.java`.
* **Stage 4.2 Challenge Binding:** `ChallengeValidationService.java`, `ChallengeConsumptionService.java`, `AuthChallengeRepository.java`.
* **Stage 4.2 Durable Provenance Key Registry:** `PadProvenanceKeyRegistry.java` (lines 550–770), `PadProvenanceAadCodec.java`, `PadProvenanceKeyEntity.java`, `PadConsumedAssessmentRepository.java`.
* **Biometric Service & Policies:** `FaceBiometricService.java` (lines 475–550, 570–625), `AuthenticationPolicy.java`, Flyway migrations V1–V8.

---

## 3. Critical Independent Audit Areas

### Area A: Frame Hashing and Replay Detection
* **Audit Objective:** Verify whether SHA-256 frame hashing is described accurately and evaluate its true replay detection efficacy.
* **Findings:**
  * In `PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION.md` Section 4.2 Step 4, earlier drafts claimed that bitwise identical frame hashes are "definitive proof" of synthetic duplication or stalls.
  * **Technical Assessment:** SHA-256 equality establishes only byte-identical payload equality. It does not establish why the payloads are identical; identical payloads may result from repeated client submissions, cached frames, static scenes, or software generator stalls. Sensor noise may make independently captured physical camera frames differ, but this is not an unconditional guarantee.
  * **Critical Limitations:**
    1. **Re-Encoded Video Replay:** When an attacker replays a recorded video file (e.g., an MP4 video of the victim), every frame in the video naturally has a distinct image composition, noise profile, and compression macroblock layout. Therefore, $f_0, f_1, f_2, \dots, f_{N-1}$ will typically have distinct SHA-256 hashes. Crucially, different payload hashes do not establish that frames are live or authentic. Therefore, SHA-256 frame hashing alone is not a reliable general video replay detector.
    2. **Compression Jitter:** Even if a static image is displayed, if the client capture software or browser canvas re-encodes the frame with dynamic JPEG quantization or timestamp watermarks, the hash changes completely.
    3. **Trivial Evasion:** An attacker with control over the injection stream can trivially bypass SHA-256 hashing by flipping a single least-significant bit (LSB) in a corner pixel of each frame.
  * **Verdict on Area A:** SHA-256 frame hashing is an **exact byte-identical payload equality check**, NOT a general video replay detector. The specification must prevent misleading security guarantees.

---

### Area B: Sequence and Timestamp Trust Boundaries
* **Audit Objective:** Audit the trust classification of sequence numbers and timestamps.
* **Classification Matrix:**

| Field Name | Generation Origin | Transmission Path | Server Verification Mechanism | True Trust Level |
| :--- | :--- | :--- | :--- | :--- |
| `sequenceIndex` | **Client JS / App** | HTTP Multipart Body | Server checks $f_{i+1}.\text{seq} = f_i.\text{seq} + 1$ | **Untrusted** (Self-Consistency Only) |
| `clientTimestampMs` | **Client OS Clock** | HTTP Multipart Body | Server checks $\Delta t > 0$ and $\Delta t < 2000\text{ms}$ | **Untrusted** (Self-Consistency Only) |
| `serverReceiptTimestamp` | **Server OS / JVM** | Local Host Clock | Recorded upon HTTP request receipt | **Authoritative Server Observed** |
| `challengeReference` | **Server SEC-02** | Signed Token Header | Cryptographic HMAC & DB lookup | **Cryptographically Authenticated** |

* **Technical Assessment:**
  1. The assertion that sequence monotonicity ($f_{i+1}.\text{seq} = f_i.\text{seq} + 1$) is a "server-enforced invariant" is misleading. The server can only enforce that the *numbers submitted by the client* are contiguous. An attacker replaying a recorded video file or synthetic stream can easily submit integers $0, 1, 2, \dots, N-1$.
  2. The server receipt timestamp ($T_{\text{received}}$) measures the arrival time of the entire HTTP request batch. In burst mode (where 30 frames are sent in a single multipart POST), $T_{\text{received}}$ establishes when the packet arrived at the backend; it **cannot** verify the physical capture intervals between individual frames.
* **Verdict on Area B:** Monotonicity and timestamp deltas are **coarse client sanity checks**, not cryptographic invariants. They detect transmission dropouts and naive scripts, but cannot prevent synthetic playback.

---

### Area C: SSIM and Optical Flow Heuristic Limits
* **Audit Objective:** Verify that SSIM and optical flow are characterized as heuristic evidence rather than absolute proof of liveness.
* **Findings:**
  * `PHASE_4_STAGE_4_3_PASSIVE_PAD_ARCHITECTURE.md` Section 1.2 and 3.2 correctly describe optical flow and SSIM as advisory indicators.
  * However, the threat model (`PHASE_4_STAGE_4_3_THREAT_MODEL.md` Threat 04) rated residual risk for frame duplication as "Very Low", relying on SSIM ($>0.998$) and optical flow.
* **Technical Assessment:**
  * **False Rejection Risks:** A cooperative user holding a smartphone steadily in front of their face under dim indoor lighting can exhibit minimal facial displacement. Natural webcam auto-exposure pumping or high sensor noise can cause optical flow algorithms to fail or report unnatural motion vectors, yielding false rejections (elevated BPCER).
  * **Synthetic Evasion:** Generative AI tools (e.g., LivePortrait, SimSwap, DeepFaceLive) synthesize realistic 3D motion parallax, natural eye blinks, and micro-expressions, rendering planar homography tests ineffective against deepfakes.
* **Verdict on Area C:** Optical flow and SSIM must be strictly documented as **heuristic risk signals**. They provide valuable defenses against flat, rigid cardboard or photo presentations, but do not provide definitive security against animated or generative presentations.

---

### Area D: Statistical Evaluation & Mathematical Calculations
* **Audit Objective:** Independently inspect statistical formulas, sample sizes, and confidence bounds.
* **Mathematical Findings:**

#### 1. Correction of Confidence Interval Formula
In `PHASE_4_STAGE_4_3_EVALUATION_FRAMEWORK.md` Section 5.2, the document states:
*"All reported error metrics must be accompanied by two-sided 95% Clopper-Pearson or Wilson Score Confidence Intervals:"*
$$\hat{p} \pm 1.96 \sqrt{\frac{\hat{p}(1 - \hat{p})}{N}}$$
**Audit Finding: MATHEMATICAL ERROR IN SPECIFICATION.**
The formula given above is the standard **Wald normal approximation interval**, which is notoriously flawed for biometric error rates:
* If $\hat{p} = 0$, the Wald formula yields an interval of $[0, 0]$, which is statistically invalid.
* The true **Wilson Score Interval** is:
  $$\frac{\hat{p} + \frac{z^2}{2N} \pm z \sqrt{\frac{\hat{p}(1-\hat{p})}{N} + \frac{z^2}{4N^2}}}{1 + \frac{z^2}{N}} \quad (\text{where } z = 1.95996 \text{ for } 95\%)$$
* The true **Clopper-Pearson Exact Interval** is based on the Beta distribution:
  $$\left[ B\left(\frac{\alpha}{2}; k, N - k + 1\right), \; B\left(1 - \frac{\alpha}{2}; k + 1, N - k\right) \right]$$

#### 2. Upper Confidence Bounds under Zero Observed Errors (Rule of Three)
When $k = 0$ errors are observed in $N$ independent trials, the exact Clopper-Pearson 95% upper confidence bound is:
$$p_{\text{upper}} = 1 - \alpha^{1/N} = 1 - (0.05)^{1/N} \approx \frac{-\ln(0.05)}{N} = \frac{2.99573}{N} \approx \frac{3}{N}$$

Calculating exact upper bounds achievable at proposed Stage 4.3 sample sizes under zero observed errors ($k=0$):

| Evaluation Metric | Proposed Sample Size ($N$) | Rule of Three Bound ($3/N$) | Exact Clopper-Pearson 95% Upper Bound | Achievable Stat. Significance |
| :--- | :--- | :--- | :--- | :--- |
| **Bona Fide Presentations (Sessions)** | $N = 10,000$ | $0.030\%$ | **$0.02996\%$** ($< 0.03\%$) | High ($\text{BPCER} \le 0.1\%$ verifiable) |
| **Bona Fide Subjects (Unique)** | $N_{\text{sub}} = 1,000$ | $0.300\%$ | **$0.29913\%$** ($< 0.3\%$) | Moderate (Subject diversity) |
| **Aggregate Presentation Attacks** | $M = 5,000$ | $0.060\%$ | **$0.05989\%$** ($< 0.06\%$) | High ($\text{APCER} \le 0.1\%$ verifiable) |
| **Per-PAI Species Partition** | $M_{\text{PAI}} \approx 500$ | $0.600\%$ | **$0.59723\%$** ($< 0.6\%$) | Moderate ($\text{APCER}_{\text{PAI}} \le 1.0\%$ verifiable) |

#### 3. Rule of 30 Limitations across PAI Partitions
The Rule of 30 ($N \ge 30/p$) dictates that measuring an error rate of $p = 1.0\%$ with high confidence requires observing at least 30 errors, demanding $N \ge 3,000$ trials.
* If the aggregate attack corpus ($M = 5,000$) is divided among 7 distinct PAI species (matte print, glossy print, OLED replay, LCD replay, latex mask, silicone mask, synthetic deepfake), each species partition contains on average only $M_{\text{PAI}} \approx 714$ presentations.
* With $N = 714$, the Rule of 30 can only measure error rates down to:
  $$p = \frac{30}{714} \approx \mathbf{4.2\%}$$
* **Audit Requirement:** The evaluation framework must explicitly clarify that **individual PAI species benchmarking** targeting $\text{APCER}_{\text{PAI}} \le 1.0\%$ requires either:
  a) Expanding per-species sample sizes to $N_{\text{PAI}} \ge 3,000$, or
  b) Explicitly designating per-species evaluations as exploratory bounds with documented confidence interval widths ($[0\%, 0.6\%]$ if $k=0$).

---

### Area E: Stage 4.2 Provenance Integration & Additive Contracts
* **Audit Objective:** Inspect `PadProvenanceKeyRegistry` and determine whether Stage 4.3 stream signing is natively supported.
* **Source Inspection Findings (`PadProvenanceKeyRegistry.java` lines 551–601):**
  ```java
  public byte[] signAssessment(
          String providerId, String providerVersion, String algorithmVersion,
          String modelVersion, String calibrationVersion, UUID tenantId,
          UUID projectId, UUID userId, UUID ceremonyId, String sessionId,
          String challengeReference, UUID assessmentId, PadStatus assessmentStatus,
          double score, ScoreSemantics scoreSemantics, Instant assessmentTimestamp,
          int keyVersion)
  ```
* **Technical Assessment:**
  1. `PadProvenanceKeyRegistry` strictly expects `PadStatus assessmentStatus` (`BONA_FIDE`, `ATTACK_DETECTED`, `INSUFFICIENT_QUALITY`, etc.).
  2. `PadProvenanceKeyRegistry.verifyProvenance(...)` takes `(PadAssessmentRequest, PadAssessmentResult)`. It writes to `pad_consumed_assessments` using `result.assessmentId()`.
  3. `PadProvenanceKeyRegistry` binds `DOMAIN_SEPARATOR_V2 = "UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2"`.
  4. In `PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION.md` Section 6, the code example passes `recordId` as `assessmentId` and `continuityScore` as `score`. While this reuses the underlying HMAC-SHA256 machinery, it **overloads assessment semantics** onto stream evidence.
* **Audit Finding:** Stage 4.2 does **not** natively possess a typed stream verification signing API. During Stage 4.3 implementation, a dedicated additive method (e.g., `signStreamEvidence(...)` and `verifyStreamEvidence(...)`) with its own domain separator (`UMD-ID-STREAM-VERIFICATION-V1`) should be introduced to maintain clean cryptographic domain separation.

---

### Area F: Failure & Denial-of-Service Risks
* **Audit Objective:** Evaluate ceremony termination, DoS risks, and memory sizing under high concurrency.
* **Findings:**
  1. **Non-Disruptive Failure Verified:**
     * Biometric ceremony failure terminates the current session.
     * The audit verified in `FaceBiometricService.java` that failures throw `UnauthorizedException` or `BiometricException`.
     * FIDO2 / WebAuthn passkey authentication runs via an independent controller (`PasskeyController`) and repository (`PasskeyCredentialRepository`).
     * **An attacker submitting spoofed frames to victim accounts CANNOT lock out the victim's primary credentials.**
  2. **Memory Exhaustion Vulnerability under Uncompressed High-Resolution Bursts:**
     * A $1080\text{p}$ frame ($1920 \times 1080$) decoded into 24-bit RGB bitmap format consumes:
       $$1920 \times 1080 \times 3 \approx \mathbf{6.22\text{ MB per frame}}$$
     * A burst of 60 frames consumes:
       $$60 \times 6.22\text{ MB} \approx \mathbf{373.2\text{ MB uncompressed bitmap memory}}$$
     * Under 8 concurrent HTTP requests, raw uncompressed bitmap allocations would reach:
       $$8 \times 373.2\text{ MB} \approx \mathbf{2.98\text{ GB of JVM heap}}$$
     * This presents a severe risk of Garbage Collection pauses or Out-Of-Memory (OOM) errors.
* **Audit Requirement:** The architecture must mandate that:
  - Production stream evaluations restrict maximum frame count to $N \le 30$ frames.
  - Video resolution must be restricted to $\le 720\text{p}$ ($1280 \times 720$, which consumes $2.76\text{ MB}$ per frame, or $\approx 83\text{ MB}$ for 30 frames).
  - Image decoding must downsample or stream frames into inference models without buffering all uncompressed bitmaps simultaneously in heap memory.

---

### Area G: Privacy & Data Governance Verification
* **Audit Objective:** Verify claims regarding ephemeral processing and data minimization.
* **Findings:**
  * Inspection of Flyway migrations V1–V8 and PostgreSQL entities (`FaceProfile`, `FaceVerificationLog`, `PadConsumedAssessment`, `PadProvenanceKeyEntity`) confirms that **zero binary columns exist** for storing raw images or video streams.
  * `PresentationPayload.java` implements `AutoCloseable` with `Arrays.fill(sensoryBuffer, (byte) 0)`.
  * `PHASE_4_STAGE_4_3_PRIVACY_AND_DATA_GOVERNANCE.md` correctly and candidly documents the residual memory limitations of `Arrays.fill()` (GC compaction copies, OS paging, off-heap native memory).
  * **Distinction:** These privacy controls represent verified architectural designs and policy specifications. Their full operational verification will occur when Stage 4.3 runtime decoding code is implemented.

---

## 4. Formal Findings Catalog

| Finding ID | Severity | Document & Section | Summary of Finding | Resolution Type | Required Action |
| :---: | :---: | :--- | :--- | :---: | :--- |
| **SEC-4.3-F01** | **MEDIUM** | `STREAM_VERIFICATION_SPECIFICATION.md` §4.2 | SHA-256 frame hashing characterized as general replay detector | Documentation Correction | Clarify that SHA-256 detects only bitwise-identical frame repeats or stalls; does not detect re-encoded video replays. |
| **SEC-4.3-F02** | **MEDIUM** | `STREAM_VERIFICATION_SPECIFICATION.md` §4.1, §4.2 | Client-generated sequence numbers and timestamps conflated with server invariants | Documentation Correction | Formally classify sequence indices and client timestamps as untrusted client self-consistency checks. |
| **SEC-4.3-F03** | **MEDIUM** | `EVALUATION_FRAMEWORK.md` §5.1, §5.2 | Wald formula misattributed to Clopper-Pearson; PAI species sample sizes insufficient for Rule of 30 | Documentation Correction | Replace Wald formula with true Wilson/Clopper-Pearson formulas. Clarify Rule of 30 bounds per PAI species. |
| **SEC-4.3-F04** | **LOW** | `PROVIDER_CONTRACTS.md` §4, `STREAM_VERIFICATION` §6 | Stream evidence signing reuses `signAssessment` without distinct stream domain separation | Future Implementation Dependency | Specify that Stage 4.3 implementation will introduce an additive `signStreamEvidence` SPI method. |
| **SEC-4.3-F05** | **LOW** | `THREAT_MODEL.md` §3, `ACCEPTANCE_CRITERIA.md` AC-18 | 60 frames at $1080\text{p}$ poses high heap allocation risk ($>370\text{MB}$ per request) | Documentation & Architecture Limit | Tighten recommended operational limits to $\le 720\text{p}$ and $N \le 30$ frames; mandate streaming decoding. |

---

## 5. Statistical Calculations Reference

### 5.1 Clopper-Pearson Exact 95% Confidence Intervals under $k=0$ Errors
For a sample of size $N$ with $0$ observed presentation attack errors:
$$p_{\text{upper}} = 1 - (0.05)^{1/N}$$

```
+---------------------------------------------------------------------------------------------------+
| SAMPLE SIZE vs ACHIEVABLE 95% CONFIDENCE UPPER BOUND (k = 0 Errors Observed)                     |
+------------------------------------+--------------------------+-----------------------------------+
| Sample Size (N)                    | Upper Error Bound (p_up) | Practical Statistical Meaning    |
+------------------------------------+--------------------------+-----------------------------------+
| N = 500   (Single PAI Species)     | 0.597%  (~ 0.60%)        | Bounded below 1.0% with 95% conf  |
| N = 1,000 (Unique Subjects)        | 0.299%  (~ 0.30%)        | Bounded below 0.5% with 95% conf  |
| N = 3,000 (Rule of 30 Benchmark)   | 0.099%  (~ 0.10%)        | Bounded below 0.1% with 95% conf  |
| N = 5,000 (Total Attack Corpus)    | 0.060%  (~ 0.06%)        | Bounded below 0.1% with 95% conf  |
| N = 10,000 (Bona Fide Sessions)    | 0.030%  (~ 0.03%)        | Bounded below 0.05% with 95% conf |
+------------------------------------+--------------------------+-----------------------------------+
```

### 5.2 Wilson Score Interval Formulation
For any observed sample proportion $\hat{p} = k/N$ at confidence level $1 - \alpha = 0.95$ ($z = 1.95996$):
$$\text{CI}_{\text{Wilson}} = \frac{\hat{p} + \frac{z^2}{2N} \pm z \sqrt{\frac{\hat{p}(1-\hat{p})}{N} + \frac{z^2}{4N^2}}}{1 + \frac{z^2}{N}}$$

---

## 6. Required Documentation Corrections

To transition Stage 4.3 from `ACCEPTED WITH DOCUMENTED LIMITATIONS` to full final acceptance prior to code execution, the following revisions must be made in the Stage 4.3 documents:

1. **In `PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION.md`:**
   * Update Section 4.2 Step 4 to explicitly state that SHA-256 frame hashing detects bitwise-identical frame repeats (stalls or static image injections), but does not detect re-encoded or multi-frame video replays.
   * Update Section 4.1 to formally denote `sequenceIndex` and `clientTimestampMs` as untrusted client-reported inputs.
2. **In `PHASE_4_STAGE_4_3_EVALUATION_FRAMEWORK.md`:**
   * Replace the Wald formula in Section 5.2 with the explicit Wilson Score Interval and Clopper-Pearson formulations.
   * Add the zero-error Rule of Three table ($p_{\text{upper}} = 1 - 0.05^{1/N}$) to Section 5.1.
   * Clarify that per-species PAI evaluations with $N_{\text{PAI}} \approx 500$ have an achievable 95% upper bound of $\approx 0.6\%$, whereas measuring $0.1\%$ per species requires $N_{\text{PAI}} \ge 3,000$.
3. **In `PHASE_4_STAGE_4_3_PROVIDER_CONTRACTS.md` & `THREAT_MODEL.md`:**
   * Note in Section 4 that Stage 4.2 `PadProvenanceKeyRegistry` will be extended with an additive `signStreamEvidence` method during implementation to avoid field-overloading onto `signAssessment`.
   * Bound recommended operational limits to $\le 720\text{p}$ and $N \le 30$ frames to prevent uncompressed bitmap memory spikes.

---

## 7. Future Implementation Dependencies (Stage 4.3 Code Prerequisites)

When implementation is explicitly authorized by the user, the following architecture dependencies must be satisfied:
1. **Additive Stream Provenance Contract:** Implement `signStreamEvidence` in `PadProvenanceKeyRegistry` with dedicated domain separator `UMD-ID-STREAM-VERIFICATION-V1`.
2. **Streaming Frame Decoding:** Implement a streaming or downsampling image decoder to prevent loading 30 full-resolution $1080\text{p}$ bitmaps into unmanaged JVM heap simultaneously.
3. **Isolated Thread Pool Configuration:** Configure `pad-evaluator-pool` with bounded queue capacity and hard $1500\text{ ms}$ timeouts.
4. **Preservation of Baselines:** Confirm that all new classes reside in additive packages (`uz.umd.id.biometric.pad.passive.*`, `uz.umd.id.biometric.pad.stream.*`), with zero modifications to Phase 0–3 or Stage 4.1–4.2 classes.

---

## 8. Final Acceptance Recommendation & Stop Gate

```
================================================================================
          STAGE 4.3 INDEPENDENT ARCHITECTURE SECURITY AUDIT GATE
================================================================================
  Final Verdict:         ACCEPTED WITH DOCUMENTED LIMITATIONS
  Execution Mode:        STRICT READ-ONLY AUDIT (Zero Code Modified)
  Baselines Verified:    Phase 0–3 FROZEN, Stage 4.1 FROZEN, Stage 4.2 FROZEN
  Biometric Policy Gate: allow_face_standalone = false (ENFORCED)
  Stage 4.4 / Stage 4.5: STRICTLY UNAUTHORIZED
================================================================================
```

### Recommendation
The Stage 4.3 architecture design is **sound, secure, and accepted with the five documented limitations**. 
The five limitations are non-blocking for architectural validity and can be addressed via documentation corrections.

**No implementation code has been written.** Stage 4.3 remains strictly in documentation mode. Awaiting explicit user instruction before proceeding.
