# UMD ID — PHASE 4 / STAGE 4.3
# PASSIVE PAD & STREAM EVALUATION FRAMEWORK
## Empirical Testing Protocol, Statistical Methodology & Bias Benchmarks

**Document ID:** `PHASE_4_STAGE_4_3_EVALUATION_FRAMEWORK`  
**Execution Mode:** STRICT ARCHITECTURE SPECIFICATION (DOCUMENTATION-ONLY)  
**Status:** **DESIGN PROPOSAL — PENDING INDEPENDENT ARCHITECTURE AUDIT**  
**Target:** UMD ID Biometric Platform — Evaluation Methodology  
**Standard Alignment:** ISO/IEC 30107-3 (Biometric Presentation Attack Detection Testing)  
**Crucial Rule:** Distinguishes design targets from empirical results; zero fabricated claims.

---

## 1. Executive Summary & Epistemic Stance

### 1.1 Purpose of Evaluation Framework
Biometric presentation attack detection algorithms cannot be validated purely through code reviews or synthetic unit tests. Reliable security evaluation demands **rigorous empirical testing** against diverse presentation attack instruments (PAIs), varying capture environments, demographic cohorts, and hardware devices.

### 1.2 Anti-Hype & Epistemic Declarations
> [!IMPORTANT]
> **Evaluation Transparency Declarations:**
> 1. **No Invented Benchmark Figures:** This document defines the **evaluation methodology, statistical requirements, and target metrics**. It does **not** invent fictional test results, false-positive rates, or synthetic benchmark scores.
> 2. **No Fictional Certifications:** The platform does **not** claim accredited ISO/IEC 30107-3 or FIDO Biometric certification prior to third-party lab assessment.
> 3. **Design Targets vs. Measured Data:** All numerical performance figures in this specification are explicitly designated as **Target Acceptance Thresholds** to be verified by future empirical evaluation.

---

## 2. Standard Biometric Error Metrics (ISO/IEC 30107-3)

The evaluation framework adopts standardized ISO/IEC 30107-3 metrics:

```
                                      TOTAL PRESENTATIONS
                                               |
                   +---------------------------+---------------------------+
                   |                                                       |
                   v                                                       v
         BONA FIDE PRESENTATIONS                                 ATTACK PRESENTATIONS (PAIs)
                   |                                                       |
         +---------+---------+                                   +---------+---------+
         |                   |                                   |                   |
         v                   v                                   v                   v
     Classified as       Classified as                       Classified as       Classified as
       BONA FIDE            ATTACK                              ATTACK             BONA FIDE
    (Correct Accept)    (False Reject)                     (Correct Reject)     (False Accept)
                             |                                                       |
                             v                                                       v
                           BPCER                                                   APCER
```

### 2.1 Metric Definitions

1. **APCER (Attack Presentation Classification Error Rate):**
   The proportion of presentation attacks of a specific PAI species incorrectly classified as bona fide presentations:
   $$\text{APCER}_{\text{PAI}} = \frac{N_{\text{PAI\_FA}}}{N_{\text{PAI\_TOTAL}}}$$
2. **BPCER (Bona Fide Presentation Classification Error Rate):**
   The proportion of bona fide presentations incorrectly classified as presentation attacks:
   $$\text{BPCER} = \frac{N_{\text{BF\_FR}}}{N_{\text{BF\_TOTAL}}}$$
3. **BPCER @ Target APCER Thresholds:**
   Because detection thresholds can be adjusted to trade off convenience against security, the primary evaluation operates along the Detection Error Tradeoff (DET) curve, specifically evaluating:
   * $\text{BPCER}$ at $\text{APCER} \le 1.0\%$
   * $\text{BPCER}$ at $\text{APCER} \le 0.1\%$
4. **IAPMR (Impostor Attack Presentation Match Rate):**
   When PAD is paired with the 512-dimensional facial recognition engine, IAPMR measures the proportion of attack presentations that are both classified as bona fide **and** successfully match the victim's enrolled template:
   $$\text{IAPMR} = \frac{N_{\text{Spoof\_Accepted\_And\_Matched}}}{N_{\text{Spoof\_Attempts}}}$$

---

## 3. Dataset Architecture & Partitioning Governance

### 3.1 Subject-Disjoint Partitioning
To prevent neural networks from simply memorizing subject identities or background features:
* **Zero Subject Overlap:** The training set, validation set, calibration set, and test set must be **strictly subject-disjoint**:
  $$\mathcal{S}_{\text{Train}} \cap \mathcal{S}_{\text{Val}} \cap \mathcal{S}_{\text{Calib}} \cap \mathcal{S}_{\text{Test}} = \emptyset$$
* **Zero Device/Environment Leakage:** Test sets must incorporate camera hardware models and physical capture locations completely unseen during model training.

### 3.2 Dataset Provenance & Benchmarks
The evaluation framework utilizes established, peer-reviewed academic benchmark datasets alongside proprietary vetted collections:
* **Academic Multi-Modal Benchmarks:**
  * **OULU-NPU:** High-resolution mobile video dataset across 6 device models and 3 environmental conditions.
  * **CASIA-SURF:** Multi-modal 2D/3D presentation attack benchmark.
  * **SiW-M (Spoof in the Wild with Multiple Attack Types):** 14 distinct PAI species including diverse silicone/papercraft masks and makeup.
  * **CelebA-Spoof:** Large-scale dataset with 43 rich facial attributes for demographic balance auditing.
* **Stream Verification Corpus:** Proprietary synthetic and virtual camera injection dataset generated via OBS, v4l2loopback, and neural reenactment tools (DeepFaceLive, SimSwap).

---

## 4. Evaluation Test Matrix & Environmental Diversity

To evaluate robustness against real-world deployment conditions, the evaluation protocol mandates testing across 12 comprehensive operational categories:

| Evaluation Category | Test Variations & Attack Instruments | Target Operational Stress |
| :--- | :--- | :--- |
| **1. 2D Print Attacks** | Matte paper, glossy photographic paper, high-res curved poster, eye/mouth cutouts | Spatial moiré, 2D planar homography, paper edge boundaries |
| **2. Display Replays** | Smartphones (OLED), iPads (Retina LCD), 4K monitors, projectors | Subpixel moiré interference, specular screen reflection hotspots |
| **3. 3D Mask Attacks** | Latex masks, silicone full-head masks, papercraft 3D masks | Subsurface scattering albedo, eye/lip boundary transitions |
| **4. Frame Manipulation** | Frozen frames, 2-frame loops, frame drop bursts (5–15 FPS) | Bitwise hash duplicate detection, temporal continuity failure |
| **5. Virtual Camera Injection** | OBS Virtual Camera, v4l2loopback, DirectShow virtual pipes | Absence of sensor noise, perfect clock intervals, duplicate frames |
| **6. Synthetic Deepfakes** | Real-time neural face swap, LivePortrait, SimSwap | Rendering warp artifacts, high pipeline latency ($>300\text{ms}$) |
| **7. Network Degraded** | Simulated 10–30% packet loss, 100–500ms jitter bursts | Bounded ceremony timeout handling, stream quality degradation |
| **8. Low-Quality Capture** | Sensor thermal noise (low light), severe motion blur, low focus | Quality limitation reporting (`INSUFFICIENT_QUALITY`) |
| **9. Environmental Lighting** | Direct sunlight ($>10,000\text{ lux}$), side shadows, dim indoor ($<20\text{ lux}$) | Dynamic range handling, specular highlight saturation |
| **10. Camera Diversity** | Commodity webcams ($720\text{p}$), iPhone front cameras, budget Androids | Optical distortion tolerance, color filter array variance |
| **11. Demographic Diversity** | Fitzpatrick Skin Types I through VI, age groups (18–70+), genders | Inter-group BPCER parity, skin reflectance normalization |
| **12. Accessibility & Eyewear** | Corrective spectacles, tinted lenses, facial tremors, religious headwear | Graceful handling, avoiding false attack classifications |

---

## 5. Statistical Rigor, Sample Sizing & Confidence Intervals

### 5.1 Distinct Confidence Interval Methodologies
To avoid statistical conflation, the evaluation framework distinguishes three separate confidence interval formulations:

#### 1. Wald Normal Approximation Interval (Explicitly Deprecated for Boundary Rates)
The classical Wald interval is defined as:
$$\text{CI}_{\text{Wald}} = \hat{p} \pm z_{1-\alpha/2} \sqrt{\frac{\hat{p}(1 - \hat{p})}{N}}$$
* **Severe Limitations:** The Wald interval assumes an asymptotic normal distribution of sample proportions. When error rates are low ($p \to 0$), sample sizes are limited, or $N \hat{p} < 5$, the Wald approximation produces severe under-coverage.
* **Degeneracy at Zero Errors:** When zero errors are observed ($k = 0 \implies \hat{p} = 0$), the Wald formula yields an absurd degenerate interval $[0, 0]$, asserting zero uncertainty despite finite sampling.
* **Methodological Mandate:** The Wald interval must **never** be used for reporting biometric PAD error rates near zero, and must **never** be cited as an equivalent for Wilson or Clopper-Pearson methods.

#### 2. Wilson Score Interval
The Wilson Score interval inverts the score test under the binomial distribution without relying on $\hat{p}$ in the standard error denominator:
$$\text{CI}_{\text{Wilson}} = \frac{\hat{p} + \frac{z^2}{2N} \pm z \sqrt{\frac{\hat{p}(1-\hat{p})}{N} + \frac{z^2}{4N^2}}}{1 + \frac{z^2}{N}}$$
* **Parameters:**
  * $\hat{p} = k/N$: Observed sample error rate ($k$ errors in $N$ independent trials).
  * $N$: Total number of independent evaluation trials.
  * $z = z_{1-\alpha/2}$: Standard normal quantile ($z = 1.95996$ for two-sided 95% confidence).
* **Properties:** Asymmetric around $\hat{p}$, avoids degenerate bounds at $k=0$, and provides robust coverage across all sample sizes.

#### 3. Clopper-Pearson Exact Binomial Interval
The Clopper-Pearson method provides exact coverage by inverting the cumulative binomial distribution (Beta quantiles):
$$\left[ B\left(\frac{\alpha}{2}; \; k, \; N - k + 1\right), \quad B\left(1 - \frac{\alpha}{2}; \; k + 1, \; N - k\right) \right]$$
* **Boundary Conditions ($k = 0$):**
  When zero errors are observed among $N$ independent Bernoulli trials:
  * The exact lower bound is identically $0.0$.
  * **Two-Sided 95% Clopper-Pearson Upper Endpoint** ($\alpha = 0.05$, equal-tailed $\alpha/2 = 0.025$ in upper tail):
    $$(1 - p_{\text{upper}})^N = \frac{\alpha}{2} = 0.025 \implies \mathbf{p_{\text{upper}} = 1 - (0.025)^{1/N}}$$
  * **One-Sided 95% Clopper-Pearson Upper Bound** ($\alpha = 0.05$ entirely in upper tail):
    $$(1 - p_{\text{upper}})^N = \alpha = 0.050 \implies \mathbf{p_{\text{upper}} = 1 - (0.05)^{1/N}}$$
* **Mathematical Distinction:** The one-sided 95% bound reflects an upper risk ceiling with 95% confidence; the two-sided 95% upper endpoint is more conservative because it allocates only 2.5% probability to the upper tail.

---

### 5.2 Numerical Bounds Under Zero Observed Errors ($k=0$)

The following table provides verified, high-precision calculations of achievable upper bounds under zero observed errors ($k=0$) across planned evaluation sample sizes:

| Evaluation Partition | Sample Size ($N$) | One-Sided 95% Clopper-Pearson Bound ($1 - 0.05^{1/N}$) | Two-Sided 95% Clopper-Pearson Upper Endpoint ($1 - 0.025^{1/N}$) | Classical Rule of Three ($3/N$) |
| :--- | :---: | :---: | :---: | :---: |
| **Bona Fide Sessions** | $N = 10,000$ | $0.00029953$ (**$0.029953\%$**) | $0.00036882$ (**$0.036882\%$**) | $0.00030000$ (**$0.030000\%$**) |
| **Aggregate Attack Corpus** | $N = 5,000$ | $0.00059897$ (**$0.059897\%$**) | $0.00073750$ (**$0.073750\%$**) | $0.00060000$ (**$0.060000\%$**) |
| **Rule of 30 Species Target**| $N = 3,000$ | $0.00099808$ (**$0.099808\%$**) | $0.00122883$ (**$0.122883\%$**) | $0.00100000$ (**$0.100000\%$**) |
| **Unique Subjects Partition**| $N = 1,000$ | $0.00299125$ (**$0.299125\%$**) | $0.00368208$ (**$0.368208\%$**) | $0.00300000$ (**$0.300000\%$**) |
| **Per-PAI Species Partition**| $N = 500$ | $0.00597355$ (**$0.597355\%$**) | $0.00735061$ (**$0.735061\%$**) | $0.00600000$ (**$0.600000\%$**) |

*Note: The classical Rule of Three ($3/N$) is a mathematical linear approximation of the **one-sided 95% Clopper-Pearson bound** since $-\ln(0.05) \approx 2.99573 \approx 3$. It must not be confused with the two-sided 95% endpoint ($-\ln(0.025) \approx 3.68888 \approx 3.7/N$).*

---

### 5.3 Clarification of the Rule of 30 vs. Rule of Three

The evaluation framework explicitly resolves the confusion between these two distinct statistical concepts:
1. **Rule of 30 (Pre-Test Experimental Planning Rule):**
   * **Purpose:** Determines the sample size required so that the observed error rate $\hat{p}$ has sufficient precision.
   * **Principle:** To be 95% confident that the true error rate lies within approximately $\pm 30\%$ of the observed rate, the experiment must observe at least **30 errors**:
     $$E[K] = N \cdot p \ge 30 \implies N \ge \frac{30}{p}$$
   * **Application:** If the target error rate is $p = 1.0\%$ ($0.01$), planning mandates $N \ge 30 / 0.01 = \mathbf{3,000\text{ independent trials}}$.
2. **Rule of Three (Ex-Post Zero-Error Bound Approximation):**
   * **Purpose:** Estimates the upper 95% confidence bound when **zero errors** ($k = 0$) were observed in an executed test:
     $$p_{\text{upper}} \approx \frac{3}{N}$$
   * **Application:** If 3,000 presentations yield zero errors, $p_{\text{upper}} \approx 3/3000 = 0.1\%$.

---

### 5.4 Per-PAI-Species Sample Sizing & Subject Correlation

#### 1. Independent Trials vs. Repeated Presentations
* **Intra-Subject Correlation:** Multiple presentation attacks captured from the same human subject or using the same physical artifact (e.g., 10 replay attacks of subject Alice on iPad Pro) are **statistically correlated**. They violate the assumption of independent and identically distributed (i.i.d.) Bernoulli trials.
* **Hierarchical Sampling:** Test results must report:
  * Number of independent subjects ($N_{\text{sub}}$).
  * Number of distinct attack artifacts ($N_{\text{art}}$).
  * Number of total presentation trials ($N_{\text{total}}$).
  * When repeated attacks per subject are conducted, standard errors must be adjusted using clustered variance estimators or generalized estimating equations (GEE).

#### 2. Per-Species Sample Size Requirements
* An aggregate corpus of $M = 5,000$ presentation attacks divided across 7 PAI species yields an average of only $M_{\text{PAI}} \approx 714$ presentations per species.
* At $N = 714$, the Rule of 30 can only substantiate an error rate down to:
  $$p = \frac{30}{714} \approx \mathbf{4.2\%}$$
* **Evaluation Framework Policy:**
  * To claim that a specific PAI species (e.g., 3D Silicone Masks) independently achieves $\text{APCER}_{\text{PAI}} \le 1.0\%$ under Rule of 30 confidence, that species must be evaluated with at least **$N_{\text{PAI}} \ge 3,000$ independent presentations**.
  * Where smaller per-species partitions ($N_{\text{PAI}} \approx 500$) are tested, results must be explicitly designated as **exploratory partition bounds**, with Clopper-Pearson 95% confidence bounds reported as $[0.0\%, 0.6\%]$ under zero errors.
  * General sample sizes ($N \ge 1,000, M \ge 5,000$) represent internal design benchmarks, not universal ISO/IEC 30107-3 certification claims.

---

## 6. Target Acceptance Thresholds (Design Targets)

The following metrics represent the **architectural design targets** for Stage 4.3 implementation:

| Metric Category | Target Acceptance Threshold | Maximum Acceptable Boundary | Status |
| :--- | :--- | :--- | :--- |
| **APCER (Overall across all PAIs)** | $\le 2.0\%$ | $\le 5.0\%$ | Design Target |
| **APCER (2D Print Attacks)** | $\le 1.0\%$ | $\le 2.5\%$ | Design Target |
| **APCER (Screen Replays)** | $\le 1.5\%$ | $\le 3.0\%$ | Design Target |
| **BPCER (Bona Fide Rejection)** | $\le 2.5\%$ | $\le 5.0\%$ | Design Target |
| **BPCER Parity (Across Fitzpatrick I–VI)**| Ratio $\le 1.5\times$ | Ratio $\le 2.0\times$ | Design Target |
| **Synchronous Inference Latency (p95)** | $\le 400\text{ ms}$ | $\le 1500\text{ ms}$ | Design Target |
| **Stream Verification Latency (p95)** | $\le 50\text{ ms}$ | $\le 200\text{ ms}$ | Design Target |
| **Duplicate Frame Detection Rate** | $100\%$ (Exact bitwise duplicates) | $100\%$ (Exact collision) | Design Target |
| **Provider Crash / Unhandled Failure** | $0.0\%$ | $< 0.01\%$ | Design Target |
