# UMD ID — Biometric Evaluation Methodology & Error Rate Framework

## 1. Executive Summary & Evaluation Scope
This document defines the mathematical, statistical, and operational evaluation methodology for 1:1 facial biometric identity verification in **UMD ID Phase 3**.

In accordance with **ISO/IEC 19795-1** (*Information technology — Biometric performance testing and reporting — Part 1: Principles and framework*) and NIST Special Publication 800-63B (*Digital Identity Guidelines: Authentication and Lifecycle Management*), biometric systems must never be described with unsupported marketing claims such as "99.9% accurate" or "guaranteed security". Biometric verification performance is strictly governed by empirical score distributions, operating thresholds ($\tau$), and the inherent trade-off between **False Acceptance Rate (FAR)** and **False Rejection Rate (FRR)**.

> [!IMPORTANT]
> **Phase 3 Architecture vs. Empirical Benchmark Notice**:
> Phase 3 delivers the production-ready modular architecture, pipeline separation, threshold configuration engine, authenticated AES-256-GCM encryption, and GDPR privacy workflows. All performance figures listed herein represent **architectural design targets and operational goals**, NOT claims of completed formal conformity certification or statistical measurement across massive population corpora.

---

## 2. Mathematical Definitions & Performance Metrics

### 2.1 Genuine and Impostor Score Distributions
Let $\mathbf{u} \in \mathbb{R}^d$ be the enrolled biometric reference template and $\mathbf{v} \in \mathbb{R}^d$ be the captured verification sample, both normalized to the $L_2$ unit hypersphere ($\|\mathbf{u}\|_2 = \|\mathbf{v}\|_2 = 1$).
The raw similarity score $s = S(\mathbf{u}, \mathbf{v})$ is computed via Cosine Similarity on bounded support $[-1.0, 1.0]$:

$$s = \frac{\mathbf{u} \cdot \mathbf{v}}{\|\mathbf{u}\|_2 \|\mathbf{v}\|_2} = \sum_{i=1}^{d} u_i v_i \in [-1.0, 1.0]$$

In empirical evaluations:
- Let $P(s \mid \text{genuine})$ denote the conditional probability density function of similarity scores generated when comparing samples from the **same individual** under varying environmental conditions.
- Let $P(s \mid \text{impostor})$ denote the conditional probability density function of similarity scores generated when comparing samples from **different individuals** (zero-effort impostors).

```
Probability Density
    ^
    |       Impostor Score                     Genuine Score
    |        Distribution                       Distribution
    |        P(s | impostor)                   P(s | genuine)
    |          /--------\                         /--------\
    |         /          \                       /          \
    |        /    FAR     \        Operating    /     FRR    \
    |       /  (False Match\       Threshold   / (False Non-  \
    |      /    Region)     \        (tau)    /    Match)      \
    +-----/------------------\---------|-----/------------------\---> Similarity Score (s)
    -1.0                                                         +1.0
                                       ^
                            FAR(tau) = integral from tau to +1.0
                            FRR(tau) = integral from -1.0 to tau
```

### 2.2 False Acceptance Rate (FAR / FMR)
The False Acceptance Rate (also termed False Match Rate, FMR) is the probability that a zero-effort impostor sample is incorrectly verified as belonging to the enrolled identity at decision threshold $\tau$. Because Cosine similarity is bounded by $[-1.0, 1.0]$, the integration limits are strictly finite:

$$\text{FAR}(\tau) = \int_{\tau}^{1.0} P(s \mid \text{impostor}) \, ds$$

### 2.3 False Rejection Rate (FRR / FNMR)
The False Rejection Rate (also termed False Non-Match Rate, FNMR) is the probability that a genuine enrolled user is incorrectly rejected at decision threshold $\tau$:

$$\text{FRR}(\tau) = \int_{-1.0}^{\tau} P(s \mid \text{genuine}) \, ds$$

### 2.4 Equal Error Rate (EER)
The Equal Error Rate represents an **empirical operating point** $\tau^*$ where the empirical False Acceptance Rate approximately equals the empirical False Rejection Rate:

$$\text{FAR}(\tau^*) \approx \text{FRR}(\tau^*)$$

In real-world testing with discrete finite evaluation datasets, continuous probability densities do not exist; empirical error rates form step functions over discrete score thresholds. Consequently, a unique mathematical point where $\text{FAR}(\tau) = \text{FRR}(\tau)$ is not guaranteed without statistical interpolation. Furthermore, production identity platforms are rarely configured at the EER operating point; high-security environments intentionally skew $\tau$ higher to minimize FAR at the expense of higher FRR.

---

## 3. Operational Policy Modes & Target Specifications

UMD ID decouples the raw biometric similarity score calculation from administrative authentication policy. The project policy (`AuthenticationPolicy`) configures the operating threshold $\tau$ according to organizational risk tolerance:

| Configuration Tier | Decision Threshold ($\tau$) | Target FAR Design Goal | Target FRR Design Goal | Operational Context |
| :--- | :--- | :--- | :--- | :--- |
| **STANDARD** | $\tau = 0.72$ | Design Target: $\le 10^{-4}$ ($0.01\%$) | Design Target: $\le 2.0\%$ | General internal SaaS sessions, low-risk developer logins. |
| **HIGH_ASSURANCE** | $\tau = 0.82 - 0.85$ | Design Target: $\le 10^{-6}$ ($0.0001\%$) | Design Target: $\approx 4.0 - 5.0\%$ | Privileged administrative operations, tenant management, key rotation. |
| **REJECTED** | $s < \tau$ | N/A | N/A | Immediate rejection, attempt logged in `face_verification_logs`. |

> [!NOTE]
> The target figures above represent theoretical operational specifications. They must not be cited as achieved empirical measurements until verified against certified benchmark datasets following the ISO/IEC 19795 evaluation protocol.

### 3.1 Score Categorization Tiers vs. Calibrated Probability
Cosine similarity scores $s \in [-1.0, 1.0]$ are **geometric proximity measures** in high-dimensional feature space, **NOT calibrated posterior probabilities** ($P(\text{Match} \mid s)$).

UMD ID maps scores to heuristic categorization bands strictly consistent with the operating threshold $\tau$:
- **`HIGH`** ($s \ge \max(0.88, \tau + 0.05)$): Substantial feature correspondence well above threshold.
- **`MEDIUM`** ($\tau \le s < \max(0.88, \tau + 0.05)$): Satisfies administrative policy threshold $\tau$.
- **`LOW`** ($\max(-1.0, \tau - 0.12) \le s < \tau$): Borderline rejection (e.g. poor lighting, slight motion blur). Informative guidance provided to user.
- **`REJECTED`** ($s < \tau - 0.12$): Substantially distinct identity vector. Security counter incremented.

**Mathematical Consistency Invariant**: A sample with $s < \tau$ can **never** be categorized as `HIGH` or `MEDIUM`, preventing any inconsistency between score categorization and decision outcomes.

---

## 4. Empirical Evaluation Protocol (ISO/IEC 19795 Requirements)

To statistically substantiate biometric performance claims, future independent laboratory evaluations must adhere to the following sampling and testing protocol:

### 4.1 Sample Size Requirements & Doddington's Rule of 3
Under ISO/IEC 19795-1 and statistical sampling theory, to claim an error rate of $p$ with 95% confidence, at least 3 errors must be observed in independent trials. Therefore, the minimum number of independent test comparisons $N$ is governed by:

$$N \ge \frac{3}{p}$$

- **Evaluating $\text{FAR} \le 10^{-4}$ ($0.01\%$)**: Requires at least $30,000$ independent zero-effort impostor comparisons across unrelated subjects.
- **Evaluating $\text{FAR} \le 10^{-6}$ ($0.0001\%$)**: Requires at least $3,000,000$ independent zero-effort impostor comparisons.
- **Evaluating $\text{FRR} \le 1.0\%$**: Requires at least $300$ genuine comparisons per test cohort.

### 4.2 Confidence Intervals
Empirical error rates must be reported with their two-sided 95% confidence intervals:

$$\hat{p} \pm 1.96 \sqrt{\frac{\hat{p}(1 - \hat{p})}{N}}$$

### 4.3 Dataset Characteristics & Environmental Variations
Evaluation datasets must represent diverse operational conditions:
- **Demographic Representation**: Balanced distribution across age, gender, and ethnic groups to detect and mitigate algorithmic bias.
- **Illumination Variations**: Controlled testing across low-light (10–50 lux), standard office (300–500 lux), and high-glare outdoor illumination (>1000 lux).
- **Sensor Diversity**: Multi-camera benchmarking across built-in laptop webcams, mobile device front cameras, and dedicated USB sensors.

---

## 5. Pre-Matching Quality Gates & Sample Variance

Biometric feature vectors are subjected to strict pre-matching quality filters to prevent the injection of degenerate data:

1. **Failure to Acquire (FTA) & Quality Gates**:
   - Rejected if zero human faces or multiple human faces ($> 1$) are detected in frame.
   - Rejected if face bounding box is smaller than $40 \times 40$ pixels or cropped by frame boundaries.
   - Rejected if head roll tilt angle $|\theta_{\text{roll}}| > 35^\circ$.
   - Rejected if frame quality score $< 0.50$.

2. **Feature Vector Component Variance Check & Mathematical Limits**:
   - The feature extractor calculates the **population variance across vector components** ($\sigma^2$) using division by $d$ (rather than $d-1$ sample variance with Bessel's correction):
     $$\sigma^2 = \frac{1}{d} \sum_{i=1}^d (v_i - \mu)^2 = \left(\frac{1}{d} \sum_{i=1}^d v_i^2\right) - \mu^2 \quad \text{where } \mu = \frac{1}{d}\sum_{i=1}^d v_i$$
   - **Theoretical Maximum for $L_2$-Normalized Vectors**: For any unit-normalized vector ($\|\mathbf{v}\|_2 = 1 \implies \sum v_i^2 = 1$):
     $$\sigma_{\max}^2 = \frac{1}{d} - \mu^2 \le \frac{1}{d} = \frac{1}{128} = 0.0078125$$
     The theoretical maximum variance of an $L_2$-normalized 128-dimensional vector is strictly **$0.0078125$** (achieved if and only if the mean component $\mu = 0$).
   - **Empirical Range**: Natural face embeddings normalized to the unit sphere typically have near-zero mean ($|\mu| \le 0.02$) and exhibit component population variance in the narrow band of **$\approx 0.0065$ to $0.0078125$**.
   - **Correction on Legacy 0.0120 Claims**: Any value above $0.0078125$ (such as $0.0120$) is mathematically impossible for unit-normalized vectors. In `FeatureExtractor.java`, normalization occurs **after** the variance check on `rawVector`. If an unnormalized vector with norm $\|\mathbf{v}\|_2 \approx 1.24$ is passed, its variance can reach $0.0120$ ($\frac{1.24^2}{128} \approx 0.0120$). However, for unit-normalized vectors, the upper bound is strictly $0.0078125$.
   - **Threshold Enforcement**: A threshold of $\sigma^2 \ge 10^{-4}$ ($0.0001$) is enforced. An injected all-zero or constant vector exhibits $\sigma^2 \to 0$ and is reliably rejected.
   - *Terminology & Math Note*: This check computes the **population variance of the vector components** (dividing by $d$), NOT sample variance with Bessel's correction ($d-1$), and NOT an information-theoretic Shannon entropy calculation ($H(X) = -\sum p(x) \log p(x)$).

---

## 6. Scope Boundary: Zero-Effort Impostors vs Presentation Attacks (PAD)

> [!WARNING]
> **Phase 3 Scope Limitation**:
> All methodology in this document applies strictly to **zero-effort human impostors** (different individuals attempting verification using their natural facial features).
> 
> Phase 3 does **NOT** evaluate or certify protection against Presentation Attacks (spoofing via printed paper photographs, digital displays, replay videos, deepfakes, or 3D silicone masks).
> 
> Presentation Attack Detection (PAD) is governed by **ISO/IEC 30107-3** and evaluates:
> - **APCER** (Attack Presentation Classification Error Rate)
> - **BPCER** (Bona Fide Presentation Classification Error Rate)
> 
> In accordance with production safety rules, unattended standalone facial authentication (`allow_face_standalone = false`) remains **disabled in production** until **PHASE 4 — UMD PAD (Presentation Attack Detection & Advanced Liveness)** is completed and validated.
