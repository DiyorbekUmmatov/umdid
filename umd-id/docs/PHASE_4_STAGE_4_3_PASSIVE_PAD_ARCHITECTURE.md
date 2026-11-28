# UMD ID — PHASE 4 / STAGE 4.3
# PASSIVE PRESENTATION ATTACK DETECTION (PAD) ARCHITECTURE
## Multi-Modal Passive Liveness & Sensory Signal Architecture

**Document ID:** `PHASE_4_STAGE_4_3_PASSIVE_PAD_ARCHITECTURE`  
**Execution Mode:** STRICT ARCHITECTURE DESIGN (DOCUMENTATION-ONLY)  
**Status:** **DESIGN PROPOSAL — PENDING INDEPENDENT ARCHITECTURE AUDIT**  
**Target:** UMD ID Biometric Platform — Presentation Attack Detection Subsystem  
**Baseline Dependencies:** Phase 0–3 (Frozen), Stage 4.1 (Accepted), Stage 4.2 (Accepted)  
**Security Invariant:** `allow_face_standalone = false` remains unconditionally enforced.

---

## 1. Executive Summary & Epistemic Boundaries

### 1.1 Core Mission
Stage 4.3 designs a modular, production-oriented Passive Presentation Attack Detection (PAD) architecture for the UMD ID platform. Passive PAD analyzes facial sensory media (video streams, frame bursts, or high-resolution imagery) without requiring interactive, cooperative user prompts (such as instructed head turns or blinks). Its primary objective is to evaluate whether a submitted presentation exhibits physical, optical, or temporal anomalies characteristic of presentation attack instruments (PAIs)—such as printed photographs, digital screen replays, 3D masks, or synthetic video streams.

### 1.2 Non-Negotiable Epistemic Limits: Passive Signals Are Not Proof of Life
In strict adherence to biometric security science and ISO/IEC 30107 principles:
1. **No Proof of Physical Human Presence:** Passive PAD algorithms detect the *absence of known presentation attack artifacts* and the *presence of expected anatomical/optical characteristics*. A high passive bona fide score does **not** cryptographically or physically prove that a living human being is standing before an authentic camera.
2. **Asymmetric Security Posture:** A presentation attack detection signal is an **advisory risk indicator**. It can provide strong evidence that a presentation is fraudulent (attack detected), but it cannot provide incontrovertible mathematical proof of authenticity.
3. **Defense-in-Depth Prerequisite:** Passive PAD is designed to operate in combination with server-controlled active challenges (Stage 4.2), stream integrity verification (Stage 4.3), and multi-factor risk fusion (Stage 4.4).
4. **Mandatory Policy Safeguard:** Standalone biometric authentication remains strictly disabled:
   $$\texttt{allow\_face\_standalone} = \mathbf{false}$$
   No passive PAD score, regardless of confidence, may independently authorize an authentication session or issue security credentials.

---

## 2. Multi-Modal Passive Signal Architecture

Passive PAD evaluates sensory evidence across four orthogonal, complementary analytical domains:

```
+---------------------------------------------------------------------------------------------------+
|                              PASSIVE PAD MULTI-MODAL ANALYSIS                                    |
+---------------------------------+---------------------------------+-------------------------------+
| 1. FREQUENCY-DOMAIN ANALYSIS    | 2. OPTICAL FLOW & DYNAMICS      | 3. PHOTOMETRIC & REFLECTANCE   |
| - 2D Fast Fourier Transform     | - Dense / Sparse Motion Vectors  | - Specular vs Diffuse Albedo  |
| - Moiré Pattern Peak Detection  | - 3D Facial Landmark Stability  | - Dynamic Ambient Scattering  |
| - Screen Pixel-Grid Harmonics   | - Planar Homography vs Non-Rigid| - Eye Cornea Glare Dynamics   |
| - Compression Artifact Cutoffs  | - Temporal Discontinuity Checks | - Chromaticity Constancy      |
+---------------------------------+---------------------------------+-------------------------------+
                                  |
                                  v
+---------------------------------------------------------------------------------------------------+
| 4. MODEL-BASED DEEP LEARNING INFERENCE                                                            |
| - Spatio-Temporal Neural Network (CNN / Vision Transformer)                                       |
| - Explicit Model Provenance: Artifact Hash, Model Version, Runtime Version                        |
| - Calibrated Probability Mapping with Documented Calibration Datasets                             |
+---------------------------------------------------------------------------------------------------+
```

---

## 3. Analytical Signal Domain Specifications

### 3.1 Frequency-Domain Analysis (Spatial Texture & Moiré)

#### 3.1.1 Theoretical Basis
Physical displays (LCD, OLED, AMOLED) and digital printing processes (halftone, inkjet, laser raster) introduce periodic spatial patterns absent in human skin. When a camera captures a screen displaying a face, optical interference between the camera sensor's color filter array (Bayer matrix) and the display's subpixel grid generates characteristic high-frequency harmonics known as **moiré patterns**.

```
Input Frame Crop [Face ROI] ---> Grayscale Conversion ---> Hanning Window ---> 2D FFT ---> Power Spectrum Log Magnitude ---> High-Frequency Bandpass Filter ---> Radial Peak Energy Integral
```

#### 3.1.2 Capabilities & Detection Strengths
* **Digital Display Replay:** Strong detection of screen refreshes and high-frequency subpixel grid harmonics when capture resolution is sufficiently high ($> 1080\text{p}$) and distance is within 30–60 cm.
* **Printed Paper / Halftone Screens:** Detects periodic dot-matrix printing patterns and abnormal high-frequency cutoffs caused by printing resolution limits.
* **Blur & High-Frequency Deficit:** Identifies out-of-focus replay presentations where high-frequency facial texture (skin pores, hair follicles) has been smoothed out.

#### 3.1.3 Known Limitations & False-Positive Vulnerabilities
* **High-DPI Displays (Retina / 4K+ OLED):** Display pixel densities $> 450\text{ PPI}$ at standard viewing distances produce subpixel frequencies that exceed the camera sensor's Nyquist limit, eliminating detectable moiré patterns.
* **Camera Focus & Motion Blur:** Natural hand jitter or low-cost camera lenses naturally attenuate high spatial frequencies, causing genuine human faces to exhibit high-frequency spectra indistinguishable from blurred paper attacks (high False Rejection Rate / BPCER).
* **Video Compression Filtering:** Lossy client-side video codecs (H.264, VP8, AV1) apply aggressive deblocking and discrete cosine transform (DCT) quantization, systematically discarding the very high-frequency spectral components that FFT relies upon.
* **Computational Footprint:** 2D FFT on multi-frame video bursts requires significant CPU/DSP cycles ($O(N^2 \log N)$), necessitating strict bounding of input ROI dimensions (e.g., standardized $256 \times 256$ face crops).

---

### 3.2 Optical Flow and Temporal Motion Consistency

#### 3.2.1 Theoretical Basis
A genuine physical face is an articulated, non-rigid 3D biological structure. Natural facial presentations exhibit complex, asynchronous micro-motions: involuntary pupil/iris jitter, micro-saccades, eyelid tremors, subtle pulse-induced facial micromotions (photoplethysmography), and non-rigid skin deformation during speech or expression changes.

In contrast, planar spoof presentations (paper photos, tablets, laptops) move as rigid 2D planar surfaces governed by a single projective **homography matrix**:
$$\mathbf{x}' = \mathbf{H} \mathbf{x} = \begin{bmatrix} h_{11} & h_{12} & h_{13} \\ h_{21} & h_{22} & h_{23} \\ h_{31} & h_{32} & 1 \end{bmatrix} \mathbf{x}$$

#### 3.2.2 Motion Vectors & Landmark Dynamics
1. **Planar Homography Residual Analysis:**
   * Compute dense optical flow (e.g., Gunnar Farnebäck algorithm) and track 68/468 facial landmarks over a window of $K$ consecutive frames ($K \in [5, 30]$).
   * Fit an optimal 2D affine/homography transform to the landmark motion field.
   * If landmark displacements fit a rigid 2D planar homography with near-zero residual variance ($\chi^2 < \epsilon_{\text{rigid}}$), flag as a **rigid planar presentation attack** (printed card or flat tablet).
2. **3D Depth Inferred from Motion Parallax:**
   * When a user naturally tilts or turns their head, features closer to the camera (nose tip) must move faster across the image plane than distant features (ears, hairline).
   * Absence of differential motion parallax indicates zero physical relief.
3. **Repeated / Frozen Frame Detection (SEC-4.3-F01):**
   * Compute pairwise exact SHA-256 hash comparison ($\mathcal{H}(f_i) == \mathcal{H}(f_j)$). SHA-256 equality establishes only byte-identical payload equality; it does not establish why payloads are identical (which may result from repeated client submissions, cached frames, static scenes, or software stalls). Different payload hashes do not establish that frames are live or authentic.
   * Compute pairwise Structural Similarity Index (SSIM) and Normalized Cross-Correlation (NCC) across consecutive frames. If frames exhibit near-identical structure ($\text{SSIM} > 0.998$) under non-static facial positions or loop periodically, flag as a **frozen frame or looping video injection heuristic**.
   * *Critical Scope Limitation:* Neither exact hashing nor SSIM detects multi-frame re-encoded video replays where distinct frames progress naturally. Replay mitigation relies on multi-layered defense combining Stage 4.2 active challenge-response correlation and multi-modal passive frequency analysis, though no single technique provides an unconditional guarantee.

#### 3.2.3 Known Limitations & Confounding Factors
* **Zero Natural Motion (Still Posture):** A cooperative human sitting completely still in front of a mounted webcam may exhibit minimal motion, mimicking a static image and causing false rejections.
* **Synthetic Video & Deepfakes:** Modern generative face synthesis (e.g., neural head reenactment) can synthesize non-rigid expressions, 3D motion parallax, and eye blinks, easily defeating naive optical flow checks.
* **Network Jitter & Variable Frame Rates:** Dropped frames, packet loss over WebRTC, and variable frame capture rates ($< 10\text{ fps}$) distort motion vector calculations, simulating temporal discontinuities.

---

### 3.3 Photometric and Specular Reflection Analysis

#### 3.3.1 Theoretical Basis
Human skin possesses complex multilayer optical properties: surface specular reflection (Fresnel reflection from lipid/moisture film) and subsurface volume scattering (absorption by melanin and hemoglobin). Display glass and paper surfaces exhibit fundamentally distinct reflection profiles:
* **Glass Screens:** Produce intense, localized specular reflections (specular hotspots) with flat geometric boundaries and characteristic glare spectra.
* **Paper / Matte Prints:** Exhibit near-Lambertian diffuse reflectance, lacking the dynamic specular highlights and subsurface scattering of living tissue.

#### 3.3.2 Analysis Pipeline
1. **Specular Glare Dynamics on Cornea and Skin:**
   * Track high-luminance specular highlights on the corneal surface of both eyes.
   * Verify that corneal reflections maintain spatial consistency with ambient scene illuminants.
2. **Dynamic Ambient Illumination Response:**
   * Evaluate subtle changes in skin chromaticity as ambient lighting or screen illumination shifts.
3. **Diffuse Albedo Distribution:**
   * Separate luminance ($Y$) and chrominance ($Cb, Cr$) channels. Living skin exhibits non-uniform color saturation and subsurface light absorption along facial contours that flat prints cannot replicate.

#### 3.3.3 Demographic, Environmental, and Physiological Diversity Safeguards
> [!CRITICAL]
> **Anti-Bias Imperative:** Skin reflectance models must **never** assume a single universal baseline for skin color, albedo, or reflectance.

* **Demographic Diversity Across Fitzpatrick Scale (Types I–VI):** Melanin concentration dramatically impacts light absorption and subsurface scattering. Reflection and chromaticity thresholds must be dynamically normalized or evaluated via relative spatial differentials rather than absolute intensity cutoffs.
* **Eyewear and Cosmetics:** Corrective glasses introduce anti-reflective coating glare (green/purple hues); matte cosmetics eliminate natural sebum specular highlights. The system must degrade gracefully (`INSUFFICIENT_QUALITY` or lower confidence) rather than classifying cosmetics or glasses as malicious attacks.
* **Environmental Extreme Lighting:** Direct sunlight produces extreme dynamic range (blown-out highlights); dim indoor lighting introduces camera sensor shot noise. Photometric analysis must report explicit quality metrics (`QualityLimitation`) when dynamic range is inadequate.

---

### 3.4 Model-Based Deep Learning PAD

#### 3.4.1 Architecture and Model Specification
To detect complex, blended presentation attacks (such as hyper-realistic 3D silicone masks, curved displays, and high-fidelity video injection), the platform supports deep learning-based PAD models (e.g., Spatio-Temporal Vision Transformers, Multi-Scale Patch CNNs).

```
                      +---------------------------------------+
                      |         Model-Based PAD SPI           |
                      +---------------------------------------+
                      | - modelId: String                     |
                      | - modelVersion: String                |
                      | - modelArtifactSha256: HexString      |
                      | - runtimeVersion: String (e.g. ONNX)  |
                      | - preprocessingVersion: String        |
                      | - calibrationVersion: String          |
                      | - trainingProvenance: ProvenanceInfo  |
                      +---------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Input: Preprocessed Normalized Tensor [B, C, T, H, W]                              |
| Processing: Multi-Scale Patch Embedding + Temporal Self-Attention Transformer     |
| Raw Output: Uncalibrated Logits / Distance Metric (z in R)                        |
| Post-Processing: Explicit Probability Calibration (Platt Scaling / Isotonic)     |
+-----------------------------------------------------------------------------------+
```

#### 3.4.2 Model Provenance & Registry Metadata
Every model-based provider must declare complete, immutable metadata:
1. `modelId`: Unique canonical model name (e.g., `uz.umd.pad.model.vit-patch-spatiotemporal`).
2. `modelVersion`: Semantic version of model weights (e.g., `2.1.0`).
3. `modelArtifactSha256`: Cryptographic SHA-256 digest of the serialized weights file (`.onnx`, `.pt`, or `.engine`).
4. `runtimeVersion`: Exact execution engine version (e.g., `onnxruntime-1.17.1-cuda12`).
5. `preprocessingVersion`: Canonical specification of normalization parameters (mean, std, color space, crop bounding-box padding ratio).
6. `calibrationVersion`: Identifier of the empirical calibration dataset and sigmoid transformation parameters.
7. `supportedAttackCategories`: Set of attack types evaluated during benchmarking:
   * `PAI_2D_PRINT_MATTE`
   * `PAI_2D_PRINT_GLOSSY`
   * `PAI_2D_DISPLAY_LCD`
   * `PAI_2D_DISPLAY_OLED`
   * `PAI_3D_MASK_LATEX`
   * `PAI_3D_MASK_SILICONE`
   * `PAI_SYNTHETIC_FACE_SWAP`

#### 3.4.3 Score Calibration vs. Raw Scores
> [!IMPORTANT]
> Uncalibrated neural network output logits must **never** be treated as Bayesian probabilities.

* **Raw Score ($z$):** The raw logit output by the neural network. Must be labeled with `ScoreSemantics.HIGHER_IS_BONA_FIDE` or `ScoreSemantics.LOG_ODDS_RATIO`.
* **Calibrated Probability ($P_{\text{cal}}$):** Mapped using a monotonically increasing transformation trained on an independent, held-out calibration partition:
  $$P_{\text{cal}}(\text{BonaFide} \mid z) = \frac{1}{1 + \exp(- (w \cdot z + b))}$$
  If a provider does not feature an empirical calibration model, `calibratedProbability` must be returned as `null`, preventing deceptive confidence figures.

#### 3.4.4 Model Revocation and Lifecycle
If a model is found vulnerable to zero-day attack instruments or demographic bias:
1. Platform administrators mark the `modelVersion` as `REVOKED` in the provider configuration.
2. The runtime engine immediately rejects evaluation requests using revoked models with `PadStatus.PROVIDER_ERROR` (`FailureReasonCategory.DEPRECATED_MODEL_VERSION`).
3. Audit logs record all historical assessments performed under revoked models.

---

## 4. Signal Synthesis & Assessment Output

The passive PAD provider aggregates evidence from all available analytical pipelines to produce an immutable, signed `PadAssessmentResult`.

```mermaid
flowchart TD
    A["Raw Presentation Payload"] --> B["Preprocessing & Quality Check"]
    B -->|Quality Saturated / Dark| C["Return INSUFFICIENT_QUALITY"]
    B -->|Quality Acceptable| D["Parallel Signal Pipelines"]
    
    subgraph S["Passive Analysis Pipelines"]
        D --> E["2D FFT Moiré Spectrum"]
        D --> F["Optical Flow & Rigid Homography"]
        D --> G["Photometric Reflection Analysis"]
        D --> H["Deep Learning Model Inference"]
    end
    
    E --> I["Synthesize Advisory Signals"]
    F --> I
    G --> I
    H --> I
    
    I --> J["Determine PadStatus"]
    J --> K["Compute Raw Score & Calibrated Prob"]
    K --> L["Sign Provenance (Stage 4.2 Durable Key)"]
    L --> M["Return PadAssessmentResult (Advisory Only)"]
```

### 4.1 Status Classification Rules
* **`PadStatus.BONA_FIDE`:** All active signal pipelines detect bona fide physiological characteristics with no significant presentation attack signatures.
* **`PadStatus.ATTACK_DETECTED`:** One or more pipelines detect definitive spoof artifacts (e.g., rigid planar homography, screen moiré resonance peaks, or deep-model attack classification exceeding threshold).
* **`PadStatus.INSUFFICIENT_QUALITY`:** Input media lacks sufficient resolution, illumination, or frame continuity to reach a defensible determination.
* **`PadStatus.PROVIDER_ERROR`:** Internal hardware, model execution, or timeout failure.

### 4.2 Advisory Nature of Assessment
In all circumstances, the assessment result is an advisory input to the risk scoring pipeline. It possesses zero authority to authenticate the user or issue session tokens.

---

## 5. Architectural Invariants Summary

1. `allow_face_standalone = false` is immutable and enforced across all profiles.
2. Passive PAD signals never claim to prove physical human life.
3. Raw model logits are decoupled from calibrated probabilities.
4. Input buffers are held in ephemeral memory and explicitly zeroized upon close.
5. All assessment results are signed using the Stage 4.2 durable provenance key infrastructure.
