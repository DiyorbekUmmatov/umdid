# UMD ID — PHASE 4 / STAGE 4.1
# PAD PROVIDER SPI & CORE CONTRACTS
## Presentation Attack Detection Acceptance Criteria & Standards Alignment

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Phase**: PHASE 4 — Advanced Liveness & Presentation Attack Detection  
> **Stage**: STAGE 4.1 — PAD Provider SPI & Core Contracts  
> **Document Status**: **CANONICAL ACCEPTANCE SPECIFICATION (DESIGN-ONLY — ZERO IMPLEMENTATION)**  
> **Execution Boundary**: Strict documentation-only mode. No Java source, TypeScript/JavaScript source, database schema, Flyway migrations, or AWS operations.  
> **Standards Alignment**: ISO/IEC 30107 (Information technology — Biometric presentation attack detection).  
> **Certification Disclaimer**: This specification aligns conceptually with ISO/IEC 30107 terminology and evaluation methodologies. **It DOES NOT claim ISO/IEC 30107 laboratory compliance, conformance, or formal certification.**

---

## 1. ISO/IEC 30107 Terminology & Conceptual Alignment

To establish rigorous engineering clarity and eliminate ambiguity across subsequent implementation stages, UMD ID adopts standardized biometric vocabulary aligned with **ISO/IEC 30107 (Parts 1–4)**:

### 1.1 Core Definitions

- **Bona Fide Presentation**: The presentation of a living, genuine biometric characteristic by the genuine biometric subject to the biometric capture subsystem.
- **Presentation Attack (PA)**: The presentation to the biometric data capture subsystem with the goal of interfering with the operation of the biometric system (e.g., impersonation or identity obfuscation).
- **Presentation Attack Instrument (PAI)**: A biometric characteristic or synthetic object used in a presentation attack (e.g., printed photo, electronic screen display, 3D silicone mask, synthetic prosthetic, video replay).
- **Presentation Attack Detection (PAD)**: Automated determination of whether a presentation is bona fide or a presentation attack.
- **Attack Presentation Classification Error Rate (APCER)**: The proportion of presentation attacks using a specific PAI species incorrectly classified as bona fide presentations:
  $$\text{APCER}_{\text{PAI}} = \frac{N_{\text{PA, classified as bona fide}}}{N_{\text{PA, total}}}$$
  The overall system APCER is defined as the maximum error rate across all evaluated PAI species:
  $$\text{APCER} = \max_{\text{PAI}} \left( \text{APCER}_{\text{PAI}} \right)$$
- **Bona Fide Presentation Classification Error Rate (BPCER)**: The proportion of bona fide presentations incorrectly classified as presentation attacks:
  $$\text{BPCER} = \frac{N_{\text{bona fide, classified as attack}}}{N_{\text{bona fide, total}}}$$
- **Impostor Attack Presentation Match Rate (IAPMR)**: The proportion of attack presentations using a specific PAI species that successfully match the enrolled reference template of a targeted victim.

> **Design Target Disclaimer**: All quantitative metrics, error rate targets, and operational thresholds mentioned in this architecture are **unvalidated engineering design targets**. They must not be cited as empirical performance claims until verified through formal benchmark harnesses in future stages.

---

## 2. PAI Species Taxonomy & Coverage Roadmap

UMD ID categorizes Presentation Attack Instruments into discrete physical and digital species. Stage 4.1 designs the contract boundaries to support evaluation across these species, while implementation occurs in subsequent stages:

```mermaid
flowchart TD
    PAI["Presentation Attack Instruments (PAI)"]
    
    subgraph Level1["Level 1: 2D Static & Low-Cost Replays [FUTURE STAGES 4.2 & 4.3]"]
        P1["High-Resolution Printed Paper Photos"]
        P2["Cut-out Eyes / Mouth Photos"]
        P3["Electronic Screen Displays (Smartphones, Tablets)"]
    end
    
    subgraph Level2["Level 2: 3D Curved & Intermediate Artifacts [FUTURE STAGES 4.3 & 4.4]"]
        P4["Curved & Rolled Photographic Paper"]
        P5["Papercraft & Rigid 3D Masks"]
        P6["Video Replay with Environmental Glare"]
    end
    
    subgraph Level3["Level 3: Advanced Physical & Synthetic Prosthetics [FUTURE ROADMAP]"]
        P7["Hyper-Realistic Silicone & Latex Masks"]
        P8["Wax Heads & Sculptured Mannequins"]
        P9["Virtual Webcam & Real-Time Deepfake Injection"]
    end
    
    PAI --> Level1
    PAI --> Level2
    PAI --> Level3
    
    style Level1 fill:#e6f7ff,stroke:#1890ff,stroke-width:1px
    style Level2 fill:#fff7e6,stroke:#fa8c16,stroke-width:1px
    style Level3 fill:#fff1f0,stroke:#ff4d4f,stroke-width:1px
```

### 2.1 Planned Modal Coverage per Future Stage

| Phase 4 Stage | Scope & Planned Mechanism | Target PAI Species |
|---|---|---|
| **Stage 4.1** | PAD Provider SPI & Core Contracts (Current). | Architecture and contract boundaries for all species. |
| **Stage 4.2** | Active Challenge-Response Liveness Engine. | Defeats Level 1 static photos and pre-recorded video loops via dynamic gesture prompts. |
| **Stage 4.3** | Passive Anti-Injection & Stream Attestation. | Defeats virtual webcam drivers (OBS, v4l2loopback), browser canvas manipulation, and screen moiré patterns. |
| **Stage 4.4** | Multi-Tier Risk Fusion & Step-Up Policy. | Fuses multi-modal PAD scores with behavioral signals to address Level 2 intermediate masks. |
| **Stage 4.5** | Standalone Face Guard & Production Rollout. | Independent evaluation harness validating APCER/BPCER before `allow_face_standalone` enablement. |

---

## 3. Independent Evaluation Dataset & Benchmark Contract

Future PAD implementations (Stages 4.2–4.5) must be evaluated against an independent benchmark harness satisfying rigorous dataset separation rules:

### 3.1 Dataset Integrity Rules
1. **Strict Subject-Disjoint Partitioning**: The evaluation dataset used to measure APCER and BPCER must have **zero subject overlap** with the training and validation datasets used to train underlying neural networks.
2. **PAI Species Representation**: The benchmark suite must contain a minimum of:
   - At least 5 distinct Level 1 PAI species (matte paper, glossy photo paper, OLED screen, IPS LCD screen, tablet display).
   - At least 3 distinct Level 2 PAI species (curved paper, wearable paper mask, eye-hole cutouts).
3. **Capture Sensor Diversity**: Evaluations must incorporate frames captured across at least 4 distinct hardware camera profiles (e.g., low-end 720p laptop webcam, standard 1080p external USB webcam, high-end mobile front camera, wide-angle lens).
4. **Illumination Diversity**: Test scenarios must cover:
   - Low ambient lighting ($< 50 \text{ lux}$).
   - Normal office lighting ($300 - 500 \text{ lux}$).
   - Intense directional sunlight / backlighting ($> 2,000 \text{ lux}$).
5. **Demographic Equity Analysis**: Error rates must be disaggregated across:
   - Skin tone (Fitzpatrick scale categories I through VI).
   - Biological gender.
   - Age groups ($<25$, $25-50$, $>50$).
   - Facial accessories (prescription eyeglasses, facial hair, religious head coverings).
   Disparities in BPCER across demographic subsets must not exceed a factor of $2.0 \times$.

### 3.2 Statistical Confidence Requirements
- Benchmark evaluations must report **95% Clopper-Pearson or Wilson Score confidence intervals** for all computed APCER and BPCER figures.
- Single-point point estimates without documented sample sizes ($N$) and confidence intervals are invalid for production acceptance.

---

## 4. Stage 4.1 Architectural Acceptance Criteria Matrix

The table below evaluates the 15 non-negotiable acceptance criteria specified for Stage 4.1.

| Criteria ID | Architectural Requirement | Verification Status | Verification Methodology & Evidence |
|---|---|---|---|
| **CRIT-01** | Existing Phase 3 contracts accurately documented. | **VERIFIED IN SOURCE** | Complete inspection of `FaceDetector.java`, `FaceAligner.java`, `FeatureExtractor.java`, `FaceVerifier.java`, `FaceBiometricService.java`, and `BiometricEngineAdapter.java`. Reality of client-asserted `livenessPassed` boolean documented. |
| **CRIT-02** | Proposed PAD SPI is provider-independent. | **VERIFIED IN ARCHITECTURE** | SPI defined as generic interface (`PadProvider`) decoupled from specific neural models, vendors, or frameworks. Input formats and capabilities declared dynamically via `PadProviderDescriptor`. |
| **CRIT-03** | Provider output cannot directly authorize authentication. | **VERIFIED IN ARCHITECTURE** | Provider returns `PadAssessmentResult` containing advisory scores and status. Decision logic, challenge burning, and session token generation remain strictly within `FaceBiometricService` and policy engines. |
| **CRIT-04** | Missing signals cannot become positive results. | **VERIFIED IN ARCHITECTURE** | Axiom formalized in contracts: `SignalAvailability.MISSING` or `INSUFFICIENT` unconditionally maps to `INSUFFICIENT_QUALITY` or `ATTACK_DETECTED`. It never maps to `BONA_FIDE`. |
| **CRIT-05** | Provider failures fail closed. | **VERIFIED IN ARCHITECTURE** | Timeouts, crashes, native exceptions, and malformed outputs are caught by the execution sandbox and map to `PROVIDER_ERROR` or `TIMED_OUT`, resulting in immediate verification rejection. |
| **CRIT-06** | Raw biometric data handling is explicitly bounded. | **VERIFIED IN ARCHITECTURE** | Ephemeral memory lifecycle defined via `PresentationPayload`. Caller buffer ownership and mandatory zeroization (`Arrays.fill(bytes, 0)`) specified. Raw frame persistence strictly prohibited. |
| **CRIT-07** | Tenant and project isolation are preserved. | **VERIFIED IN ARCHITECTURE** | `tenantId` and `projectId` bound cryptographically in request envelope and reflected in result signature. Global registry prevents rogue tenant provider injection. |
| **CRIT-08** | Provider identity and versioning are defined. | **VERIFIED IN ARCHITECTURE** | `PadProviderDescriptor` defines `providerId`, `providerVersion`, `algorithmVersion`, `modelVersion`, `calibrationVersion`, and `providerConfigurationVersion`. Strict version pinning and registry audit logging enforced. |
| **CRIT-09** | Score semantics are explicit. | **VERIFIED IN ARCHITECTURE** | `ScoreSemantics` enum specifies exact mathematical interpretation (`HIGHER_IS_BONA_FIDE` vs `HIGHER_IS_ATTACK`). Raw score explicitly prohibited from being treated as probability without calibration. |
| **CRIT-10** | No unsupported accuracy or certification claims exist. | **VERIFIED IN ARCHITECTURE** | Explicit disclaimers included in all documents. ISO/IEC 30107 alignment is conceptual only; zero certification claimed; all error rates treated as unvalidated design targets. |
| **CRIT-11** | Existing Face pipeline compatibility demonstrated at documentation level. | **VERIFIED IN ARCHITECTURE** | Compatibility mapping between `FaceBiometricService`, `LocalBiometricEngineAdapter`, and `PadProvider` documented. Migration path for Stage 4.4 fusion preserves frozen Phase 3 interface. |
| **CRIT-12** | All diagrams distinguish existing and proposed components. | **VERIFIED IN ARCHITECTURE** | Every diagram explicitly classifies nodes as `[EXISTING]`, `[PROPOSED]`, or `[FUTURE STAGE]`. No ambiguity regarding what is implemented today vs planned. |
| **CRIT-13** | All implementation-dependent requirements are identified. | **VERIFIED IN ARCHITECTURE** | Concrete implementation deferred to Stages 4.2–4.5. All Java record and interface code explicitly marked as illustrative pseudocode. |
| **CRIT-14** | No Phase 0–3 source or database changes occurred. | **VERIFIED IN REPOSITORY** | Verified via Git status and Maven test compilation: Zero Java files modified, zero TS files modified, zero SQL migrations modified, zero database schemas altered. |
| **CRIT-15** | `allow_face_standalone = false` remains unchanged. | **VERIFIED IN SOURCE** | Policy entity default, PostgreSQL schema constraint, and `FaceBiometricService` execution guard verified intact. Unattended standalone facial login remains strictly blocked. |

---

## 5. Architectural Acceptance Verdict

All 15 Stage 4.1 architectural acceptance criteria have been verified and satisfied at the architecture and documentation level.

```text
================================================================================
ACCEPTANCE VERDICT: STAGE 4.1 ARCHITECTURE ACCEPTED
Execution Boundary Maintained: Zero production code changes, zero migrations,
zero AWS operations. Baseline Phase 0–3 preserved frozen.
================================================================================
```
