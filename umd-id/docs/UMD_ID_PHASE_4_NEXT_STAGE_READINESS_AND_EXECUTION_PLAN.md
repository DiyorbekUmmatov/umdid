# UMD ID — PHASE 4
# NEXT STAGE ARCHITECTURE & EXECUTION READINESS PLAN (POST STAGE 4.3 TRACK A)

**Document ID:** `UMD_ID_PHASE_4_NEXT_STAGE_READINESS_AND_EXECUTION_PLAN`  
**Date:** `2026-11-26`  
**Execution Mode:** `STRICT READ-ONLY` / `DESIGN & PLANNING ONLY`  
**Implementation Authorization:** **`NOT GRANTED`** (`Gate 0-B` Approval Required Before Coding)  
**Authoritative Baseline Reference:** [PHASE_4_STAGE_4_3_TRACK_A_FINAL_CLOSURE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_TRACK_A_FINAL_CLOSURE_REPORT.md)

> **Epistemic Discipline Statement:**  
> Every claim about existing code, schema, tests, and baselines in this document reflects direct inspection of source files, migrations, POM/configuration files, and executed test artifacts. **Recommendations**, **architectural options**, and **external assumptions/prerequisites** are explicitly separated from verified facts. No accuracy percentages, benchmark claims, or third-party certifications (such as iBeta or ISO/IEC 30107-3 lab accreditation) are fabricated or claimed.

---

## 1. Verified Current Project State

### 1.1 Existing Capabilities Verified in Codebase & Database
1. **Core Platform & Multi-Tenancy (`Phases 0–3`, `V1`–`V4`):**
   - Multi-tenant hierarchy (`organizations`, `projects`, `project_credentials`, `enabled_modules`, `organization_members`, `authentication_policies`) with [TenantSecurityFilter.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/core/tenant/TenantSecurityFilter.java), [ApiKeyService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/core/tenant/ApiKeyService.java), `@EntityGraph` eager API-key resolution on [ProjectCredentialRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/ProjectCredentialRepository.java#L16-L17), and persistence outage fail-closed `503`.
   - Stateless JWT authentication ([JwtAuthenticationFilter.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/JwtAuthenticationFilter.java)), authentication state machine ([AuthTransactionService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/core/statemachine/AuthTransactionService.java)), W3C WebAuthn Level 3 Passkeys ([PasskeyService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/passkey/PasskeyService.java)), and 1:1 AES-GCM Face Verification & GDPR Art. 17 erasure ([FaceBiometricService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/FaceBiometricService.java), [DefaultBiometricKeyProvider.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/DefaultBiometricKeyProvider.java)).
   - Hard security boundary active in DB (`V4`) and code: `authentication_policies.allow_face_standalone = false` and `spring.jpa.open-in-view = false`.
2. **Stage 4.1 — PAD Provider SPI (`uz.umd.id.biometric.pad`):**
   - Pluggable contract ([PadProvider.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvider.java), [PadProviderRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProviderRegistry.java)).
   - Rich metadata/result records already anticipating neural models: [PadProviderDescriptor.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProviderDescriptor.java) (`modelVersion`, `calibrationVersion`) and [PadAssessmentResult.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadAssessmentResult.java) (`rawScore`, `ScoreSemantics`, nullable `calibratedProbability`, `SignalAvailability`, `QualityLimitation`, HMAC `provenanceSignature`).
3. **Stage 4.2 — Active Liveness & Durable Provenance (`V5`–`V8`):**
   - SEC-02 challenge issuance/consumption (`ChallengeValidationService`, `ChallengeConsumptionService`), `ActiveGesturePadProvider`, and AES-GCM wrapped HMAC registry ([PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java)) persisted in `pad_provenance_keys` (`V7`/`V8`) + single-use replay table `pad_consumed_assessments` (`V6`). Wired into `FaceBiometricService.evaluateActiveLiveness()`.
4. **Stage 4.3 Track A — Classical DSP Passive PAD & Bounded Stream Verification (`V9`):**
   - `V9` schema (`pad_stream_fencing_seq`, `stream_consumed_evidence`, `pad_stream_ceremonies`, `pad_stream_concurrency_leases`, `0 BYTEA` columns).
   - Zero-JNI Pure Java ITU-T T.81 `SOF0` JPEG decoder ([PureJavaSof0JpegDecoder.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/PureJavaSof0JpegDecoder.java)), `8,388,608`-byte stream cap, bit-packed 64-bit CAS [BufferLease.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/BufferLease.java), Pure Java 2D FFT / Optical Flow / YCbCr DSP ([SignalPassivePadProvider.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/passive/SignalPassivePadProvider.java) emitting uncalibrated `rawScore` with `calibratedProbability = null`), bounded `1+2` lookahead [PassivePadOrchestrator.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/PassivePadOrchestrator.java), atomic Step 7 fenced publication & `/api/v1/pad/stream/**` controller ([PadStreamController.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/PadStreamController.java)), and verified downstream CTE consumer ([StreamProvenanceService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/StreamProvenanceService.java)).
   - **Verified Test & Runtime Baseline:** Java 21, Spring Boot 3.3.4 ([pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml)), PostgreSQL 16.8, `265/265` tests passing (`0` failures, `0` errors, `0` skipped) after clean cold build.

### 1.2 Capabilities Missing in Actual Code & Infrastructure
Direct source inspection confirms the following capabilities do **not** exist yet:
1. **Zero ML Inference Runtime or Model Governance:** `pom.xml` has no deep-learning, ONNX, tensor, or gRPC dependencies; there is no isolated inference sidecar, no `.onnx` weight artifact, no `modelArtifactSha256` field or verification in `PadProviderDescriptor`/`PadProviderRegistry`, and no model-version revocation ledger.
2. **Zero Pixel-Level Server Face Detection/Alignment:** [FaceDetector.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pipeline/FaceDetector.java) and [FaceAligner.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pipeline/FaceAligner.java) validate *caller-supplied* bounding boxes and landmark vectors; Track A analyzers use fixed center ROIs (`[w/8..7w/8]` or centered `256x256`). No server-side pixel detector/aligner extracts facial crops from decoded RGB buffers yet.
3. **Zero Probability Calibration & Empirical Corpus:** No held-out calibration dataset (`OULU-NPU`, `CASIA-SURF`, `SiW-M`, `CelebA-Spoof`), Platt/isotonic calibration tables, or virtual-camera/deepfake corpus exists in the repository; `SignalPassivePadProvider` hardcodes `calibratedProbability = null`.
4. **Zero Auth Integration of Stage 4.3 Outputs:** `StreamProvenanceService.verifyAndConsumeStreamEvidence()` has **zero callers** in `FaceBiometricService`, `AuthService`, or `AuthTransactionService`.
5. **Zero Risk Fusion & Key Broker Implementation:** No `BiometricRiskFusionEngine`, no Mahalanobis $D_M(\mathbf{x})$ OOD gating, no `STEP_UP_PASSKEY_PENDING` transition in `AuthTransactionService`, and `DefaultBiometricKeyProvider` remains a single-secret in-memory `ConcurrentHashMap` (no AWS KMS tenant CMK envelope split, DynamoDB BKCS `REVOKED_GEN#`, or S3 WORM tombstone ledger).
6. **Zero Administrative Policy Activation Guard / PAD UI:** `AuthenticationPolicy` has no policy-update gate for `allow_face_standalone` enforcement or `pad_min_liveness_score` / `pad_action_count`, and Next.js frontend lacks Stage 4.3 stream capture integration.

---

## 2. Completed and Frozen Stages

| Stage | Status | Baseline Scope | Immutability Rule |
| :--- | :--- | :--- | :--- |
| **Phase 0–3** | **ACCEPTED & FROZEN** | Core multi-tenancy, WebAuthn passkeys, 1:1 Face AES-GCM, `V1`–`V4` | No business behavior changes (`ProjectCredentialRepository` & `TenantSecurityFilter` carry audited Stage 4.3 compatibility fixes only) |
| **Stage 4.1** | **ACCEPTED & FROZEN** | `uz.umd.id.biometric.pad` SPI & capability/result records | Additive provider implementations permitted; existing contracts immutable |
| **Stage 4.2** | **ACCEPTED & FROZEN** | Active Liveness, SEC-02 challenges, durable provenance keys (`V5`–`V8`) | Existing key derivation, AAD v2, active ceremony logic immutable |
| **Stage 4.3 Track A** | **COMPLETE & FROZEN** | Pure Java JPEG/DSP passive PAD, bounded `BufferLease`, `V9` leases/CTEs, HTTP/API-key auth (`265/265` tests) | Preserve V2 cryptographic format, `BufferLease`, `V9` schema, `allow_face_standalone = false` |

---

## 3. Deferred Workstreams Evaluated

1. **Workstream A — Stage 4.3 Track B (`ML_PAD`):** Neural spatio-temporal passive PAD inference, artifact pinning & revocation, pixel face ROI cropping, held-out probability calibration (`calibratedProbability`), and ISO/IEC 30107-3 benchmark evaluation.
2. **Workstream B — Stage 4.4 (Risk Fusion & Authoritative Key/Erasure Layer):** `StreamProvenanceService` wiring into face auth, Multivariate Joint Risk Fusion (logistic regression / copula + Mahalanobis OOD + missingness-to-step-up), `AuthTransactionService` step-up state machine integration, plus `BiometricKeyBroker` (dual-split DEK, BKCS, S3 WORM).
3. **Workstream C — Stage 4.5 (Standalone Face Activation Gate):** Policy-guarded `allow_face_standalone = true`, admin RBAC + `CRITICAL` audit logs, Playground UI upgrade, and 30,000+-comparison statistical acceptance gate.

---

## 4. Recommended Next Stage

**Recommended Next Stage:** **`Stage 4.3 Track B — ML-Based Passive Presentation Attack Detection`** *(implemented incrementally via **Track B Readiness Gate -> Isolated gRPC Inference Sidecar + Java Orchestrator Integration -> Held-Out Calibration & Multi-Dataset Evaluation**)*.

**Canonical Execution Order:**
`Stage 4.3 Track A (COMPLETE)` → **`Stage 4.3 Track B (ML Passive PAD)`** → **`Stage 4.4 (Joint Risk Fusion, Provenance Auth Integration & Key Broker)`** → **`Stage 4.5 (Standalone Face Activation Gate)`**

---

## 5. Technical Justification for the Recommended Order

### 5.1 Architectural & Mathematical Dependency Graph

```mermaid
flowchart LR
    T43A["Stage 4.3 Track A<br/>(COMPLETE)<br/>Stream/DSP/BufferLease/V2/V9"] --> T43B["Stage 4.3 Track B<br/>(RECOMMENDED NEXT)<br/>Pixel Crop + ML Sidecar + P_cal"]
    S42["Stage 4.2<br/>(FROZEN)<br/>Active PAD & Key Registry"] --> S44["Stage 4.4<br/>Joint Risk Fusion +<br/>StreamProvenance Auth + Key Broker"]
    T43A --> S44
    T43B -->|"Supplies calibrated P_cal &<br/>deepfake/3D/OLED signal distribution"| S44
    S44 -->|"Supplies calibrated joint posterior P(Genuine|x),<br/>OOD step-up & cryptographic erasure"| S45["Stage 4.5<br/>Standalone Face Gating<br/>(allow_face_standalone=true + 30k eval)"]

    style T43A fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style T43B fill:#e6f7ff,stroke:#1890ff,stroke-width:3px
    style S44 fill:#fffbe6,stroke:#faad14,stroke-width:2px
    style S45 fill:#fff2f0,stroke:#ff4d4f,stroke-width:2px
```

### 5.2 Why Stage 4.3 Track B Must Precede Stage 4.4 & Stage 4.5
1. **Risk Fusion Mathematical Precondition (Verified Doc Invariant):** [PHASE_4_IMPLEMENTATION_ROADMAP.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_IMPLEMENTATION_ROADMAP.md#L172) and [PHASE_4_FINAL_ARCHITECTURE_ACCEPTANCE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_FINAL_ARCHITECTURE_ACCEPTANCE_REPORT.md#L65-L86) establish that Stage 4.4 Joint Risk Fusion requires jointly calibrated multi-modal features $\mathbf{x} = [s_{\text{face}}, p_{\text{PAD}}, c_{\text{flow/active}}]^T$ with Mahalanobis OOD covariance ($\Sigma^{-1}$) and forbids passing uncalibrated raw heuristic scores into Bayesian/joint fusion. Currently, Track A's [SignalPassivePadProvider.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/passive/SignalPassivePadProvider.java#L382) emits **uncalibrated** raw DSP scores and strictly sets `calibratedProbability = null`.
2. **Threat Coverage Gap in Track A Only:** As documented in [PHASE_4_STAGE_4_3_THREAT_MODEL.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_THREAT_MODEL.md#L31-L72) and [PHASE_4_STAGE_4_3_PASSIVE_PAD_ARCHITECTURE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_PASSIVE_PAD_ARCHITECTURE.md#L72-L76), Track A FFT/flow heuristics are defeated by high-DPI displays ($>450\text{ PPI}$ exceeding sensor Nyquist limits), curved 3D silicone masks with natural wear motion, and real-time neural face swaps/reenactment. Calibrating Stage 4.4 Risk Fusion *before* Track B exists would fit fusion coefficients and covariance matrices over incomplete signals, forcing Stage 4.4 to be thrown away, recalibrated, and re-audited after Track B lands.
3. **Zero Upstream Blockers from Stage 4.4/4.5 onto Track B:** Track B plugs cleanly into existing Stage 4.1 (`PadProvider`, `PadProviderDescriptor`, `PadAssessmentResult`), Stage 4.2 (`PadProvenanceKeyRegistry`), and Stage 4.3 Track A (`BufferLease`, `PassivePadOrchestrator`, `PadStreamController`) as an additive advisory `PadProvider` while keeping `allow_face_standalone = false`.
4. **Why Stage 4.5 Must Be Last:** Allowing `allow_face_standalone = true` before **both** ML Passive PAD (Track B) and Joint Risk Fusion + Key Broker Erasure (Stage 4.4) removes multi-factor Passkey protection while 3D/deepfake detection, OOD step-up routing, and restore-safe biometric erasure are still absent.
5. **Engineering Contingency Note (Clearly Labeled Recommendation):** If external dataset licensing or model procurement stalls Track B's coding start, the team may safely work on **Stage 4.4's non-calibration infrastructure** (`BiometricKeyBroker` + S3 WORM + `StreamProvenanceService` downstream consumption wiring into `AuthTransactionService`) in parallel *only* as non-authoritative hardening — **provided joint fusion weight fitting, OOD thresholds, and Stage 4.5 remain strictly blocked until Track B supplies its calibrated passive score distributions.**

---

## 6. Dependencies and Blockers

### 6.1 Internal Code & Architecture Dependencies (Satisfied)
- Stage 4.1 `PadProvider` SPI & `PadProviderDescriptor` (`modelVersion`, `calibrationVersion`). *(Satisfied)*
- Stage 4.2 `PadProvenanceKeyRegistry.signAssessment` / `verifyProvenance`. *(Satisfied)*
- Stage 4.3 Track A decoded RGB24 slots (`BufferLease.SlotHandle`), `PassivePadOrchestrator` deadline budget (`1500 ms`), and `PadStreamController` / `V9` tenant leases (`<= 4`). *(Satisfied)*
- SPI minor additive gap (Track B internal): `PadProviderDescriptor` currently lacks `modelArtifactSha256`, `preprocessingVersion`, and `runtimeVersion` fields (or structured metadata keys), and no model-artifact revocation table/config exists separate from `pad_provenance_keys`.

### 6.2 External Pre-Implementation Blockers (`Gate 0-B` Prerequisites)
Track B **cannot begin implementation** until the human owner clears these external blockers inherited from `DEC-G0-01-ML`:
1. **Legal & Dataset Access Clearance:** Formal license verification and commercial-use clearance for evaluation/calibration datasets (`OULU-NPU`, `CASIA-SURF`, `SiW-M`, `CelebA-Spoof` — note several academic corpora are restricted to non-commercial research unless separate commercial licenses or proprietary/consented collection datasets are acquired!), plus an internally captured virtual-camera & synthetic deepfake stream corpus (`OBS`, `v4l2loopback`, `SimSwap`, `LivePortrait`) with documented GDPR lawful basis.
2. **Candidate Model Architecture & Weights Selection:** Selection and acquisition of vetted spatio-temporal / multi-scale anti-spoofing ONNX model(s) + a lightweight server-side face/landmark detector ONNX model (to replace untrusted client bounding boxes!), with pinned `SHA-256` digests.
3. **Runtime Topology & Hardware Provisioning:** Formal Gate 0-B approval of **Isolated Air-Gapped gRPC Sidecar** (recommended) vs embedded JNI, plus dedicated CPU AVX-512 or CUDA/L4/T4 GPU inference nodes/containers meeting `< 1,500 ms` total pipeline budget.
4. **Disjoint Partition & Calibration Signing Off:** Physical separation of $\mathcal{S}_{\text{Train}} \cap \mathcal{S}_{\text{Val}} \cap \mathcal{S}_{\text{Calib}} \cap \mathcal{S}_{\text{Test}} = \emptyset$ and held-out Platt scaling / isotonic parameter fitting.

---

## 7. Proposed Architecture & Track B Technical Design

### 7.1 Target Inference Topology & Java 21 / Spring Boot Compatibility
Direct inspection of [pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml) confirms the backend targets **Java 21** on **Spring Boot 3.3.4** with zero native/DL libraries.

**Architectural Choice Evaluation (`Embedded ONNX JNI` vs `Isolated Air-Gapped gRPC Sidecar`):**
- **Why Embedded `onnxruntime` JNI is NOT Recommended:** While `com.microsoft.onnxruntime:onnxruntime` supports Java 21, calling `OrtSession.run()` executes uninterruptible C++/CUDA native code inside the authentication JVM. Any C-heap memory leak or segfault terminates the Spring Boot auth process, JVM `Thread.interrupt()` cannot abort an in-flight forward pass, and auth pods become coupled to large CUDA/native images.
- **Recommended Track B Topology (`Isolated Air-Gapped gRPC Inference Sidecar`):**
  The Java 21 Spring Boot backend stays a pure-Java **Control, Streaming Decode, Provenance & Tenant-Auth Plane** using `grpc-netty-shaded` / protobuf client stubs (**additive Maven dependency requiring Gate 0-B approval**), communicating strictly over loopback Unix Domain Socket or mTLS VPC-local network to an isolated ONNX Runtime / Triton inference container.

```mermaid
flowchart LR
    subgraph JavaPlane ["UMD ID Spring Boot Backend (Java 21 — Pure Java)"]
        CTRL["PadStreamController<br/>(Auth + V9 Lease <= 4)"] --> ORCH["PassivePadOrchestrator<br/>(BufferLease 3 slots, 1500ms budget)"]
        ORCH --> DSP["Track A Analyzers<br/>(FFT / Flow / Photometric)"]
        ORCH --> MLPROV["NeuralPassivePadProvider<br/>(implements PadProvider SPI)"]
        MLPROV -->|"Single-tenant RGB ROI frames<br/>gRPC deadline = remainingMs"| GRPC["gRPC mTLS / UDS Client<br/>(io.grpc deadline cancellation)"]
        MLPROV --> SIGN["PadProvenanceKeyRegistry<br/>(Signs PadAssessmentResult V2 + calVersion)"]
    end

    subgraph Sidecar ["Isolated Air-Gapped Inference Container (Zero Egress)"]
        API["gRPC Inference Endpoint<br/>(Single-tenant request boundary)"] --> DET["Server Face Detector + Align<br/>(Pinned ONNX SHA-256)"]
        DET --> NORM["Deterministic Tensor Norm<br/>(BGR/RGB Mean/Std [1,C,T,H,W])"]
        NORM --> PADM["Spatio-Temporal PAD ONNX<br/>(Pinned SHA-256 + Revocation Check)"]
        PADM --> CAL["Held-Out Calibrator<br/>(Platt/Isotonic -> P_cal)"]
        CAL --> WIPE["Explicit Tensor/VRAM Release<br/>(Batch size=1 or same-tenant only)"]
    end

    GRPC <--> API
```

### 7.2 Track B Detailed Deep-Dive (15 Mandatory Engineering Dimensions)

| # | Dimension | Specification & Engineering Findings |
| :---: | :--- | :--- |
| **1** | **Model Selection Requirements** | Multi-scale patch CNN or Spatio-Temporal Vision Transformer supporting multi-frame bursts ($K \in [5, 30]$ frames) capable of detecting 2D prints, high-DPI OLED replays, 3D silicone/latex masks, and GAN/diffusion face-swap temporal artifacts, paired with a compact pinned face/5-landmark ONNX detector (since current [FaceDetector.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pipeline/FaceDetector.java) does no pixel detection). No unvetted GitHub weights permitted; model must provide deterministic inference $< 300–600\text{ ms}$ p95 per burst. |
| **2** | **Java 21 Compatibility** | Java 21 backend uses standard `grpc-java` + `protobuf` (pure Java Netty/HTTP2 or Unix domain sockets) with zero JNI inside the Spring Boot JVM; isolates ONNX Runtime C++/Python/CUDA upgrades completely from Java 21 LTS lifecycle. |
| **3** | **CPU / GPU Execution Requirements** | Inference sidecar supports CPU (`AVX-512` ONNX Runtime execution provider for lightweight patch CNNs, horizontally scaled) or dedicated GPU (`CUDA/TensorRT` single-tenant/bounded workers). Must cap sidecar concurrent in-flight tensors, pre-warm sessions at boot, and enforce startup self-test KAT vector before reporting `READY`. |
| **4** | **Model Versioning & Integrity Verification** | Immutable metadata per loaded model: `modelId`, semantic `modelVersion`, `modelArtifactSha256` (verified continuously at container startup and declared in `PadProviderDescriptor.evidenceMetadata` / extended descriptor), `runtimeVersion`, `preprocessingVersion`, and `calibrationVersion`. Admin-controlled model revocation state (`REVOKED`) must immediately fail closed (`PadStatus.PROVIDER_ERROR`, `FailureReasonCategory.DEPRECATED_MODEL_VERSION`) matching [PHASE_4_STAGE_4_3_PASSIVE_PAD_ARCHITECTURE.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_PASSIVE_PAD_ARCHITECTURE.md#L187-L192). |
| **5** | **Model Artifact Storage & Deployment** | Signed immutable container image + `.onnx` weights stored in private internal artifact registry with SHA-256 digest pinning and Cosign/Sigstore signature verification; read-only container root filesystem; weights never fetched dynamically over public internet at runtime. |
| **6** | **Input Normalization & Preprocessing** | Server-side pixel face detection & 5-landmark similarity crop strictly inside trusted backend/sidecar (never trusting client `BoundingBox`!). Deterministic `preprocessingVersion`: RGB24 `uint8` from Track A decoded `BufferLease.SlotHandle` (`<= 1280x720`) → affine aligned face crop (fixed scale/padding) → `float32` normalization `(pixel / 255.0 - mean) / std` → `[1, C, T, H, W]`. Sidecar zeroes intermediate buffers (`memset(0)`) immediately after `OrtValue` release. |
| **7** | **Evaluation Datasets & Lawful Use** | Subject-disjoint benchmarks (`OULU-NPU`, `CASIA-SURF`, `SiW-M`, `CelebA-Spoof`) plus synthetic virtual-cam/deepfake stream corpus (`OBS`, `v4l2loopback`, `LivePortrait`, `SimSwap`). **Legal Gate:** Academic dataset licenses frequently prohibit commercial model training; commercial weights MUST be trained only on legally licensed/consented data with documented Data Processing Agreements (GDPR Art. 9). Evaluation sets MUST strictly satisfy $\mathcal{S}_{\text{Train}} \cap \mathcal{S}_{\text{Val}} \cap \mathcal{S}_{\text{Calib}} \cap \mathcal{S}_{\text{Test}} = \emptyset$. |
| **8** | **PAD Metrics** | Per-PAI species $\text{APCER}_{\text{PAI}}$ (matte print, glossy print, LCD, OLED, latex mask, silicone mask, face swap), overall $\text{APCER}$, $\text{BPCER}$ @ $\text{APCER} \le 1.0\%$ & $\le 0.1\%$, combined `IAPMR`, Fitzpatrick I–VI fairness parity ratio, Wilson Score & Clopper-Pearson Exact 95% intervals (Wald strictly prohibited), and clustered GEE standard errors for repeated trials per subject. |
| **9** | **FAR / FRR / IAPMR Joint Evaluation** | When evaluating passive PAD alongside Phase 3 1:1 matching embeddings (`LocalBiometricEngineAdapter`), measure end-to-end `IAPMR` (attack passing both PAD and 1:1 cosine match $\tau$) and bona fide `FNMR`/`BPCER` across demographic groups without claiming standalone compliance prior to Stage 4.5. |
| **10** | **Threshold & Probability Calibration** | Neural logits $z \in \mathbb{R}$ are labeled `ScoreSemantics.HIGHER_IS_BONA_FIDE` or `LOG_ODDS_RATIO`. Calibrated probabilities $P_{\text{cal}}(\text{BonaFide} \mid z) = \sigma(w \cdot z + b)$ (Platt scaling or isotonic regression) MUST be fitted strictly on the independent $\mathcal{S}_{\text{Calib}}$ split and versioned via `calibrationVersion`. Track A remains `calibratedProbability = null`. |
| **11** | **Timeout & Resource Limits** | Total HTTP evaluate budget stays inside Stage 4.3 Track A bounds (`<= 1500 ms` queue wait + decode + DSP + gRPC inference; HTTP upload read bounded by remaining `10,000 ms` ceremony window). gRPC client calls `withDeadlineAfter(remainingEvalMs, MILLISECONDS)` so timeout cancels HTTP/2 stream cleanly; sidecar rejects/aborts timed-out work, never buffering $> 3$ `BufferLease` slots per stream or exceeding `max-concurrent-per-tenant = 4`. |
| **12** | **Fail-Closed Behavior** | Sidecar down, connection refused, gRPC `DEADLINE_EXCEEDED`, `SHA-256` startup mismatch, revoked `modelVersion`, NaN/Inf logits, or 0/multiple faces detected in frame MUST fail closed (`PadStatus.PROVIDER_ERROR` / `INSUFFICIENT_QUALITY`, HTTP `503`/`504`/`400`), never guessing `BONA_FIDE` or synthesizing `calibratedProbability`. |
| **13** | **Controlled Fallback to Track A DSP** | **Recommended Semantic Rule:** If Track B is temporarily unavailable (`UNAVAILABLE`/`DEADLINE_EXCEEDED`), Track A classical DSP signals (`SignalPassivePadProvider`) remain operational **solely** as degraded telemetry (`SignalAvailability.PARTIAL`, `calibratedProbability = null`) with `FailureReasonCategory.EXTERNAL_ENGINE_TIMEOUT` noted — **never silently substituting uncalibrated DSP as equivalent to Track B ML!** In `HIGH_SECURITY` policies (and for any future unattended mode), missing/unavailable Track B **fails closed or forces WebAuthn Passkey step-up** in Stage 4.4 rather than passing on Track A alone. |
| **14** | **Tenant Isolation & Privacy** | Sidecar enforces air-gapped zero-egress firewall, `-XX:-HeapDumpOnOutOfMemoryError`, `core_pattern -> /dev/null`, `vm.swappiness=0`, zero disk/log persistence (`0 BYTEA`), masked logs (`tenantId`/`ceremonyId` only), and **strictly forbids cross-tenant dynamic batching** (never pack frames from Tenant A and Tenant B into one shared GPU tensor batch to prevent cross-tenant memory/timing side-channel leakage!). `BufferLease` zeroes host buffers after frame serialization. |
| **15** | **Reproducible Evaluation & Regression** | Pinned model/container SHA-256 manifests + fixed deterministic preprocessing + golden KAT tensor vectors verified in CI unit/integration tests using containerized/mock gRPC sidecar (`Stub`/`InProcessServer` + Testcontainer/live sidecar profile) guaranteeing identical bit-level `PadProvenanceKeyRegistry` V2 signing and reproducible DET curves from frozen eval scripts. |

---

## 8. Security & Privacy Requirements (Consolidated Track B + Pre-4.4)

1. **Invariant Preservation:** `allow_face_standalone = false` stays immutable in DB & code; Track B assessments stay **strictly advisory** (`authService` not injected).
2. **Untrusted Client Coordinates Blocked:** Track B rejects trusting client-sent bounding boxes/landmarks for neural spoofing crops; face localization occurs server-side on decoded `BufferLease` pixels.
3. **Zero Cross-Tenant GPU/Tensor Leakage:** Inference batching limited strictly to `batchSize = 1` or frames within the **identical** `(tenantId, ceremonyId)`.
4. **Tamper-Proof Model + Assessment Provenance:** Signed `PadAssessmentResult` and Stream V2 evidence continue using core-backend-only `PadProvenanceKeyRegistry` (gRPC sidecar NEVER holds HMAC signing keys!).
5. **Memory & Crash Hygiene:** Disclose hardware/GC/VRAM non-instantaneous erasure limits transparently; zeroize `BufferLease` RGB slots and native host/device buffers on `close()` / cancel / timeout.

---

## 9. Proposed Incremental Implementation Milestones (Next Stage: Stage 4.3 Track B)

*(Requires formal **Gate 0-B Human Authorization** prior to Increment B0 execution.)*

| Milestone | Scope | Key Outputs |
| :---: | :--- | :--- |
| **B0 — External Prerequisites & Gate 0-B** | Clear dataset commercial licenses, train/validate/calibrate subject-disjoint `.onnx` PAD + face detector models, choose CPU/GPU sidecar SKU, approve gRPC/protobuf dependency & model SLA. | Signed Model & Dataset Provenance Manifest + Gate 0-B Approval Record. |
| **B1 — Contract & Revocation Prep** | Additive SPI/metadata additions (`modelArtifactSha256`, `preprocessingVersion`, `modelState` revocation check cleanly isolated from frozen Stage 4.1/4.2 signatures). | Minimal additive config/metadata support + unit tests (`allow_face_standalone = false`). |
| **B2 — Isolated gRPC Sidecar & Preprocessing** | Build air-gapped ONNX Runtime inference container (detector -> align -> norm -> PAD ONNX -> Platt/Isotonic `calibratedProbability`), startup SHA-256 & KAT self-test, `/dev/null` core dumps, zero egress. | Reproducible container image + proto contract + deterministic KAT suite. |
| **B3 — Backend Provider & Pipeline Wiring** | Implement `SidecarNeuralPassivePadProvider` (`PadProvider`), integrate bounded gRPC client call (`withDeadlineAfter` inside `1500 ms` budget) into `PassivePadOrchestrator` alongside Track A DSP, implement degraded-mode policy fallback rules. | Java integration tests (including timeouts, revoked model, malformed outputs, cross-tenant isolation, clean `BufferLease` wipes). |
| **B4 — Subject-Disjoint Empirical Evaluation** | Run locked evaluation protocol across 12 operational attack/lighting/camera/demographic categories (`APCER`, `BPCER`, `IAPMR`, Wilson & Clopper-Pearson CIs, Fitzpatrick I–VI parity). | Reproducible Evaluation Benchmark Report (no unverified/invented claims). |

*(Subsequent Roadmap After Track B Sign-off: **Stage 4.4** wires `StreamProvenanceService` + `SidecarNeuralPassivePadProvider` + Stage 4.2 Active + Face 1:1 into `BiometricRiskFusionEngine` & `AuthTransactionService` step-up + implements `BiometricKeyBroker`/BKCS/S3 WORM; **Stage 4.5** gates `allow_face_standalone = true` after 30k-trial independent gate + Playground UI upgrade.)*

---

## 10. Required Test Strategy (for Authorized Track B Execution)

1. **Unit & Contract Tests:** SHA-256 artifact tampering rejection, revoked `modelVersion` fail-closed (`PROVIDER_ERROR`), `NaN`/`Inf` logit rejection, calibrated Platt mapping monotonic & bounded `(0.0, 1.0)` matching independent KAT, strict single-tenant request payloads, zero secrets/frames in logs.
2. **Concurrency, Cancellation & Timeout Tests:** `InProcessServer`/mock slow gRPC sidecar exceeding `1500 ms` budget verifying `HTTP 504 PROVIDER_TIMEOUT`, HTTP/2 `CANCELLED` propagation, `BufferLease` zero leak (`activeSlotCount == 0`, clean zeroization), and graceful fallback vs fail-closed `HIGH_SECURITY` mode under sidecar `UNAVAILABLE`.
3. **PostgreSQL & Security Integration Tests:** Real PostgreSQL + Spring Security HTTP `MockMvc` end-to-end `/api/v1/pad/stream/challenge/start` → `/evaluate` producing signed V2 + Track B `calibratedProbability` (while keeping `allowFaceStandalone = false` and zero JWT issuance), plus `0` regressions on existing `265` tests.
4. **Reproducible Offline Evaluation Harness:** Locked subject-disjoint test runner computing per-PAI `APCER`, `BPCER`, `BPCER @ APCER <= 1% & 0.1%`, Fitzpatrick I–VI parity, Wilson/Clopper-Pearson bounds.

---

## 11. Quantitative & Qualitative Acceptance Criteria (Design Targets)

All metrics below are **design acceptance targets** aligned with [PHASE_4_STAGE_4_3_EVALUATION_FRAMEWORK.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_EVALUATION_FRAMEWORK.md#L196-L210) (not measured results):

| Criterion | Target Acceptance Gate | Status |
| :--- | :--- | :--- |
| **Overall & Per-PAI APCER** | Overall $\text{APCER} \le 2.0\%$; 2D prints $\le 1.0\%$; screen replays $\le 1.5\%$ (reported with Clopper-Pearson/Wilson 95% CIs; per-species $N \ge 3,000$ for Rule-of-30 precision, else labeled exploratory) | Design Target (Pending Empirical Run) |
| **BPCER & Demographic Parity** | $\text{BPCER} \le 2.5\%$ (max $\le 5.0\%$); inter-group $\text{BPCER}$ ratio across Fitzpatrick I–VI $\le 1.5\times$ | Design Target |
| **End-to-End Evaluation Latency** | Sidecar + Java DSP + decode p95 $\le 400\text{ ms}$; hard deadline ceiling $1,500\text{ ms}$ | Design Target |
| **Calibration Quality** | `calibratedProbability` populated **only** from held-out $\mathcal{S}_{\text{Calib}}$ model (`ECE` & reliability diagram documented; uncalibrated logits never masquerading as probabilities) | Mandatory Architecture Gate |
| **Security & Regression** | `0` JVM JNI crashes; startup fails closed on wrong `modelArtifactSha256`; revoked model rejected; `allow_face_standalone = false`; `100%` of existing + new backend suite passing cleanly | Mandatory Release Gate |

---

## 12. Estimated Complexity & Technical Risks

- **Complexity Rating:** **High (Backend + ML Systems + Statistical Evaluation Engineering)**. While Java 21 Spring integration via an isolated gRPC client & `PadProvider` implementation is **Medium** complexity cleanly fitting existing interfaces, procuring lawfully licensed training/evaluation datasets, achieving cross-device/deepfake generalization across demographics, operating GPU/CPU sidecars safely under strict $1,500\text{ ms}$ SLAs, and auditing held-out calibration are **High** complexity.
- **Top Technical & Security Risks:**
  1. **Academic Dataset Licensing Trap:** Training or commercial deployment on `OULU-NPU`/`CASIA-SURF`/`CelebA-Spoof` without commercial licensing rights creates severe legal risk.
  2. **Domain Shift & Adversarial Evolution:** Models validated on public 2D datasets frequently degrade on modern high-DPI OLED displays or newer neural reenactment algorithms (`LivePortrait`, `SimSwap`) without dedicated synthetic stream capture testing.
  3. **Client Bounding-Box Spoofing:** Relying on existing `FaceDetector` / `FaceAligner` signatures (which accept client bounding boxes) without deploying server-side pixel face localization undermines PAD crop integrity.
  4. **Cross-Tenant GPU Batch Contamination:** Enabling server dynamic batching across different tenants inside Triton/ORT introduces memory/timing cross-tenant exposure unless batching is strictly isolated or disabled (`max_batch_size = 1` per request).
  5. **Latency Tail Overrun (`> 1500 ms`):** Cold ONNX session compilation or concurrent tenant bursts (`4` leases $\times$ $N$ tenants) causing HTTP 504 timeouts unless sidecar concurrency and warmup are sized prior to rollout.

---

## 13. Explicit Implementation Authorization Boundary

- **CURRENT STATUS:** **`IMPLEMENTATION NOT AUTHORIZED`** (`STRICT READ-ONLY` investigation only).
- During this readiness assessment:
  - Zero Java source files, frontend files, `pom.xml`, `application*.yml`, or `V1`–`V9` SQL migrations were created or modified.
  - Frozen Phase 0–3, Stage 4.1, Stage 4.2 cryptographic logic, and Stage 4.3 Track A behavior remain 100% untouched (`allow_face_standalone = false`, `spring.jpa.open-in-view = false`).
- **No Track B, Stage 4.4, Stage 4.5, frontend, or cloud infrastructure code may be authored** until the human project owner explicitly reviews external prerequisites (`Gate 0-B` dataset licensing, model artifact + `SHA-256`, sidecar topology, and hardware budget) and grants written implementation authorization.
