# UMD ID — PHASE 4 / STAGE 4.1
# PAD PROVIDER SPI & CORE CONTRACTS
## Comprehensive Architecture Review & Readiness Acceptance Report

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Phase**: PHASE 4 — Advanced Liveness & Presentation Attack Detection  
> **Stage**: STAGE 4.1 — PAD Provider SPI & Core Contracts  
> **Review Date**: 2026-11-23  
> **Document Status**: **FINAL ARCHITECTURE REVIEW REPORT (DESIGN-ONLY)**  
> **Verdict**: **STAGE 4.1 ARCHITECTURE ACCEPTED**  
> **Execution Boundary**: Strict documentation-only mode. Production code changes: ZERO. Database migrations: ZERO. AWS operations: ZERO.  
> **Mandatory Invariants**: `PHASE_0_3 = FROZEN`, `ALLOW_FACE_STANDALONE = FALSE`, `STAGE_4_1_IMPLEMENTATION = NOT_AUTHORIZED`, `STAGE_4_2_PLUS = NOT_AUTHORIZED`.

---

## 1. Executive Summary & Review Verdict

Stage 4.1 has successfully established the vendor-agnostic Presentation Attack Detection (PAD) Service Provider Interface (SPI) and core contract architecture for UMD ID.

This stage operated under a **strict architecture-only and documentation-only mandate**. No Java source files, TypeScript/JavaScript source files, database schemas, or cloud resources were modified or created. The frozen Phase 0–3 baseline has been rigorously preserved, and standalone facial authentication remains strictly disabled in production policies (`allow_face_standalone = false`).

### Review Verdict: `STAGE 4.1 ARCHITECTURE ACCEPTED`

The proposed architecture establishes:
1. **Provider Independence**: Pluggable decoupling between the core biometric pipeline and detection algorithms.
2. **Advisory Semantics**: PAD engines produce descriptive sensory risk scores, but never make authorization decisions.
3. **Fail-Closed Execution**: Deterministic handling of timeouts, crashes, missing signals, and unhandled exceptions.
4. **Data Minimization & Ephemeral Buffering**: Caller buffer ownership, explicit memory zeroization, and zero raw frame persistence.
5. **Multi-Tenant Protection**: Cryptographic binding of tenant and project identifiers, preventing cross-tenant replay or substitution.
6. **Standards Rigor**: Exact ISO/IEC 30107 terminology alignment with clear disclaimers of zero certification claims.

---

## 2. Repository Discovery Evidence Table

Before establishing the Stage 4.1 design, an exhaustive audit of the existing repository was performed. The findings are categorized below according to the required classification taxonomy:
- `VERIFIED IN SOURCE`: Inspected and verified in actual Java/TypeScript repository files.
- `DOCUMENTED ONLY`: Described in architecture documents, but lacking repository backing.
- `NOT IMPLEMENTED`: Intentionally deferred or absent from current codebase.
- `UNKNOWN`: Unverifiable from repository evidence.

| Component / Subsystem | Actual Implementation in Repository | Existing Contract in Codebase | Identified Architectural Gap | Compatibility & Security Risk | Classification |
|---|---|---|---|---|---|
| **Face Detector** | `FaceDetector.java` (bounding box checks, min 40px dimension, exactly 1 face assertion, lighting quality $\ge 0.50$). | `detect(int, int, List<BoundingBox>, double)` returning `FaceDetectionResult`. | Does not analyze frame pixel textures, reflection artifacts, or moiré patterns. | Low risk: Operates purely as a geometric and quality filter prior to biometric extraction. | **VERIFIED IN SOURCE** |
| **Face Aligner** | `FaceAligner.java` (5-landmark roll tilt $\le 35^\circ$, inter-ocular distance $\ge 15\text{px}$). | `align(BoundingBox, FacialLandmarks)` returning `FaceAlignmentResult`. | Does not detect 3D mask contours or depth gradients. | Low risk: Geometry normalization only. | **VERIFIED IN SOURCE** |
| **Feature Extractor** | `FeatureExtractor.java` (min vector length 64, population variance $\ge 10^{-4}$, L2 unit-sphere normalization). | `extract(double[], String)` returning `FeatureExtractionResult`. | Accepts pre-extracted feature vectors; does not verify image source authenticity. | Medium risk: Malicious client can craft synthetic embeddings. | **VERIFIED IN SOURCE** |
| **Face Verifier** | `FaceVerifier.java` (cosine similarity $[-1.0, 1.0]$, HIGH_ASSURANCE $\ge 0.82$, score tiers). | `verify(double[], double[], double, String, boolean)` returning `FaceVerificationResult`. | Relies on an unauthenticated `boolean livenessPassed` argument passed from caller. | **CRITICAL GAP**: Verifier assumes caller verified liveness, but server does not verify it. | **VERIFIED IN SOURCE** |
| **Biometric Engine Adapter** | `BiometricEngineAdapter.java` & `LocalBiometricEngineAdapter.java`. | `verify(double[], double[], boolean)` & `evaluateEnrollment(...)`. | Inbound `livenessPassed` boolean accepted without server-side validation. | **HIGH RISK**: Direct injection of `true` bypasses liveness check in engine. | **VERIFIED IN SOURCE** |
| **Face Biometric Service** | `FaceBiometricService.java` (enrollment, verification, atomic challenge burning, AES-GCM encryption). | Full orchestration service connecting DTOs to repositories and engine. | Receives `boolean livenessPassed` directly from HTTP request DTO! | Mitigated exclusively by `allow_face_standalone = false` circuit breaker. | **VERIFIED IN SOURCE** |
| **Face DTOs** | `FaceDtos.java` (`FaceVerificationCompleteRequest`, `FaceEnrollmentCompleteRequest`). | Client submits `boolean livenessPassed` directly. | No sensory payload (frames/stream) accepted or processed by backend. | Fundamental architectural gap addressed by Phase 4. | **VERIFIED IN SOURCE** |
| **KMS & Encryption** | `BiometricKeyProvider.java` & `DefaultBiometricKeyProvider.java` (AES-256-GCM, key rotation). | `getActiveKeyVersion()`, `getKeyBytes(int)`. | Encrypts feature templates; does not handle PAD sensory payloads. | Zero risk: Clean boundary maintained; PAD data must never mix with KMS keys. | **VERIFIED IN SOURCE** |
| **Tenant & Module Registry** | `ModuleRegistryService.java` & `TenantContext.java`. | `assertModuleActive(projectId, "UMD_FACE")`. Declares `MODULE_PAD`. | `MODULE_PAD` is declared in enum/constants, but has no active service logic. | Low risk: Foundation exists for tenant module activation. | **VERIFIED IN SOURCE** |
| **Production Safeguard** | `AuthenticationPolicy.java`, `V4__face_biometrics_enhancements.sql`, `FaceBiometricService.java`. | `allow_face_standalone` boolean default `false`. Checked at line 364 of `FaceBiometricService`. | None. Circuit breaker actively denies standalone facial authentication with explicit error. | Intact and verified: Guarantees zero unattended face login. | **VERIFIED IN SOURCE** |
| **PAD Provider SPI** | None in `src/main/java`. | None. | **NOT IMPLEMENTED IN CODE** (Established in documentation by Stage 4.1). | Required to enable Stage 4.2–4.5 development safely. | **NOT IMPLEMENTED** |

---

## 3. Existing vs. Proposed Component Architecture

The table below contrasts the existing Phase 3 biometric architecture against the proposed Stage 4.1 Presentation Attack Detection design:

| Architectural Dimension | Existing Phase 3 Architecture | Proposed Stage 4.1 PAD Architecture | Evolution & Migration Path |
|---|---|---|---|
| **Liveness Verification** | Client-side boolean (`boolean livenessPassed`) submitted in HTTP JSON body. | Server-side evaluation of sensory payload via pluggable `PadProvider` SPI. | Deprecate client boolean in Stage 4.4; require signed `PadAssessmentResult`. |
| **Provider Coupling** | Hardcoded monolithic local engine (`LocalBiometricEngineAdapter`). | Dynamic `PadProviderRegistry` supporting pluggable internal and external providers. | Enables multi-provider failover and vendor diversity without modifying face matcher. |
| **Input Data Types** | Pre-extracted 512-d double vectors only. | Multi-format `PresentationPayload` (JPEG, PNG, H.264 burst, depth maps). | Ingestion endpoint added in Stage 4.2; sensory data isolated from template storage. |
| **Decision Authority** | Face verifier directly evaluates `livenessPassed` boolean alongside match score. | Provider is **advisory only**; `BiometricRiskFusionEngine` (Stage 4.4) governs policy decisions. | Decouples attack probability estimation from identity authorization. |
| **Score Semantics** | Hardcoded scalar match threshold ($0.72$ standard, $0.82$ high assurance). | Explicit `ScoreSemantics` (`HIGHER_IS_BONA_FIDE` vs `HIGHER_IS_ATTACK`) with calibration curves. | Eliminates heuristic score confusion; enables empirical posterior probabilities. |
| **Memory Management** | Standard JVM garbage collection of JSON DTOs. | Ephemeral `PresentationPayload` with explicit caller buffer zeroization. | Eliminates unencrypted biometric frame data from heap dumps and memory paging. |
| **Tenant Governance** | Global policy threshold with project-level override. | Global approved provider catalog with tenant/project allowlists and capability masking. | Prevents rogue tenant provider injection while permitting custom risk postures. |
| **Production Access** | Standalone facial login strictly blocked (`allow_face_standalone = false`). | Standalone facial login strictly blocked (`allow_face_standalone = false`). | Unchanged: Preserved until Stage 4.5 independent benchmark certification. |

---

## 4. SPI Design & Core Contract Specifications

The complete formal specification of Stage 4.1 contracts has been delivered in `docs/PHASE_4_STAGE_4_1_PAD_PROVIDER_CONTRACTS.md`. Key contract highlights include:

1. **`PadProvider`**: The core SPI defining `getDescriptor()`, `checkHealth()`, and `evaluate()`.
   - **Mandatory Invariant**: Must return descriptive assessment metadata only. Cannot authorize sessions.
2. **`PadProviderDescriptor`**: Immutable metadata declaring `providerId`, `providerVersion`, `algorithmVersion`, `modelVersion`, `calibrationVersion`, `providerConfigurationVersion`, `supportedCapabilities`, `supportedInputFormats`, and `supportedEvaluationModes`.
3. **`PadAssessmentRequest`**: Bounded request envelope containing `requestId`, `tenantId`, `projectId`, `ceremonyId`, `sessionId`, `challengeReference`, `consentAssertion`, and `presentationPayload`. Prohibits KMS keys, database credentials, and raw templates.
4. **`PadAssessmentResult`**: Comprehensive result envelope containing `assessmentId`, `providerId`, `status` (`BONA_FIDE`, `ATTACK_DETECTED`, `INSUFFICIENT_QUALITY`, etc.), `rawScore`, `scoreSemantics`, optional `calibratedProbability`, `signalAvailability`, `qualityLimitations`, `failureCategory`, and `provenanceSignature`.
5. **`PadProviderHealth`**: Operational probe returning health states (`READY`, `DEGRADED`, `UNAVAILABLE`, `MISCONFIGURED`, `UNSUPPORTED`) without disclosing infrastructure secrets.

---

## 5. Security Threat Model & Failure Semantics

The comprehensive threat analysis delivered in `docs/PHASE_4_STAGE_4_1_PAD_THREAT_MODEL.md` evaluates 12 distinct attack vectors and establishes mandatory mitigations:

- **Decoupling of Authenticity and Efficacy**: A cryptographic signature on a PAD result proves origin, not detection accuracy. Algorithmic efficacy must be independently measured.
- **Cross-Tenant Substitution Defense**: Cryptographic binding of `(tenantId, projectId, ceremonyId, challengeReference)` prevents using a PAD assessment across different tenants or projects.
- **Replay Resistance**: Single-use atomic in-database consumption of challenges via `AuthChallengeRepository.consumeChallengeAtomically()` guarantees each presentation is evaluated exactly once.
- **Fail-Closed Execution**:
  - Timeouts ($>500\text{ms}$ passive, $>2000\text{ms}$ active) fail closed with `PadStatus.TIMED_OUT`.
  - Unhandled exceptions or crashes in native inference sandboxes fail closed with `PadStatus.PROVIDER_ERROR`.
  - Malformed scores ($NaN$, $\pm\infty$) are rejected during contract construction.
  - Missing sensory signals are **never** treated as bona fide presentations.

---

## 6. Privacy & Data Minimization Governance

- **Zero Default Persistence**: Raw camera video frames, bursts, and images are never stored in PostgreSQL, S3, or local disk storage.
- **Ephemeral Buffer Ownership**: The caller wraps byte buffers in `PresentationPayload` (`AutoCloseable`). Upon exiting evaluation, `close()` explicitly zeroes byte arrays (`Arrays.fill(bytes, (byte) 0)`).
- **Prohibited Telemetry**: Application logs, APM traces, and metrics are forbidden from capturing raw frames, face embedding vectors, or cryptographic keys.

---

## 7. Standards Alignment & Acceptance Criteria Verification

The standards alignment delivered in `docs/PHASE_4_STAGE_4_1_PAD_ACCEPTANCE_CRITERIA.md` aligns UMD ID with ISO/IEC 30107 principles:
- **Terminology**: Strict adherence to Presentation Attack (PA), Presentation Attack Instrument (PAI), APCER, BPCER, and IAPMR.
- **Zero Certification Disclaimer**: The architecture explicitly disclaims formal ISO certification. All error rate targets are documented as unvalidated engineering design goals.
- **Benchmark Dataset Rules**: Mandates subject-disjoint partitions, sensor diversity, lighting diversity, demographic equity analysis across Fitzpatrick skin types, and 95% Clopper-Pearson confidence intervals.

### Compliance Summary against 15 Stage 4.1 Mandatory Criteria

All 15 criteria defined in Section 13 of the user specification have been audited and verified:
1. Existing Phase 3 contracts accurately documented: **VERIFIED IN SOURCE**
2. Proposed PAD SPI is provider-independent: **VERIFIED IN ARCHITECTURE**
3. Provider output cannot directly authorize authentication: **VERIFIED IN ARCHITECTURE**
4. Missing signals cannot become positive results: **VERIFIED IN ARCHITECTURE**
5. Provider failures fail closed: **VERIFIED IN ARCHITECTURE**
6. Raw biometric data handling is explicitly bounded: **VERIFIED IN ARCHITECTURE**
7. Tenant and project isolation are preserved: **VERIFIED IN ARCHITECTURE**
8. Provider identity and versioning are defined: **VERIFIED IN ARCHITECTURE**
9. Score semantics are explicit: **VERIFIED IN ARCHITECTURE**
10. No unsupported accuracy or certification claims exist: **VERIFIED IN ARCHITECTURE**
11. Existing Face pipeline compatibility demonstrated at documentation level: **VERIFIED IN ARCHITECTURE**
12. All diagrams distinguish existing and proposed components: **VERIFIED IN ARCHITECTURE**
13. All implementation-dependent requirements are identified: **VERIFIED IN ARCHITECTURE**
14. No Phase 0–3 source or database changes occurred: **VERIFIED IN REPOSITORY**
15. `allow_face_standalone = false` remains unchanged: **VERIFIED IN SOURCE**

---

## 8. Compatibility Risks & Open Architectural Decisions

### 8.1 Identified Compatibility Risks
1. **Network Ingestion Overhead**: Transporting multi-frame bursts or uncompressed video frames over cellular/mobile connections may introduce latency or packet loss.
   *Mitigation for Stage 4.2/4.3*: Client-side pre-processing, WebCodecs hardware H.264 compression, and adaptive frame-rate selection.
2. **Native Dependency Isolation**: Embedding C++/ONNX inference runtimes inside Spring Boot JVM poses native crash and memory fragmentation risks.
   *Mitigation for Stage 4.3*: Out-of-process sidecar worker or sandboxed gRPC service boundary for native model execution.

### 8.2 Open Architectural Decisions for Subsequent Stages
- **Stage 4.2 Decision**: Definition of client-side interactive gesture grammar (random sequence generation, anti-predictability bounds).
- **Stage 4.3 Decision**: Cryptographic attestation protocol between browser WebAuthn authenticator / WebCodecs stream and backend validator.
- **Stage 4.4 Decision**: Mathematical formulation of multi-modal risk fusion (Bayesian belief network vs. calibrated logistic regression).

---

## 9. Explicit Non-Implementation Statement

```text
================================================================================
EXPLICIT NON-IMPLEMENTATION CONFIRMATION:
This document represents an architecture and specification review only.
No production Java code, TypeScript code, or SQL migrations have been created,
modified, or deployed. Stage 4.1 implementation remains NOT AUTHORIZED.
Stage 4.2 through Stage 4.5 remain NOT AUTHORIZED.
================================================================================
```

---

## 10. Deliverable Manifest & File Locations

The following 5 documentation deliverables have been created in `umd-id/docs/` and mirrored to the brain artifact directory:

1. `docs/PHASE_4_STAGE_4_1_PAD_PROVIDER_SPI_ARCHITECTURE.md`
   [Artifact Mirror](file:///C:/Users/ummat/.gemini/antigravity/brain/14b8f5a3-4998-4ee2-b840-6ca636a6f4e2/PHASE_4_STAGE_4_1_PAD_PROVIDER_SPI_ARCHITECTURE.md)
2. `docs/PHASE_4_STAGE_4_1_PAD_PROVIDER_CONTRACTS.md`
   [Artifact Mirror](file:///C:/Users/ummat/.gemini/antigravity/brain/14b8f5a3-4998-4ee2-b840-6ca636a6f4e2/PHASE_4_STAGE_4_1_PAD_PROVIDER_CONTRACTS.md)
3. `docs/PHASE_4_STAGE_4_1_PAD_THREAT_MODEL.md`
   [Artifact Mirror](file:///C:/Users/ummat/.gemini/antigravity/brain/14b8f5a3-4998-4ee2-b840-6ca636a6f4e2/PHASE_4_STAGE_4_1_PAD_THREAT_MODEL.md)
4. `docs/PHASE_4_STAGE_4_1_PAD_ACCEPTANCE_CRITERIA.md`
   [Artifact Mirror](file:///C:/Users/ummat/.gemini/antigravity/brain/14b8f5a3-4998-4ee2-b840-6ca636a6f4e2/PHASE_4_STAGE_4_1_PAD_ACCEPTANCE_CRITERIA.md)
5. `docs/PHASE_4_STAGE_4_1_ARCHITECTURE_REVIEW_REPORT.md`
   [Artifact Mirror](file:///C:/Users/ummat/.gemini/antigravity/brain/14b8f5a3-4998-4ee2-b840-6ca636a6f4e2/PHASE_4_STAGE_4_1_ARCHITECTURE_REVIEW_REPORT.md)

---

## 11. Mandatory Stop Condition Banner

```text
================================================================================
PHASE 0–3: FROZEN
ALLOW_FACE_STANDALONE: FALSE
STAGE 4.1: ARCHITECTURE ONLY
STAGE 4.2+: NOT AUTHORIZED
PRODUCTION CODE CHANGES: ZERO
DATABASE MIGRATIONS: ZERO
AWS OPERATIONS: ZERO
================================================================================
```
