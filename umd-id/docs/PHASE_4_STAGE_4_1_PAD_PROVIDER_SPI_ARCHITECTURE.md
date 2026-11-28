# UMD ID — PHASE 4 / STAGE 4.1
# PAD PROVIDER SPI & CORE CONTRACTS
## Presentation Attack Detection Architecture Specification

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Phase**: PHASE 4 — Advanced Liveness & Presentation Attack Detection  
> **Stage**: STAGE 4.1 — PAD Provider SPI & Core Contracts  
> **Document Status**: **CANONICAL ARCHITECTURE SPECIFICATION (DESIGN-ONLY — ZERO IMPLEMENTATION)**  
> **Execution Boundary**: Strict documentation-only mode. No Java source, TypeScript/JavaScript source, database schema, Flyway migrations, or AWS operations.  
> **Baseline Invariant**: `PHASE_0_3 = FROZEN`, `ALLOW_FACE_STANDALONE = FALSE`, `STAGE_4_1_IMPLEMENTATION = NOT_AUTHORIZED`.

---

## 1. Executive Summary & Architectural Motivation

Presentation Attack Detection (PAD) is the foundational security capability required to defend automated facial biometric verification against presentation attacks (spoofing), including printed photographs, digital screen replays, 3D masks, and synthetic/deepfake media injection.

### 1.1 Current Phase 3 Baseline Reality & Security Vulnerability

In the frozen Phase 3 implementation of UMD ID, facial verification is executed through `FaceBiometricService.java` and `LocalBiometricEngineAdapter.java`. An inspection of the codebase reveals a critical architectural gap:

1. **Client-Asserted Liveness**: In `FaceDtos.java`, the incoming verification request (`FaceVerificationCompleteRequest`) and enrollment request (`FaceEnrollmentCompleteRequest`) receive a raw primitive boolean `boolean livenessPassed` directly from the client web browser.
2. **Absence of Server-Side Verification**: The backend `LocalBiometricEngineAdapter` checks `if (livenessRequired && !livenessPassed)`, but performs **zero server-side analysis** of camera frames, texture depth, temporal motion, or presentation attack instruments.
3. **Mandatory Production Safeguard**: Because client-asserted booleans provide zero security against malicious actors manipulating HTTP payloads, Phase 3 strictly enforces `allow_face_standalone = false` (`AuthenticationPolicy.java`, `V4__face_biometrics_enhancements.sql`, and `FaceBiometricService.java`). Any attempt to complete standalone facial login without passkey/MFA triggers an immediate `UnauthorizedException`.

#### Explicit Baseline Security Rules for Stage 4.1 Architecture:
- **Client-Supplied Booleans are Untrusted**: Any boolean submitted by an untrusted client browser is treated as untrusted and provides zero cryptographic or biometric assurance.
- **Provider Output is Advisory Only**: A PAD provider assessment result alone **CANNOT** authorize a user session or issue authentication tokens. Session authorization remains exclusively governed by server-side policy engines.
- **Server Validates Provenance**: The server strictly validates assessment result provenance, verifying provider signatures or authenticated HMACs against server-controlled keys.
- **Full Contextual Binding**: Assessment requests and results are cryptographically bound to `(tenantId, projectId, userId, ceremonyId, sessionId, challengeReference)`.
- **Single-Use Enforcement**: Assessments are single-use where required; challenges are consumed atomically in the database (`consumeChallengeAtomically`).
- **Rejection of Stale Assessments**: Expired, replayed, or cross-tenant assessments are rejected unconditionally.
- **Deterministic Fail-Closed**: Missing, corrupted, or invalid assessment evidence fails closed.
- **CRITICAL NON-REMEDIATION NOTICE**: The existing client-supplied boolean vulnerability is **NOT** fixed in production in Stage 4.1. It remains present in the frozen Phase 3 source code and is mitigated solely by the runtime circuit breaker `allow_face_standalone = false`. Production remediation is scheduled for subsequent implementation stages.

```text
================================================================================
CRITICAL BASELINE INVARIANT:
Standalone facial authentication is strictly forbidden in production policies:
allow_face_standalone = false.
No user session may be authorized by facial recognition alone until Phase 4 PAD
is fully designed, implemented, independently benchmarked, and authorized.
================================================================================
```

### 1.2 Stage 4.1 Primary Architectural Goals

Stage 4.1 establishes the formal, vendor-agnostic Service Provider Interface (SPI) and core contract definitions for Presentation Attack Detection in UMD ID. The primary objectives are:

- **Provider Independence**: Decouple the UMD ID facial verification pipeline (`FaceVerifier`, `FaceBiometricService`) from any specific PAD provider, detection algorithm, neural network framework (ONNX, TensorFlow, PyTorch), or hardware sensor SDK.
- **Pluggable Multi-Modal Capabilities**: Establish an extensible capability taxonomy supporting passive 2D texture analysis, passive depth estimation, active challenge-response gestures, hardware attestation, and client stream integrity.
- **Strict Decoupling of Verification and Authorization**: Enforce the invariant that a PAD provider is an **advisory sensory evaluator**. A PAD provider **NEVER** authorizes a user session or grants authentication tokens. Authorization remains the exclusive responsibility of platform security policies.
- **Fail-Closed Isolation**: Ensure provider crashes, timeouts, malformed scores, or communication failures fail closed deterministically without degrading platform security.
- **Data Minimization & Ephemeral Buffering**: Guarantee that raw sensory payloads (camera video frames, depth maps) are transiently processed in memory and never persisted to relational databases, disk storage, or operational logs.

---

## 2. System Architecture & Component Topology

To maintain total transparency regarding repository state, all components are explicitly labeled with their lifecycle status:
- `[EXISTING]`: Verified in current codebase (Phase 0–3 frozen baseline).
- `[PROPOSED]`: Conceptual contracts designed in Stage 4.1.
- `[FUTURE STAGE]`: Implementation planned for Stage 4.2, 4.3, 4.4, or 4.5.

### 2.1 Current Phase 3 Pipeline Architecture

```mermaid
flowchart TD
    Client["Client Browser [EXISTING]"] -->|"1. POST /api/v1/face/verify<br/>{challenge, email, vector, livenessPassed}"| Controller["FaceController [EXISTING]"]
    Controller --> Service["FaceBiometricService [EXISTING]"]
    
    subgraph CoreSecurity["Platform Security Controls [EXISTING]"]
        Service -->|"Assert UMD_FACE active"| Registry["ModuleRegistryService [EXISTING]"]
        Service -->|"Validate & consume single-use"| ChallengeRepo["AuthChallengeRepository [EXISTING]"]
        Service -->|"Check active consent"| ConsentRepo["ConsentRecordRepository [EXISTING]"]
        Service -->|"Decrypt enrolled template"| KeyProvider["BiometricKeyProvider (KMS) [EXISTING]"]
    end
    
    subgraph BiometricPipeline["Biometric Engine [EXISTING]"]
        Service -->|"verify(capturedVector, enrolledVector, livenessPassed)"| Adapter["LocalBiometricEngineAdapter [EXISTING]"]
        Adapter -->|"1. Variance & Norm"| Extractor["FeatureExtractor [EXISTING]"]
        Adapter -->|"2. Cosine Similarity"| Verifier["FaceVerifier [EXISTING]"]
        Verifier -->|"Check livenessPassed"| LivenessGate{"livenessPassed == true? [EXISTING - CLIENT BOOLEAN]"}
    end
    
    LivenessGate -->|No| RejectLiveness["Return REJECTED_LIVENESS [EXISTING]"]
    LivenessGate -->|Yes| CheckMatch{"matchScore >= threshold? [EXISTING]"}
    CheckMatch -->|No| RejectMatch["Return REJECTED_LOW_SCORE [EXISTING]"]
    CheckMatch -->|Yes| PolicyCheck{"allow_face_standalone == true? [EXISTING GUARD]"}
    
    PolicyCheck -->|False (Default)| DenyStandalone["Throw UnauthorizedException<br/>(Phase 4 PAD Required) [EXISTING]"]
    PolicyCheck -->|True (Disabled)| GrantSession["Issue Session Token [EXISTING]"]
    
    style PolicyCheck fill:#fff1f0,stroke:#ff4d4f,stroke-width:2px
    style LivenessGate fill:#fffbe6,stroke:#faad14,stroke-width:2px
    style DenyStandalone fill:#ffccc7,stroke:#ff4d4f,stroke-width:2px
```

### 2.2 Proposed Stage 4.1 PAD SPI Architecture

```mermaid
flowchart TD
    ClientApp["Client Capture Component [FUTURE STAGE 4.3]"] -->|"Multi-Frame Payload + Integrity Token"| Ingest["PAD Ingestion Endpoint [FUTURE STAGE 4.2/4.3]"]
    Ingest --> Dispatcher["PadAssessmentDispatcher [PROPOSED]"]
    
    subgraph MultiTenantPolicy["Multi-Tenant Policy & Registry [PROPOSED]"]
        Dispatcher --> Registry["PadProviderRegistry [PROPOSED]"]
        Dispatcher --> TenantPolicy["TenantPadPolicyResolver [PROPOSED]"]
        TenantPolicy -->|"Resolve Provider & Thresholds"| Registry
    end
    
    subgraph SPIBoundary["PAD Provider SPI Boundary [PROPOSED]"]
        Registry --> PadSPI["PadProvider (SPI Contract) [PROPOSED]"]
        
        PadSPI -.-> ProviderA["ActiveGesturePadEngine<br/>[FUTURE STAGE 4.2]"]
        PadSPI -.-> ProviderB["PassiveTexturePadEngine<br/>[FUTURE STAGE 4.3]"]
        PadSPI -.-> ProviderC["HardwareAttestationPadEngine<br/>[FUTURE STAGE 4.3]"]
        PadSPI -.-> ProviderD["ExternalVendorCloudAdapter<br/>[FUTURE EXTENSION]"]
    end
    
    subgraph IsolationLayer["Provider Execution & Isolation [PROPOSED]"]
        ProviderA --> ExecSandbox["Ephemeral Memory Buffer & Execution Sandbox [PROPOSED]"]
        ProviderB --> ExecSandbox
        ProviderC --> ExecSandbox
        ProviderD --> ExecSandbox
        ExecSandbox -->|"Enforce Timeout & Circuit Breaker"| ResultCapture["PadAssessmentResult [PROPOSED]"]
    end
    
    subgraph RiskFusion["Biometric Decision & Risk Fusion [FUTURE STAGE 4.4]"]
        ResultCapture --> FusionEngine["BiometricRiskFusionEngine [FUTURE STAGE 4.4]"]
        FaceVerifierResult["FaceVerifier Match Result [EXISTING]"] --> FusionEngine
        FusionEngine --> DecisionContext{"Risk-Score vs Policy Threshold"}
    end
    
    DecisionContext -->|Pass| StandaloneGuard{"allow_face_standalone == true?<br/>[EXISTING GUARD]"}
    DecisionContext -->|Fail / Anomaly| StepUpAction["Require Passkey / MFA Step-Up<br/>[FUTURE STAGE 4.4]"]
    
    StandaloneGuard -->|False (Phase 4.1-4.4)| DenyStandalone["Reject Standalone Login [EXISTING]"]
    StandaloneGuard -->|True (Stage 4.5 Certified)| AuthorizeUser["Authorize Standalone Session [FUTURE STAGE 4.5]"]
    
    style SPIBoundary fill:#e6f7ff,stroke:#1890ff,stroke-width:2px
    style MultiTenantPolicy fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style IsolationLayer fill:#fff7e6,stroke:#ffa940,stroke-width:2px
    style StandaloneGuard fill:#fff1f0,stroke:#ff4d4f,stroke-width:2px
```

---

## 3. PAD Provider SPI Core Architecture

### 3.1 SPI Separation of Concerns

The Presentation Attack Detection SPI enforces a rigid boundary between three fundamental architectural domains:

1. **Sensory Analysis (Provider Domain)**:
   - Evaluates whether presenting physical objects or digital signals represent a genuine human presence (bona fide) or an artificial artifact (presentation attack).
   - Operates strictly on raw or preprocessed sensory payloads (`PresentationPayload`).
   - Produces descriptive evaluation metadata (`PadAssessmentResult`).
   - **Prohibited Action**: Providers MUST NOT evaluate user identity, compare biometric vectors, access database repositories, or determine authentication success.

2. **Biometric Identity Matching (Face Pipeline Domain - Existing)**:
   - Performs 1:1 facial identity comparison between captured embedding vectors and enrolled templates (`FaceVerifier.java`).
   - Evaluates facial alignment, bounding box constraints, landmark geometry, and mathematical vector variance.
   - **Prohibited Action**: Face verifier MUST NOT perform proprietary attack classification or bypass PAD requirements.

3. **Risk Fusion & Authentication Decision (Policy Domain - Future Stage 4.4)**:
   - Aggregates PAD assessment outcomes, 1:1 biometric similarity scores, client IP reputation, device attestation, and historical anomaly signals.
   - Evaluates project-specific security policies and decides whether to accept, reject, or step-up authentication.
   - Enforces the `allow_face_standalone` policy guard.

### 3.2 Provider Discovery and Registry Pattern

The platform incorporates a pluggable provider registry pattern:

```text
+---------------------------------------------------------------------------------+
|                               PadProviderRegistry                               |
|---------------------------------------------------------------------------------|
| + registerProvider(PadProvider provider): void                                 |
| + deregisterProvider(String providerId): void                                   |
| + getProvider(String providerId): Optional<PadProvider>                         |
| + listAvailableProviders(): List<PadProviderDescriptor>                         |
| + getProvidersByCapability(PadCapability capability): List<PadProvider>         |
+---------------------------------------------------------------------------------+
                                        ^
                                        | implements
             +--------------------------+--------------------------+
             |                                                     |
+--------------------------+                             +--------------------+
| LocalInProcessPadProvider|                             | RemoteCloudPadProxy|
+--------------------------+                             +--------------------+
```

- **Registration Scope**: Global provider registration is controlled exclusively by platform administrators. Tenants and projects cannot register arbitrary Java classes or inject remote endpoints into the global runtime.
- **Tenant Assignment**: Tenants and projects configure **provider references** from an allowlist of globally verified and approved providers.
- **Immutability of Descriptors**: Provider descriptors (`PadProviderDescriptor`) are immutable upon registration, preventing dynamic mutation of declared capabilities, versions, or supported media formats.

---

## 4. Provider Lifecycle and Execution State Machine

A PAD provider progresses through distinct operational states during application runtime:

```mermaid
stateDiagram-v2
    [*] --> UNREGISTERED: Application Startup
    UNREGISTERED --> REGISTERED: Registry Discovery & Binding
    REGISTERED --> INITIALIZING: Model Weights Loading & Warmup
    INITIALIZING --> READY: Self-Test Passed & Calibrated
    INITIALIZING --> MISCONFIGURED: Configuration Error / Model Missing
    
    READY --> EVALUATING: PadAssessmentRequest Received
    EVALUATING --> READY: Assessment Completed (Result Dispatched)
    EVALUATING --> DEGRADED: Latency Breach / Partial Signals
    EVALUATING --> UNAVAILABLE: Unhandled Crash / Timeout Exhaustion
    
    DEGRADED --> READY: Latency Normalizes / Signal Restored
    UNAVAILABLE --> INITIALIZING: Provider Reset / Circuit Breaker Half-Open
    
    MISCONFIGURED --> [*]: Administrator Remediation Required
```

### 4.1 State Definitions

| State | Description | Inbound Request Action | Fail-Closed Policy |
|---|---|---|---|
| `UNREGISTERED` | Provider SPI implementation is not bound to registry. | Request fails immediately with `PROVIDER_NOT_FOUND`. | Rejected (`FAIL_CLOSED`). |
| `INITIALIZING` | Provider is loading neural weights, warming JIT, or initializing hardware bindings. | Request queued or rejected with `PROVIDER_BUSY`. | Rejected (`FAIL_CLOSED`). |
| `READY` | Provider is operational, healthy, and calibrated. | Normal synchronous or asynchronous evaluation. | Normal operation. |
| `DEGRADED` | Provider is experiencing high latency, dropped frames, or hardware anomalies. | Requests accepted with strict low-timeout budget. Step-up triggered. | Step-up policy triggered. |
| `UNAVAILABLE` | Provider has tripped circuit breaker, crashed, or timed out repeatedly. | Request fails immediately with `PROVIDER_UNAVAILABLE`. | Rejected (`FAIL_CLOSED`). |
| `MISCONFIGURED` | Missing model weights, version mismatch, or cryptographic key failure. | Provider excluded from routing table. Platform alert generated. | Rejected (`FAIL_CLOSED`). |
| `UNSUPPORTED` | Provider requested media format or capability not supported on host. | Request rejected with `UNSUPPORTED_FORMAT`. | Rejected (`FAIL_CLOSED`). |

---

## 5. Provider Isolation and Execution Boundaries

To prevent buggy, slow, or compromised PAD providers from affecting the integrity or availability of the UMD ID platform, strict isolation boundaries are architected:

```mermaid
flowchart LR
    subgraph HostPlatform["UMD ID Backend Service Boundary [EXISTING]"]
        Service["FaceBiometricService"]
        WorkerPool["Biometric Worker Pool"]
    end
    
    subgraph IsolationBarrier["PAD Execution Isolation Barrier [PROPOSED]"]
        BoundedExecutor["Dedicated PAD Thread Pool<br/>(Bounded Queue, Fixed Core)"]
        Watchdog["Execution Watchdog<br/>(Timeout Guard: 800ms)"]
        BufferGuard["Memory Sandbox Guard<br/>(Zeroize On Exit)"]
    end
    
    subgraph ProviderSandbox["Provider Execution Space [PROPOSED]"]
        Provider["PadProvider.evaluate()"]
        NativeEngine["Model Inference / Native Library"]
    end
    
    WorkerPool -->|"1. Submit Task"| BoundedExecutor
    BoundedExecutor -->|"2. Invoke"| Provider
    Provider --> NativeEngine
    Watchdog -->|"Interrupt if elapsed > 800ms"| Provider
    BoundedExecutor -->|"3. Zeroize Buffers"| BufferGuard
    BoundedExecutor -->|"4. Return PadAssessmentResult"| Service
    
    style IsolationBarrier fill:#fff7e6,stroke:#fa8c16,stroke-width:2px
    style ProviderSandbox fill:#f0f5ff,stroke:#2f54eb,stroke-width:2px
```

### 5.1 Concurrency & Resource Quotas
- **Dedicated Thread Pool**: PAD evaluations execute in a bounded thread pool distinct from Spring Boot's common HTTP request-handling pool (Tomcat/Netty).
- **Queue Limits**: If the PAD queue exceeds capacity (e.g., during sudden traffic spikes), requests reject immediately with `PROVIDER_OVERLOADED` rather than accumulating unbounded latency.
- **CPU Quotas**: Inference tasks must not monopolize all CPU cores; core affinity or max concurrency caps prevent degradation of concurrent authentication requests.

### 5.2 Latency Budgets & Timeout Guards
- **Strict Latency Budget**:
  - Passive 2D evaluations: Maximum **500 ms** timeout.
  - Active challenge multi-frame sequences: Maximum **2,000 ms** overall evaluation budget.
- **Watchdog Timer**: An external watchdog timer enforces termination. If a provider fails to return within the allotted budget, the thread is interrupted, the assessment returns `PadStatus.TIMED_OUT`, and the event is logged.
- **Deterministic Timeout Invariant**: A timeout is **NEVER** interpreted as bona fide. Timeouts fail closed unconditionally.

### 5.3 Exception and Fault Containment
- **Catch-All Boundary**: The invocation wrapper captures `Throwable` (including `Error`, `OutOfMemoryError`, native crashes, and unhandled runtime exceptions).
- **Sanitized Error Propagation**: No provider stack traces, internal paths, model details, or memory addresses are returned to API clients. The client receives a generic sanitized biometric error code (`BIOMETRIC_EVALUATION_FAILED`).

---

## 6. Privacy & Data Minimization Contracts

Biometric sensory data (raw video frames, high-resolution photographs, depth buffers) constitutes highly sensitive personal data under GDPR Article 9 and international privacy standards.

### 6.1 Ephemeral Memory Lifecycle & Zeroization Governance
1. **No Default Frame Persistence**: Raw video frames or high-resolution images submitted for PAD evaluation **MUST NOT** be saved to the database (`face_profiles`, `face_verification_logs`), filesystem, S3 buckets, or temporary directories.
2. **Caller Ownership of Buffers**: The incoming sensory payload is encapsulated in an ephemeral `PresentationPayload`. The caller allocates and retains exclusive ownership of the underlying byte arrays or direct NIO byte buffers.
3. **Prohibition of Ownership Transfer**: Transfer of buffer ownership from caller to provider is strictly prohibited unless explicitly documented through an isolated asynchronous handoff contract. Providers receive read-only views for the synchronous duration of `evaluate()`.
4. **Derived Buffers & Intermediate Copies**: All copies and derived buffers (e.g., OpenCV `cv::Mat` structures, decoded RGB bitmaps, downscaled thumbnails, normalized float tensors) generated within the provider or native inference engine must be tracked and wiped/freed by the provider upon method return.
5. **Best-Effort Zeroization Characterization**: Overwriting sensory byte arrays with `Arrays.fill(bytes, (byte) 0)` is strictly characterized as **best-effort zeroization within JVM heap boundaries**.
6. **JVM & Native Memory Acknowledgment**: The architecture explicitly acknowledges that JVM garbage collection mechanics (generational survivor spaces, heap compaction), native off-heap allocations, OS virtual memory pagefile swaps, and provider-internal native copies lie outside deterministic in-place erasure.
7. **Zero Physical Erasure Claim**: **No guarantee of physical hardware erasure or forensic-grade sanitization is claimed or implied.** Memory zeroization mitigates software-level leakage (heap dumps, uninitialized buffer reuse) without claiming immunity to hardware acquisition attacks.

### 6.2 Logging & Tracing Restrictions
The following data elements are **STRICTLY PROHIBITED** from appearing in application logs, audit logs, APM traces, exception messages, and diagnostic outputs:
- Raw camera frames (JPEG/PNG bytes, base64 strings).
- Biometric embedding vectors (raw float/double arrays).
- KMS cryptographic keys and IVs.
- Cleartext user session tokens.
- Internal proprietary feature maps or neural activations.

---

## 7. Multi-Tenant Authorization & Policy Enforcement

UMD ID operates as a multi-tenant SaaS. PAD provider configuration must strictly adhere to the tenant and project isolation boundaries established in Phase 1:

```mermaid
flowchart TD
    Request["Incoming Auth Request"] --> TenantCtx["TenantContext (organizationId, projectId) [EXISTING]"]
    TenantCtx --> PolicyRepo["AuthenticationPolicyRepository [EXISTING]"]
    PolicyRepo --> ActivePolicy["AuthenticationPolicy [EXISTING]"]
    
    subgraph MultiTenantGovernance["Multi-Tenant PAD Policy [PROPOSED]"]
        ActivePolicy --> AssignedProvider["Project Configured Provider ID"]
        ActivePolicy --> ProviderThreshold["Project High/Standard Threshold"]
        ActivePolicy --> AllowedCapabilities["Tenant Permitted Capabilities"]
    end
    
    subgraph GlobalRegistry["Global Platform Registry [PROPOSED]"]
        AssignedProvider --> RegistryCheck{"Is Provider ID in<br/>Global Approved List?"}
        RegistryCheck -->|No| FailPolicy["Fail Closed: CONFIGURATION_MISMATCH"]
        RegistryCheck -->|Yes| ResolveInstance["Resolve Approved PadProvider Instance"]
    end
    
    ResolveInstance --> ExecutePAD["Execute Assessment with Tenant Boundaries"]
    
    style MultiTenantGovernance fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style GlobalRegistry fill:#e6f7ff,stroke:#1890ff,stroke-width:2px
```

### 7.1 Tenant Provider Selection Governance
- **No Arbitrary Provider Injection**: Tenants cannot register custom executable bytecode or configure arbitrary untrusted webhook URLs as PAD providers. All providers must be vetted and installed in the platform-level registry.
- **Tenant-Level Capability Masking**: Enterprise tenants may enable or restrict specific capabilities (e.g., requiring active gesture challenge for high-risk operations, or restricting passive analysis to compliance-approved models).
- **Auditability of Policy Modifications**: Any change to a project's configured PAD provider, threshold, or mode is recorded in `SecurityEvent` with user ID, IP address, timestamp, and previous/new values.

---

## 8. Summary of Architectural Guarantees

1. **Provider Independence**: Zero coupling between UMD ID face pipeline and any specific PAD engine.
2. **Advisory Semantics**: PAD providers produce evidence; platform policies make authorization decisions.
3. **Fail-Closed Operation**: All exceptions, timeouts, and anomalies reject authentication by default.
4. **Data Minimization**: Raw sensory data is ephemeral, never persisted, and zeroized after evaluation.
5. **Baseline Preservation**: Phase 0–3 frozen baseline remains untouched; `allow_face_standalone = false` strictly enforced.
