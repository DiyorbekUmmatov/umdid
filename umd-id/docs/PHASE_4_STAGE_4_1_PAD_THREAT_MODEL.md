# UMD ID — PHASE 4 / STAGE 4.1
# PAD PROVIDER SPI & CORE CONTRACTS
## Presentation Attack Detection Security & Threat Model

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Phase**: PHASE 4 — Advanced Liveness & Presentation Attack Detection  
> **Stage**: STAGE 4.1 — PAD Provider SPI & Core Contracts  
> **Document Status**: **CANONICAL THREAT MODEL SPECIFICATION (DESIGN-ONLY — ZERO IMPLEMENTATION)**  
> **Execution Boundary**: Strict documentation-only mode. No Java source, TypeScript/JavaScript source, database schema, Flyway migrations, or AWS operations.  
> **Baseline Invariant**: `PHASE_0_3 = FROZEN`, `ALLOW_FACE_STANDALONE = FALSE`, `STAGE_4_1_IMPLEMENTATION = NOT_AUTHORIZED`.

---

## 1. Threat Landscape & Security Boundary

The introduction of Presentation Attack Detection (PAD) creates a critical security demarcation line within UMD ID. Attackers seeking unauthorized access to accounts protected by facial biometrics target the PAD boundary to masquerade as legitimate living subjects.

### 1.1 Four Orthogonal Security Properties

A fundamental axiom of this threat model is that **cryptographic authenticity is not algorithmic accuracy**:

```text
+---------------------------------------------------------------------------------+
|                       FOUR ORTHOGONAL SECURITY PROPERTIES                       |
|---------------------------------------------------------------------------------|
| 1. Cryptographic Authenticity | Does the result genuinely originate from the    |
|                               | approved provider without tampering?            |
| 2. Model Integrity            | Are the neural weights and code untouched from  |
|                               | their verified release hashes?                  |
| 3. Model Calibration Quality  | Does the score accurately reflect empirical     |
|                               | likelihood of genuine presentation?             |
| 4. PAD Algorithmic Efficacy   | Does the algorithm resist modern PAI species     |
|                               | (masks, screens, 3D prosthetics, deepfakes)?    |
+---------------------------------------------------------------------------------+
```

> **Security Rule**: A cryptographically signed PAD result from an authentic provider does **NOT** prove that the presentation was genuine. It only proves that the provider evaluated the payload and produced that score. Authentication policy engines must never equate signature validity with identity assurance.

---

## 2. Comprehensive Threat Analysis Matrix

The table below catalogs specific presentation attack threats, provider vulnerabilities, architectural vectors, and mandatory mitigations:

| Threat ID | Threat Name | Severity | Attack Vector | Mandatory Architectural Mitigation |
|---|---|---|---|---|
| **THREAT-01** | Compromised / Malicious Provider | **CRITICAL** | A malicious or compromised PAD provider returns forged `BONA_FIDE` status for presentation attacks. | SPI outputs are purely advisory; multi-provider cross-check or risk-fusion; platform enforces strict verification thresholds and standalone login circuit breakers. |
| **THREAT-02** | Provider Impersonation | **HIGH** | Rogue component registers as a known provider to intercept payloads or forge results. | Global provider registry strictly managed by platform admin; cryptographic provider identity pinning; tenant cannot register arbitrary providers. |
| **THREAT-03** | Tenant Context Substitution | **HIGH** | Attacker presents a valid PAD assessment from Tenant A to authenticate against Tenant B. | Mandatory cryptographic binding of `tenantId` and `projectId` in `PadAssessmentRequest` and `PadAssessmentResult`; policy checks reject mismatched tenant contexts. |
| **THREAT-04** | Cross-Project Assessment Replay | **HIGH** | Attacker captures a bona fide assessment from low-security Project X and replays it in high-security Project Y. | Ephemeral `ceremonyId` and single-use `challengeReference` bound into assessment; challenge token burned atomically in DB upon consumption. |
| **THREAT-05** | Assessment Result Replay | **CRITICAL** | Attacker captures valid `PadAssessmentResult` and submits it repeatedly for future sessions. | Results bound to specific ephemeral challenge; single-use atomic consumption prevents re-evaluation; timestamp validity enforced (<120s). |
| **THREAT-06** | Provider Downgrade Attack | **HIGH** | Attacker forces system to fall back to a weaker PAD provider or bypass PAD altogether. | Policy engine enforces minimum mandatory capability set (e.g. `PASSIVE_TEXTURE_2D + ACTIVE_GESTURE`); fallback to `NoOp` or unapproved provider strictly forbidden in production. |
| **THREAT-07** | Model / Calibration Substitution | **HIGH** | Attacker forces evaluation against an obsolete model with known bypass vulnerabilities. | Exact `modelVersion` and `calibrationVersion` pinned in project policy; mismatches trigger `MISCONFIGURED` state and fail closed. |
| **THREAT-08** | Malformed Output Injection | **MEDIUM** | Provider returns `NaN`, `Infinity`, negative infinity, or SQL/NoSQL payload strings in metadata. | Strict boundary validation in `PadAssessmentResult` constructor; non-finite floats rejected; strings strictly sanitized and bounded. |
| **THREAT-09** | Side-Channel & Timing Attack | **LOW** | Attacker infers facial attributes or template matches by measuring PAD execution duration. | Provider evaluation executes in isolated thread pool with constant-time score thresholding; processing time jitter added if necessary. |
| **THREAT-10** | Sensory Data Exfiltration | **CRITICAL** | Provider leaks raw video frames or high-res images to persistent disk, logs, or external networks. | Ephemeral buffer lifecycle; `PresentationPayload.close()` zeroization; strict outbound network egress filtering on provider sandboxes. |
| **THREAT-11** | Unauthorized Provider Registration | **HIGH** | Malicious tenant admin registers custom untrusted PAD provider. | Provider registration restricted to platform super-admins; tenant configuration limited to selecting from pre-vetted platform catalog. |
| **THREAT-12** | Dependency Supply Chain Attack | **HIGH** | Compromised upstream machine learning dependency (e.g. ONNX Runtime, OpenCV, PyTorch) executes arbitrary code. | Native inference isolated in restricted sandbox process; dependencies pinned by cryptographic hash; minimal attack-surface runtime. |

---

## 3. Deep-Dive Threat Analysis & Mitigations

### 3.1 THREAT-03 & THREAT-04: Tenant & Project Context Substitution and Request Binding

**Attack Scenario**:
Tenant A and Tenant B both utilize UMD ID. An attacker performs a genuine facial scan on Tenant A (a low-value dating application). The attacker captures the network traffic, extracts the PAD assessment token or proof, and submits it to Tenant B (a high-value banking portal).

**Architectural Mitigation & Conceptual Trust Boundary**:

The architecture explicitly differentiates between five security layers:
1. **DTO Field Inclusion (Non-Cryptographic)**: Merely populating `tenantId`, `projectId`, and `ceremonyId` in a data transfer record does NOT guarantee integrity or prevent manipulation.
2. **Server-Side Cryptographic Request Binding**: Prior to dispatching an assessment request to an out-of-process or remote PAD engine, the server generates a canonical request token signed with a server-controlled secret key:
   $$\text{RequestBinding} = \text{HMAC-SHA256}_{K_{\text{server}}}(\text{requestId} \parallel \text{tenantId} \parallel \text{projectId} \parallel \text{ceremonyId} \parallel \text{challengeReference})$$
3. **Authenticated Challenge References**: The `challengeReference` is the cryptographic SHA-256 digest of an active single-use challenge generated by the server's `FaceBiometricService` and persisted in PostgreSQL `auth_challenges`. The server verifies that the challenge reference belongs to the authenticated user and project before accepting the request.
4. **Assessment Result Provenance**: The provider returns a `provenanceSignature` (or HMAC) over the result payload:
   $$\text{ProvenanceToken} = \text{HMAC-SHA256}_{K_{\text{prov}}}(\text{assessmentId} \parallel \text{requestId} \parallel \text{tenantId} \parallel \text{projectId} \parallel \text{ceremonyId} \parallel \text{challengeReference} \parallel \text{status} \parallel \text{rawScore})$$
   The server verifies this provenance against its registered trust store of approved provider keys.
5. **Replay Prevention & Single-Use Consumption**: Even if an attacker captures a valid signed result, the server enforces single-use consumption by atomically burning the underlying challenge in PostgreSQL. Once consumed, subsequent submissions fail immediately.
6. **Key Ownership & Trust Boundary**:
   - The platform backend owns and controls challenge generation and session context keys.
   - The provider owns its signing key; its corresponding public key or shared HMAC secret is registered with the platform key manager (`BiometricKeyProvider` / KMS abstraction).
   - This specification defines the conceptual trust boundary; it does not claim completed implementation.

---

### 3.2 THREAT-05: Assessment Replay Resistance

**Attack Scenario**:
An attacker records an employee legitimately completing a facial liveness ceremony. The attacker captures the sensory payload or the server-side assessment token and replays it 10 minutes later to authenticate.

**Architectural Mitigation**:
1. **Single-Use Cryptographic Challenge**: Every verification ceremony begins with `FaceBiometricService.startVerification()`, which generates a 32-byte cryptographically secure random challenge stored in PostgreSQL `auth_challenges`.
2. **Atomic In-Database Burning**: Before a PAD assessment result is accepted to authorize an authentication step, the challenge is consumed using an atomic conditional update:
   ```sql
   UPDATE auth_challenges 
   SET used_at = :now, updated_at = :now 
   WHERE id = :challengeId AND used_at IS NULL AND expires_at > :now;
   ```
   If the update returns 0 rows, the request is immediately rejected (`"Challenge already consumed or expired"`).
3. **Short Expiration Window**: Active challenges expire within 120 seconds. Any assessment referencing an expired challenge is rejected.

---

### 3.3 THREAT-06 & THREAT-07: Provider & Model Downgrade Attacks and Registry Governance

**Attack Scenario**:
A provider vendor releases Model v2.0 that patches a vulnerability against silicone 3D masks. An attacker crafts client requests claiming to support only Model v1.0, or sends malformed headers to trigger an automated fallback to a weaker legacy provider or a no-op dummy provider. Alternatively, an adversary tampers with provider configuration to downgrade operational thresholds.

**Architectural Mitigation & Version Governance**:
1. **No Silent Fallback**: The policy resolver strictly forbids falling back to weaker providers or earlier model versions upon error. If the configured provider fails or the client does not satisfy model requirements, the transaction **fails closed**.
2. **Comprehensive Version Pinning**: The `AuthenticationPolicy` entity pins:
   - `providerId`: Explicit identifier of approved provider.
   - `providerVersion`: Approved provider wrapper release.
   - `algorithmVersion`: Specific detection algorithm.
   - `modelVersion`: Exact neural weights release hash.
   - `calibrationVersion`: Validated threshold calibration table.
   - `providerConfigurationVersion`: Schema version of the tenant/project configuration.
   Requests evaluating against deprecated or mismatched versions trigger `PadStatus.PROVIDER_ERROR` and fail closed.
3. **Registry Audit Events**: Any modification to the global `PadProviderRegistry`—including registration of a new provider, de-registration, or updating tenant/project provider assignments—emits a high-severity `SecurityEvent` audit record recording the administrator ID, IP address, timestamp, previous configuration version, and new configuration version.
4. **Non-Equivalence Principle (Signature != Accuracy)**: A cryptographic signature or provenance token from a provider proves **only** that the output was produced by that registered provider without transmission tampering. It **DOES NOT** prove that the model is accurate, robust, or capable of detecting zero-day presentation attacks. Policy engines must treat cryptographic integrity and algorithmic efficacy as two entirely separate properties.
5. **Prohibition of No-Op Providers in Production**: Test providers (such as mock or dummy providers) are strictly isolated in test source trees and prevented from loading in production Spring profiles (`@Profile("!production")`).

---

### 3.4 THREAT-10: Biometric Data Exfiltration & Leakage

**Attack Scenario**:
A third-party PAD library logs debug information during failure, inadvertently writing full uncompressed JPEG image buffers to `/var/log/umd/pad.log`. An unauthorized log reader or APM tool collects these images, creating a severe GDPR violation and biometric database leak.

**Architectural Mitigation**:
1. **Ephemeral Memory Buffers**: Sensory data is wrapped in `PresentationPayload` implementing `AutoCloseable`. Upon completing the assessment, `payload.close()` zeroes the internal byte buffer (`Arrays.fill(buffer, (byte) 0)`).
2. **Strict Object Masking**: All contract DTOs (`PadAssessmentRequest`, `PadAssessmentResult`, `PresentationPayload`) override `toString()` to exclude sensory data, embedding vectors, and cryptographic keys:
   ```java
   @Override
   public String toString() {
       return "PresentationPayload[format=" + format + ", size=" + sensoryBuffer.length + " bytes (BUFFER_MASKED)]";
   }
   ```
3. **Log Sanitization Filters**: Logback / SLF4J configuration includes regex masking appenders that intercept and redact potential base64 image strings (`data:image/...`) or long numeric vector arrays.

---

## 4. Trust Boundaries & Fail-Closed State Transition

```mermaid
flowchart TD
    subgraph ClientUntrusted["Untrusted Client Space"]
        Browser["User Web Browser"]
        Webcam["Camera / Sensor"]
    end
    
    subgraph EdgeBoundary["Edge / API Gateway"]
        TLS["mTLS / TLS 1.3 Termination"]
        RateLimit["Rate Limiter & WAF"]
    end
    
    subgraph ServiceTrustBoundary["UMD ID Service Core (High Trust)"]
        FaceService["FaceBiometricService"]
        PolicyEngine["Biometric Policy Engine"]
        ChallengeDB[("PostgreSQL: auth_challenges")]
    end
    
    subgraph ProviderIsolationSpace["PAD Execution Sandbox (Medium Trust)"]
        Sandbox["Process / Thread Sandbox"]
        PADEngine["PadProvider SPI Implementation"]
    end
    
    Webcam -->|"Raw Sensory Frames"| Browser
    Browser -->|"TLS Encrypted Request"| TLS
    TLS --> RateLimit
    RateLimit -->|"Sanitized Request"| FaceService
    
    FaceService -->|"Atomically Burn Challenge"| ChallengeDB
    FaceService -->|"Dispatch Ephemeral Payload"| Sandbox
    Sandbox -->|"Execute Inference"| PADEngine
    PADEngine -->|"Return Raw Score & Semantics"| Sandbox
    Sandbox -->|"Return PadAssessmentResult"| FaceService
    
    FaceService -->|"Evaluate Assessment vs Policy"| PolicyEngine
    PolicyEngine --> Result{"Pass or Fail?"}
    
    Result -->|Pass| StandaloneCheck{"allow_face_standalone == true?"}
    StandaloneCheck -->|False (Baseline)| FailClosed["Reject Standalone Login"]
    StandaloneCheck -->|True (Future)| Success["Authorize Session"]
    Result -->|Fail / Timeout / Error| FailClosed
    
    style ClientUntrusted fill:#fff1f0,stroke:#ff4d4f,stroke-width:2px
    style ProviderIsolationSpace fill:#fff7e6,stroke:#fa8c16,stroke-width:2px
    style ServiceTrustBoundary fill:#e6f7ff,stroke:#1890ff,stroke-width:2px
    style FailClosed fill:#ffccc7,stroke:#ff4d4f,stroke-width:2px
```

### 4.1 Fail-Closed Invariant Table

| Operational Event | System Action | Result Returned to Client | Audit Log Status |
|---|---|---|---|
| Provider Timeout (>500ms / >2000ms) | Worker interrupted; buffer wiped; assessment fails. | `BIOMETRIC_EVALUATION_FAILED` | `PAD_TIMEOUT_EXCEEDED` (HIGH severity) |
| Provider Process Crash / OOM | Catch-all trap; circuit breaker count incremented; fails closed. | `BIOMETRIC_EVALUATION_FAILED` | `PAD_PROVIDER_CRASH` (CRITICAL severity) |
| Malformed Score (NaN / Infinity) | Parameter validator rejects score; assessment rejected. | `BIOMETRIC_EVALUATION_FAILED` | `PAD_MALFORMED_OUTPUT` (HIGH severity) |
| Missing Facial Landmarks / Occlusion | Evaluated as insufficient signal; rejected. | `LIVENESS_QUALITY_INSUFFICIENT` | `PAD_INSUFFICIENT_QUALITY` (LOW severity) |
| Presentation Attack Detected | Attack flagged; challenge burned; verification rejected. | `BIOMETRIC_LIVENESS_FAILED` | `PAD_ATTACK_DETECTED` (CRITICAL severity) |
| Standalone Face Login Attempted | Safeguard check rejects session; prompts for passkey. | `STANDALONE_FACE_DISABLED` | `STANDALONE_FACE_BLOCKED` (MEDIUM severity) |

---

## 5. Security Audit & Observability Contract

All PAD evaluations must generate structured, privacy-preserving audit records in `SecurityEvent` and `face_verification_logs`.

### 5.1 Permitted Audit Fields
- `tenantId` & `projectId`
- `userId` (pseudonymized UUID)
- `ceremonyId` & `requestId`
- `providerId`, `providerVersion`, `algorithmVersion`
- `modelVersion` & `calibrationVersion`
- `padStatus` (`BONA_FIDE`, `ATTACK_DETECTED`, `INSUFFICIENT_QUALITY`, etc.)
- `failureReasonCategory`
- `executionDurationMs`
- `clientIp` & `userAgent`

### 5.2 Strictly Prohibited Audit Fields
- Raw camera frames or image thumbnails.
- Face embedding vectors (double arrays).
- Plaintext challenge strings.
- Biometric template AES encryption keys or IVs.
- Detailed facial landmark coordinates (preventing reconstruction of biometric facial geometry).
