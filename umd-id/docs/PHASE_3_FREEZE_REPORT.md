# UMD ID — PHASE 3 CODEBASE FREEZE REPORT
## Formal Architecture Freeze, Baseline Preservation & Phase 4 Readiness Gate

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Phase**: PHASE 3 — UMD FACE (Biometric Engine, Decoupled Pipeline, 1:1 Verification & Privacy Governance)  
> **Freeze Date**: November 23, 2026  
> **Freeze Status**: **OFFICIALLY FROZEN**  
> **Baseline Integrity**: 106 / 106 Tests Passing across 26 Test Classes (100% Pass Rate)  
> **Production Safety Invariant**: `allow_face_standalone = false` strictly enforced  
> **Phase 4 Status**: **NOT IMPLEMENTED / DESIGN-ONLY READINESS**

---

## 1. Executive Freeze Declaration

Phase 3 (UMD FACE) of the UMD ID platform has completed formal engineering review, audit remediation, and verification gate sign-off. As of November 23, 2026, **Phase 3 is officially frozen**.

### 1.1 Preserved Architecture & Baselines
The codebase preserves all architectural layers established across preceding phases:
1. **Phase 0 (Foundations)**: Spring Boot 3.3.4, Java 21 LTS, Next.js 14 App Router, Tailwind CSS, PostgreSQL 16.8, Docker compose, and Nginx reverse proxy configuration.
2. **Phase 1 (UMD Core Multi-Tenancy & KMS)**: Strict tenant isolation (`TenantContext`, `ThreadLocal` lifecycle guards), high-entropy API key management (SHA-256 constant-time verification, one-time reveal, rotation, revocation), and versioned AES-256-GCM template encryption with KMS rotation compatibility.
3. **Phase 2 (UMD Passkey W3C WebAuthn Level 3)**: Standards-compliant FIDO2/WebAuthn Level 3 ceremony orchestration, atomic single-use challenge consumption, strict Origin/RP ID binding, signature counter tracking with zero/non-monotonic synchronized passkey tolerance, authenticator flags bitmask parsing (UP:0, UV:2, BE:3, BS:4, AT:6, ED:7), and last-passkey removal safeguards.
4. **Phase 3 (UMD Face 1:1 Biometric Verification)**: Decoupled 4-stage pipeline (`FaceDetector`, `FaceAligner`, `FeatureExtractor`, `FaceVerifier`), strictly 1:1 identity verification (anti-1:N), pre-consumption challenge validation ordering, GDPR Article 17 cryptographic sanitization (best-effort heap zeroing, database ciphertext overwrite, consent revocation, immutable audit event), and interactive Developer Face Playground.

### 1.2 Non-Destructive Invariant
- **Zero Module Deletion**: No existing modules, classes, endpoints, or test suites have been deleted or rewritten.
- **Database Schema Stability**: Migrations `V1` through `V4` remain immutable. No breaking schema alterations or destructive database drop operations have been introduced.
- **Backward Compatibility**: All existing REST APIs (`/api/v1/auth/*`, `/api/v1/passkey/*`, `/api/v1/face/*`, `/api/v1/organizations/*`) remain fully backward compatible.

---

## 2. Production Safety Invariants & Circuit Breakers

The following production security boundaries are permanently frozen for Phase 3:

```mermaid
flowchart TD
    Client["Client Biometric Request"] --> PreValidate["Pre-Consumption Context Validation\n(Origin, RP ID, User, Ceremony)"]
    PreValidate --> AtomicBurn["Atomic Challenge Consumption\n(Single-Use Replay Guard)"]
    AtomicBurn --> DecoupledPipeline["Decoupled 4-Stage Biometric Engine\n(Detector -> Aligner -> Extractor -> Verifier)"]
    DecoupledPipeline --> MatchDecision{"Biometric Match >= tau?"}
    
    MatchDecision -- "NO (Score < tau)" --> LockoutGuard["Failed Attempts Counter +1\nLockout at 5 Fails\nThrow UnauthorizedException"]
    MatchDecision -- "YES (Score >= tau)" --> PolicyCheck{"allow_face_standalone == true?"}
    
    PolicyCheck -- "NO (Default: FALSE)" --> FailClosed["Throw UnauthorizedException\n'Standalone face authentication disabled.\nPhase 4 PAD required.'"]
    PolicyCheck -- "YES (Prohibited in Prod)" --> IssueSession["Issue Session Token"]

    style PolicyCheck fill:#fff2f0,stroke:#ff4d4f,stroke-width:2px
    style FailClosed fill:#fffbe6,stroke:#faad14,stroke-width:2px
```

### 2.1 Standalone Face Authentication Disabled
- **Database Enforcement**: `authentication_policies.allow_face_standalone BOOLEAN NOT NULL DEFAULT FALSE` in Flyway migration `V4__face_biometrics_enhancements.sql`.
- **Entity Default**: `private boolean allowFaceStandalone = false;` in `AuthenticationPolicy.java`.
- **Service Guard**: In `FaceBiometricService.java`:
  ```java
  if (!allowStandalone) {
      log.warn("Phase 3 Safeguard: Standalone face authentication rejected for user {} because allowFaceStandalone is false in policy", user.getEmail());
      throw new UnauthorizedException("Standalone face authentication is currently disabled by project security policy. Phase 4 Presentation Attack Detection (PAD) is required before unattended standalone biometric login can be authorized.");
  }
  ```
- **Fails Closed**: Standalone face verification cannot issue a session token alone in production. It requires a primary credential (passkey or recovery key) or must remain part of a multi-factor authentication transaction.

### 2.2 Simulated Liveness Isolation
- The simulated liveness toggle in `FacePlayground` (`testVerificationPlayground`) and the client request payload flag (`livenessPassed`) are strictly isolated to diagnostic scoring evaluations.
- Under no circumstances does simulated client liveness bypass `allow_face_standalone = false` or authorize privileged session tokens in production.

---

## 3. Mathematical & Terminology Audit Summary

All biometric mathematical definitions across code and documentation have been reconciled:

### 3.1 Component Population Variance vs Sample Variance
- **Implementation Reality**: In `FeatureExtractor.java`, the calculation:
  ```java
  public static double calculateVariance(double[] vector) {
      double sum = 0.0;
      for (double v : vector) sum += v;
      double mean = sum / vector.length;
      double sumSq = 0.0;
      for (double v : vector) sumSq += (v - mean) * (v - mean);
      return sumSq / vector.length; // Division by d
  }
  ```
  computes the **population variance across vector components** ($\sigma^2 = \frac{1}{d} \sum (v_i - \mu)^2$) using division by $d$, rather than $d-1$ sample variance with Bessel's correction.
- **Terminology Harmonization**: All documentation in `BIOMETRIC_EVALUATION_METHODOLOGY.md`, `PHASE_3_FACE_IMPLEMENTATION_REPORT.md`, and code comments explicitly describe this as **component population variance**.

### 3.2 Normalization Order & Theoretical Maximum
- **Order of Execution**: Normalization occurs **after** the variance check in `FeatureExtractor.java`.
- **Theoretical Maximum for Unit Vectors**: For any $L_2$-normalized 128-d vector ($\|\mathbf{v}\|_2 = 1.0$), the maximum component variance is mathematically capped at:
  $$\sigma_{\max}^2 = \frac{1}{d} = \frac{1}{128} = \mathbf{0.0078125}$$
- **Resolution of 0.0120 Claim**: A variance of $0.0120$ cannot occur on a unit-normalized vector. It was erroneously cited in earlier drafts by conflating unnormalized feature embeddings (where norm $\|\mathbf{v}\|_2 \approx 1.24$ yields $\frac{1.24^2}{128} \approx 0.0120$) with unit-normalized vectors. For unit-normalized vectors with near-zero mean, the true range is $\approx \mathbf{0.0065 \text{ to } 0.0078125}$. All documentation has been corrected.

---

## 4. Operational Boundaries & Compliance Disclaimers

To maintain strict scientific and regulatory honesty:
1. **No Claim of Biometric Irreversibility**: Feature embeddings derived from deep neural networks are compact mathematical representations. While raw pixels are discarded and embeddings cannot be reversed by simple algebraic inversion, machine-learning reconstruction techniques (e.g. model inversion attacks) represent an active field of academic research. Biometric templates are protected through **AES-256-GCM encryption with key rotation**, not claims of mathematical irreversibility.
2. **No Claim of Formal Certification**: UMD ID is designed in alignment with the architectural principles of **ISO/IEC 19795-1** (Biometric performance testing) and provides technical mechanisms supporting **GDPR Article 17** (Right to Erasure). It has **not** undergone accredited third-party laboratory conformity assessments.
3. **Design Targets vs Measured Accuracy**: Error rate targets ($\text{FAR} \le 10^{-4}$ for `STANDARD`, $\text{FAR} \le 10^{-6}$ for `HIGH_ASSURANCE`) are **operational design specifications**, not empirical population benchmarks. Independent validation requires testing against $\ge 30,000$ to $\ge 3,000,000$ comparison pairs per Doddington's Rule of 3.

---

## 5. Automated Verification Baseline (106 / 106 Tests)

The test baseline is frozen with 106 passing tests across 26 classes:

```
[INFO] -------------------------------------------------------
[INFO]  T E S T S   S U M M A R Y
[INFO] -------------------------------------------------------
[INFO] Tests run: 106, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS (Total time: 34.311 s)
```
- **105 Unit & Mocked Integration Tests**: Cover API key security, state machines, tenant isolation, KMS rotation, passkey counter compliance, WebAuthn flags, challenge validation ordering, face pipeline, thresholding, and GDPR erasure.
- **1 Real PostgreSQL Integration Test**: Verifies Flyway migrations V1–V4 and foreign key constraints on PostgreSQL 16.8.

---

## 6. Phase 4 Readiness Gate

Phase 3 is complete, validated, and frozen. The platform is ready to evaluate **Phase 4 (Presentation Attack Detection & Advanced Liveness)** from an architectural design perspective.

**Phase 4 implementation remains blocked** until explicit user authorization is granted.
