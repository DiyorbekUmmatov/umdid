# UMD ID — PHASE 4 IMPLEMENTATION ROADMAP (HARDENED)
## Presentation Attack Detection (PAD) & Advanced Liveness Staged Engineering Plan

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Phase**: PHASE 4 — UMD PAD (Presentation Attack Detection & Advanced Liveness)  
> **Status**: **REVISED HARDENED ROADMAP (DESIGN-ONLY — IMPLEMENTATION NOT STARTED)**  
> **Core Invariant**: Standalone Face authentication remains disabled (`allow_face_standalone = false`) until all 5 stages and independent evaluation gates are satisfied.  

---

## 1. Roadmap Architecture Overview

Phase 4 breaks down the development of Presentation Attack Detection into five independently developable and testable stages:

```mermaid
flowchart LR
    Stage1["Stage 4.1\nPAD Provider SPI\n& Core Contracts"] --> Stage2["Stage 4.2\nSigned Challenge Token\n& Liveness Protocol"]
    Stage2 --> Stage3["Stage 4.3\nPassive Heuristic\n& Stream Verification"]
    Stage3 --> Stage4["Stage 4.4\nKey Broker, Calibrated Risk\n& Authoritative Erasure"]
    Stage4 --> Stage5["Stage 4.5\nStandalone Face Gating\n& Production Evaluation"]

    style Stage1 fill:#f0f5ff,stroke:#2f54eb,stroke-width:2px
    style Stage2 fill:#f0f5ff,stroke:#2f54eb,stroke-width:2px
    style Stage3 fill:#f0f5ff,stroke:#2f54eb,stroke-width:2px
    style Stage4 fill:#f0f5ff,stroke:#2f54eb,stroke-width:2px
    style Stage5 fill:#f0f5ff,stroke:#2f54eb,stroke-width:2px
```

---

## 2. Hardened Staged Engineering Plan

### Stage 4.1: PAD Provider SPI & Core Contracts

- **Security Objectives**:
  - Decouple Presentation Attack Detection evaluation logic from 1:1 facial biometric matching and identity session orchestration.
  - Establish a strictly typed contract enabling pluggable local heuristic engines, on-premises neural networks, or external certified biometric provider engines without core modifications.
- **Explicit Trust Boundaries**:
  - The SPI layer is internal to the backend trusted boundary.
  - SPI methods accept unauthenticated presentation payloads from controllers only after tenant context and pre-consumption challenge binding checks succeed.
- **Architecture Changes**:
  - Create package `uz.umd.id.biometric.pad`.
  - Define `PresentationAttackDetector` SPI.
  - Define contract records: `PadEvaluationResult`, `PadMode` (`PASSIVE`, `ACTIVE_CHALLENGE`, `HYBRID`), `PadCapabilities`, `PresentationPayload`.
  - Implement `NoOpPadProvider` (fallback test provider) and `PadProviderRegistry`.
- **APIs Affected**:
  - `GET /api/v1/face/pad/capabilities`: Queries available PAD engines and supported attack modes.
- **Database Changes**: None.
- **Security Requirements**:
  - Provider registration is immutable after application startup.
  - Capabilities responses must omit internal server file paths, model configurations, or cryptographic keys.
- **Test Strategy & Acceptance Criteria**:
  - Unit tests verifying provider registration, SPI contract compliance, capability negotiation, and exception wrapping.
  - Acceptance Criteria: Core service compiles cleanly; mock PAD provider successfully processes dummy payloads; 100% test pass rate across 26 existing classes.
- **Required Datasets & Evaluation Methodology**:
  - Synthetic test vectors with known ground-truth structure; no biometric evaluation datasets required for contract verification.
- **Known Limitations**:
  - Stage 4.1 establishes interfaces only; it provides zero presentation attack detection on its own.
- **Rollback Strategy**:
  - Delete `uz.umd.id.biometric.pad` package; no database rollback required.

---

### Stage 4.2: Challenge-Response Active Liveness Protocol & Signed Challenge Token

- **Security Objectives**:
  - Prevent static 2D paper photo attacks, static digital screen presentations, and uncoordinated pre-recorded video replays.
  - Enforce server-side unpredictable prompt sequence generation and time-limited, single-use execution windows.
- **Explicit Trust Boundaries**:
  - Client landmark coordinates and timestamps sent by the browser are **untrusted**.
  - The server verifies physiological velocity bounds, gesture directionality, and temporal arrival ordering; it never trusts client-asserted booleans (e.g. `clientLivenessPassed`).
- **Architecture Changes**:
  - Create `ActiveChallengeService`: Generates short-lived, single-use cryptographically bound `Signed Challenge Tokens` (`HMAC-SHA256`) containing randomized action prompts (e.g. `TURN_LEFT_20_DEG`, `BLINK_TWICE`).
  - Create `LandmarkTrajectoryValidator`: Analyzes time-series landmark coordinates, eye-aspect-ratio (EAR) curves, and head tilt angles.
  - Implement `HeuristicActiveChallengePadProvider` implementing `PresentationAttackDetector`.
- **APIs Affected**:
  - `POST /api/v1/face/pad/challenge`: Generates an unpredictable active challenge token.
  - `POST /api/v1/face/pad/evaluate/active`: Submits trajectory coordinates, frames, and signed challenge token for server-side evaluation.
- **Database Changes**:
  - Add `CHALLENGE_TYPE_PAD` to `auth_challenges` ceremony type enum/check constraint.
- **Security Requirements**:
  - **Signed Challenge Token Semantics**:
    - Format: $\text{Base64Url}(\text{CanonicalChallengeBytes}) \parallel \text{"."} \parallel \text{Base64Url}(\text{HMAC})$.
    - Base64URL is encoding, not encryption; canonical fields are visible; token confidentiality is not required (contains public identifiers and nonces; no private keys, passwords, or biometrics).
    - Server-side only signing key: Browser client never receives the HMAC key and never generates or verifies HMAC tokens.
  - Cryptographically bind all 11 ceremony attributes (`userId`, `projectId`, `sessionId`, `challengeId`, `challengeVersion`, `ceremonyType`, `nonce`, `expiryEpochSeconds`, `keyVersion`, `Origin`, `RP ID`) using domain separation tag `"UMD-ID-CHALLENGE-V2"` with maximum **4-second TTL**.
  - Constant-time MAC comparison strictly enforced via `java.security.MessageDigest.isEqual`.
  - Key rotation support: 15-minute verification overlap grace window for previous key version ($N-1$).
  - **Exact 7-Step Broker and Atomic Challenge Consumption Workflow**:
    1. Receive signed challenge token.
    2. Validate HMAC and request Origin/RP ID.
    3. Verify session and user/project ownership.
    4. Atomically consume challenge in isolated transaction (`Propagation.REQUIRES_NEW`, committing `used_at = NOW()`).
    5. Only then invoke Dedicated Biometric Key Broker to retrieve custody share (which checks authoritative S3 tombstone first).
    6. Perform biometric processing and PAD evaluation.
    7. Record final outcome.
  - **Concurrency Guarantee**: Racing requests presenting the identical token compete at Step 4; exactly one transaction commits (`rowsAffected == 1`). All concurrent contenders fail closed and **never reach Step 5 or invoke the Key Broker**.
  - **Burn-on-Failure**: Consumed challenges remain permanently burned regardless of evaluation outcome; retrying requires a fresh challenge handshake.
  - **Factor-Specific Lockout**: Failed biometric evaluations lock *only* the facial biometric factor, preserving FIDO2 Passkey access to eliminate user DoS attacks; enforce non-blocking progressive delays (0s, 1.5s, 3s, 6s via async scheduling; `Thread.sleep()` is forbidden) and 5-tuple NAT-safe composite rate limiting ($\langle \text{clientIp}, \text{tenantId}, \text{projectId}, \text{sessionId}, \text{account/userId} \rangle$).
- **Test Strategy & Acceptance Criteria**:
  - Unit tests for trajectory math (EAR curve minimum inflection, yaw/pitch angular velocity).
  - Concurrency tests: Verify that 8 parallel requests presenting the same challenge token result in exactly 1 evaluation and 7 immediate HTTP 400/409 rejections.
  - Negative attack tests: Replay previous trajectory, invert gesture sequence, inject constant coordinates.
  - Acceptance Criteria: Legitimate human actions achieve $p_{\text{live}} \ge 0.85$; static photo and wrong-direction gestures achieve $p_{\text{live}} < 0.20$.
- **Required Datasets & Evaluation Methodology**:
  - Internal benchmark recording of 50 distinct subjects performing 10 randomized action sequences across diverse webcams, calculating empirical APCER and BPCER.
- **Known Limitations**:
  - Does NOT protect against real-time deepfakes operated by a live attacker (puppeteered to follow prompts), nor high-end 3D silicone masks worn by living impostors.
- **Rollback Strategy**:
  - Revert `ActiveChallengeService`; disable `ACTIVE_CHALLENGE` mode in configuration.

---

### Stage 4.3: Passive Anti-Injection & Stream Verification

- **Security Objectives**:
  - Detect and filter digital video injection attacks originating from virtual camera drivers, basic browser stream manipulation, and static screen capture loops.
- **Explicit Trust Boundaries**:
  - Browser-reported device metadata (e.g. `"OBS Virtual Camera"`, `MediaTrackCapabilities`) and canvas checks are **untrusted advisory signals**.
  - Server-evaluated frame inter-arrival jitter and temporal continuity are treated as risk indicators, not definitive physical hardware proofs.
- **Architecture Changes**:
  - Client component updates: Filter `navigator.mediaDevices.enumerateDevices()` against known virtual driver signatures; protect canvas context against prototype tampering.
  - Server-side `StreamIntegrityValidator`: Analyzes frame timestamp inter-arrival jitter (Poisson/Gaussian jitter distribution vs artificially constant 33.333ms deltas) and frame sequence continuity.
- **APIs Affected**:
  - `POST /api/v1/face/verify` extended to accept optional `StreamIntegrityReport`.
- **Database Changes**: None.
- **Security Requirements**:
  - Streams originating from detected virtual camera signatures trigger immediate rejection in unattended modes.
  - Inconclusive or missing stream signals must not be imputed as authentic; they degrade the integrity score and require step-up authentication.
- **Test Strategy & Acceptance Criteria**:
  - Automated browser tests simulating virtual camera device labels.
  - Server unit tests verifying timestamp jitter analysis (Poisson/Gaussian jitter distribution vs fixed delta file playback).
  - Acceptance Criteria: Virtual camera signatures flagged with `INTEGRITY_FAILED_VIRTUAL_DEVICE`; genuine hardware camera streams achieve integrity score $\ge 0.90$.
- **Required Datasets & Evaluation Methodology**:
  - Benchmark captures of hardware webcams across USB 2.0, USB 3.0, integrated MIPI laptop cameras, and virtual drivers (OBS, ManyCam, v4l2loopback).
- **Known Limitations**:
  - Advanced adversaries patching browser source code or flashing custom UVC camera firmware can bypass virtual driver filtering. Remote software inspection cannot prove physical photon origin without hardware-signed camera attestation.
- **Rollback Strategy**:
  - Feature-flag `app.biometric.pad.stream-integrity-enabled = false`.

---

### Stage 4.4: Calibrated Risk Fusion, Key Broker & Authoritative Erasure

- **Security Objectives**:
  - Replace naive independent score multiplications with mathematically valid **joint calibration** or copula-based dependency modeling.
  - Account for physical cross-correlations (lighting, motion blur, and capture distance jointly affect face similarity $s$, PAD score $p$, and optical flow $c$).
  - Implement a policy-driven decision engine that routes borderline, uncertain, or out-of-distribution presentations to WebAuthn Passkey step-up authentication.
  - Deploy Dedicated Biometric Key Broker with authoritative S3 WORM tombstone gating.
- **Explicit Trust Boundaries**:
  - Fusion engine runs strictly within trusted backend core.
  - Uses strictly disjoint training and validation splits; never calibrates probabilities on test cohorts.
  - Missing signals are never imputed as $1.0$; out-of-distribution (OOD) inputs detected via Mahalanobis distance fail closed to step-up.
- **Architecture Changes**:
  - Create `BiometricRiskFusionEngine`: Implements Multivariate Logistic Regression with interaction terms, Copula dependency models, and Mahalanobis OOD gating.
  - Create `BiometricKeyBroker`: Mediates all BKCS access; queries authoritative S3 tombstone ledger before every key fetch.
  - Update `FaceBiometricService`: Query `AuthenticationPolicy` for tenant-configured APCER/BPCER operating points.
  - Integrate step-up orchestration with `AuthTransactionService` (Phase 1 State Machine).
- **APIs Affected**:
  - `POST /api/v1/face/verify`: Returns `decisionOutcome = "STEP_UP_REQUIRED"` with `stepUpChallenge` if score is borderline.
- **Database Changes**:
  - Migration `V5__face_pad_policy_enhancements.sql`:
    - Add `pad_min_liveness_score DOUBLE PRECISION NOT NULL DEFAULT 0.80` to `authentication_policies`.
    - Add `pad_action_count INTEGER NOT NULL DEFAULT 2` to `authentication_policies`.
    - Add `pad_score DOUBLE PRECISION` and `pad_outcome VARCHAR(30)` to `face_verification_logs`.
  - Dual-Split DEK Key Custody Store (BKCS) integration:
    - Biometric Key Custody Store configured on Amazon DynamoDB Global Tables (`PointInTimeRecoveryEnabled = false`, on-demand backups denied via SCP).
    - Mediated by an isolated **Biometric Key Broker Service** (enforcing single-use challenge token and user session ownership, resolving `dynamodb:LeadingKeys` tenant-wide access vulnerability).
    - S3 Object Lock Compliance Mode WORM tombstones with bucket versioning and per-object-version retention (7-year retention).
    - 7-step distributed deletion saga with pre-erasure S3 WORM tombstones locked FIRST (`INTENT_LOCKED`), primary BKCS delete, replica verification against generation watermark, conditional confirmation (`ERASURE_CONFIRMED` only when all verified; otherwise `PENDING_REPLICA_VERIFICATION`), and restore-time sweeper reconciliation. Prohibit concurrent re-enrollment during erasure.
- **Security Requirements**:
  - Uncalibrated raw scores must never be passed to Bayesian fusion models.
  - Authoritative S3 tombstone check required before EVERY key fetch and re-enrollment.
  - Explicit limitation acknowledged: Access revocation and perfect secrecy guaranteed; physical cloud storage removal not claimed.
- **Test Strategy & Acceptance Criteria**:
  - Unit tests for all score combinations (High match + Low PAD, Low match + High PAD, High match + High PAD).
  - Step-up transition tests verifying state machine moves from `AUTHENTICATION_PENDING` to `STEP_UP_PASSKEY_PENDING`.
  - Key Broker tests verifying tombstone blocking, 404 replication watermark checks, and fail-closed behavior.
  - Acceptance Criteria: Zero false positives on confirmed attack payloads; seamless step-up prompt returned to client on borderline presentations; penny-accurate \$24.603/mo operational cost model verified.
- **Required Datasets & Evaluation Methodology**:
  - Disjoint benchmark evaluation datasets with strict subject separation: CASIA-SURF, CelebA-Spoof, or internal calibrated cohorts. ROC and DET curve generation for threshold selection.
- **Known Limitations**:
  - Calibration accuracy depends on test cohort demographic representation; potential domain shift between laboratory evaluation and operational user populations.
- **Rollback Strategy**:
  - Apply `V5__rollback.sql` (drop added columns); fallback to Phase 3 threshold engine.

---

### Stage 4.5: Secure Standalone Face Activation Guard & Independent Evaluation Gate

- **Security Objectives**:
  - Establish an administrative gating mechanism for enabling standalone face authentication (`allow_face_standalone = true`) *only* after verified PAD compliance and independent evaluation.
  - Update Developer Playground with comprehensive PAD score breakdown, active prompt guides, and attack simulation tools.
- **Explicit Trust Boundaries**:
  - Only authenticated organization administrators can modify biometric policy.
  - Non-admin users cannot enable standalone biometrics.
- **Architecture Changes**:
  - Policy administration guard: `PATCH /api/v1/organizations/{orgId}/projects/{projId}/policies` rejects `allow_face_standalone = true` unless PAD mode is set to `ACTIVE_CHALLENGE` or `HYBRID`.
  - Frontend Developer Playground (`/playground/face`): Add active challenge UI, real-time trajectory visualization, PAD score breakdown inspector, and virtual camera simulation mode.
- **APIs Affected**:
  - Policy administration endpoints (`/api/v1/projects/*/policy`).
  - Interactive Playground endpoints (`/api/v1/face/playground/*`).
- **Database Changes**: None (uses V5 schema).
- **Security Requirements**:
  - Administrative acknowledgement of informed risk disclaimer prior to enabling standalone biometrics.
  - Audit event `STANDALONE_BIOMETRICS_ENABLED` logged with severity `CRITICAL`.
- **Test Strategy & Acceptance Criteria**:
  - End-to-end multi-factor and standalone login tests.
  - Admin authorization boundary tests: Non-admin users cannot toggle standalone biometrics.
  - Real-browser end-to-end test via Playwright/Chrome DevTools.
  - Acceptance Criteria: Standalone authentication grants sessions in $< 3.5$ s for genuine users; attacks fail closed.
- **Required Datasets & Evaluation Methodology**:
  - Full statistical evaluation protocol report measuring APCER and BPCER across minimum $30,000$ comparisons conforming to ISO/IEC 19795 and ISO/IEC 30107-3 principles.
- **Known Limitations**:
  - Does not replace formal accredited third-party certification (e.g. iBeta Level 1/2 or FIDO Alliance).
- **Rollback Strategy**:
  - Revert `allow_face_standalone = false` across all database rows; re-activate Phase 3 failsafe.

---

## 3. Scope Boundary & Implementation Freeze

> [!IMPORTANT]
> **GATE DIRECTIVE**:
> This document represents an **audited engineering roadmap**.
> 
> In accordance with strict engineering rules:
> - **NO code from Stage 4.1 through 4.5 has been implemented.**
> - Standalone facial authentication remains strictly disabled (`allow_face_standalone = false`).
> - Implementation of Stage 4.1 remains halted until explicit user authorization.
