# UMD ID — Multi-Phase Implementation Roadmap
**Document Version:** 1.0.0  
**Status:** PHASE 0 Deliverable  
**Execution Model:** Strict Sequential Execution with Phase-by-Phase Quality Gates  

---

## 1. Execution Protocol

In accordance with Critical Development Rule 9:
> **Do not start the next phase until the current phase passes its acceptance criteria and the user explicitly approves progression.**

Each phase delivers:
1. Working source code & automated tests.
2. Complete documentation updates.
3. Automated test execution report.
4. Security and acceptance verification.
5. Explicit Phase Completion Report.

---

## 2. Phase-by-Phase Roadmap

### PHASE 0 — Existing Project Audit & Architecture (CURRENT)
- [x] In-depth audit of current codebase (Java 21, WebAuthn4J, Next.js 14, PostgreSQL).
- [x] Gap analysis against multi-tenant SaaS requirements.
- [x] Production architecture and modular decomposition design.
- [x] STRIDE threat model & Presentation Attack Detection (PAD) analysis.
- [x] Multi-tenant database design and backward-compatible Flyway migration plan.
- [x] Versioned REST API design and endpoint catalog.
- [x] Phased implementation roadmap and strict acceptance criteria.
- **Milestone:** Deliver all 7 architecture specifications and request user approval to begin Phase 1.

---

### PHASE 1 — UMD Core (Multi-Tenant Foundation & State Machine)
- **Scope:**
  - Flyway migration `V2__multi_tenant_foundation.sql` (Organizations, Projects, Credentials, Modules, Policies).
  - Bootstrap default system tenant and project for existing data compatibility.
  - Implement `TenantContext` and Spring Security multi-tenant filter.
  - Implement Organization and Project service layer with strict tenant scoping.
  - Implement Module Registry & Activation Gate (`ModuleRegistryService`).
  - Implement Transactional Authentication State Machine (`AuthTransactionService`).
  - Automated negative tests verifying cross-tenant access rejection.
- **Acceptance Gate:** Multi-tenant entities created, tenant isolation proven via negative tests, module activation enforced at backend level.

---

### PHASE 2 — UMD Passkey (FIDO2 / WebAuthn Integration)
- **Scope:**
  - Parameterize WebAuthn Relying Party configuration per project (dynamic RP ID and origin binding).
  - Multi-device passkey credential management and signature counter enforcement.
  - Project-level passkey authentication options and assertion verification.
  - Unit and integration tests for attestation, assertion, counter rollback prevention, and origin validation.
- **Acceptance Gate:** Multiple passkeys registered per project with real cryptographic verification and counter replay defenses.

---

### PHASE 3 — UMD Face (1:1 Biometric Verification & Protection)
- **Scope:**
  - Standardize biometric provider adapter interface (`BiometricProviderAdapter`).
  - Implement 1:1 facial vector matching with documented FAR/FRR thresholds.
  - Enforce explicit GDPR-compliant biometric consent before template capture.
  - Authenticated AES-256-GCM encryption with external environment key management.
  - Template sanitization and deletion endpoints.
  - Integration tests for encryption tamper detection and matching accuracy.
- **Acceptance Gate:** Biometric vectors safely encrypted at rest, verified matching score evaluation, and GDPR deletion verified.

---

### PHASE 4 — Advanced Liveness & Presentation Attack Detection (PAD)
- **Scope:**
  - Implement multi-stage Presentation Attack Detection subsystem (ISO/IEC 30107-3).
  - Server-side timed challenge-response protocol (dynamic motion prompt validation).
  - Screen moire / print artifact texture analysis.
  - Replay and virtual camera injection defense with session-bound nonces.
  - Documented attack-resistance test report.
- **Acceptance Gate:** Defends against 2D printed photos and static screen replays; rejects expired or replayed verification sessions.

---

### PHASE 5 — UMD Security (Risk Engine, Devices, Sessions)
- **Scope:**
  - Explainable Security Risk Engine evaluating device novelty, location shift, and repeated failures.
  - Trusted Device management and recognition.
  - Server-side session management with refresh token rotation and token reuse detection.
  - Comprehensive immutable security event audit logging.
  - Multi-Factor Authentication policy enforcement (`STANDARD`, `ADVANCED`, `HIGH_SECURITY`).
- **Acceptance Gate:** Suspicious authentication escalation verified; token reuse revokes entire session family.

---

### PHASE 6 — UMD Recovery (Secure Account Fallbacks)
- **Scope:**
  - Secure account ownership recovery protocols.
  - Cryptographically generated single-use emergency backup recovery codes.
  - Device replacement and passkey re-enrollment authorization workflows.
  - Immediate session invalidation across all devices upon recovery execution.
  - Recovery abuse rate limiting and alerting.
- **Acceptance Gate:** Recovery verified without bypassing mandatory project high-security policies.

---

### PHASE 7 — UMD SaaS Dashboard (Organization & Project Portal)
- **Scope:**
  - Next.js 14 SaaS Organization Portal (Organization overview, team members, RBAC invites).
  - Project Dashboard (API keys management, origin allowlisting, policy selector).
  - Module Activation UI with real-time dependency status.
  - Usage analytics, active sessions, and security history logs.
  - Multi-language support (Uzbek, English, Russian).
- **Acceptance Gate:** Full end-to-end management of organizations, projects, API keys, and module activation via UI.

---

### PHASE 8 — UMD SDK & Developer Integration
- **Scope:**
  - Standalone TypeScript/JavaScript SDK (`@umd-id/sdk`).
  - Next.js / React client-side biometric integration helpers.
  - Backend webhook signing (HMAC-SHA256) and dispatch subsystem.
  - Interactive OpenAPI / Swagger developer portal.
  - Sample integration application.
- **Acceptance Gate:** External application integrates passkeys and face authentication using SDK in under 10 lines of code.

---

### PHASE 9 — End-to-End Validation & Production Readiness
- **Scope:**
  - Full automated regression test suite execution.
  - Cross-tenant penetration and boundary leakage tests.
  - Production Docker Compose and container hardening.
  - Zero-knowledge secret audit (verifying no credentials or templates are leaked in logs).
  - Final Production Readiness Report.
- **Acceptance Gate:** All automated tests pass; zero unresolved critical/high vulnerabilities; platform fully runnable locally.
