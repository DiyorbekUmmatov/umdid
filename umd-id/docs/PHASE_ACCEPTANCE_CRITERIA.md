# UMD ID — Phase Acceptance Criteria & Quality Gates
**Document Version:** 1.0.0  
**Status:** PHASE 0 Deliverable  

---

## 1. Quality Gate Philosophy

Every phase must satisfy explicit, verifiable acceptance criteria before progression. No phase will advance without passing its automated test suite and receiving explicit user approval.

---

## 2. Detailed Criteria by Phase

### PHASE 0 — Project Audit & Architecture
- [x] Complete codebase audit documented in `PROJECT_AUDIT.md`.
- [x] Modular SaaS architecture with Mermaid diagrams in `ARCHITECTURE.md`.
- [x] STRIDE threat model and PAD analysis in `SECURITY_THREAT_MODEL.md`.
- [x] Multi-tenant ERD and non-destructive Flyway migration strategy in `DATABASE_DESIGN.md`.
- [x] Versioned REST API and standardized error catalog in `API_DESIGN.md`.
- [x] Sequential 9-phase execution plan in `IMPLEMENTATION_ROADMAP.md`.
- [x] Acceptance criteria defined for all phases in `PHASE_ACCEPTANCE_CRITERIA.md`.
- **Status:** **COMPLETE — Awaiting User Approval to Begin Phase 1.**

---

### PHASE 1 — UMD Core
- [ ] Flyway migration `V2__multi_tenant_foundation.sql` applies successfully without data loss on existing records.
- [ ] `organizations` and `projects` tables created with appropriate foreign keys and indexes.
- [ ] `TenantContext` established from request headers/tokens and cleared after execution.
- [ ] Automated negative tests prove that Tenant A cannot access, query, or modify Tenant B's users or projects (returns `403 Forbidden`).
- [ ] `ModuleRegistryService` prevents disabled modules from processing requests.
- [ ] Authentication State Machine validates all legal transitions and rejects invalid state jumps.
- [ ] All automated unit and integration tests for Core pass (100% build success).

---

### PHASE 2 — UMD Passkey
- [ ] WebAuthn registration options bind dynamically to the calling project's RP ID and allowed origins.
- [ ] Passkey attestation verified cryptographically using WebAuthn4J.
- [ ] Passkey assertion verified cryptographically with signature counter validation.
- [ ] Attempting to replay an assertion with a stale or decreased counter triggers credential revocation and a security alert.
- [ ] Multiple passkeys can be enrolled per user, labeled, and individually revoked.
- [ ] Origin header mismatch triggers immediate rejection.

---

### PHASE 3 — UMD Face
- [ ] 1:1 facial vector matching evaluates against enrolled template with configurable threshold ($\ge 0.72$).
- [ ] Template enrollment strictly requires active biometric consent; missing consent throws `400 Bad Request`.
- [ ] Stored biometric templates are encrypted using authenticated AES-256-GCM.
- [ ] Any modification to stored ciphertext or IV triggers GCM authentication failure during decryption.
- [ ] Encryption keys are loaded from environment variables and never logged or stored in PostgreSQL.
- [ ] Biometric profile deletion endpoint sanitizes stored vectors and records a `FACE_DELETED` security event.

---

### PHASE 4 — Advanced Liveness & Presentation Attack Detection (PAD)
- [ ] Presentation Attack Detection subsystem successfully rejects 2D photo prints and static screen displays.
- [ ] Timed challenge-response protocol enforces dynamic facial micro-motions before capture.
- [ ] Verification session tokens are single-use and expire within 180 seconds.
- [ ] Replayed verification session tokens are rejected immediately.
- [ ] Provider adapter interface allows seamless switching between local neural PAD and enterprise cloud PAD providers.

---

### PHASE 5 — UMD Security
- [ ] Security Risk Engine evaluates authentication attempts and assigns explainable risk scores.
- [ ] High-risk login attempts escalate to mandatory step-up verification.
- [ ] Trusted devices are identified by secure device fingerprint and tracked with last-seen timestamps.
- [ ] Active session revocation invalidates session tokens server-side.
- [ ] Refresh token rotation prevents token reuse; reusing a revoked token immediately invalidates the entire token family.
- [ ] High-Security policy requires both independent Face + PAD and Passkey factors before granting session tokens.

---

### PHASE 6 — UMD Recovery
- [ ] Account recovery workflow verifies user ownership without bypassing high-security policy constraints.
- [ ] Cryptographically generated emergency backup codes are hashed at rest and single-use.
- [ ] Executing account recovery automatically invalidates all active sessions across all devices.
- [ ] Excessive failed recovery attempts trigger temporary lockout and administrative alerts.

---

### PHASE 7 — UMD SaaS Dashboard
- [ ] Organization administration UI allows creating organizations, viewing team members, and inviting members with RBAC roles.
- [ ] Project dashboard allows generating and revoking Public Client IDs and Secret API Keys.
- [ ] Secret API keys are shown once upon creation and hashed at rest.
- [ ] Module activation switches update project configuration and enforce dependencies in real-time.
- [ ] Security history and login activity logs are searchable and filterable.
- [ ] Interface renders responsively in dark mode across Uzbek, English, and Russian.

---

### PHASE 8 — UMD SDK & Developer Integration
- [ ] Standalone TypeScript SDK allows initializing UMD ID client with Project Client ID.
- [ ] SDK respects project module activation and policy constraints.
- [ ] Webhook subsystem signs event payloads using HMAC-SHA256 with verifiable timestamp headers.
- [ ] OpenAPI / Swagger documentation includes all multi-tenant endpoints and error schemas.
- [ ] Next.js sample integration repository demonstrates 1-click Passkey and Camera Face authentication.

---

### PHASE 9 — End-to-End Validation & Production Readiness
- [ ] Full regression test suite passes with zero failures.
- [ ] Cross-tenant penetration tests verify complete tenant isolation.
- [ ] Docker Compose file spins up PostgreSQL, Backend, and Frontend cleanly in one command.
- [ ] Security audit confirms zero plaintext secrets, tokens, or biometric templates in logs or source control.
- [ ] Final Production Readiness Report signed off.
