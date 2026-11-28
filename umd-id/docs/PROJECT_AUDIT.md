# UMD ID — System Audit & Technical Assessment Report
**Document Version:** 1.0.0  
**Date:** November 2026  
**Status:** PHASE 0 Deliverable  
**Author:** Principal Software Architect, Application Security & Biometric Engineering Team  

---

## 1. Executive Summary

UMD ID was initially conceived as a standalone biometric authentication platform implementing:
1. **Passkeys / WebAuthn (FIDO2)**
2. **Independent camera-based Face Recognition with authenticated template encryption**

This audit evaluates the codebase built to date against the updated enterprise mandate: **transforming UMD ID into a modular, multi-tenant SaaS authentication platform** that external companies and developers can integrate into their applications.

The existing codebase provides a solid, modern foundation (Java 21, Spring Boot 3.3.4, WebAuthn4J, PostgreSQL, AES-256-GCM crypto, Next.js 14 App Router, Tailwind CSS, `@simplewebauthn/browser`). However, significant architectural expansion is required to achieve enterprise multi-tenancy, project-level credentialing, configurable authentication policies, modular activation gates, and production-grade Presentation Attack Detection (PAD).

---

## 2. Inventory of Existing Components

### 2.1 Backend (Java 21 / Spring Boot 3.3.4)
- **Framework & Libraries:**
  - Spring Boot 3.3.4 (Web, Security, Data JPA, Validation, Actuator)
  - WebAuthn4J Core `0.28.4.RELEASE` (FIDO2 / WebAuthn standard attestation and assertion verification)
  - JJWT `0.12.6` (HMAC-SHA256 access tokens)
  - PostgreSQL Driver + Flyway Migration
  - SpringDoc OpenAPI `2.6.0` (Swagger UI at `/swagger-ui/index.html`)
  - BCrypt password encoder
- **Database Schema (V1__initial_schema.sql):**
  - 14 tables: `users`, `user_profiles`, `passkey_credentials`, `face_profiles`, `face_verification_logs`, `auth_sessions`, `auth_challenges`, `refresh_tokens`, `trusted_devices`, `login_history`, `consent_records`, `security_events`, `password_reset_tokens`, `email_verification_tokens`.
- **Security & Cryptography:**
  - `CryptoUtils`: Authenticated AES-256-GCM encryption/decryption with 12-byte random IVs and 16-byte authentication tags. Keys are loaded strictly from the environment (`BIOMETRIC_ENCRYPTION_KEY`) outside the database.
  - HttpOnly SameSite=Lax cookies (`umd_access_token`, `umd_refresh_token`).
  - Refresh token rotation with SHA-256 token hashing.
- **Biometric Adapter:**
  - `BiometricEngineAdapter`: Interface for enrollment evaluation, verification, and engine status.
  - `LocalBiometricEngineAdapter`: Cosine similarity vector matching with variance/entropy validation against flat/zero injection and liveness enforcement.
- **Automated Tests:**
  - 14 automated unit/integration tests running via JUnit 5 and Mockito, covering:
    - Biometric vector cosine similarity and false vector rejection
    - Degenerate zero/flat vector entropy rejection
    - Liveness check enforcement
    - AES-256-GCM authenticated encryption round-trip and tamper detection
    - SHA-256 token hashing
    - WebAuthn registration/login challenge options generation
    - User registration and validation

### 2.2 Frontend (Next.js 14 / TypeScript / Tailwind CSS)
- **App Router Structure:**
  - Public pages: `/`, `/login`, `/register`, `/verify`
  - Biometric Setup: `/setup/passkey`, `/setup/face`
  - SaaS Dashboard: `/dashboard`, `/dashboard/profile`, `/dashboard/security`, `/dashboard/devices`, `/dashboard/activity`, `/dashboard/privacy`
- **UI/UX & Branding:**
  - Dark Navy (`#070B14`, `#0B1120`), Electric Blue (`#0066FF`), Purple (`#7C3AED`).
  - Controlled glassmorphism, responsive desktop/mobile layouts, subtle Framer Motion micro-interactions.
- **Internationalization (i18n):**
  - Full translations for Uzbek (Latin default), English, and Russian.
- **Biometric Scanner Component (`FaceCameraScanner`):**
  - Uses native `MediaDevices.getUserMedia` with video frame capture and canvas analysis.
  - Measures inter-frame motion vector differential to verify physical liveness before vector extraction.

---

## 3. Gap Analysis Against SaaS Multi-Tenant Requirements

| Requirement | Current Status | Production SaaS Requirement | Severity / Gap |
| :--- | :--- | :--- | :--- |
| **Tenant Isolation** | Single-tenant (flat `users` table) | Multi-tenant (`organizations`, `organization_members`, `projects`). Strict server-side tenant scoping. | **CRITICAL** |
| **Role-Based Access Control (RBAC)** | Single user role (`ROLE_USER`) | Hierarchical RBAC: Platform Super Admin, Organization Owner, Admin, Developer, Security Manager, Auditor. | **HIGH** |
| **Project Credentials** | Single app origin (`localhost:3000`) | Multi-project API credentials (Public Client ID for frontend, Secret API Key for backend server-to-server, Allowed Origins list). | **CRITICAL** |
| **Modular Activation** | Hardcoded monolithic auth flow | 7 independent modules with project-level activation flags (`enabled_modules`) enforced on the backend. | **CRITICAL** |
| **Authentication Policies** | Single-factor choice (Passkey OR Face OR Password) | Configurable policies: Standard (Passkey), Advanced (Face + Passkey), High Security (MFA: Face AND Passkey). | **HIGH** |
| **Auth State Machine** | Implicit session creation | Transaction-based authentication state machine (`AUTHENTICATION_PENDING`, `PARTIALLY_AUTHENTICATED`, etc.). | **HIGH** |
| **Liveness & PAD** | Client-side frame differential | Production-grade Presentation Attack Detection (PAD) conforming to ISO/IEC 30107-3 with server-side session binding. | **HIGH** |
| **Account Recovery** | Token-based password reset | Secure recovery workflows, emergency backup codes, step-up verification, device replacement safeguards. | **MEDIUM** |
| **Developer SDK** | Direct REST API calls | Versioned SDK (TS/JS), React/Next.js client widgets, server-side verification helpers, and signed webhooks. | **HIGH** |

---

## 4. Security Weaknesses & Technical Debt Identified

1. **Lack of Tenant Scoping in Data Layer:**
   - In the current schema, records such as `auth_sessions`, `face_profiles`, and `passkey_credentials` link only to `user_id`. In a multi-tenant B2B2C context, identities must either be tenant-scoped or federated through project membership to prevent cross-tenant data leakage.
2. **Client-Side Liveness Extraction Vulnerability:**
   - While the current `FaceCameraScanner` calculates frame motion differential in the browser, an adversary with access to developer tools could theoretically inject synthetic vector payloads if the backend solely trusts the `livenessPassed` boolean.
   - *Mitigation needed:* The backend must enforce cryptographic session-bound challenge-response protocols and integrate with verified server-side PAD verification providers.
3. **Session Secret Invalidation:**
   - JWT access tokens are stateless with a 15-minute lifetime. While refresh tokens are statefully rotated and revoked, immediate access token blacklisting requires Redis or a short-lived token revocation list.
4. **Missing Organization & Project Context in Security Context:**
   - The Spring Security `SecurityUser` only holds `userId` and `email`. It needs a dynamic `TenantContext` to enforce data isolation across repositories automatically.

---

## 5. Architectural Assets to Preserve

The following existing components will be **preserved, extended, and integrated** into the new modular multi-tenant architecture:
1. **WebAuthn4J Core Integration (`PasskeyService`):** The cryptographic FIDO2 verification engine is robust and compliant. It will be refactored into the `UMD Passkey` module and parameterized with project-specific RP IDs and allowed origins.
2. **Authenticated AES-256-GCM Crypto Engine (`CryptoUtils`):** The authenticated encryption model for biometric templates is production-ready and complies with zero-knowledge database requirements.
3. **Glassmorphic Design System & Component Foundation:** The dark navy UI, localization architecture (`lib/i18n.tsx`), and responsive dashboard shells will be preserved and evolved into the SaaS Organization & Project Dashboard.
4. **Biometric Adapter Contract (`BiometricEngineAdapter`):** The abstraction boundary separating the core backend from specific face matching engines is already in place and will be expanded to support enterprise PAD providers.
5. **Audit Event Structure:** The schema and services for `login_history` and `security_events` will be adapted to include `organization_id` and `project_id`.

---

## 6. Audit Verdict & Recommendation

**Verdict:** The existing codebase is sound, stable, and clean. It must **not** be discarded.  
**Recommendation:** Execute a phased, non-destructive migration starting with **Phase 1: UMD Core**, creating the multi-tenant SaaS schema and authentication state machine without breaking existing passkey and cryptographic capabilities.
