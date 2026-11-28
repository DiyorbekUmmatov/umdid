# UMD ID — System Architecture & Modular SaaS Design
**Document Version:** 1.0.0  
**Status:** PHASE 0 Deliverable  

---

## 1. System Overview

UMD ID is structured as a **production-oriented modular monolith** designed for multi-tenant SaaS delivery. It allows independent organizations to create projects, configure custom biometric authentication policies, selectively activate feature modules, and integrate passwordless authentication into their external applications via SDKs and REST APIs.

---

## 2. High-Level Modular SaaS Architecture

```mermaid
flowchart TD
    subgraph ClientLayer["Client & Developer Layer"]
        SDK["UMD ID JavaScript / TypeScript SDK"]
        WebDash["UMD ID SaaS Dashboard (Next.js 14)"]
        ThirdParty["Customer Web & Mobile Apps"]
    end

    subgraph GatewayLayer["API Gateway & Security Filter Chain"]
        CORS["CORS & Origin Validation"]
        TenantResolver["Tenant & Project Context Resolver"]
        AuthFilter["JWT & Cookie Authentication Filter"]
        RateLimiter["Adaptive Rate Limiter & Risk Filter"]
    end

    subgraph CoreEngine["UMD Core Engine"]
        ModuleRegistry["Module Activation Registry"]
        StateMachine["Authentication State Machine"]
        TenantService["Tenant & Organization Manager"]
        ProjectService["Project & Credential Manager"]
        AuditService["Enterprise Audit Event Bus"]
    end

    subgraph FeatureModules["Modular Feature Services"]
        ModPasskey["UMD Passkey (FIDO2 / WebAuthn)"]
        ModFace["UMD Face (1:1 Vector Biometrics)"]
        ModPAD["Liveness & PAD Subsystem"]
        ModSecurity["UMD Security (Risk & Devices)"]
        ModRecovery["UMD Recovery (Account Fallbacks)"]
    end

    subgraph DataLayer["Persistence & Cryptography"]
        PG[(PostgreSQL Multi-Tenant DB)]
        EncVault["AES-256-GCM Vault (Keys Outside DB)"]
        AuditLogs[(Immutable Audit Storage)]
    end

    SDK --> GatewayLayer
    WebDash --> GatewayLayer
    ThirdParty --> GatewayLayer

    GatewayLayer --> TenantResolver
    TenantResolver --> CoreEngine

    CoreEngine --> ModuleRegistry
    ModuleRegistry -->|Enforces Activation| FeatureModules
    StateMachine -->|Coordinates Factors| FeatureModules

    FeatureModules --> DataLayer
    CoreEngine --> DataLayer
```

---

## 3. Modular Product Structure

The platform is strictly organized into **7 decoupled modules**:

```
umd-id/
├── backend/src/main/java/uz/umd/id/
│   ├── core/                  # Module 1: UMD Core (Identity, Multi-Tenancy, Registry, State Machine)
│   │   ├── tenant/            # Organization & Project contexts
│   │   ├── statemachine/      # Authentication transaction state transitions
│   │   ├── registry/          # Module activation & dependency registry
│   │   └── policy/            # Policy evaluation (Standard, Advanced, High Security)
│   ├── passkey/               # Module 2: UMD Passkey (WebAuthn4J RP, Challenge, Attestation, Assertion)
│   ├── face/                  # Module 3: UMD Face (1:1 Biometric Verification, Vector Store, Encryption)
│   ├── pad/                   # Module 4: Liveness & Presentation Attack Detection Adapter
│   ├── security/              # Module 5: UMD Security (Risk Scoring, Device Fingerprints, Sessions)
│   ├── recovery/              # Module 6: UMD Recovery (Emergency Codes, Verified Fallback Channels)
│   └── audit/                 # Cross-cutting audit logging
├── frontend/                  # Module 7: UMD SaaS Dashboard & Developer Portal
└── sdk/                       # UMD SDK (TypeScript/JavaScript Developer Integration Package)
```

### Module Responsibilities:

1. **UMD Core:** Identity foundation, Organization and Project scoping, API key validation, TenantContext resolution, Authentication State Machine orchestration, and Module Activation enforcement.
2. **UMD Passkey:** Standards-compliant FIDO2/WebAuthn Relying Party, dynamic RP ID / origin binding per project, credential registration, authentication, signature counter verification, and revocation.
3. **UMD Face:** Biometric enrollment, 1:1 facial vector matching, authenticated AES-256-GCM template encryption, GDPR consent records, and template deletion.
4. **UMD Liveness & PAD:** Provider-agnostic Presentation Attack Detection subsystem protecting against 2D photos, screen replays, 3D masks, and virtual camera spoofing.
5. **UMD Security:** Explainable risk scoring, active session tracking, trusted device management, token reuse detection, and security history.
6. **UMD Recovery:** Secure account ownership recovery, emergency backup codes, and session invalidation after sensitive recovery.
7. **UMD SaaS Dashboard & SDK:** Multi-tenant administration portal, project credential manager, and client-side integration library.

---

## 4. Multi-Tenant Isolation Architecture

### 4.1 Tenant Scoping Hierarchy
- **Platform:** Global instance hosting multiple Organizations.
- **Organization:** A customer company or enterprise tenant. Owns team members, billing status, and projects.
- **Project:** A specific customer application or website. Owns enabled modules, authentication policies, allowed origins, public client IDs, secret API keys, and end-user biometric credentials.

### 4.2 Tenant Context Resolution Protocol

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client App (SDK / Web)
    participant GW as API Gateway & Tenant Resolver
    participant Core as Core Security Context
    participant DB as Tenant-Scoped Repository

    Client->>GW: Request with X-Project-ID / Bearer Token / API Key
    GW->>GW: Validate Project Status & Allowed Origins
    GW->>Core: Set TenantContext(orgId, projectId, callerRole)
    Core->>DB: Execute Query with WHERE project_id = :projectId
    DB-->>Core: Tenant-Isolated Records
    Core-->>Client: Response (No Cross-Tenant Leakage)
```

1. **Client Identification & Origin Boundaries:**
   - Public Client ID / `X-Project-ID`: Scopes tenant authentication, WebAuthn ceremonies, and client API `Origin` header enforcement (`ProjectOriginEnforcementInterceptor`, returning `403 ORIGIN_NOT_ALLOWED` when configured `project_origins` reject an unauthorized `Origin`, paired with `PasskeyService` strict `clientDataJSON.origin` and RP ID checks). Note: monolith `WebSecurityConfig` statically restricts direct browser CORS preflight to localhost development origins (`http://localhost:3000`, `http://127.0.0.1:3000`); production multi-origin SPAs rely on the edge reverse-proxy / API Gateway layer for CORS headers.
   - Secret API Key (`X-API-Key`): Used for backend/SDK tenant authentication; resolves the owning project deterministically in `TenantSecurityFilter`.
2. **Tenant Context Enforcer:**
   - A thread-local `TenantContext` is established for each authenticated request.
   - All database queries for project-owned data (passkeys, biometric profiles, sessions, audit records) are scoped by `project_id`.
   - Access attempts across tenant boundaries throw an immediate `AccessDeniedException` and log a high-severity security event.

---

## 5. Authentication State Machine

UMD ID enforces a strict transaction-based authentication state machine. The final authenticated session is issued **only** when all factors required by the project's policy have been verified independently.

```mermaid
stateDiagram-v2
    [*] --> UNREGISTERED: Initial State
    UNREGISTERED --> PENDING_VERIFICATION: Submit Registration
    PENDING_VERIFICATION --> ACTIVE: Verify Email / Phone
    ACTIVE --> AUTHENTICATION_PENDING: Initiate Login Transaction

    state AUTHENTICATION_PENDING {
        [*] --> Factor1_Prompt
        Factor1_Prompt --> Factor1_Verified: Passkey / Primary Factor
    }

    AUTHENTICATION_PENDING --> AUTHENTICATED: Policy = STANDARD (1 Factor)
    AUTHENTICATION_PENDING --> PARTIALLY_AUTHENTICATED: Policy = ADVANCED or HIGH_SECURITY

    state PARTIALLY_AUTHENTICATED {
        [*] --> Factor2_Prompt
        Factor2_Prompt --> Factor2_Verified: Face + PAD Verified
    }

    PARTIALLY_AUTHENTICATED --> AUTHENTICATED: All Required Factors Succeeded
    PARTIALLY_AUTHENTICATED --> LOCKED: Max Attempts Exceeded
    AUTHENTICATION_PENDING --> LOCKED: Max Attempts Exceeded

    AUTHENTICATED --> RECOVERY_PENDING: Initiated Account Recovery
    RECOVERY_PENDING --> AUTHENTICATED: Recovery Proof Accepted
    RECOVERY_PENDING --> LOCKED: Recovery Failed

    LOCKED --> ACTIVE: Lock Duration Expired or Admin Unlock
    ACTIVE --> DISABLED: Account Revoked
    DISABLED --> [*]
```

### Legal Transition Rules:
- **`AUTHENTICATION_PENDING` $\rightarrow$ `AUTHENTICATED`:** Permitted only when `ProjectPolicy == STANDARD` and Passkey assertion is verified.
- **`AUTHENTICATION_PENDING` $\rightarrow$ `PARTIALLY_AUTHENTICATED`:** Permitted when Factor 1 succeeds but policy demands Factor 2 (`ADVANCED` or `HIGH_SECURITY`).
- **`PARTIALLY_AUTHENTICATED` $\rightarrow$ `AUTHENTICATED`:** Permitted only when independent biometric face verification AND presentation attack detection (PAD) pass within transaction timeout (180s).
- **Illegal Jump Protection:** Any attempt to claim `AUTHENTICATED` without valid intermediate transaction proofs triggers immediate transaction cancellation and security audit logging.

---

## 6. Module Activation Registry

Every module registers its capabilities, dependencies, and activation constraints:

```mermaid
flowchart LR
    UMD_Core["UMD Core (Base)"] --> UMD_Passkey["UMD Passkey"]
    UMD_Core --> UMD_Face["UMD Face"]
    UMD_Face --> UMD_PAD["UMD PAD (Liveness)"]
    UMD_Core --> UMD_Security["UMD Security"]
    UMD_Core --> UMD_Recovery["UMD Recovery"]
```

- If `UMD_Face` is enabled for a project, `UMD_PAD` must automatically be activated as a mandatory security dependency.
- If a client initiates `/api/v1/face/*` for a project where `UMD_Face` is disabled, the backend immediately returns `403 Forbidden (MODULE_NOT_ACTIVATED)`.
