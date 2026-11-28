# UMD ID — Multi-Tenant Database Design & Migration Strategy
**Document Version:** 1.0.0  
**Status:** PHASE 0 Deliverable  

---

## 1. Entity-Relationship Architecture

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ ORGANIZATION_MEMBERS : has
    ORGANIZATIONS ||--o{ PROJECTS : owns
    PROJECTS ||--o{ PROJECT_ORIGINS : allows
    PROJECTS ||--o{ PROJECT_CREDENTIALS : issues
    PROJECTS ||--o{ ENABLED_MODULES : activates
    PROJECTS ||--o{ AUTHENTICATION_POLICIES : configures
    PROJECTS ||--o{ USERS : scopes
    PROJECTS ||--o{ WEBHOOK_ENDPOINTS : registers
    PROJECTS ||--o{ USAGE_RECORDS : logs

    USERS ||--o{ PASSKEY_CREDENTIALS : owns
    USERS ||--o{ FACE_PROFILES : owns
    USERS ||--o{ AUTH_TRANSACTIONS : participates
    USERS ||--o{ AUTH_SESSIONS : holds
    USERS ||--o{ RECOVERY_CODES : maintains
    USERS ||--o{ CONSENT_RECORDS : grants
    USERS ||--o{ LOGIN_HISTORY : logs

    ORGANIZATIONS {
        uuid id PK
        string name
        string slug
        string status
        timestamp created_at
    }

    PROJECTS {
        uuid id PK
        uuid organization_id FK
        string name
        string identifier
        string environment
        string status
        timestamp created_at
    }

    PROJECT_CREDENTIALS {
        uuid id PK
        uuid project_id FK
        string client_id UK
        string secret_key_hash
        string key_prefix
        timestamp revoked_at
    }

    ENABLED_MODULES {
        uuid id PK
        uuid project_id FK
        string module_name
        string version
        boolean is_active
        jsonb configuration
    }

    AUTHENTICATION_POLICIES {
        uuid id PK
        uuid project_id FK
        string policy_mode
        boolean require_liveness
        boolean allow_password_fallback
        int max_attempts
    }

    AUTH_TRANSACTIONS {
        uuid id PK
        uuid project_id FK
        uuid user_id FK
        string state
        string required_policy
        boolean factor1_passed
        boolean factor2_passed
        timestamp expires_at
    }
```

---

## 2. New Multi-Tenant Schema Entities

### 2.1 `organizations`
Represents an enterprise tenant or company operating on UMD ID.
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `name` VARCHAR(150) NOT NULL
- `slug` VARCHAR(100) UNIQUE NOT NULL
- `billing_tier` VARCHAR(50) NOT NULL DEFAULT 'FREE'
- `status` VARCHAR(30) NOT NULL DEFAULT 'ACTIVE'
- `created_at` TIMESTAMPTZ NOT NULL DEFAULT NOW()
- `updated_at` TIMESTAMPTZ NOT NULL DEFAULT NOW()

### 2.2 `organization_members`
Team members with specific RBAC roles within an organization.
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `organization_id` UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE
- `user_id` UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE
- `role` VARCHAR(50) NOT NULL (e.g. `OWNER`, `ADMIN`, `DEVELOPER`, `SECURITY_MANAGER`, `AUDITOR`)
- `invited_at` TIMESTAMPTZ NOT NULL DEFAULT NOW()
- `joined_at` TIMESTAMPTZ
- CONSTRAINT `uq_org_member` UNIQUE (organization_id, user_id)

### 2.3 `projects`
Individual applications or integration targets belonging to an organization.
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `organization_id` UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE
- `name` VARCHAR(150) NOT NULL
- `identifier` VARCHAR(100) UNIQUE NOT NULL (e.g. `proj_fintech_portal`)
- `environment` VARCHAR(20) NOT NULL DEFAULT 'DEVELOPMENT' (`DEVELOPMENT`, `STAGING`, `PRODUCTION`)
- `status` VARCHAR(30) NOT NULL DEFAULT 'ACTIVE'
- `created_at` TIMESTAMPTZ NOT NULL DEFAULT NOW()

### 2.4 `project_origins`
Allowed WebAuthn clientDataJSON origins and tenant client API `Origin` allowlist entries (enforced via `PasskeyService` and `ProjectOriginEnforcementInterceptor`; external browser CORS preflight requires edge gateway configuration alongside static localhost CORS in `WebSecurityConfig`).
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `project_id` UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE
- `origin_url` VARCHAR(255) NOT NULL
- `is_wildcard_allowed` BOOLEAN NOT NULL DEFAULT FALSE

### 2.5 `project_credentials`
Public Client IDs and hashed Secret API Keys.
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `project_id` UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE
- `client_id` VARCHAR(100) UNIQUE NOT NULL (Public identifier, e.g. `umd_client_...`)
- `secret_key_hash` VARCHAR(255) NOT NULL (SHA-256 hash of secret API key)
- `key_prefix` VARCHAR(16) NOT NULL (e.g. `umd_sec_live_9a...`)
- `created_at` TIMESTAMPTZ NOT NULL DEFAULT NOW()
- `revoked_at` TIMESTAMPTZ

### 2.6 `enabled_modules`
Tracks selective module activation per project.
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `project_id` UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE
- `module_name` VARCHAR(50) NOT NULL (`UMD_PASSKEY`, `UMD_FACE`, `UMD_PAD`, `UMD_SECURITY`, `UMD_RECOVERY`)
- `module_version` VARCHAR(30) NOT NULL DEFAULT '1.0.0'
- `is_active` BOOLEAN NOT NULL DEFAULT TRUE
- `config_json` TEXT
- CONSTRAINT `uq_project_module` UNIQUE (project_id, module_name)

### 2.7 `authentication_policies`
Policy configuration for projects.
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `project_id` UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE
- `policy_mode` VARCHAR(50) NOT NULL DEFAULT 'STANDARD' (`STANDARD`, `ADVANCED`, `HIGH_SECURITY`)
- `require_liveness` BOOLEAN NOT NULL DEFAULT TRUE
- `allow_password_fallback` BOOLEAN NOT NULL DEFAULT TRUE
- `lockout_threshold` INT NOT NULL DEFAULT 5
- `session_duration_minutes` INT NOT NULL DEFAULT 1440

### 2.8 `auth_transactions`
Stateful authentication session binding multiple factors.
- `id` UUID PRIMARY KEY DEFAULT gen_random_uuid()
- `project_id` UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE
- `user_id` UUID REFERENCES users(id) ON DELETE CASCADE
- `transaction_token` VARCHAR(255) UNIQUE NOT NULL
- `state` VARCHAR(50) NOT NULL (`AUTHENTICATION_PENDING`, `PARTIALLY_AUTHENTICATED`, `AUTHENTICATED`, `FAILED`, `EXPIRED`)
- `required_policy` VARCHAR(50) NOT NULL
- `factor1_completed` BOOLEAN NOT NULL DEFAULT FALSE
- `factor2_completed` BOOLEAN NOT NULL DEFAULT FALSE
- `expires_at` TIMESTAMPTZ NOT NULL
- `created_at` TIMESTAMPTZ NOT NULL DEFAULT NOW()

---

## 3. Backward-Compatible Migration Plan

The migration from V1 (standalone single-tenant) to V2 (multi-tenant SaaS) will be executed via Flyway non-destructively:

### `V2__multi_tenant_foundation.sql` (Phase 1 Execution)
1. **Create New Multi-Tenant Tables:** `organizations`, `organization_members`, `projects`, `project_origins`, `project_credentials`, `enabled_modules`, `authentication_policies`, `auth_transactions`.
2. **Bootstrap Default Tenant:**
   - Create a system organization: `Default Organization (id: 00000000-0000-0000-0000-000000000001)`.
   - Create a default project: `Default System Project (id: 00000000-0000-0000-0000-000000000002)`.
   - Enable `http://localhost:3000` in `project_origins`.
   - Activate `UMD_PASSKEY`, `UMD_FACE`, `UMD_PAD`, `UMD_SECURITY`, `UMD_RECOVERY` for the default project.
3. **Add `project_id` to Existing Records:**
   - Add `project_id UUID` column to `users`, `passkey_credentials`, `face_profiles`, `face_verification_logs`, `auth_sessions`, `auth_challenges`, `login_history`, `security_events`, `consent_records`.
   - Set `project_id = '00000000-0000-0000-0000-000000000002'` for all existing records.
   - Apply `NOT NULL` constraint and foreign key references `REFERENCES projects(id) ON DELETE CASCADE`.
   - Create tenant-scoped composite indexes:
     - `CREATE INDEX idx_users_project_email ON users(project_id, email);`
     - `CREATE INDEX idx_passkey_project_user ON passkey_credentials(project_id, user_id);`
     - `CREATE INDEX idx_face_project_user ON face_profiles(project_id, user_id);`
     - `CREATE INDEX idx_sessions_project_user ON auth_sessions(project_id, user_id);`
