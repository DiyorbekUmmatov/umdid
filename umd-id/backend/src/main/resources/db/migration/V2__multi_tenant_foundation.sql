-- UMD ID Database Migration V2__multi_tenant_foundation.sql
-- Non-destructive multi-tenant SaaS foundation

-- 1. organizations
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    slug VARCHAR(100) NOT NULL,
    billing_tier VARCHAR(50) NOT NULL DEFAULT 'FREE',
    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_organizations_slug UNIQUE (slug)
);

CREATE INDEX IF NOT EXISTS idx_organizations_slug ON organizations(slug);
CREATE INDEX IF NOT EXISTS idx_organizations_status ON organizations(status);

-- 2. projects
CREATE TABLE IF NOT EXISTS projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    identifier VARCHAR(100) NOT NULL,
    environment VARCHAR(20) NOT NULL DEFAULT 'DEVELOPMENT',
    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_projects_identifier UNIQUE (identifier)
);

CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(organization_id);
CREATE INDEX IF NOT EXISTS idx_projects_identifier ON projects(identifier);

-- 3. organization_members (RBAC)
CREATE TABLE IF NOT EXISTS organization_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(50) NOT NULL DEFAULT 'DEVELOPER',
    invited_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    joined_at TIMESTAMP WITH TIME ZONE,
    CONSTRAINT uq_org_member UNIQUE (organization_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_org_members_user ON organization_members(user_id);
CREATE INDEX IF NOT EXISTS idx_org_members_org ON organization_members(organization_id);

-- 4. project_origins
CREATE TABLE IF NOT EXISTS project_origins (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    origin_url VARCHAR(255) NOT NULL,
    is_wildcard_allowed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_project_origins ON project_origins(project_id, origin_url);

-- 5. project_credentials
CREATE TABLE IF NOT EXISTS project_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    client_id VARCHAR(100) NOT NULL,
    secret_key_hash VARCHAR(255) NOT NULL,
    key_prefix VARCHAR(32) NOT NULL,
    name VARCHAR(150) NOT NULL DEFAULT 'Default API Key',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMP WITH TIME ZONE,
    CONSTRAINT uq_proj_cred_client_id UNIQUE (client_id)
);

CREATE INDEX IF NOT EXISTS idx_proj_cred_project ON project_credentials(project_id);
CREATE INDEX IF NOT EXISTS idx_proj_cred_hash ON project_credentials(secret_key_hash);

-- 6. enabled_modules
CREATE TABLE IF NOT EXISTS enabled_modules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    module_name VARCHAR(50) NOT NULL,
    module_version VARCHAR(30) NOT NULL DEFAULT '1.0.0',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    config_json TEXT,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_project_module UNIQUE (project_id, module_name)
);

CREATE INDEX IF NOT EXISTS idx_enabled_modules ON enabled_modules(project_id, module_name);

-- 7. authentication_policies
CREATE TABLE IF NOT EXISTS authentication_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    policy_mode VARCHAR(50) NOT NULL DEFAULT 'STANDARD',
    require_liveness BOOLEAN NOT NULL DEFAULT TRUE,
    allow_password_fallback BOOLEAN NOT NULL DEFAULT TRUE,
    lockout_threshold INT NOT NULL DEFAULT 5,
    session_duration_minutes INT NOT NULL DEFAULT 1440,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_project_policy UNIQUE (project_id)
);

-- 8. auth_transactions (Authentication State Machine)
CREATE TABLE IF NOT EXISTS auth_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    transaction_token VARCHAR(255) NOT NULL,
    state VARCHAR(50) NOT NULL DEFAULT 'AUTHENTICATION_PENDING',
    required_policy VARCHAR(50) NOT NULL DEFAULT 'STANDARD',
    factor1_completed BOOLEAN NOT NULL DEFAULT FALSE,
    factor2_completed BOOLEAN NOT NULL DEFAULT FALSE,
    metadata_json TEXT,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_auth_transaction_token UNIQUE (transaction_token)
);

CREATE INDEX IF NOT EXISTS idx_auth_trans_project ON auth_transactions(project_id);
CREATE INDEX IF NOT EXISTS idx_auth_trans_token ON auth_transactions(transaction_token);
CREATE INDEX IF NOT EXISTS idx_auth_trans_state ON auth_transactions(state);

-- 9. Seed Default System Tenant and Project
INSERT INTO organizations (id, name, slug, billing_tier, status)
VALUES ('00000000-0000-0000-0000-000000000001', 'Default Organization', 'default-org', 'ENTERPRISE', 'ACTIVE')
ON CONFLICT (slug) DO NOTHING;

INSERT INTO projects (id, organization_id, name, identifier, environment, status)
VALUES ('00000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001', 'Default System Project', 'default-project', 'DEVELOPMENT', 'ACTIVE')
ON CONFLICT (identifier) DO NOTHING;

INSERT INTO project_origins (project_id, origin_url, is_wildcard_allowed)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'http://localhost:3000', false),
    ('00000000-0000-0000-0000-000000000002', 'http://127.0.0.1:3000', false);

INSERT INTO enabled_modules (project_id, module_name, module_version, is_active)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'UMD_PASSKEY', '1.0.0', true),
    ('00000000-0000-0000-0000-000000000002', 'UMD_FACE', '1.0.0', true),
    ('00000000-0000-0000-0000-000000000002', 'UMD_PAD', '1.0.0', true),
    ('00000000-0000-0000-0000-000000000002', 'UMD_SECURITY', '1.0.0', true),
    ('00000000-0000-0000-0000-000000000002', 'UMD_RECOVERY', '1.0.0', true)
ON CONFLICT (project_id, module_name) DO NOTHING;

INSERT INTO authentication_policies (project_id, policy_mode, require_liveness, allow_password_fallback, lockout_threshold, session_duration_minutes)
VALUES ('00000000-0000-0000-0000-000000000002', 'STANDARD', true, true, 5, 1440)
ON CONFLICT (project_id) DO NOTHING;

INSERT INTO project_credentials (project_id, client_id, secret_key_hash, key_prefix, name)
VALUES (
    '00000000-0000-0000-0000-000000000002',
    'umd_client_default_live',
    '2e1c95353592182042a98f1a1aa410c53835eecad0e4d2572b8429188d30e38a',
    'umdid_live_def',
    'Default Bootstrap API Key'
)
ON CONFLICT (client_id) DO NOTHING;

-- 10. Non-Destructively Evolve Existing Tables with project_id
DO $$
BEGIN
    -- users
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='project_id') THEN
        ALTER TABLE users ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE users SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE users ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_users_project_email ON users(project_id, email);
    END IF;

    -- passkey_credentials
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='passkey_credentials' AND column_name='project_id') THEN
        ALTER TABLE passkey_credentials ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE passkey_credentials SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE passkey_credentials ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_passkey_project_user ON passkey_credentials(project_id, user_id);
    END IF;

    -- face_profiles (with key_version for encryption key versioning)
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_profiles' AND column_name='project_id') THEN
        ALTER TABLE face_profiles ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        ALTER TABLE face_profiles ADD COLUMN key_version INT NOT NULL DEFAULT 1;
        UPDATE face_profiles SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE face_profiles ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_face_project_user ON face_profiles(project_id, user_id);
    END IF;

    -- face_verification_logs
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='project_id') THEN
        ALTER TABLE face_verification_logs ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE face_verification_logs SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE face_verification_logs ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_face_logs_project ON face_verification_logs(project_id, user_id);
    END IF;

    -- auth_sessions
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='auth_sessions' AND column_name='project_id') THEN
        ALTER TABLE auth_sessions ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE auth_sessions SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE auth_sessions ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_sessions_project_user ON auth_sessions(project_id, user_id);
    END IF;

    -- auth_challenges
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='auth_challenges' AND column_name='project_id') THEN
        ALTER TABLE auth_challenges ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE auth_challenges SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE auth_challenges ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_challenges_project ON auth_challenges(project_id, challenge_type);
    END IF;

    -- login_history
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='login_history' AND column_name='project_id') THEN
        ALTER TABLE login_history ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE login_history SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE login_history ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_login_history_project ON login_history(project_id, user_id);
    END IF;

    -- security_events
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='security_events' AND column_name='project_id') THEN
        ALTER TABLE security_events ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE security_events SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE security_events ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_security_events_project ON security_events(project_id, user_id);
    END IF;

    -- consent_records
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='consent_records' AND column_name='project_id') THEN
        ALTER TABLE consent_records ADD COLUMN project_id UUID REFERENCES projects(id) ON DELETE CASCADE;
        UPDATE consent_records SET project_id = '00000000-0000-0000-0000-000000000002' WHERE project_id IS NULL;
        ALTER TABLE consent_records ALTER COLUMN project_id SET NOT NULL;
        CREATE INDEX idx_consent_project ON consent_records(project_id, user_id);
    END IF;
END $$;
