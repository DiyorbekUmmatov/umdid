-- UMD ID Database Migration V12__phase_5_security_risk_and_token_families.sql
-- Phase 5: Explainable Security Risk Engine, Refresh Token Families & Reuse Detection, Trusted Device Lifecycle

-- 1. refresh_tokens: add token family tracking, rotation chain lineage, and revocation audit reason
ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS family_id UUID,
    ADD COLUMN IF NOT EXISTS parent_token_hash VARCHAR(255),
    ADD COLUMN IF NOT EXISTS replaced_by_hash VARCHAR(255),
    ADD COLUMN IF NOT EXISTS revoked_reason VARCHAR(255),
    ADD COLUMN IF NOT EXISTS ip_address VARCHAR(100),
    ADD COLUMN IF NOT EXISTS user_agent TEXT;

UPDATE refresh_tokens
   SET family_id = COALESCE(session_id, id)
 WHERE family_id IS NULL;

ALTER TABLE refresh_tokens
    ALTER COLUMN family_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session ON refresh_tokens(session_id);

-- 2. auth_sessions: bind session to token family and record risk assessment & revocation reason
ALTER TABLE auth_sessions
    ADD COLUMN IF NOT EXISTS token_family_id UUID,
    ADD COLUMN IF NOT EXISTS revoked_reason VARCHAR(255),
    ADD COLUMN IF NOT EXISTS risk_score INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS risk_level VARCHAR(20) NOT NULL DEFAULT 'LOW';

UPDATE auth_sessions
   SET token_family_id = id
 WHERE token_family_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_family ON auth_sessions(token_family_id);

-- 3. login_history: record explainable risk factors, fingerprint, and MFA escalation flags
ALTER TABLE login_history
    ADD COLUMN IF NOT EXISTS risk_score INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS risk_level VARCHAR(20) NOT NULL DEFAULT 'LOW',
    ADD COLUMN IF NOT EXISTS risk_factors TEXT,
    ADD COLUMN IF NOT EXISTS device_fingerprint VARCHAR(255),
    ADD COLUMN IF NOT EXISTS escalated BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_login_history_ip_created ON login_history(ip_address, created_at);

-- 4. trusted_devices: add project scoping, trust lifecycle status, approval and revocation timestamps
ALTER TABLE trusted_devices
    ADD COLUMN IF NOT EXISTS project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS trust_level VARCHAR(30) NOT NULL DEFAULT 'TRUSTED',
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMP WITH TIME ZONE,
    ADD COLUMN IF NOT EXISTS approved_at TIMESTAMP WITH TIME ZONE,
    ADD COLUMN IF NOT EXISTS user_agent TEXT;

UPDATE trusted_devices td
   SET project_id = u.project_id,
       trust_level = CASE WHEN td.is_trusted THEN 'TRUSTED' ELSE 'UNTRUSTED' END,
       approved_at = CASE WHEN td.is_trusted THEN COALESCE(td.created_at, NOW()) ELSE NULL END
  FROM users u
 WHERE td.user_id = u.id
   AND td.project_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_trusted_devices_project_user ON trusted_devices(project_id, user_id);

-- 5. security_events: structured immutable metadata payload
ALTER TABLE security_events
    ADD COLUMN IF NOT EXISTS metadata_json TEXT;
