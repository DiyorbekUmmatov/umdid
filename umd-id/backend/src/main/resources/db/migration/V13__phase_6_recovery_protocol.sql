-- UMD ID Database Migration V13__phase_6_recovery_protocol.sql
-- Phase 6: Emergency Cryptographic Backup Recovery Codes, Device Replacement & Passkey Re-enrollment Ceremonies, Recovery Abuse Rate Limiting

-- 1. recovery_codes: single-use CSPRNG backup codes stored strictly hashed (returned plaintext ONCE)
CREATE TABLE IF NOT EXISTS recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    batch_id UUID NOT NULL,
    batch_version INT NOT NULL DEFAULT 1,
    code_hash VARCHAR(255) NOT NULL,
    code_hint VARCHAR(16),
    used_at TIMESTAMP WITH TIME ZONE,
    used_ip VARCHAR(100),
    used_user_agent TEXT,
    revoked_at TIMESTAMP WITH TIME ZONE,
    revoked_reason VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_recovery_code_hash UNIQUE (code_hash)
);

CREATE INDEX IF NOT EXISTS idx_recovery_codes_user_active ON recovery_codes(user_id, used_at, revoked_at);
CREATE INDEX IF NOT EXISTS idx_recovery_codes_batch ON recovery_codes(batch_id);

-- 2. recovery_ceremonies: authorized device replacement & passkey re-enrollment workflows
CREATE TABLE IF NOT EXISTS recovery_ceremonies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ceremony_token_hash VARCHAR(255) NOT NULL,
    ceremony_type VARCHAR(64) NOT NULL,
    state VARCHAR(50) NOT NULL DEFAULT 'AUTHORIZED',
    policy_mode_snapshot VARCHAR(50) NOT NULL,
    verification_method VARCHAR(50) NOT NULL,
    device_fingerprint VARCHAR(255),
    device_name VARCHAR(150),
    new_passkey_id UUID,
    revoked_passkey_ids TEXT,
    sessions_invalidated BOOLEAN NOT NULL DEFAULT FALSE,
    invalidated_session_count INT NOT NULL DEFAULT 0,
    ip_address VARCHAR(100),
    user_agent TEXT,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_recovery_ceremony_token_hash UNIQUE (ceremony_token_hash)
);

CREATE INDEX IF NOT EXISTS idx_recovery_ceremonies_user ON recovery_ceremonies(user_id, state);
CREATE INDEX IF NOT EXISTS idx_recovery_ceremonies_expires ON recovery_ceremonies(expires_at);

-- 3. recovery_attempts: persistent sliding-window recovery abuse rate limiting and audit telemetry
CREATE TABLE IF NOT EXISTS recovery_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    email_attempted VARCHAR(255),
    ip_address VARCHAR(100),
    attempt_type VARCHAR(64) NOT NULL,
    success BOOLEAN NOT NULL,
    rate_limited BOOLEAN NOT NULL DEFAULT FALSE,
    failure_reason VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_recovery_attempts_email_time ON recovery_attempts(email_attempted, created_at);
CREATE INDEX IF NOT EXISTS idx_recovery_attempts_ip_time ON recovery_attempts(ip_address, created_at);
CREATE INDEX IF NOT EXISTS idx_recovery_attempts_user_type_time ON recovery_attempts(user_id, attempt_type, created_at);
