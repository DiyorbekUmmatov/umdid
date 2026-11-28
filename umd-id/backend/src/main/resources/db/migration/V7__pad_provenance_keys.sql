-- V7__pad_provenance_keys.sql
-- Stage 4.2 Review D: Durable Multi-Instance PAD Provenance Key Registry Schema
-- Authoritative PostgreSQL storage for encrypted key material and distributed lifecycle states.

CREATE TABLE IF NOT EXISTS pad_provenance_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key_version INT NOT NULL UNIQUE,
    key_state VARCHAR(32) NOT NULL,
    key_purpose VARCHAR(64) NOT NULL DEFAULT 'PAD_ASSESSMENT_PROVENANCE',
    tenant_scope VARCHAR(64) NOT NULL DEFAULT 'GLOBAL',
    algorithm VARCHAR(32) NOT NULL DEFAULT 'HmacSHA256',
    encrypted_key_bytes BYTEA NOT NULL,
    encryption_iv BYTEA NOT NULL,
    activated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    verification_expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_pad_provenance_key_state CHECK (key_state IN ('ACTIVE', 'OVERLAP_VERIFY_ONLY', 'RETIRED', 'REVOKED'))
);

-- Concurrency safety: Enforce strictly at most one ACTIVE key per (key_purpose, tenant_scope)
CREATE UNIQUE INDEX idx_pad_keys_single_active ON pad_provenance_keys (key_purpose, tenant_scope) WHERE key_state = 'ACTIVE';

CREATE INDEX idx_pad_keys_version_state ON pad_provenance_keys (key_version, key_state);
CREATE INDEX idx_pad_keys_expires ON pad_provenance_keys (verification_expires_at);
