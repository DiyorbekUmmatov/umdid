-- V5__active_liveness_challenge_enhancements.sql
-- Stage 4.2: Challenge-Response Active Liveness Schema Enhancements

ALTER TABLE auth_challenges 
    ALTER COLUMN challenge TYPE VARCHAR(2048);

ALTER TABLE auth_challenges
    ADD COLUMN IF NOT EXISTS tenant_id UUID,
    ADD COLUMN IF NOT EXISTS session_id VARCHAR(64),
    ADD COLUMN IF NOT EXISTS challenge_version INT NOT NULL DEFAULT 2,
    ADD COLUMN IF NOT EXISTS issued_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS origin VARCHAR(255),
    ADD COLUMN IF NOT EXISTS rp_id VARCHAR(255),
    ADD COLUMN IF NOT EXISTS nonce VARCHAR(64),
    ADD COLUMN IF NOT EXISTS consumption_context VARCHAR(500),
    ADD COLUMN IF NOT EXISTS key_version INT NOT NULL DEFAULT 1;

-- Backfill tenant_id from project where null
UPDATE auth_challenges c
SET tenant_id = p.organization_id
FROM projects p
WHERE c.project_id = p.id AND c.tenant_id IS NULL;

-- Backfill issued_at from created_at
UPDATE auth_challenges
SET issued_at = created_at
WHERE issued_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_challenges_tenant_proj ON auth_challenges(tenant_id, project_id);
CREATE INDEX IF NOT EXISTS idx_challenges_session ON auth_challenges(session_id);
