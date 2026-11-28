-- V10__stage_4_4_risk_fusion_and_key_broker.sql
-- Stage 4.4: Calibrated Risk Fusion Telemetry, Authentication Policy PAD Thresholds,
-- Dual-Split DEK Custody Store, Permanent Generation Revocation Registry (No TTL),
-- Database-Enforced WORM Tombstone Hash Chain, and Atomic Replica ACK Replay Dedup.
-- Strictly preserves V1-V9 untouched and keeps allow_face_standalone = FALSE.

DO $$
BEGIN
    -- 1. authentication_policies additive Stage 4.4 PAD & Risk Fusion operating targets
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='pad_min_liveness_score') THEN
        ALTER TABLE authentication_policies ADD COLUMN pad_min_liveness_score DOUBLE PRECISION NOT NULL DEFAULT 0.80;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='pad_action_count') THEN
        ALTER TABLE authentication_policies ADD COLUMN pad_action_count INTEGER NOT NULL DEFAULT 2;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='risk_stepup_lower_threshold') THEN
        ALTER TABLE authentication_policies ADD COLUMN risk_stepup_lower_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.80;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='risk_high_assurance_threshold') THEN
        ALTER TABLE authentication_policies ADD COLUMN risk_high_assurance_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.999;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='risk_mahalanobis_ood_threshold') THEN
        ALTER TABLE authentication_policies ADD COLUMN risk_mahalanobis_ood_threshold DOUBLE PRECISION NOT NULL DEFAULT 3.50;
    END IF;

    -- 2. face_verification_logs additive Stage 4.4 telemetry columns
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='pad_score') THEN
        ALTER TABLE face_verification_logs ADD COLUMN pad_score DOUBLE PRECISION;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='pad_outcome') THEN
        ALTER TABLE face_verification_logs ADD COLUMN pad_outcome VARCHAR(40);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='risk_fusion_posterior') THEN
        ALTER TABLE face_verification_logs ADD COLUMN risk_fusion_posterior DOUBLE PRECISION;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='risk_mahalanobis_distance') THEN
        ALTER TABLE face_verification_logs ADD COLUMN risk_mahalanobis_distance DOUBLE PRECISION;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='risk_decision') THEN
        ALTER TABLE face_verification_logs ADD COLUMN risk_decision VARCHAR(40);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='stream_evidence_id') THEN
        ALTER TABLE face_verification_logs ADD COLUMN stream_evidence_id UUID;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='ceremony_transaction_token') THEN
        ALTER TABLE face_verification_logs ADD COLUMN ceremony_transaction_token VARCHAR(128);
    END IF;

    -- 3. face_profiles additive Dual-Split DEK custody reference columns
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_profiles' AND column_name='share_generation_id') THEN
        ALTER TABLE face_profiles ADD COLUMN share_generation_id UUID;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_profiles' AND column_name='kms_wrapped_share_a') THEN
        ALTER TABLE face_profiles ADD COLUMN kms_wrapped_share_a BYTEA;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_profiles' AND column_name='kms_key_alias') THEN
        ALTER TABLE face_profiles ADD COLUMN kms_key_alias VARCHAR(128);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_face_profiles_share_gen
    ON face_profiles (share_generation_id)
    WHERE share_generation_id IS NOT NULL;

-- 4. Biometric Key Custody Store (isolated Share B custody ledger, zero cascading user deletes)
CREATE TABLE IF NOT EXISTS biometric_key_custody_store (
    share_generation_id     UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL,
    project_id              UUID NOT NULL,
    user_id                 UUID NOT NULL,
    encrypted_custody_share BYTEA NOT NULL,
    custody_iv              BYTEA NOT NULL,
    custody_tag             BYTEA NOT NULL,
    share_digest_sha256     VARCHAR(64) NOT NULL,
    status                  VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT clock_timestamp(),
    revoked_at              TIMESTAMP WITH TIME ZONE NULL,
    CONSTRAINT chk_bkcs_digest_hex CHECK (share_digest_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_bkcs_status CHECK (status IN ('ACTIVE', 'REVOKED'))
);

CREATE INDEX IF NOT EXISTS idx_bkcs_tenant_user
    ON biometric_key_custody_store (tenant_id, project_id, user_id);

-- 5. Append-only immutable WORM tombstone ledger with monotonic sequence & hash chaining
CREATE SEQUENCE IF NOT EXISTS biometric_worm_manifest_seq
    AS BIGINT
    START WITH 1
    INCREMENT BY 1
    MINVALUE 1
    NO CYCLE;

CREATE TABLE IF NOT EXISTS biometric_worm_tombstones (
    tombstone_id        UUID PRIMARY KEY,
    manifest_seq        BIGINT NOT NULL UNIQUE,
    share_generation_id UUID NOT NULL UNIQUE,
    tenant_id           UUID NOT NULL,
    project_id          UUID NOT NULL,
    user_id             UUID NOT NULL,
    revocation_reason   VARCHAR(255) NOT NULL,
    parent_hash_sha256  VARCHAR(64) NOT NULL,
    entry_hash_sha256   VARCHAR(64) NOT NULL,
    revoked_at_utc      TIMESTAMP WITH TIME ZONE NOT NULL,
    retain_until_utc    TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT chk_worm_seq_pos CHECK (manifest_seq >= 1),
    CONSTRAINT chk_worm_parent_hex CHECK (parent_hash_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_worm_entry_hex CHECK (entry_hash_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_worm_retain_after_revoke CHECK (retain_until_utc > revoked_at_utc)
);

CREATE OR REPLACE FUNCTION prevent_worm_tombstone_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'SEC-01 WORM Violation: biometric_worm_tombstones rows are immutable for Compliance retention (retain_until_utc=%)', OLD.retain_until_utc;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_worm_tombstone_mutation ON biometric_worm_tombstones;
CREATE TRIGGER trg_prevent_worm_tombstone_mutation
    BEFORE UPDATE OR DELETE ON biometric_worm_tombstones
    FOR EACH ROW
    EXECUTE FUNCTION prevent_worm_tombstone_mutation();

-- 6. Permanent Authoritative Generation Revocation Registry (NO TTL)
CREATE TABLE IF NOT EXISTS biometric_generation_revocations (
    share_generation_id  UUID PRIMARY KEY,
    tenant_id            UUID NOT NULL,
    project_id           UUID NOT NULL,
    user_id              UUID NOT NULL,
    revocation_reason    VARCHAR(255) NOT NULL,
    erasure_state        VARCHAR(40) NOT NULL DEFAULT 'ERASURE_CONFIRMED',
    worm_tombstone_id    UUID NOT NULL REFERENCES biometric_worm_tombstones(tombstone_id),
    worm_retain_until_utc TIMESTAMP WITH TIME ZONE NOT NULL,
    manifest_seq         BIGINT NOT NULL,
    revoked_at           TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT chk_bgr_erasure_state CHECK (erasure_state IN ('INTENT_LOCKED', 'PENDING_REPLICA_VERIFICATION', 'ERASURE_CONFIRMED'))
);

-- 7. Single-use Authoritative Replica ACK Replay Deduplication Ledger (SEC-01-G)
CREATE TABLE IF NOT EXISTS biometric_replica_ack_dedup (
    ack_composite_key   VARCHAR(64) PRIMARY KEY,
    share_generation_id UUID NOT NULL,
    tenant_id           UUID NOT NULL,
    ack_nonce           VARCHAR(64) NOT NULL,
    region              VARCHAR(32) NOT NULL,
    ack_timestamp       TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT chk_brad_key_hex CHECK (ack_composite_key ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_brad_nonce_hex CHECK (ack_nonce ~ '^[0-9a-f]{64}$')
);
