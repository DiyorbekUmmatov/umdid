-- V9__stage_4_3_stream_verification.sql
-- Stage 4.3 Track A: Non-binary distributed stream verification, millisecond ceremony timing,
-- monotonic lease fencing sequence, and replay-protection ledger.
-- Zero BYTEA / BLOB columns permitted.

CREATE SEQUENCE IF NOT EXISTS pad_stream_fencing_seq
    AS BIGINT
    START WITH 1
    INCREMENT BY 1
    MINVALUE 1
    NO CYCLE;

-- 1. Cross-instance atomic stream evidence replay-protection ledger
CREATE TABLE IF NOT EXISTS stream_consumed_evidence (
    stream_evidence_id       UUID PRIMARY KEY,
    provider_id              VARCHAR(128) NOT NULL,
    tenant_id                UUID NOT NULL,
    project_id               UUID NOT NULL,
    challenge_reference_hash VARCHAR(64) NOT NULL,
    integrity_status         VARCHAR(40) NOT NULL,
    fencing_token            BIGINT NOT NULL,
    consumed_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT clock_timestamp(),
    expires_at               TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT chk_sce_fencing_positive CHECK (fencing_token >= 1),
    CONSTRAINT chk_sce_challenge_hash_hex CHECK (challenge_reference_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_sce_integrity_status CHECK (integrity_status IN (
        'STREAM_VERIFIED',
        'STREAM_INTEGRITY_UNVERIFIED',
        'STREAM_QUALITY_DEGRADED',
        'STREAM_EXPIRED'
    ))
);

CREATE INDEX IF NOT EXISTS idx_sce_tenant_proj_consumed
    ON stream_consumed_evidence (tenant_id, project_id, consumed_at);
CREATE INDEX IF NOT EXISTS idx_sce_expires
    ON stream_consumed_evidence (expires_at);

-- 2. Server-authoritative sub-second stream ceremony timing & downstream acceptance state
CREATE TABLE IF NOT EXISTS pad_stream_ceremonies (
    challenge_id              UUID PRIMARY KEY,
    tenant_id                 UUID NOT NULL,
    project_id                UUID NOT NULL,
    user_id                   UUID NOT NULL,
    issued_at_db              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT clock_timestamp(),
    expires_at_db             TIMESTAMP WITH TIME ZONE NOT NULL,
    received_at_db            TIMESTAMP WITH TIME ZONE NULL,
    stream_evidence_id        UUID NULL,
    completion_fencing_token  BIGINT NULL,
    completed_at_db           TIMESTAMP WITH TIME ZONE NULL,
    used_for_downstream_at_db TIMESTAMP WITH TIME ZONE NULL,
    CONSTRAINT uq_psc_challenge_tenant UNIQUE (challenge_id, tenant_id),
    CONSTRAINT uq_psc_stream_evidence UNIQUE (stream_evidence_id),
    CONSTRAINT uq_psc_completion_fencing_token UNIQUE (completion_fencing_token),
    CONSTRAINT chk_psc_window_order CHECK (expires_at_db > issued_at_db),
    CONSTRAINT chk_psc_completion_fencing_positive CHECK (
        completion_fencing_token IS NULL OR completion_fencing_token >= 1
    ),
    CONSTRAINT chk_psc_completion_tuple CHECK (
        (completed_at_db IS NULL AND stream_evidence_id IS NULL AND completion_fencing_token IS NULL)
        OR (completed_at_db IS NOT NULL AND stream_evidence_id IS NOT NULL AND completion_fencing_token IS NOT NULL)
    ),
    CONSTRAINT chk_psc_downstream_requires_complete CHECK (
        used_for_downstream_at_db IS NULL OR completed_at_db IS NOT NULL
    )
);

CREATE INDEX IF NOT EXISTS idx_psc_tenant_proj_challenge
    ON pad_stream_ceremonies (tenant_id, project_id, challenge_id);
CREATE INDEX IF NOT EXISTS idx_psc_tenant_user_fence
    ON pad_stream_ceremonies (tenant_id, user_id, completion_fencing_token DESC);
CREATE INDEX IF NOT EXISTS idx_psc_tenant_user_issued
    ON pad_stream_ceremonies (tenant_id, user_id, issued_at_db DESC);

-- 3. Cluster-wide per-tenant distributed concurrency leases with monotonic fencing tokens
CREATE TABLE IF NOT EXISTS pad_stream_concurrency_leases (
    lease_id          UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL,
    owner_token_hash  VARCHAR(64) NOT NULL,
    fencing_token     BIGINT NOT NULL DEFAULT nextval('pad_stream_fencing_seq'),
    instance_id       VARCHAR(128) NOT NULL,
    lease_version     BIGINT NOT NULL DEFAULT 1,
    acquired_at_db    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT clock_timestamp(),
    expires_at_db     TIMESTAMP WITH TIME ZONE NOT NULL,
    max_expires_at_db TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_pscl_fencing_token UNIQUE (fencing_token),
    CONSTRAINT uq_pscl_owner_token_hash UNIQUE (owner_token_hash),
    CONSTRAINT chk_pscl_owner_hash_hex CHECK (owner_token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_pscl_fencing_positive CHECK (fencing_token >= 1),
    CONSTRAINT chk_pscl_version_positive CHECK (lease_version >= 1),
    CONSTRAINT chk_pscl_expiry_order CHECK (
        expires_at_db > acquired_at_db AND max_expires_at_db >= expires_at_db
    )
);

CREATE INDEX IF NOT EXISTS idx_pscl_tenant_expires
    ON pad_stream_concurrency_leases (tenant_id, expires_at_db);
CREATE INDEX IF NOT EXISTS idx_pscl_lease_fence_lookup
    ON pad_stream_concurrency_leases (lease_id, tenant_id, owner_token_hash, fencing_token);
