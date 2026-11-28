-- V6__pad_consumed_assessments.sql
-- Stage 4.2: Distributed Assessment Replay Protection Schema
-- Authoritative PostgreSQL single-use consumption table preventing cross-instance replay of PAD assessments.

CREATE TABLE IF NOT EXISTS pad_consumed_assessments (
    assessment_id UUID PRIMARY KEY,
    provider_id VARCHAR(128) NOT NULL,
    tenant_id UUID NOT NULL,
    project_id UUID NOT NULL,
    consumed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pad_consumed_expires ON pad_consumed_assessments(expires_at);
CREATE INDEX IF NOT EXISTS idx_pad_consumed_tenant_proj ON pad_consumed_assessments(tenant_id, project_id);
