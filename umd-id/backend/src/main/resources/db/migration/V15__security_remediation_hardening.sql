-- UMD ID Security Remediation V15:
-- 1. AUD-HIGH-001: Stage 4.5 cryptographic evaluation-gate authority binding & replay prevention
-- 2. AUD-MED-002: Webhook durable idempotency key & bounded retry/backoff tracking
-- Additive schema only. Keeps V1..V14 untouched and preserves allow_face_standalone = FALSE.

ALTER TABLE biometric_activation_gates
    ADD COLUMN IF NOT EXISTS evaluation_run_id VARCHAR(120),
    ADD COLUMN IF NOT EXISTS dataset_identity VARCHAR(160),
    ADD COLUMN IF NOT EXISTS authority_key_id VARCHAR(120),
    ADD COLUMN IF NOT EXISTS attestation_signature TEXT,
    ADD COLUMN IF NOT EXISTS payload_digest_sha256 VARCHAR(64);

CREATE UNIQUE INDEX IF NOT EXISTS uq_eval_gate_project_run
    ON biometric_activation_gates (project_id, evaluation_run_id)
    WHERE evaluation_run_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_eval_gate_payload_digest
    ON biometric_activation_gates (payload_digest_sha256)
    WHERE payload_digest_sha256 IS NOT NULL;

ALTER TABLE webhook_deliveries
    ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR(128),
    ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 3,
    ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMP WITH TIME ZONE,
    ADD COLUMN IF NOT EXISTS exhausted_at TIMESTAMP WITH TIME ZONE;

CREATE UNIQUE INDEX IF NOT EXISTS uq_webhook_delivery_endpoint_idempotency
    ON webhook_deliveries (webhook_endpoint_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_retry_due
    ON webhook_deliveries (status, next_retry_at)
    WHERE status = 'RETRY_PENDING';
