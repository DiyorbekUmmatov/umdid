-- Stage 4.5: Secure Standalone Face Activation Guard & Independent Evaluation Gate
-- Additive schema only. Keeps allow_face_standalone = FALSE across all existing rows.

ALTER TABLE authentication_policies
    ADD COLUMN IF NOT EXISTS standalone_risk_disclaimer_accepted BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS standalone_disclaimer_version VARCHAR(40),
    ADD COLUMN IF NOT EXISTS standalone_activated_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS standalone_activated_by UUID;

CREATE TABLE IF NOT EXISTS biometric_activation_gates (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    model_version VARCHAR(120) NOT NULL,
    calibration_version VARCHAR(120) NOT NULL,
    calibration_origin VARCHAR(120) NOT NULL,
    model_artifact_sha256 VARCHAR(64) NOT NULL,
    report_sha256 VARCHAR(64) NOT NULL,
    total_comparisons INTEGER NOT NULL CHECK (total_comparisons >= 30000),
    bona_fide_count INTEGER NOT NULL CHECK (bona_fide_count > 0),
    attack_count INTEGER NOT NULL CHECK (attack_count > 0),
    apcer DOUBLE PRECISION NOT NULL CHECK (apcer >= 0.0 AND apcer <= 0.02),
    bpcer DOUBLE PRECISION NOT NULL CHECK (bpcer >= 0.0 AND bpcer <= 0.05),
    apcer_ci_upper DOUBLE PRECISION NOT NULL CHECK (apcer_ci_upper >= 0.0 AND apcer_ci_upper <= 0.05),
    dataset_disjoint_verified BOOLEAN NOT NULL CHECK (dataset_disjoint_verified = TRUE),
    registered_by UUID NOT NULL,
    evaluated_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_biometric_activation_gates_lookup
    ON biometric_activation_gates (project_id, active, expires_at DESC);
