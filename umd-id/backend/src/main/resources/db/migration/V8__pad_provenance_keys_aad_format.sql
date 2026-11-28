-- V8__pad_provenance_keys_aad_format.sql
-- Stage 4.2: PAD Provenance Key Registry Canonical AAD Format V2 Schema Enhancement
-- Additive migration adding aad_format_version to persist envelope encryption AAD format.

ALTER TABLE pad_provenance_keys ADD COLUMN IF NOT EXISTS aad_format_version INT NOT NULL DEFAULT 1;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_pad_keys_aad_format_version'
    ) THEN
        ALTER TABLE pad_provenance_keys ADD CONSTRAINT chk_pad_keys_aad_format_version CHECK (aad_format_version IN (1, 2));
    END IF;
END $$;
