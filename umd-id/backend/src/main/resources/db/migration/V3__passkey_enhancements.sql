-- UMD ID Database Migration V3__passkey_enhancements.sql
-- Non-destructive WebAuthn / Passkey hardening and User Verification policies

DO $$
BEGIN
    -- 1. passkey_credentials enhancements
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='passkey_credentials' AND column_name='is_backed_up') THEN
        ALTER TABLE passkey_credentials ADD COLUMN is_backed_up BOOLEAN NOT NULL DEFAULT FALSE;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='passkey_credentials' AND column_name='user_verified') THEN
        ALTER TABLE passkey_credentials ADD COLUMN user_verified BOOLEAN NOT NULL DEFAULT FALSE;
    END IF;

    -- 2. authentication_policies enhancements
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='user_verification_requirement') THEN
        ALTER TABLE authentication_policies ADD COLUMN user_verification_requirement VARCHAR(30) NOT NULL DEFAULT 'preferred';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='attestation_preference') THEN
        ALTER TABLE authentication_policies ADD COLUMN attestation_preference VARCHAR(30) NOT NULL DEFAULT 'none';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='authenticator_attachment') THEN
        ALTER TABLE authentication_policies ADD COLUMN authenticator_attachment VARCHAR(30) NOT NULL DEFAULT 'platform';
    END IF;
END $$;
