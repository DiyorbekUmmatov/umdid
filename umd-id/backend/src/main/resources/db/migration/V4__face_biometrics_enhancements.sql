-- UMD ID Database Migration V4__face_biometrics_enhancements.sql
-- Non-destructive Phase 3 Biometric Pipeline, 1:1 Face Verification & Policy Hardening

DO $$
BEGIN
    -- 1. face_profiles enhancements
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_profiles' AND column_name='sanitized_at') THEN
        ALTER TABLE face_profiles ADD COLUMN sanitized_at TIMESTAMP WITH TIME ZONE;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_profiles' AND column_name='deletion_reason') THEN
        ALTER TABLE face_profiles ADD COLUMN deletion_reason VARCHAR(255);
    END IF;

    -- 2. authentication_policies enhancements
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='face_match_threshold') THEN
        ALTER TABLE authentication_policies ADD COLUMN face_match_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.72;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='face_confidence_policy') THEN
        ALTER TABLE authentication_policies ADD COLUMN face_confidence_policy VARCHAR(30) NOT NULL DEFAULT 'STANDARD';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='allow_face_standalone') THEN
        ALTER TABLE authentication_policies ADD COLUMN allow_face_standalone BOOLEAN NOT NULL DEFAULT FALSE;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='authentication_policies' AND column_name='face_anti_spoofing_mode') THEN
        ALTER TABLE authentication_policies ADD COLUMN face_anti_spoofing_mode VARCHAR(30) NOT NULL DEFAULT 'CHALLENGE_RESPONSE';
    END IF;

    -- 3. face_verification_logs enhancements
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='raw_score') THEN
        ALTER TABLE face_verification_logs ADD COLUMN raw_score DOUBLE PRECISION;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='confidence_level') THEN
        ALTER TABLE face_verification_logs ADD COLUMN confidence_level VARCHAR(20);
    END IF;

    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='face_verification_logs' AND column_name='decision_outcome') THEN
        ALTER TABLE face_verification_logs ADD COLUMN decision_outcome VARCHAR(30);
    END IF;
END $$;
