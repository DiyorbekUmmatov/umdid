# UMD ID — Database Migration V3 Rollback Procedures

## Migration Identity
- **Version**: V3
- **File**: `V3__passkey_enhancements.sql`
- **Purpose**: WebAuthn Passkey hardening, multi-device backup state (`is_backed_up`), user verification flags (`user_verified`), and policy UV controls (`user_verification_requirement`, `attestation_preference`, `authenticator_attachment`).

## Safety Guarantees
- **Non-Destructive**: Only adds optional/defaulted columns with `IF NOT EXISTS`.
- **Zero Downtime**: Existing queries and running services remain fully compatible.
- **Data Integrity**: Existing credentials retain their signature counters, COSE keys, and labels with safe default values.

## Rollback SQL Procedure (Emergency Only)
```sql
ALTER TABLE passkey_credentials DROP COLUMN IF EXISTS is_backed_up;
ALTER TABLE passkey_credentials DROP COLUMN IF EXISTS user_verified;

ALTER TABLE authentication_policies DROP COLUMN IF EXISTS user_verification_requirement;
ALTER TABLE authentication_policies DROP COLUMN IF EXISTS attestation_preference;
ALTER TABLE authentication_policies DROP COLUMN IF EXISTS authenticator_attachment;

DELETE FROM flyway_schema_history WHERE version = '3';
```

## Rollback Verification
Execute against an isolated clone or rollback sandbox before applying in staging or production.
