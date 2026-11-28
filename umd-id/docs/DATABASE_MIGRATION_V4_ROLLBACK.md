# Database Migration V4 Rollback Procedure & Verification

## 1. Migration Overview
- **Version**: V4
- **Script**: `backend/src/main/resources/db/migration/V4__face_biometrics_enhancements.sql`
- **Description**: Face Biometrics Enhancements (Pipeline, Thresholds, Policy Hardening, Audit Logs)
- **Target Tables**: `face_profiles`, `authentication_policies`, `face_verification_logs`
- **Execution Engine**: Flyway Community Edition against PostgreSQL 16.8

---

## 2. Non-Destructive Design Verification

All schema additions in `V4__face_biometrics_enhancements.sql` are strictly additive and non-breaking:

1. **`face_profiles`**:
   - `sanitized_at TIMESTAMP WITH TIME ZONE`: Nullable column. Existing active profiles have `sanitized_at = NULL`.
   - `deletion_reason VARCHAR(255)`: Nullable column. Populated only upon profile deletion.
2. **`authentication_policies`**:
   - `face_match_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.72`: Default value supplied; existing rows automatically adopt 0.72.
   - `face_confidence_policy VARCHAR(30) NOT NULL DEFAULT 'STANDARD'`: Default value supplied; existing rows adopt 'STANDARD'.
   - `allow_face_standalone BOOLEAN NOT NULL DEFAULT FALSE`: Safety flag defaulting to `FALSE`, preventing inadvertent standalone face auth.
   - `face_anti_spoofing_mode VARCHAR(30) NOT NULL DEFAULT 'CHALLENGE_RESPONSE'`: Default value supplied.
3. **`face_verification_logs`**:
   - `raw_score DOUBLE PRECISION`: Nullable column for historical verification events.
   - `confidence_level VARCHAR(20)`: Nullable column.
   - `decision_outcome VARCHAR(30)`: Nullable column.

No existing tables, columns, constraints, or foreign keys were modified or dropped. Zero downtime or data migration conversions were required.

---

## 3. Storage Lifecycle, MVCC & Deletion Caveats

When biometric profiles are deleted (`DELETE /api/v1/face/profile`):
- Application logic overwrites `encrypted_template`, `encryption_iv`, and `encryption_tag` with zeroed byte arrays (`new byte[0]`) and sets `sanitized_at = NOW()`.
- **PostgreSQL MVCC Mechanics**: PostgreSQL writes a new row version (tuple). The previous row version containing the encrypted template remains on the storage page as a dead tuple until reclaimed by `VACUUM` (or `VACUUM FULL`).
- **Write-Ahead Logging (WAL)**: The previous ciphertext remains in historical WAL segments until recycled or archived according to WAL retention policies.
- **Backups & Snapshots**: Encrypted biometric templates captured in previous physical base backups or Point-In-Time-Recovery (PITR) archives persist until those backup retention windows expire.

---

## 4. Rollback Script (Development / Non-Production Recovery)

> [!CAUTION]
> Dropping columns in production results in irrecoverable loss of column data. This script is intended solely for local development and integration test environment rollbacks.

```sql
DO $$
BEGIN
    -- 1. Remove added columns from face_profiles
    ALTER TABLE face_profiles DROP COLUMN IF EXISTS sanitized_at;
    ALTER TABLE face_profiles DROP COLUMN IF EXISTS deletion_reason;

    -- 2. Remove added columns from authentication_policies
    ALTER TABLE authentication_policies DROP COLUMN IF EXISTS face_match_threshold;
    ALTER TABLE authentication_policies DROP COLUMN IF EXISTS face_confidence_policy;
    ALTER TABLE authentication_policies DROP COLUMN IF EXISTS allow_face_standalone;
    ALTER TABLE authentication_policies DROP COLUMN IF EXISTS face_anti_spoofing_mode;

    -- 3. Remove added columns from face_verification_logs
    ALTER TABLE face_verification_logs DROP COLUMN IF EXISTS raw_score;
    ALTER TABLE face_verification_logs DROP COLUMN IF EXISTS confidence_level;
    ALTER TABLE face_verification_logs DROP COLUMN IF EXISTS decision_outcome;

    -- 4. Revert Flyway schema history record
    DELETE FROM flyway_schema_history WHERE version = '4';
END $$;
```

---

## 5. Automated Verification
The V4 migration was verified in `uz.umd.id.TenantPostgresIntegrationTest` by executing against an active PostgreSQL 16.8 instance, confirming clean migration application, schema consistency, and multi-tenant foreign key integrity.
