# UMD ID — Database Migration V2 & Rollback Strategy
**Migration Script:** `V2__multi_tenant_foundation.sql`  
**Execution Type:** Forward-Only, Non-Destructive  
**Target Database:** PostgreSQL 16  

---

## 1. Migration Summary

Migration `V2__multi_tenant_foundation.sql` transforms UMD ID from a single-tenant model into a multi-tenant SaaS architecture.

### Schema Changes Introduced:
1. **New Multi-Tenant Tables:**
   - `organizations`: Root enterprise accounts with slug and status.
   - `projects`: Isolated application environments under organizations.
   - `organization_members`: RBAC mappings (`OWNER`, `ADMIN`, `DEVELOPER`, `SECURITY_MANAGER`, `AUDITOR`).
   - `project_origins`: Allowed CORS and WebAuthn origin allowlists.
   - `project_credentials`: Public client IDs and SHA-256 hashed secret API keys.
   - `enabled_modules`: Dynamic per-project feature activation flags.
   - `authentication_policies`: Configurable security policies (`STANDARD`, `ADVANCED`, `HIGH_SECURITY`).
   - `auth_transactions`: Authentication state machine transaction records.
2. **Backward-Compatibility Bootstrap:**
   - Automatically seeds `Default Organization` (`00000000-0000-0000-0000-000000000001`) and `Default System Project` (`00000000-0000-0000-0000-000000000002`).
   - Seeds localhost origins and enables all 5 active feature modules.
3. **Existing Table Evolution:**
   - Adds `project_id` to `users`, `passkey_credentials`, `face_profiles`, `face_verification_logs`, `auth_sessions`, `auth_challenges`, `login_history`, `security_events`, `consent_records`.
   - Links all existing pre-migration records to the default system project without data loss or downtime.
   - Adds `key_version INT NOT NULL DEFAULT 1` to `face_profiles` for cryptographic key lifecycle rotation.

---

## 2. Rollback Considerations

In enterprise production deployments, schema rollbacks must be executed with extreme caution to avoid corrupting records created after the migration.

### Rollback SQL Script (`U2__rollback_multi_tenant_foundation.sql`):
If an emergency rollback is mandated before any production multi-tenant data is created:

```sql
-- 1. Remove foreign key constraints and project_id from evolved tables
ALTER TABLE users DROP COLUMN IF EXISTS project_id;
ALTER TABLE passkey_credentials DROP COLUMN IF EXISTS project_id;
ALTER TABLE face_profiles DROP COLUMN IF EXISTS key_version;
ALTER TABLE face_profiles DROP COLUMN IF EXISTS project_id;
ALTER TABLE face_verification_logs DROP COLUMN IF EXISTS project_id;
ALTER TABLE auth_sessions DROP COLUMN IF EXISTS project_id;
ALTER TABLE auth_challenges DROP COLUMN IF EXISTS project_id;
ALTER TABLE login_history DROP COLUMN IF EXISTS project_id;
ALTER TABLE security_events DROP COLUMN IF EXISTS project_id;
ALTER TABLE consent_records DROP COLUMN IF EXISTS project_id;

-- 2. Drop new multi-tenant tables
DROP TABLE IF EXISTS auth_transactions CASCADE;
DROP TABLE IF EXISTS authentication_policies CASCADE;
DROP TABLE IF EXISTS enabled_modules CASCADE;
DROP TABLE IF EXISTS project_credentials CASCADE;
DROP TABLE IF EXISTS project_origins CASCADE;
DROP TABLE IF EXISTS organization_members CASCADE;
DROP TABLE IF EXISTS projects CASCADE;
DROP TABLE IF EXISTS organizations CASCADE;

-- 3. Remove Flyway migration entry
DELETE FROM flyway_schema_history WHERE version = '2';
```

### Safety Rules:
- **No Table Drops on Production:** If new organizations or projects have been registered, forward migration (fix-forward) is strictly required rather than table dropping.
- **Data Backup Pre-Condition:** A database dump (`pg_dump -U postgres umdid > backup_v1.sql`) must be verified prior to applying V2 in production environments.
