# UMD ID — STAGE 4.3 THROUGH PHASE 9
# FINAL INDEPENDENT ACCEPTANCE & PRODUCTION READINESS AUDIT REPORT

**Audit Date:** 2026-11-27  
**Execution Mode:** STRICT READ-ONLY (Zero source, config, dependency, migration, or DB state modifications)  
**Target Platform:** UMD ID — Multi-Tenant Biometric & WebAuthn Authentication Platform (`umd-id/`)  
**Overall Verdict:** **`NOT ACCEPTED`** *(for final production acceptance at current snapshot due to 1 unauthenticated CRITICAL token disclosure/takeover endpoint in core Auth, unexecuted Docker container build/runtime validation on a Docker-less host, and incomplete pre-Phase-7 source SHA-256 baseline provenance)*

---

## 1. Executive Summary

This independent audit directly examined source code, Flyway migration SQLs, PostgreSQL 16.8 live catalog/policy state, infrastructure manifests (`Dockerfiles`, `docker-compose.yml`, `nginx.conf`), TypeScript SDK & sample app sources, Python ONNX sidecar code, and fresh full-stack clean test/build runs executed during this audit session.

While **all executed automated software checks passed cleanly** — including **295 / 295** backend Maven tests (`mvn clean test`), **20 / 20** Next.js production routes, **5 / 5** `@umd-id/sdk` tests, **2 / 2** `umd-id-sample-app` tests, **2 / 2** Python sidecar `pytest` tests, **14 / 14** Flyway migrations (`V1..V14`, `success = t`), and `allow_face_standalone = false` across PostgreSQL — direct code and environment inspection identified concrete **CRITICAL**, **HIGH**, and **MEDIUM** blockers preventing unconditional production sign-off:

1. **CRITICAL (`AUD-CRIT-001`):** `POST /api/v1/auth/forgot-password` returns the plaintext password reset token (`devResetToken`) directly in the unauthenticated HTTP response whenever `allowPasswordFallback=true` and `policyMode != HIGH_SECURITY`, and `GET /api/v1/auth/dev-tokens` exposes email verification codes without dev/test profile gating — both mounted under `.permitAll()` `/api/v1/auth/**`.
2. **HIGH (`AUD-HIGH-002`) / Baseline Integrity `INCOMPLETE`:** No `.git` repository exists in the workspace (`NO_GIT_REPOSITORY`), and pre-Phase-7 documentation did not record an authoritative baseline manifest of individual SHA-256 digests for the 8 frozen source files.
3. **UNVERIFIED CONTAINERS / DEPLOYMENT (`AUD-MED-001`):** Docker CLI is unavailable (`DOCKER_CLI_NOT_FOUND`) on the validation host; container image builds (`Dockerfile.backend`, `Dockerfile.frontend`, `Dockerfile.pad-sidecar`), `docker-compose.yml` startup/healthchecks, resource limits (`mem_limit`/CPU absent), TLS termination, and Track B sidecar model mounts remain **NOT EXECUTED**.

---

## 2. Exact Audited Commit Hash & Repository State

| Check | Observed Value |
| :--- | :--- |
| **Git Repository Present (`.git` / `umd-id/.git`)** | **NO (`False` / `False`)** |
| **Audited Commit Hash (`git rev-parse HEAD`)** | **`UNAVAILABLE — NOT A GIT REPOSITORY`** (`fatal: not a git repository`) |
| **Workspace Location** | `C:\Users\ummat\OneDrive\Desktop\New folder (2)\umd-id` |
| **Host OS / Runtimes** | Windows (`11` / PowerShell 5.1) • Java `21.0.13.0.2` • Node `v26.13.1` • PostgreSQL `16.8` (`localhost:5432/umdid`) • Python `.venv` (`biometric-engine`) |
| **Docker CLI (`docker`)** | **`DOCKER_CLI_NOT_FOUND`** |
| **Audit-Time File Changes** | Only this single canonical report created (`umd-id/docs/PHASE_4_3_TO_PHASE_9_FINAL_INDEPENDENT_ACCEPTANCE_REPORT.md`); zero code, config, manifest, or DB edits performed. |

---

## 3. Audit Scope & Limitations

- **In Scope:** Direct code review and clean test/build verification across Stage 4.3 (`Track A` stream PAD + `Track B` ML/ONNX sidecar), Stage 4.4 (Joint Risk Fusion + Dual-Split DEK Broker + WORM hash chain), Stage 4.5 (Standalone Face Activation Guard), Phase 5 (Security Risk Engine + Token Families), Phase 6 (Recovery Protocols), Phase 7 (SaaS Portal + RBAC), Phase 8 (`@umd-id/sdk`, HMAC Webhooks, OpenAPI Portal, Sample App), and Phase 9 (Penetration & Zero-Knowledge Audit + Docker/Nginx configs).
- **Verified Limitations (Marked Strictly Unverified Rather Than Passed):**
  1. **No Git commit provenance** — audit snapshot is filesystem-bound rather than commit-pinned.
  2. **No Docker daemon/CLI on host** — container builds, non-root runtime behavior, read-only container filesystem compatibility, inter-container networking, and Nginx reverse proxy runtime behavior were inspected statically only (**NOT EXECUTED**).
  3. **No live production cloud/KMS/TLS deployment** — runtime KMS wrapping, PostgreSQL automated backup/PITR execution, external TLS termination, and log shipping were not deployed.
  4. **Previous live Chrome DevTools E2E runs (Phases 5–8)** occurred prior to this read-only audit and are cited only as historical context; only clean automated runs executed during this audit count toward Section 5 acceptance evidence.

---

## 4. Phase-by-Phase Acceptance Matrix

| Phase / Stage | Architectural Controls Observed | Automated Evidence (Current Run) | Phase Audit Verdict |
| :--- | :--- | :--- | :--- |
| **Stage 4.3** Distributed Stream Verification, Track A & Track B ML/DSP PAD | `PadStreamController` enforces JWT, strict `TenantAuthorizationService`, `multipart/form-data` rejection (8 MB limit), `application/vnd.umd.stream-burst.v1`, Pure-Java SOF0 JPEG decoding (`PureJavaSof0JpegDecoder`), `BufferLease` CAS generation fencing, PostgreSQL `10s`/`1500ms` budget, `PadModelGovernanceRegistry` SHA-256 pinning & revocation; Python `sidecar_server.py` verifies startup ONNX SHA-256s, runs startup KAT, enforces single face count and tensor zeroing (`RLIMIT_CORE=0`). | Stage 4.3 Java tests (`50/50` across 15 suites) + Python `pytest` (`2/2`) PASS | **PASS (Source & Tests)** *(Compose container runtime wiring unverified — see `AUD-MED-001`)* |
| **Stage 4.4** Risk Fusion Engine & Biometric Key Broker | `BiometricRiskFusionEngine` refuses naive product assumptions, blocks uncalibrated Track A scores (zero imputation -> `STEP_UP_REQUIRED`), enforces Mahalanobis OOD gating, checks `allow_face_standalone=false`; `BiometricKeyBrokerService` uses 2-of-2 XOR split DEK (`CSPRNG`), single-use 30s ACK dedup (`biometric_replica_ack_dedup`), permanent generation revocation BEFORE erasure, SHA-256 readback, and 7-year advisory-locked WORM hash chain (`biometric_worm_tombstones`). | `Stage44RiskFusionEngineUnitTest` (`4/4`) + `Stage44KeyBrokerAndRiskIntegrationTest` (`2/2`) + `BiometricAdapter`/`KeyRotation` PASS | **PASS** *(Runtime relies on configured wrapping keys; default fallback exists in `@Value` outside Docker Compose)* |
| **Stage 4.5** Standalone Face Activation Guard | `StandaloneFaceActivationGuardService` enforces `ACTIVE_CHALLENGE`/`HYBRID`, `HIGH_ASSURANCE`, `padMinLivenessScore >= 0.80`, `padActionCount >= 2`, held-out empirical `calibrationOrigin`, enabled Track B pinned SHA-256 matching active `BiometricActivationGate` (`>= 30,000` comparisons DB CHECK constraints), disclaimer acknowledgement, and dual runtime defense in `FaceBiometricService`. `allow_face_standalone = false` confirmed in PostgreSQL. | `Stage45StandaloneActivationIntegrationTest` (`3/3`) + DB constraint & row audit (`allow_face_standalone = f`) | **PASS WITH LIMITATIONS** (`AUD-HIGH-001`: `/policy/evaluation-gate` lacks external cryptographic lab attestation signature) |
| **Phase 5** Security Risk, Devices & Token Families | `SecurityRiskEngine` scores device novelty/trust, IP shift/rapid travel, OS drift, brute-force velocity; enforces `HIGH_SECURITY` & `ADVANCED` MFA step-up; `AuthService.refreshToken` enforces family rotation and full-family revocation on reuse; `SecurityDashboardController` enforces strict `principal.getId()` ownership on session/device revocation. | `Phase5SecurityRiskAndTokenFamilyIntegrationTest` (`3/3`) + `SecurityRiskEngineTest` (`4/4`) | **PASS** |
| **Phase 6** Recovery Protocols | `RecoveryService` generates 10 CSPRNG 12-char backup codes (`hashRecoveryCode` binds `projectId` + `userId`), single-use `consumeAtomically`, immediate invalidation of all active sessions/refresh tokens + device untrust, policy enforcement (`HIGH_SECURITY` / `allowPasswordFallback=false` blocks password recovery), `REQUIRES_NEW` sliding-window rate limiting (`RecoveryRateLimitAndAuditService`), atomic ceremony completion; frontend `/recover` cleanly guards UI modes. | `Phase6RecoveryProtocolIntegrationTest` (`3/3`) + static/source audit | **PASS WITH LIMITATIONS** (`AUD-LOW-001` enumeration delta; see `AUD-CRIT-001` on separate legacy `forgot-password`) |
| **Phase 7** SaaS Organization & Project Portal | Strict `TenantAuthorizationService` RBAC (`OWNER`, `ADMIN`, `DEVELOPER`, `SECURITY_MANAGER`, `AUDITOR`) enforced at backend controller boundaries; `@Transactional(readOnly=true)` applied on lazy-loading read endpoints (`spring.jpa.open-in-view=false`); API key one-time display/SHA-256 storage/rotate/revoke; `UMD_PAD <-> UMD_FACE` bidirectional cascade & `PRODUCTION` block; `ProjectAnalyticsService` admin session revocation; 3-language (`uz`/`en`/`ru`) UI consistency verified. | `Phase7SaasPortalIntegrationTest` (`2/2`) + `ModuleActivationTest` (`4/4`) + `OrganizationAuthorizationTest` (`4/4`) + `TenantPostgresIntegrationTest` (`1/1`) | **PASS WITH LIMITATIONS** (`AUD-MED-003`: `project_origins` only enforced on WebAuthn Passkeys, not CORS or REST SDK calls) |
| **Phase 8** SDK, HMAC Webhooks & Developer Portal | `@umd-id/sdk` (`UmdClient`, `webauthn.ts`, `webhooks.ts`, `react.tsx`) strictly typed; `login`/`register`/`loginWithPasskey`/`loginWithFace` align with backend DTO contracts (`identifier`, `confirmPassword`, `consentTerms`); backend `WebhookSigningService` encrypts `whsec_...` secrets via AES-256-GCM and signs `t=<epoch>,v1=<hex>` with constant-time `verifySignature`; OpenAPI `/v3/api-docs` exposes documented endpoints cleanly without leaking secrets. | `Phase8DeveloperAndWebhookIntegrationTest` (`1/1`) + SDK (`5/5`) + Sample App (`2/2`) + Frontend build (`20/20`) | **PASS WITH LIMITATIONS** (`AUD-MED-002`: RFC1918/ULA SSRF IP gap + single-shot webhook delivery with no retry queue) |
| **Phase 9** Penetration, Zero-Knowledge & Production Readiness | `Phase9PenetrationAndZeroKnowledgeAuditTest` verifies cross-tenant IDOR, header spoofing, intra-tenant privilege escalation, `PRODUCTION` invariants, and zero plaintext leaks across Logback/Postgres/read APIs. However, unauthenticated `AuthController` exposes `devResetToken` & `/auth/dev-tokens` (`AUD-CRIT-001`), frozen source baseline history is `INCOMPLETE` (`AUD-HIGH-002`), and Docker build/deploy is `NOT EXECUTED` (`AUD-MED-001`). | `Phase9PenetrationAndZeroKnowledgeAuditTest` (`2/2`), Docker build/deploy **NOT EXECUTED** | **FAIL / NOT ACCEPTED** |

---

## 5. Actual Test Execution Results (Run Freshly During Audit)

All commands ran sequentially/independently on Windows host (`2026-11-27 16:36–16:38 +05:00`) with PostgreSQL 16.8 active locally:

| Check | Exact Command Executed | Total | Passed | Failed | Errors | Skipped | Exit Code |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Backend Full Clean Test** | `mvn -B -o -f 'umd-id\backend\pom.xml' clean test` | **295** | **295** | **0** | **0** | **0** | **0** |
| **Frontend Next.js Build** | `npm run build` (in `umd-id\frontend`) | **20 routes** | **20 routes** | **0** | **0** | **0** | **0** |
| **TypeScript SDK (`@umd-id/sdk`)** | `node --test tests\*.test.mjs` (in `umd-id\sdk`) | **5** | **5** | **0** | **0** | **0** | **0** |
| **Sample Integration App** | `node --test sample-app.test.mjs` (in `umd-id\examples\sample-app`) | **2** | **2** | **0** | **0** | **0** | **0** |
| **Python PAD Sidecar (`pytest`)** | `.venv\Scripts\python.exe -m pytest -q` (in `umd-id\biometric-engine`) | **2** | **2** | **0** | **0** | **0** | **0** |
| **Docker Build / Runtime Check** | `docker --version` (`DOCKER_CLI_NOT_FOUND`) | **0** | **0** | **0** | **0** | **N/A** | **NOT EXECUTED** |

*Notable Backend Suite Breakdown inside the 295/295 clean run:*
- Stage 4.1–4.3 PAD & Stream Tests: `BufferLeaseCasConcurrencyTest` (`11`), `Stage43ControllerAuthorizationIntegrationTest` (`7`), `PureJavaSof0JpegDecoderTest` (`6`), `PassiveSignalAnalyzersTest` (`5`), `BufferLeaseAndBurstReaderTest` (`4`), `V9MigrationIntegrationTest` (`3`), `PadStreamControllerFailClosedTest` (`3`), `Stage43TimeoutAndFailureIntegrationTest` (`3`), `DownstreamStaleFenceAndAtomicCteTest` (`2`), `FencedStep7AndTenantLeaseIntegrationTest` (`2`), `PassivePadPipelineIntegrationTest` (`2`), `Stage43HttpFilterDbOutageIntegrationTest` (`2`), `Stage43StreamControllerAndChallengeIntegrationTest` (`2`), `TrackBGovernanceAndSidecarUnitTest` (`3`), `TrackBSidecarAndOrchestratorIntegrationTest` (`2`), `TrackBLivePythonOnnxE2ETest` (`1`), `PadProvenanceAadCodecTest` (`16`), `PadProvenanceKeyRegistryTest` (`13`), `PostgresDurableKeyRegistryIntegrationTest` (`22`), `PatternBTypedV2ProvenanceTest` (`3`), `ActiveGesturePadProviderTest` (`7`), `ActiveLivenessIntegrationTest` (`6`), `Stage42RemediationIntegrationTest` (`3`).
- Stage 4.4–4.5 & Security/Challenge Tests: `Stage44RiskFusionEngineUnitTest` (`4`), `Stage44KeyBrokerAndRiskIntegrationTest` (`2`), `Stage45StandaloneActivationIntegrationTest` (`3`), `ChallengeOriginValidatorTest` (`11`), `ChallengeConsumptionServiceTest` (`8`), `ChallengeWireCodecTest` (`8`), `ChallengeKeyRegistryTest` (`5`), `PostgresChallengeTimestampIntegrationTest` (`5`), `BiometricAdapterTest` (`6`), `BiometricKeyRotationTest` (`1`), `CryptoUtilsTest` (`3`), `FacePipelineTest` (`12`), `FaceVerificationThresholdTest` (`4`), `FaceEnrollmentSecurityTest` (`4`), `FaceChallengeSecurityTest` (`3`), `FaceConcurrencyAndTimeoutTest` (`2`), `FaceDataSanitizationTest` (`1`).
- Passkeys, Tenancy, Phases 5–9: `WebAuthnAuthenticatorFlagsTest` (`7`), `ApiKeyLifecycleTest` (`7`), `AuthStateMachineTest` (`7`), `PasskeyOriginSecurityTest` (`6`), `PasskeyOriginValidationTest` (`5`), `PasskeySafeguardsTest` (`5`), `PasskeyCounterComplianceTest` (`4`), `CrossTenantIsolationTest` (`4`), `ModuleActivationTest` (`4`), `OrganizationAuthorizationTest` (`4`), `SecurityRiskEngineTest` (`4`), `AuthServiceTest` (`3`), `ConcurrentTenantIsolationTest` (`3`), `PasskeyChallengeSecurityTest` (`3`), `PasskeyUserVerificationPolicyTest` (`3`), `Phase5SecurityRiskAndTokenFamilyIntegrationTest` (`3`), `Phase6RecoveryProtocolIntegrationTest` (`3`), `PasskeyChallengeValidationOrderingTest` (`2`), `PasskeyServiceTest` (`2`), `Phase7SaasPortalIntegrationTest` (`2`), `Phase9PenetrationAndZeroKnowledgeAuditTest` (`2`), `Phase8DeveloperAndWebhookIntegrationTest` (`1`), `TenantPostgresIntegrationTest` (`1`).

---

## 6. Database & Migration Verification (PostgreSQL 16.8 — Read-Only)

- **Flyway Schema History (`V1` through `V14`):** All `14` migrations present in order, zero pending migrations, zero failed entries (`success = t` across ranks 1–14):
  1. `V1__initial_schema.sql` (checksum `2115500939`)
  2. `V2__multi_tenant_foundation.sql` (checksum `-839087789`)
  3. `V3__passkey_enhancements.sql` (checksum `67018220`)
  4. `V4__face_biometrics_enhancements.sql` (checksum `-1308178631`)
  5. `V5__active_liveness_challenge_enhancements.sql` (checksum `-223050322`)
  6. `V6__pad_consumed_assessments.sql` (checksum `828956217`)
  7. `V7__pad_provenance_keys.sql` (checksum `1505753757`)
  8. `V8__pad_provenance_keys_aad_format.sql` (checksum `98787337`)
  9. `V9__stage_4_3_stream_verification.sql` (checksum `-259475681`)
  10. `V10__stage_4_4_risk_fusion_and_key_broker.sql` (checksum `-1093207384`)
  11. `V11__stage_4_5_standalone_activation_guard.sql` (checksum `644065972`)
  12. `V12__phase_5_security_risk_and_token_families.sql` (checksum `121904673`)
  13. `V13__phase_6_recovery_protocol.sql` (checksum `655183475`)
  14. `V14__phase_8_webhooks_and_developer_integration.sql` (checksum `-1999572037`)
- **Critical DB Invariants Verified Post Clean Run:**
  - `authentication_policies`: `1` row (`policy_mode = STANDARD`, `allow_face_standalone = f`, `standalone_risk_disclaimer_accepted = f`, `require_liveness = t`).
  - `biometric_activation_gates`: `0` rows; PostgreSQL `CHECK` constraints verified active (`total_comparisons >= 30000`, `apcer <= 0.02`, `bpcer <= 0.05`, `apcer_ci_upper <= 0.05`, `dataset_disjoint_verified = true`, `bona_fide_count > 0`, `attack_count > 0`).
  - `pad_stream_concurrency_leases`: `0` lingering active leases; `stream_consumed_evidence`: `0` leaked rows.
  - `webhook_endpoints` / `webhook_deliveries`: `0` / `0` (all Phase 8/9 synthetic rows cleaned properly).
  - Residual test accumulation check: `organizations = 146`, `projects = 146`, `users = 136`, `biometric_worm_tombstones = 15` (accumulated from earlier non-cleaning dev/integration tests such as `TenantPostgresIntegrationTest` and Stage 4.4 runs in this shared dev DB).
  - Foreign-key integrity (`ON DELETE CASCADE`) and unique constraints (`uq_organizations_slug`, `uq_projects_identifier`, `uq_org_member`, `uq_proj_cred_client_id`, `uq_project_policy`, `uq_recovery_code_hash`) verified intact via `pg_constraint`.
  - `spring.jpa.open-in-view: false` confirmed in `application.yml:17`.

---

## 7. Frozen-File SHA-256 Integrity Results

**Integrity Verification Status: `INCOMPLETE`**

| Frozen File | Observed Current SHA-256 (Audit Run) | Pre-Phase-7 Independent Source Baseline Found? |
| :--- | :--- | :--- |
| `umd-id/backend/pom.xml` | `5DFD34513254C655BD65663EAFD222E517788DAAE403EB903D128F0273E071AE` | No pre-Phase-7 individual source SHA-256 baseline manifest located (Phase 9 report matches current) |
| `umd-id/backend/src/main/resources/application.yml` | `95E6CF1C9CFAE005AE30DCA7E82D0779DF4213D2C1C0675393DA6DC8F48A1D09` | No pre-Phase-7 individual source SHA-256 baseline manifest located |
| `umd-id/backend/src/main/resources/application-stage43.yml` | `A6AC1856490A49E679B9B934C4A4A11B96A1EEAD946C648E02A0B3B65E0DB240` | No pre-Phase-7 individual source SHA-256 baseline manifest located |
| `umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java` | `427CC124ABC3C4170E301294DBE03564F6E5E274251D13BB963F8EE5CAD2173A` | No pre-Phase-7 individual source SHA-256 baseline manifest located |
| `umd-id/backend/src/main/java/uz/umd/id/exception/GlobalExceptionHandler.java` | `0F0AE098F36E19A09A4341F5636B645A41E873DC64C0EA8BD02C4DF25A738C96` | No pre-Phase-7 individual source SHA-256 baseline manifest located |
| `umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java` | `7CD1390B8C31EDE51FBE752B299B217FADAABA44926B7761B6DC738E7BE612C8` | No pre-Phase-7 individual source SHA-256 baseline manifest located |
| `umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/BufferLease.java` | `E661879EC5D738A4B940BCCA537637D085BFCD83E4C182D543A422386EED934B` | No pre-Phase-7 individual source SHA-256 baseline manifest located |
| `umd-id/backend/src/main/java/uz/umd/id/biometric/pad/stream/StreamProvenanceService.java` | `4FD215E27EC504D2480E684208D5AF6DD91099C176622516DE433F355273CD45` | No pre-Phase-7 individual source SHA-256 baseline manifest located |

*Note:* Existing `PHASE_3_FREEZE_REPORT.md` and Stage 4.2/4.3 docs recorded JAR/KAT digests rather than individual source-file SHA-256 hashes, and no Git commit history exists (`NO_GIT_REPOSITORY`). In accordance with Section 7 audit rules, independent source-baseline integrity verification against pre-Stage-4.3 freezes is marked **INCOMPLETE**.

---

## 8. Security & Operational Findings With Direct Evidence

### `AUD-CRIT-001` (`CRITICAL`) — Unauthenticated Password Reset & Verification Token Exposure Enabling Account Takeover
- **Affected Phase / Component:** Core Authentication (`AuthController`, `AuthService`, `WebSecurityConfig`)
- **File Paths & Lines:**
  - `umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java:48` (`/api/v1/auth/**` `.permitAll()`)
  - `umd-id/backend/src/main/java/uz/umd/id/auth/AuthController.java:113-126` (`forgotPassword`), `139-151` (`getDevVerificationCode`)
  - `umd-id/backend/src/main/java/uz/umd/id/auth/AuthService.java:598-625` (`requestPasswordReset`)
- **Verification Evidence:** Calling `POST /api/v1/auth/forgot-password` unauthenticated returns `"devResetToken": "<raw 32B base64url token>"` in JSON for any existing account under `STANDARD`/`ADVANCED` policy where password fallback is enabled (`allowPasswordFallback=true`), while returning generic text for non-existent emails (account enumeration + unauthenticated credential reset takeover via `/api/v1/auth/reset-password`). Additionally, `GET /api/v1/auth/dev-tokens?email=...` returns active email verification `latestCode` unauthenticated with zero profile/dev-flag guard (`app.dev-mode.auto-verify-email` is ignored).
- **Security Impact:** Direct unauthenticated account takeover for non-`HIGH_SECURITY` projects if exposed beyond localhost, plus direct violation of Invariant 9 (no secrets/reset tokens returned in public API responses).
- **Required Remediation:** Remove `devResetToken` from `forgotPassword` HTTP responses and remove or restrict `/api/v1/auth/dev-tokens` strictly behind `@Profile({"dev","test"})` + explicit disabled-by-default flag, returning uniform non-enumerating messages regardless of account existence.
- **Blocks Final Acceptance:** **YES**

### `AUD-HIGH-001` (`HIGH`) — Stage 4.5 Statistical Gate Registration Lacks Cryptographic Evaluation Signature / Trusted Artifact Verification
- **Affected Phase / Component:** Stage 4.5 Standalone Activation Guard (`ProjectController`, `StandaloneFaceActivationGuardService`)
- **File Paths & Lines:**
  - `umd-id/backend/src/main/java/uz/umd/id/core/controller/ProjectController.java:338-353`
  - `umd-id/backend/src/main/java/uz/umd/id/biometric/policy/StandaloneFaceActivationGuardService.java:102-183`
- **Verification Evidence:** Any project `OWNER`, `ADMIN`, or `SECURITY_MANAGER` can POST self-asserted statistical fields (`datasetDisjointVerified=true`, `totalComparisons >= 30000`, `apcer <= 0.02`, arbitrary 64-hex `modelArtifactSha256`/`reportSha256`) to `/api/v1/projects/{id}/policy/evaluation-gate`. The backend validates numeric bounds and hex syntax, **not** an external detached signature from CI/QA or trusted artifact store. *(Currently non-exploitable unless an operator also flips `BiometricRiskFusionEngine` away from `DESIGN_TARGET_UNVERIFIED_CORPUS` and enables Track B ONNX sidecar properties in deployment.)*
- **Security Impact:** Compromised or malicious org admin could satisfy the statistical gate DB precondition if Track B ML + empirical calibration properties were ever enabled on that deployment.
- **Required Remediation:** Verify an offline-signed detached attestation (Ed25519/ECDSA CI/evaluation-authority signature binding `projectId`, `modelArtifactSha256`, `reportSha256`, `totalComparisons`, `apcer`, `bpcer`, `expiresAt`) inside `registerEvaluationGate` before persisting `BiometricActivationGate`.
- **Blocks Final Acceptance:** **YES** (for any production promotion where standalone biometrics might become eligible)

### `AUD-HIGH-002` (`HIGH`) — Missing Git Repository & Incomplete Frozen-File SHA-256 Historical Baseline
- **Affected Phase / Component:** Baseline Governance & Frozen Contracts (Sections 3 & 7)
- **File Paths / Evidence:** `Test-Path '.git'` = `False`, `Test-Path 'umd-id\.git'` = `False`; search across `umd-id/docs/*.md` found no pre-Phase-7 SHA-256 manifest of the 8 frozen source files prior to Phase 9 self-reporting.
- **Security / Operational Impact:** Cannot cryptographically prove from repository history alone that Phases 0–4.5 frozen files remained untouched across Phases 5–9; rollback and change attribution lack commit hashes.
- **Required Remediation:** Initialize tracked Git repository governance, tag release/freeze baselines with signed manifests recording every frozen file's SHA-256 at freeze time.
- **Blocks Final Acceptance:** **YES** (for formal baseline attestation under Section 7)

### `AUD-MED-001` (`MEDIUM`) — Container Builds & Runtime Unexecuted Plus Hardening Gaps in Compose / Nginx / Sidecar Wiring
- **Affected Phase / Component:** Phase 9 Containerization & Operations
- **File Paths & Lines:**
  - `umd-id/docker-compose.yml:1-127`
  - `umd-id/infrastructure/docker/Dockerfile.backend:1-20`
  - `umd-id/infrastructure/docker/Dockerfile.frontend:1-28`
  - `umd-id/infrastructure/nginx/nginx.conf:20-52`
- **Verification Evidence:**
  - `DOCKER_CLI_NOT_FOUND` -> container builds and `docker compose up` healthchecks never ran.
  - `docker-compose.yml` omits CPU and memory limits (`mem_limit` / `deploy.resources.limits`) on all 5 services.
  - `biometric-sidecar` lacks ONNX `/models` volume mount and required `PAD_MODEL_ONNX_PATH`, `PAD_MODEL_SHA256`, `FACE_DETECTOR_ONNX_PATH`, `FACE_DETECTOR_SHA256`, `PAD_MODEL_ID`, `PAD_MODEL_VERSION`, `FACE_DETECTOR_VERSION` environment mappings (`sidecar_server.py:48-75`), while `backend` hardcodes `BIOMETRIC_ENGINE_MODE: LOCAL_ENGINE`.
  - `nginx.conf:20` terminates plaintext HTTP port `80` only (assumes external upstream TLS termination) and exposes `/v3/api-docs` & `/swagger-ui` publicly without ACL restriction.
- **Required Remediation:** Execute full `docker compose build` + `docker compose up` smoke tests on a Docker-enabled CI/staging runner; add explicit CPU/memory limits, automated DB backup job, external TLS/HSTS config, restrict Swagger UI in production, and mount/wire verified Track B ONNX models if sidecar is enabled.
- **Blocks Final Acceptance:** **YES** (for production deployment sign-off)

### `AUD-MED-002` (`MEDIUM`) — Webhook SSRF RFC1918/ULA Gap & Single-Shot Dispatch Without Retry/Backoff
- **Affected Phase / Component:** Phase 8 Webhooks (`WebhookSigningService`, `WebhookDispatchService`)
- **File Paths & Lines:**
  - `umd-id/backend/src/main/java/uz/umd/id/core/developer/WebhookSigningService.java:138-157`
  - `umd-id/backend/src/main/java/uz/umd/id/core/developer/WebhookDispatchService.java:244-322`
- **Verification Evidence:** `validateAndNormalizeWebhookUrl` blocks link-local `169.254.169.254`, `isLinkLocalAddress()`, `isAnyLocalAddress()`, and `isMulticastAddress()`, but does not reject `InetAddress.isSiteLocalAddress()` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`), or internal Docker hostnames (`postgres`, `backend`, `biometric-sidecar`), nor defend against DNS rebinding via post-resolution socket binding. Additionally, `deliverToEndpoint` uses a single synchronous attempt (`attemptCount=1`) with no retry/exponential backoff queue.
- **Security / Operational Impact:** Project owners/developers registering internal container/LAN URLs inside `docker-compose` could probe internal services on HTTP port; transient webhook endpoint blips permanently drop events after 1 try.
- **Required Remediation:** Block RFC1918, IPv6 ULA, loopback (unless explicit dev flag), and resolved private DNS targets at dispatch time; add persistent asynchronous retry queue with bounded backoff and idempotent `X-UMD-Event-ID` delivery semantics.
- **Blocks Final Acceptance:** No (important pre-launch hardening for multi-tenant SaaS webhooks)

### `AUD-MED-003` (`MEDIUM`) — Project Allowed Origins Not Enforced on General REST / CORS / SDK Flows
- **Affected Phase / Component:** Phase 7 & 8 Multi-Tenant Origin Allowlist (`WebSecurityConfig`, `PasskeyService`, `ProjectController`)
- **File Paths & Lines:**
  - `umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java:70-85`
  - `umd-id/backend/src/main/java/uz/umd/id/passkey/PasskeyService.java:118-175,361,545`
- **Verification Evidence:** Static CORS in frozen `WebSecurityConfig` allows only `http://localhost:3000` and `http://127.0.0.1:3000`. Project-specific `project_origins` rows configured via SaaS Portal are enforced during WebAuthn attestation/assertion (`PasskeyService`), but not consulted for browser CORS or non-Passkey REST SDK endpoints.
- **Operational Impact:** External browser apps using `@umd-id/sdk` from custom SaaS tenant origins will require an API gateway or dynamic CORS filter synchronized with `project_origins`.
- **Required Remediation:** Synchronize CORS/origin enforcement across a tenant-aware gateway or security filter when onboarding external browser origins.
- **Blocks Final Acceptance:** No (documented architectural boundary)

### `AUD-LOW-001` (`LOW`) — Residual Dev Test Fixtures in Local DB & Webhook SDK Server-Only Runtime Constraint
- **Affected Phase / Component:** Local DB Hygiene & `@umd-id/sdk/webhooks`
- **Verification Evidence:** Local dev PostgreSQL accumulates rows from legacy non-cleaning integration suites (`146` orgs/projects, `136` users); `@umd-id/sdk/src/webhooks.ts:1` imports Node `crypto`, restricting `verifyWebhookSignature` to Node backend handlers rather than browser bundles (intended by design via `"./webhooks"` subpath export, should remain clearly documented). Automated Prometheus/OpenTelemetry metrics and automated Postgres backup scripts are not bundled in `docker-compose.yml`.

---

## 9. Production Deployment Readiness Matrix

| Domain | Status | Evidence Basis |
| :--- | :---: | :--- |
| **Source Implementation Verified** | **VERIFIED** | Direct inspection of Stage 4.3 through Phase 9 Java, Python, TypeScript/Next.js, and SQL files |
| **Automated Tests Passed** | **PASS** | Maven `clean test` **295/295**, Next.js build **20/20**, `@umd-id/sdk` **5/5**, Sample App **2/2**, Python `pytest` **2/2** |
| **Security Controls Verified** | **FAILED (`AUD-CRIT-001`)** | Strong Stage 4.3–4.5, Phase 5–6, RBAC, and zero-knowledge logging controls verified, **blocked by unauthenticated `devResetToken` & `/auth/dev-tokens` exposure** plus SSRF/eval-gate gaps |
| **Database Verified** | **PASS (Schema/Constraints)** | Live PostgreSQL 16.8: `V1..V14` `success=t`, `allow_face_standalone=f`, CHECK & FK constraints verified intact |
| **Container Build Verified** | **NOT EXECUTED** | `DOCKER_CLI_NOT_FOUND` on Windows validation host |
| **Runtime Deployment Verified** | **NOT EXECUTED** | Docker Compose stack, Nginx reverse proxy, external TLS, and sidecar container startup never executed |
| **Production Operational Readiness Verified** | **NOT READY** | Blocked by `AUD-CRIT-001`, unverified container build/runtime, absent CPU/mem limits, absent automated DB backup cron & observability/TLS deployment |

---

## 10. Outstanding Blockers

1. **Unauthenticated Token Disclosure (`AUD-CRIT-001`):** `POST /api/v1/auth/forgot-password` returns `devResetToken` and `GET /api/v1/auth/dev-tokens` exposes email verification codes without profile/dev gating under `.permitAll()`.
2. **Unverified Container Build & Runtime (`AUD-MED-001`):** No Docker runtime available to execute `docker compose build` or validate container startup, non-root filesystem behavior, sidecar connectivity, or Nginx routing.
3. **Incomplete Frozen Source Baseline & Missing Git Provenance (`AUD-HIGH-002`):** Absence of Git commit history and pre-Phase-7 individual source SHA-256 baseline manifest.
4. **Unsignature-Pinned Stage 4.5 Statistical Gate Endpoint (`AUD-HIGH-001`):** Self-asserted administrative gate registration without external signature validation.

---

## 11. Required Remediation Priorities

1. **`P0` (Immediate Blocker — Before Any Networked Deployment):** Remove `devResetToken` from HTTP `forgotPassword` responses and disable/remove `GET /api/v1/auth/dev-tokens` in non-dev profiles (`AUD-CRIT-001`), keeping uniform response messages across existing/unknown emails. *(Requires sanctioned remediation outside frozen `WebSecurityConfig` — e.g., inside `AuthController` + `@Profile` / feature flag failing closed by default.)*
2. **`P1` (Pre-Acceptance Governance & Container Validation):**
   - Place the codebase under version-controlled Git with immutable release/freeze tags and an authored SHA-256 manifest (`AUD-HIGH-002`).
   - Run full `docker compose build`, `docker compose up`, Nginx/HTTP route verification, non-root healthcheck checks, and DB connectivity tests on a Docker-enabled host (`AUD-MED-001`).
   - Add detached cryptographic signature verification to `StandaloneFaceActivationGuardService.registerEvaluationGate` (`AUD-HIGH-001`).
3. **`P2` (Pre-Launch SaaS & Ops Hardening):**
   - Block RFC1918/ULA/internal service DNS resolution in `WebhookSigningService` and add retry/backoff queue to `WebhookDispatchService` (`AUD-MED-002`).
   - Add container `mem_limit`/CPU resource limits, TLS termination manifest, Swagger prod access restriction, Prometheus/OpenTelemetry telemetry, and automated PostgreSQL WAL/pg_dump backup verification (`AUD-MED-001`).
   - Align gateway CORS enforcement with `project_origins` for third-party browser tenants (`AUD-MED-003`).
4. **`P3` (Hygiene):** Purge legacy non-cleaning test fixtures from dev PostgreSQL and wire idempotent `@AfterEach` cleanup across older pre-Phase-7 integration tests (`AUD-LOW-001`).

---

## 12. Final Overall Verdict

### **`NOT ACCEPTED`**

While the core cryptographic, biometric PAD, multi-tenant RBAC, recovery, SDK, webhook signing, and zero-knowledge logging engineering across **Stage 4.3 through Phase 9** demonstrates high rigor and passes **100% of executed automated unit/integration/build checks (`295/295` backend, `5/5` SDK, `2/2` sample app, `20/20` Next.js build, `2/2` pytest, `14/14` Flyway)**, final acceptance **cannot** be granted at this exact snapshot because:
1. Unauthenticated endpoints (`POST /api/v1/auth/forgot-password` `devResetToken` and `GET /api/v1/auth/dev-tokens`) expose reset/verification tokens (`CRITICAL` — `AUD-CRIT-001`);
2. Container builds and runtime Compose/Nginx deployment have **not been executed** (`DOCKER_CLI_NOT_FOUND` — `AUD-MED-001`); and
3. Git commit provenance and a pre-Phase-7 per-file SHA-256 baseline manifest are absent (`INCOMPLETE` — `AUD-HIGH-002`).

---

## 13. Non-Modification Attestation

This independent audit strictly adhered to **READ-ONLY** execution boundaries:
- **Zero** Java, TypeScript, JavaScript, Python, SQL, CSS, Dockerfile, Compose, Nginx, `pom.xml`, `package.json`, or `application*.yml` files were modified, created, deleted, or renamed.
- **Zero** PostgreSQL schema/row modifications (`INSERT`, `UPDATE`, `DELETE`, `ALTER`, `DROP`, `TRUNCATE`) or Flyway migrations were executed by the auditor.
- Standalone facial biometric authentication (`allow_face_standalone`) was **never activated** and remains `false` across all stored policies.
- Only this single canonical report (`umd-id/docs/PHASE_4_3_TO_PHASE_9_FINAL_INDEPENDENT_ACCEPTANCE_REPORT.md`) was written as authorized.
