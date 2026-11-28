# UMD ID — Phase 9 Reproducible Docker Execution Checklist (`AUD-MED-001`)

> **Finding ID:** `AUD-MED-001`  
> **Execution Status:** **`NOT EXECUTED`** (`BLOCKED_ON_EXTERNAL_ENVIRONMENT` — clean Docker Engine + Compose v2 runner required)  
> **Target Stack:** [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml), [Dockerfile.backend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.backend), [Dockerfile.frontend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.frontend), [Dockerfile.pad-sidecar](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.pad-sidecar), [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf)  
> **Non-Fabrication Rule:** Never record runtime container execution as `PASS` or `CLOSED` without full stdout/stderr logs, exit codes, and image digests from an actual Docker-enabled host.

---

## Pre-Execution Notes

- Default Track A execution (`docker compose up -d`) runs `postgres`, `backend`, `frontend`, and `nginx` with `BIOMETRIC_ENGINE_MODE=LOCAL_ENGINE` and `allow_face_standalone=false`.
- `biometric-sidecar` is intentionally gated under Compose `profiles: ["track-b-ml"]` so deployment works without Gate 0-B commercial ONNX weights (`biometric-engine/models/`). Execute Step 6 only after Gate 0-B model authorization and ONNX SHA-256 pinning exist.
- Commands support Linux (`bash`) cleanly; Windows Docker Desktop runners may run inside Git Bash/WSL2 or adapt `Set-Content`/PowerShell redirection while preserving every exact `docker` / `docker compose` flag.

---

## Step-by-Step Execution Checklist (Items D-01 through D-12)

### D-01 — Environment & Container Engine Preflight
- **Responsible Role:** DevOps / Release Verification Engineer
- **Required Input:** Clean Docker-enabled Windows (WSL2 backend) or Linux runner with network access to base images (`maven:3.9.9-eclipse-temurin-21-alpine`, `eclipse-temurin:21-jre-alpine`, `node:20-alpine`, `python:3.11-slim-bookworm`, `postgres:16-alpine`, `nginx:1.27-alpine`) and repository checked out at verified 477-file baseline.
- **Exact Execution Procedure:**
  ```bash
  cd umd-id
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  docker --version
  docker compose version
  docker info --format '{{.ServerVersion}} | {{.OSType}} | {{.Architecture}} | cgroup={{.CgroupVersion}}'
  # Verify 477-file manifest prior to Docker run (run from parent workspace root)
  (cd .. && sha256sum -c --quiet umd-id/docs/PHASE_9_PROSPECTIVE_BASELINE_MANIFEST.sha256)
  ```
- **Expected Evidence:** Saved stdout log capturing exact UTC timestamp, Docker Engine version, Compose v2 version, cgroup version, and `sha256sum -c` exit `0`.
- **Acceptance Criteria:** `docker --version`, `docker compose version`, `docker info`, and baseline manifest check all exit with code `0`.
- **Blocking Dependencies:** External runner with functioning Docker Engine / Docker Compose v2 daemon (`AUD-MED-001`).

---

### D-02 — Environment Secrets Validation (No Plaintext Default Keys)
- **Responsible Role:** SecOps / DevOps Engineer
- **Required Input:** [umd-id/.env.production.example](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/.env.production.example) and ephemeral high-entropy CSPRNG verification secrets injected via KMS/CI secret store (never committed to repo).
- **Exact Execution Procedure:**
  ```bash
  # Generate an untracked verification env file (on Linux/WSL runner; never commit .env.verify)
  umask 077
  cp .env.production.example .env.verify
  # Verify Compose fails closed if a required secret is stripped/empty:
  grep -v '^JWT_SECRET=' .env.verify > .env.missing_jwt
  docker compose --env-file .env.missing_jwt config --quiet && { echo "UNEXPECTED_PASS"; exit 1; } || echo "MISSING_SECRET_REJECTED_OK"
  rm -f .env.missing_jwt
  # Populate all 8 CHANGE_ME_* values in .env.verify with distinct >=32-byte random strings via secret store, then validate resolved Compose graph:
  docker compose --env-file .env.verify config --quiet && echo "COMPOSE_CONFIG_VALID=0"
  ```
- **Expected Evidence:** Captured output confirming both fail-closed rejection on omitted `JWT_SECRET` (plus other `:?` secrets) and exit `0` on `docker compose config --quiet` with non-default secrets.
- **Acceptance Criteria:** Compose fails validation when any required `:?` secret (`DB_PASSWORD`, `JWT_SECRET`, `BIOMETRIC_ENCRYPTION_KEY`, `APP_BIOMETRIC_KMS_WRAPPING_KEY`, `APP_BIOMETRIC_BKCS_CUSTODY_KEY`, `PAD_MASTER_WRAPPING_KEY`, `APP_SECURITY_CHALLENGE_HMAC_KEY`, `WEBHOOK_SIGNING_MASTER_KEY`) is absent, and exits `0` once populated.
- **Blocking Dependencies:** D-01 and ephemeral high-entropy verification secrets.

---

### D-03 — Clean Multi-Service Image Builds
- **Responsible Role:** DevOps / Build Engineer
- **Required Input:** Hardened [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml), [Dockerfile.backend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.backend), [Dockerfile.frontend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.frontend), [Dockerfile.pad-sidecar](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.pad-sidecar).
- **Exact Execution Procedure:**
  ```bash
  docker compose --env-file .env.verify --profile track-b-ml build --no-cache --pull
  echo "BUILD_EXIT=$?"
  docker compose --env-file .env.verify --profile track-b-ml images --digests
  # Confirm non-root UID/GID inside all app containers
  docker run --rm --entrypoint id umd-id-backend
  docker run --rm --entrypoint id umd-id-frontend
  docker run --rm --entrypoint id umd-id-biometric-sidecar
  ```
- **Expected Evidence:** Full build log (`BUILD_EXIT=0`), immutable image IDs/digests, and UID `10001` non-root outputs.
- **Acceptance Criteria:** All 3 custom Dockerfiles build cleanly from scratch (`--no-cache`) with exit code `0`, and runtime `USER` resolves to non-root `10001`.
- **Blocking Dependencies:** D-02.

---

### D-04 — PostgreSQL Initialization & Flyway V1–V15 Clean Schema Verification
- **Responsible Role:** Database Administrator / Backend Engineer
- **Required Input:** Built images + empty persistent volume (`umd_pg_data`).
- **Exact Execution Procedure:**
  ```bash
  docker compose --env-file .env.verify up -d postgres
  until docker compose --env-file .env.verify exec -T postgres pg_isready -U "${DB_USER:-umdid_app}" -d umdid; do sleep 2; done
  docker compose --env-file .env.verify up -d backend
  timeout 120 bash -c 'until [ "$(docker inspect --format="{{.State.Health.Status}}" "$(docker compose --env-file .env.verify ps -q backend)")" = "healthy" ]; do sleep 3; done'
  docker compose --env-file .env.verify exec -T postgres psql -U "${DB_USER:-umdid_app}" -d umdid -v ON_ERROR_STOP=1 -c "
  SELECT installed_rank, version, description, checksum, success FROM flyway_schema_history ORDER BY installed_rank;
  SELECT COUNT(*) AS policy_rows, COUNT(*) FILTER (WHERE allow_face_standalone = true) AS standalone_true FROM authentication_policies;
  SELECT conname FROM pg_constraint WHERE conrelid = 'biometric_activation_gates'::regclass ORDER BY conname;
  SELECT tgname, tgenabled FROM pg_trigger WHERE tgrelid = 'biometric_worm_tombstones'::regclass AND NOT tgisinternal;
  "
  ```
- **Expected Evidence:** Clean `psql` query table showing `V1` through `V15` with `success = t`, `biometric_activation_gates` constraints present, `trg_prevent_worm_tombstone_mutation = O`, and `standalone_true = 0`.
- **Acceptance Criteria:** Zero Flyway failures on a clean empty schema, exit `0`, and `allow_face_standalone = false` strictly enforced.
- **Blocking Dependencies:** D-03.

---

### D-05 — Backend & Frontend Startup Convergence
- **Responsible Role:** DevOps / Release Engineer
- **Required Input:** Healthy `postgres` & `backend` containers from D-04.
- **Exact Execution Procedure:**
  ```bash
  docker compose --env-file .env.verify up -d frontend nginx
  docker compose --env-file .env.verify ps
  docker compose --env-file .env.verify logs --tail=100 backend frontend
  ```
- **Expected Evidence:** `docker compose ps` output confirming `postgres`, `backend`, `frontend`, and `nginx` running/healthy (`track-b-ml` sidecar intentionally absent unless authorized in D-06), plus startup logs confirming `The following 1 profile is active: "prod"` on `backend`.
- **Acceptance Criteria:** `backend` reports active profile `prod`, zero crash loops across all 4 core services, and Next.js serves `/`.
- **Blocking Dependencies:** D-04.

---

### D-06 — Optional Sidecar Startup *(ONLY After Gate 0-B Model Authorization)*
- **Responsible Role:** Biometric Engineering Lead + Security Approver
- **Required Input:** Licensed ONNX weights (`pad_spatiotemporal.onnx`, `face_detector.onnx`), `calibration_manifest.json` under `umd-id/biometric-engine/models/`, matching SHA-256 digests (`PAD_MODEL_SHA256`, `FACE_DETECTOR_SHA256`), and **signed Gate 0-B authorization**.
- **Exact Execution Procedure:**
  ```bash
  # DO NOT RUN with dummy weights in production acceptance; skip and record NOT EXECUTED (Gate 0-B deferred) if unauthorized.
  export PAD_MODEL_SHA256="$(sha256sum ./biometric-engine/models/pad_spatiotemporal.onnx | awk '{print $1}')"
  export FACE_DETECTOR_SHA256="$(sha256sum ./biometric-engine/models/face_detector.onnx | awk '{print $1}')"
  docker compose --env-file .env.verify --profile track-b-ml up -d biometric-sidecar
  timeout 60 bash -c 'until [ "$(docker inspect --format="{{.State.Health.Status}}" "$(docker compose --env-file .env.verify --profile track-b-ml ps -q biometric-sidecar)")" = "healthy" ]; do sleep 3; done'
  docker compose --env-file .env.verify exec -T backend curl -fsS http://biometric-sidecar:8091/health
  ```
- **Expected Evidence:** `/health` JSON showing `"ready": true`, `"katSelfTestPassed": true`, `"modelLifecycleState": "ACTIVE"`, and matching pinned SHA-256 digests (or explicit documented deferral tied to Gate 0-B).
- **Acceptance Criteria:** Sidecar boots read-only, verifies SHA-256 + KAT self-test, reports `healthy`, and fails closed if weights or hashes mismatch; `allow_face_standalone` remains `false`.
- **Blocking Dependencies:** Commercial Track B ONNX authorization & Gate 0-B ([PHASE_9_EXTERNAL_DEPENDENCY_REGISTER.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_EXTERNAL_DEPENDENCY_REGISTER.md)).

---

### D-07 — Container Healthcheck & Fail-Closed Security Endpoint Verification
- **Responsible Role:** Security QA / Backend Engineer
- **Required Input:** Running Compose stack from D-05.
- **Exact Execution Procedure:**
  ```bash
  docker compose --env-file .env.verify ps --format "table {{.Service}}\t{{.State}}\t{{.Health}}"
  curl -fsS -i http://127.0.0.1:${HTTP_PORT:-80}/actuator/health
  # Confirm prod auth & fail-closed boundaries over Nginx ingress:
  curl -s -o /dev/null -w "DEV_TOKENS_CODE=%{http_code}\n" http://127.0.0.1:${HTTP_PORT:-80}/api/v1/auth/dev-tokens
  curl -i -s -X POST http://127.0.0.1:${HTTP_PORT:-80}/api/v1/auth/forgot-password \
    -H "Content-Type: application/json" -d '{"email":"verify-probe@example.com"}'
  ```
- **Expected Evidence:** All running services `healthy`; `/actuator/health` `200 OK` without sensitive details (`when-authorized`); `/api/v1/auth/dev-tokens` returns `404`/`403` (never `200`); `/forgot-password` returns `503 PASSWORD_RESET_DELIVERY_UNAVAILABLE` (until SMTP configured) and zero `devResetToken`.
- **Acceptance Criteria:** Zero unauthenticated detail leaks or token exposures; every healthcheck reports `healthy`.
- **Blocking Dependencies:** D-05.

---

### D-08 — Internal Bridge Networking & SSRF Isolation Verification
- **Responsible Role:** Infrastructure / Security Engineer
- **Required Input:** Running Compose stack from D-05.
- **Exact Execution Procedure:**
  ```bash
  # 1. Confirm only nginx exposes host ports; postgres/backend/frontend/sidecar must have zero published host ports
  docker compose --env-file .env.verify ps --format "table {{.Service}}\t{{.Ports}}"
  # 2. Inspect Compose networks: verify internal network has Internal=true
  docker network ls --filter name="$(basename "$PWD" | tr '[:upper:]' '[:lower:]')"
  for net in $(docker network ls -q --filter name=internal); do
    docker network inspect --format '{{.Name}} internal={{.Internal}}' "$net"
  done
  # 3. Verify frontend resolves backend internal URL cleanly
  docker compose --env-file .env.verify exec -T frontend env | grep BACKEND_INTERNAL_URL
  ```
- **Expected Evidence:** Captured table showing `internal=true` on backend/DB/sidecar network and zero host port bindings on `postgres`, `backend`, `frontend`, or `biometric-sidecar`.
- **Acceptance Criteria:** Strict internal isolation (`internal=true`), only edge Nginx publishes container ports, `BACKEND_INTERNAL_URL=http://backend:8080`.
- **Blocking Dependencies:** D-05.

---

### D-09 — Nginx Ingress, Security Headers & API Docs Block Verification
- **Responsible Role:** AppSec / DevOps Engineer
- **Required Input:** Running Compose stack with hardened [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf).
- **Exact Execution Procedure:**
  ```bash
  curl -s -I http://127.0.0.1:${HTTP_PORT:-80}/
  curl -s -o /dev/null -w "API_DOCS_STATUS=%{http_code}\n" http://127.0.0.1:${HTTP_PORT:-80}/v3/api-docs
  curl -s -o /dev/null -w "API_DOCS_JSON=%{http_code}\n" http://127.0.0.1:${HTTP_PORT:-80}/v3/api-docs/swagger-config
  curl -s -o /dev/null -w "SWAGGER_UI_STATUS=%{http_code}\n" http://127.0.0.1:${HTTP_PORT:-80}/swagger-ui/index.html
  curl -s -I http://127.0.0.1:${HTTP_PORT:-80}/ | grep -iE 'server:|x-powered-by:|x-frame-options:|x-content-type-options:|permissions-policy:'
  ```
- **Expected Evidence:** Exact curl status codes and response headers.
- **Acceptance Criteria:** `/v3/api-docs*` and `/swagger-ui*` return `404`; `Server: nginx` hides version (`server_tokens off`); `X-Powered-By` absent; `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Permissions-Policy` present.
- **Blocking Dependencies:** D-05.

---

### D-10 — Container Resource Quotas, `read_only` & Capability Drops Verification
- **Responsible Role:** DevOps / Platform Engineer
- **Required Input:** Running Compose containers from D-05.
- **Exact Execution Procedure:**
  ```bash
  docker ps -q --filter "label=com.docker.compose.project" | xargs docker inspect --format \
    '{{.Name}} mem={{.HostConfig.Memory}} nanoCpus={{.HostConfig.NanoCpus}} readOnly={{.HostConfig.ReadonlyRootfs}} capDrop={{.HostConfig.CapDrop}} logDriver={{.HostConfig.LogConfig.Type}}'
  docker compose --env-file .env.verify stats --no-stream
  ```
- **Expected Evidence:** Captured inspect output & `docker stats --no-stream` snapshot.
- **Acceptance Criteria:** Memory/CPU limits match [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml) (`postgres` 1024m/1.0, `backend` 1536m/1.5, `frontend` 512m/0.5, `nginx` 256m/0.5, plus `biometric-sidecar` 1024m/1.0 if enabled), `CapDrop=[ALL]` across app/nginx containers, `ReadonlyRootfs=true` on `backend`, `frontend` (and `biometric-sidecar`), `logDriver=json-file`.
- **Blocking Dependencies:** D-05.

---

### D-11 — Restart Recovery & Graceful Shutdown Verification
- **Responsible Role:** DevOps / Reliability Engineer
- **Required Input:** Running Compose stack from D-05.
- **Exact Execution Procedure:**
  ```bash
  docker compose --env-file .env.verify restart backend frontend
  timeout 90 bash -c 'until [ "$(docker inspect --format="{{.State.Health.Status}}" "$(docker compose --env-file .env.verify ps -q backend)")" = "healthy" ]; do sleep 3; done'
  docker compose --env-file .env.verify down --timeout 30
  echo "DOWN_EXIT=$?"
  docker compose --env-file .env.verify ps -a
  ```
- **Expected Evidence:** Clean restart convergence to `healthy`, `DOWN_EXIT=0`, and zero non-zero exit codes or forced SIGKILL timeouts during `down --timeout 30`.
- **Acceptance Criteria:** Backend & frontend recover cleanly (`healthy`) on restart; `docker compose down --timeout 30` exits cleanly with `0` and leaves zero orphaned running containers.
- **Blocking Dependencies:** D-04 through D-10.

---

### D-12 — Complete Logs, Log-Hygiene Scan & Artifact Archival
- **Responsible Role:** Security QA + Release Owner
- **Required Input:** Completed outputs from D-01 through D-11.
- **Exact Execution Procedure:**
  ```bash
  docker compose --env-file .env.verify logs --no-color --timestamps > docker_verification_full.log 2>&1
  grep -inE '(devResetToken|devVerificationCode|pr1\.|BEGIN PRIVATE KEY|WEBHOOK_SIGNING_MASTER_KEY|JWT_SECRET|DB_PASSWORD|BIOMETRIC_ENCRYPTION_KEY)' docker_verification_full.log || echo "LOG_SECRET_SCAN_CLEAN=True"
  # Ephemeral runner cleanup ONLY after archiving evidence:
  docker compose --env-file .env.verify down -v --remove-orphans
  rm -f .env.verify
  ```
- **Expected Evidence:** Archived `docker_verification_full.log`, `LOG_SECRET_SCAN_CLEAN=True`, and signed summary bundle attached to Phase 9 evidence folder before updating `AUD-MED-001` status.
- **Acceptance Criteria:** Zero secret/token leaks in container logs, zero unexpected container crashes, and all 12 steps (`D-01`–`D-12`) archived with exit codes and UTC timestamps.
- **Blocking Dependencies:** D-01 through D-11.
