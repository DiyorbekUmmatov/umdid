# UMD ID — Phase 9 Docker & Container Verification Runbook (`AUD-MED-001`)

> **Finding ID:** `AUD-MED-001`  
> **Verification Status:** **`NOT EXECUTED`** (Container runtime unavailable in current verification environment)  
> **Last Audited:** `2026-11-27`  
> **Rule:** Never mark `AUD-MED-001` as `CLOSED` or `PASSED` without captured runtime outputs from a Docker-enabled host or CI runner.

---

## 1. Execution Environment Verification Result (`2026-11-27`)

Direct host probes on the Windows verification workstation established that no OCI container engine or Linux VM subsystem is installed:

| Probe Command / Path | Observed Output | Status |
| :--- | :--- | :--- |
| `Get-Command docker` | `NOT_FOUND` | Unavailable |
| `Test-Path 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'` | `False` | Unavailable |
| `Get-Command podman` | `NOT_FOUND` | Unavailable |
| `Get-Command nerdctl` | `NOT_FOUND` | Unavailable |
| `wsl -l -v` | `The Windows Subsystem for Linux is not installed.` | Unavailable |

Because container builds and runtime execution cannot run here, **no Docker build or compose test was executed or simulated**.

---

## 2. Container & Infrastructure Manifest Audit Findings

Inspected files:
- [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml)
- [Dockerfile.backend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.backend)
- [Dockerfile.frontend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.frontend)
- [Dockerfile.pad-sidecar](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.pad-sidecar)
- [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf)
- [.env.production.example](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/.env.production.example)
- [sidecar_server.py](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/adapter/sidecar_server.py)
- [models/README.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/models/README.md)
- [next.config.mjs](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/frontend/next.config.mjs)

### Pre-Flight Gaps to Remediate Before Production Compose Deployment

1. **Track B Sidecar Model Mount & Required Environment Variables:**
   - [Dockerfile.pad-sidecar](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.pad-sidecar) sets default `CMD` binding to `127.0.0.1:8091`, which [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml) overrides to `--host 0.0.0.0 --port 8091`.
   - [biometric-engine/models/README.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/models/README.md) intentionally ships **no ONNX biometric weights**, whereas [sidecar_server.py](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/adapter/sidecar_server.py) requires `PAD_MODEL_ONNX_PATH`, `PAD_MODEL_SHA256`, `FACE_DETECTOR_ONNX_PATH`, `FACE_DETECTOR_SHA256`, `PAD_MODEL_ID`, `PAD_MODEL_VERSION`, and `FACE_DETECTOR_VERSION` (and optional `PAD_CALIBRATION_MANIFEST`) at startup and fails closed if missing or mismatched.
   - `docker-compose.yml` currently omits both a `/models` volume mount and those sidecar env variables, so `biometric-sidecar` cannot report healthy unless Track B ONNX artifacts are provisioned under Gate 0-B (or sidecar startup is excluded during Track-A-only verification).
2. **Backend Production Profile & Secret Overrides:**
   - `docker-compose.yml` sets `BIOMETRIC_ENGINE_MODE: LOCAL_ENGINE` and omits `SPRING_PROFILES_ACTIVE=prod`.
   - Before production deployment, set `SPRING_PROFILES_ACTIVE=prod` plus non-default values for JWT (`app.jwt.secret`), biometric envelope/broker keys (`app.biometric.encryption-key`, `app.biometric.kms-wrapping-key`, `app.biometric.bkcs-custody-key`), PAD provenance/challenge keys (`app.security.pad.provenance-key`, `app.security.pad.master-wrapping-key`, `app.security.challenge.hmac-key`), webhook signing (`WEBHOOK_SIGNING_MASTER_KEY`), evaluation authority keys (`app.stage45.evaluation-authority.trusted-public-keys`), and harden dev toggles (`app.dev-mode.auto-verify-email=false`, `app.security.challenge.allow-localhost=false`, `app.webhooks.require-https=true`, `app.webhooks.allow-test-loopback=false`).
   - Note that [AuthDeliveryConfiguration.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/AuthDeliveryConfiguration.java) defaults `PasswordResetDeliveryChannel` to `FailClosedPasswordResetDeliveryChannel`; unless a real SMTP/delivery adapter bean is configured, `POST /api/v1/auth/forgot-password` fails closed with HTTP `503`.
3. **Nginx TLS Termination & API Docs Exposure:**
   - [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf) configures plaintext HTTP on port `80` (no TLS `:443` block bundled) and proxies `/v3/api-docs` and `/swagger-ui`. Configure TLS termination (ALB/NLB or container `:443`) and restrict `/v3/api-docs` + `/swagger-ui` before external exposure.
4. **Resource Constraints & Frontend Proxy Target:**
   - `docker-compose.yml` does not set `mem_limit` or `cpus` quotas on any of the 5 services (`postgres`, `biometric-sidecar`, `backend`, `frontend`, `nginx`).
   - Verify `BACKEND_INTERNAL_URL` in the `frontend` service environment aligns with `http://backend:8080` so [next.config.mjs](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/frontend/next.config.mjs) Next.js server rewrites do not target `http://localhost:8080` inside the frontend container.

---

## 3. Exact Verification Commands for a Docker-Enabled Runner

Execute from the `umd-id/` directory on a host running Docker Engine + Docker Compose v2. Always save verbatim stdout/stderr logs and exit codes.

### Step A — Daemon & Configuration Preflight

```bash
date -u +"%Y-%m-%dT%H:%M:%SZ"
docker --version
docker compose version
docker info --format '{{.ServerVersion}} {{.OSType}} {{.Architecture}}'

# Prepare clean production env file from example (populate real high-entropy secrets)
cp .env.production.example .env.production.verify
docker compose --env-file .env.production.verify config --quiet && echo "COMPOSE_CONFIG_OK"
```

### Step B — Clean Multi-Service Container Image Build

```bash
docker compose --env-file .env.production.verify build --no-cache --pull
docker compose --env-file .env.production.verify images --digests
```

Individual build checks if troubleshooting single services:

```bash
docker build --no-cache -f infrastructure/docker/Dockerfile.backend -t umd-id-backend:verify ./backend
docker build --no-cache -f infrastructure/docker/Dockerfile.frontend -t umd-id-frontend:verify ./frontend
docker build --no-cache -f infrastructure/docker/Dockerfile.pad-sidecar -t umd-id-pad-sidecar:verify ./biometric-engine
```

### Step C — PostgreSQL Boot, Flyway V1–V15 & Invariant Verification

```bash
docker compose --env-file .env.production.verify up -d postgres

# Wait until pg_isready passes
until docker compose --env-file .env.production.verify exec -T postgres pg_isready -U postgres -d umdid; do sleep 2; done

# Start backend so Flyway applies V1..V15 cleanly against empty containerized DB
docker compose --env-file .env.production.verify up -d backend

# Poll container health until healthy
timeout 120 bash -c 'until [ "$(docker inspect --format="{{.State.Health.Status}}" "$(docker compose --env-file .env.production.verify ps -q backend)")" = "healthy" ]; do sleep 3; done'

# Verify Flyway V1..V15 + security invariants
docker compose --env-file .env.production.verify exec -T postgres psql -U postgres -d umdid -v ON_ERROR_STOP=1 -c "
SELECT installed_rank, version, description, checksum, success FROM flyway_schema_history ORDER BY installed_rank;
SELECT COUNT(*) AS policy_rows, COUNT(*) FILTER (WHERE allow_face_standalone = true) AS standalone_true_count FROM authentication_policies;
SELECT conname FROM pg_constraint WHERE conrelid = 'biometric_activation_gates'::regclass ORDER BY conname;
SELECT tgname, tgenabled FROM pg_trigger WHERE tgrelid = 'biometric_worm_tombstones'::regclass AND NOT tgisinternal;
"
```

### Step D — Full Stack Bring-Up & Sidecar Verification

- **Without Gate 0-B ONNX weights (Track A core verification):**

```bash
docker compose --env-file .env.production.verify up -d postgres backend frontend nginx
docker compose --env-file .env.production.verify ps
```

- **With Gate 0-B ONNX weights mounted at `/models`:**

```bash
# Compute and export SHA-256 digests first per biometric-engine/models/README.md
export PAD_MODEL_SHA256="$(sha256sum ./biometric-engine/models/pad_spatiotemporal.onnx | awk '{print $1}')"
export FACE_DETECTOR_SHA256="$(sha256sum ./biometric-engine/models/face_detector.onnx | awk '{print $1}')"

docker compose --env-file .env.production.verify up -d
docker compose --env-file .env.production.verify ps
docker compose --env-file .env.production.verify exec -T backend curl -fsS http://biometric-sidecar:8091/health
```

### Step E — Runtime Networking, Health & Security Smoke Checks

```bash
# Nginx -> Backend health
curl -fsS -i http://127.0.0.1/actuator/health

# Nginx -> Frontend HTML root
curl -fsS -I http://127.0.0.1/

# Network isolation check: verify backend & frontend reach postgres/sidecar only inside compose bridge
docker network inspect "$(docker compose --env-file .env.production.verify ps -q backend | xargs docker inspect --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')"

# AUD-CRIT-001 checks when SPRING_PROFILES_ACTIVE=prod
STATUS_DEV_TOKENS=$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1/api/v1/auth/dev-tokens)
echo "DEV_TOKENS_HTTP_STATUS=$STATUS_DEV_TOKENS" # Expected: 403/404/405, never 200 with codes

curl -i -X POST http://127.0.0.1/api/v1/auth/forgot-password \
  -H "Content-Type: application/json" \
  -d '{"email":"nonexistent-verify@example.com"}'
# Expected when no delivery channel bean is configured: HTTP 503 PASSWORD_RESET_DELIVERY_UNAVAILABLE, no token in body
```

### Step F — Log Hygiene Check

```bash
# Confirm logs contain no plaintext secrets, reset tokens, verification codes, or biometric vectors
docker compose --env-file .env.production.verify logs --no-color > docker_verify_compose.log 2>&1
grep -inE '(devResetToken|devVerificationCode|pr1\.|embedding|BEGIN PRIVATE KEY|WEBHOOK_SIGNING_MASTER_KEY)' docker_verify_compose.log || echo "LOG_HYGIENE_CLEAN"
```

### Step G — Clean Shutdown & Teardown Verification

```bash
docker compose --env-file .env.production.verify down --timeout 30
echo "DOWN_EXIT_CODE=$?"
# For ephemeral CI runners only:
# docker compose --env-file .env.production.verify down -v --remove-orphans
```

---

## 4. Required Evidence Package to Close `AUD-MED-001`

Do **not** transition `AUD-MED-001` to `CLOSED` until a verification engineer attaches all of the following to a dated audit artifact:

1. Exact runner environment details (`docker --version`, `docker compose version`, host OS/kernel, UTC timestamps).
2. Unedited build logs (`exit 0`) for `Dockerfile.backend`, `Dockerfile.frontend`, and `Dockerfile.pad-sidecar`, plus image IDs/digests.
3. Captured `docker compose ps` showing `(healthy)` state on `postgres`, `backend`, `frontend` (and `biometric-sidecar` if Track B weights mounted).
4. Captured `psql` query output confirming Flyway `V1–V15` `success = t` from a clean database initialization and `allow_face_standalone = false`.
5. Captured HTTP smoke test responses (`/actuator/health`, `/`, `/api/v1/auth/dev-tokens` non-disclosure, `/api/v1/auth/forgot-password` fail-closed/uniform behavior).
6. Captured clean log hygiene check (`docker compose logs`) showing graceful startup and `down --timeout 30` exit code `0`.
7. Signed reviewer attestation closing `AUD-MED-001`.
