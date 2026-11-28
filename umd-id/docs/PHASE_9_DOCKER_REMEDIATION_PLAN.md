# UMD ID — Phase 9 Docker & Container Remediation Plan (`AUD-MED-001`)

> **Finding ID:** `AUD-MED-001`  
> **Runtime Verification Status:** **`BLOCKED_ON_EXTERNAL_ENVIRONMENT`** (`NOT EXECUTED` — `docker`, `podman`, `nerdctl`, and `wsl` unavailable on local workstation)  
> **Static Hardening Status:** **`IMPLEMENTED_NOT_EXECUTED`** (Safe, secret-free Compose/Nginx/env template fixes applied and YAML-parsed cleanly; container runtime build/up not yet executed)  
> **Last Updated:** `2026-11-27`

---

## 1. Inspected Deployment Artifacts

- [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml) (Validated with SnakeYAML `SERVICES=[postgres, biometric-sidecar, backend, frontend, nginx]`)
- [Dockerfile.backend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.backend)
- [Dockerfile.frontend](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.frontend)
- [Dockerfile.pad-sidecar](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/docker/Dockerfile.pad-sidecar)
- [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf)
- [.env.production.example](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/.env.production.example)
- [sidecar_server.py](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/adapter/sidecar_server.py) & [models/README.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/biometric-engine/models/README.md)
- [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) & [WebSecurityConfig.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/config/WebSecurityConfig.java) *(Frozen — kept untouched)*

---

## 2. Prioritized Gap & Remediation Matrix

| Priority | Gap Identified Before Remediation | Target Component | Action Taken / Required Next Action | Classification |
| :--- | :--- | :--- | :--- | :--- |
| **P0** | `docker-compose.yml` omitted `SPRING_PROFILES_ACTIVE`, allowing Spring Boot to boot under default profile (`auto-verify-email=true`, localhost challenge relaxation, dev fallback crypto keys in `BiometricKeyBrokerService` & `ChallengeKeyRegistry`) | `docker-compose.yml` (`backend`), `.env.production.example` | **Implemented safely:** Defaulted `SPRING_PROFILES_ACTIVE=prod`; enforced `APP_DEV_MODE_AUTO_VERIFY_EMAIL=false`, `APP_SECURITY_CHALLENGE_ALLOW_LOCALHOST=false`, `APP_WEBHOOKS_REQUIRE_HTTPS=true`, `APP_WEBHOOKS_ALLOW_TEST_LOOPBACK=false`; required `:?` env vars for `APP_BIOMETRIC_KMS_WRAPPING_KEY`, `APP_BIOMETRIC_BKCS_CUSTODY_KEY`, and `APP_SECURITY_CHALLENGE_HMAC_KEY` alongside `JWT_SECRET`, `DB_PASSWORD`, `BIOMETRIC_ENCRYPTION_KEY`, `PAD_MASTER_WRAPPING_KEY`, and `WEBHOOK_SIGNING_MASTER_KEY`. Real secrets must still be injected by operator KMS/CI. | `IMPLEMENTED_NOT_EXECUTED` *(Runtime requires `BLOCKED_ON_EXTERNAL_ENVIRONMENT` Docker runner + real secrets)* |
| **P0** | Frozen `application.yml` & `WebSecurityConfig.java` permitted public `/v3/api-docs/**` and `/swagger-ui/**`, and `nginx.conf` proxied both paths publicly; Actuator `health` details defaulted to `always` and `metrics` was exposed | `docker-compose.yml` (`backend`), `infrastructure/nginx/nginx.conf` | **Implemented safely without touching frozen files:** Set `SPRINGDOC_API_DOCS_ENABLED=false`, `SPRINGDOC_SWAGGER_UI_ENABLED=false`, `MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE=health,info`, and `MANAGEMENT_ENDPOINT_HEALTH_SHOW_DETAILS=when-authorized` in `docker-compose.yml`; blocked `/v3/api-docs` and `/swagger-ui` at Nginx with `return 404;`. | `IMPLEMENTED_NOT_EXECUTED` |
| **P0** | `nginx.conf` listens only on plaintext HTTP `:80` with no TLS `:443` server block / certificate config | `infrastructure/nginx/nginx.conf` | **Left non-destructive on `:80` + Documented:** Added operator TLS notice & upstream header/timeout hardening (`proxy_hide_header X-Powered-By;`, `proxy_*_timeout`) without adding unresolvable cert file paths that would fail local Compose boot. Public edge must either terminate TLS 1.2/1.3 (with HSTS) on L7 LB/ALB or add a `:443` cert-mounted Nginx server block before live traffic. | `NOT_IMPLEMENTED` *(Cert-bearing `:443` block requires external TLS certs)* / `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |
| **P1** | `biometric-sidecar` required `PAD_MODEL_ONNX_PATH`, `PAD_MODEL_SHA256`, `FACE_DETECTOR_ONNX_PATH`, `FACE_DETECTOR_SHA256`, `PAD_MODEL_ID`, `PAD_MODEL_VERSION`, and `FACE_DETECTOR_VERSION` plus `/models`, none of which were wired in `docker-compose.yml` (while `models/` intentionally omits ONNX weights pending Gate 0-B) | `docker-compose.yml` (`biometric-sidecar`), `.env.production.example` | **Implemented safely:** Gated `biometric-sidecar` behind Docker Compose `profiles: ["track-b-ml"]` so Track A Compose starts cleanly (`LOCAL_ENGINE`), mounted `./biometric-engine/models:/models:ro`, wired all required env vars (`PAD_MODEL_SHA256:?`, `FACE_DETECTOR_SHA256:?`), and added Python stdlib `/health` `ready == True` `healthcheck`. | `IMPLEMENTED_NOT_EXECUTED` |
| **P1** | All 5 Compose services lacked memory/CPU quotas and container log rotation limits | `docker-compose.yml` (all 5 services) | **Implemented safely:** Added `mem_limit` + `cpus` bounds (`postgres` `1024m`/`1.0`, `biometric-sidecar` `1024m`/`1.0`, `backend` `1536m`/`1.5`, `frontend` `512m`/`0.5`, `nginx` `256m`/`0.5`) and `json-file` `max-size: "20m"`, `max-file: "3"`. | `IMPLEMENTED_NOT_EXECUTED` |
| **P1** | No SMTP/out-of-band `PasswordResetDeliveryChannel` implementation wired in `backend` | `PasswordResetDeliveryChannel` Spring config | Preserved fail-closed `FailClosedPasswordResetDeliveryChannel` (HTTP `503`). Operator must implement an authenticated SMTP/API Spring bean before enabling forgot-password reset flows. | `NOT_IMPLEMENTED` |
| **P2** | Docker builds, Compose bridge networking, DB init (`V1–V15`), healthchecks, and clean shutdown unverified at runtime | External Docker/CI host | Execute all steps in [PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md) on a Docker Engine + Compose v2 host and archive build/health/shutdown evidence. | `BLOCKED_ON_EXTERNAL_ENVIRONMENT` |

---

## 3. Verification Status Summary (Strict Non-Fabrication Rule)

- **Locally Verified After Hardening Edits:**
  - SnakeYAML parse of [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml) succeeded (`YAML_VALID=True SERVICES=[postgres, biometric-sidecar, backend, frontend, nginx]`).
  - SHA-256 prospective manifest refreshed and verified (`477/477` files match, `0` mismatches, all `8` frozen files unchanged).
- **Not Executed:**
  - `docker compose config --quiet` (requires Docker Compose CLI)
  - `docker compose build --no-cache --pull`
  - `docker compose up -d` & healthcheck convergence (`backend`, `frontend`, `postgres`, optional `--profile track-b-ml`)
  - Live HTTP smoke check verifying Nginx returns `404` on `/v3/api-docs` and `/swagger-ui`, `200` on `/actuator/health`, `503` on fail-closed `/api/v1/auth/forgot-password` in `prod`, and `down --timeout 30` clean exit.

`AUD-MED-001` therefore remains **`NOT EXECUTED`** (`BLOCKED_ON_EXTERNAL_ENVIRONMENT`) until a Docker-capable runner executes [PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_DOCKER_VERIFICATION_RUNBOOK.md).
