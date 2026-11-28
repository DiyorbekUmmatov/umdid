# UMD ID — Phase 9 TLS, Reverse Proxy & Security Monitoring Plan

> **Audit Scope:** TLS 1.2/1.3 Ingress, Automated Cert Renewal, Proxy Headers, Metrics, SIEM & Abuse/Health Monitoring  
> **Current Status:** Proxy endpoint ACL (`404` Swagger/OpenAPI) & timeouts **`IMPLEMENTED_NOT_EXECUTED`**; `:443` TLS certs & Prometheus/SIEM observability **`NOT_IMPLEMENTED`** / **`BLOCKED_ON_EXTERNAL_ENVIRONMENT`**  
> **Zero-Leakage Mandate:** Metrics, access logs, and alerts must NEVER record JWTs, reset tokens (`pr1.*`), OTPs, webhook HMAC secrets (`whsec_`), biometric embeddings, or passwords.

---

## 1. Current Verified Deployment Baseline

Inspected components:
- [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf): Enforces `server_tokens off;`, `client_max_body_size 10m;`, `limit_req_zone ... rate=20r/s`, `proxy_hide_header X-Powered-By;`, `return 404;` on `/v3/api-docs` & `/swagger-ui`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Permissions-Policy`, and `5s/30s/30s` proxy timeouts — currently listens on plaintext HTTP `:80` without `:443` certificates.
- [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) & [docker-compose.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docker-compose.yml): Compose narrows `MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE=health,info` and `MANAGEMENT_ENDPOINT_HEALTH_SHOW_DETAILS=when-authorized`.
- [pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml): Includes `spring-boot-starter-actuator`; `micrometer-registry-prometheus` is NOT currently bundled.
- [WebhookDelivery.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/entity/WebhookDelivery.java): Persists operational fields (`status`, `http_status`, `attempt_count`, `max_attempts`, `next_retry_at`, `exhausted_at`, `duration_ms`) alongside sensitive payload/signature fields (`payload_json`, `signature_header`) that must never leave DB in metrics.

---

## 2. TLS & Monitoring Implementation Plan (Items TM-01 through TM-08)

### TM-01 — TLS 1.2 / 1.3 Termination on Port 443 & HTTP Redirect
- **Responsible Role:** Infrastructure / Cloud Networking Lead
- **Required Input:** Production domain name (`WEBAUTHN_RP_ID`), CA-issued TLS certificate + intermediate chain (`fullchain.pem`) and private key (`privkey.pem`) OR Cloud L7 ALB/Cloudflare edge termination.
- **Exact Execution Procedure:**
  1. Choose **Pattern A (Managed ALB/Cloudflare Edge TLS)** or **Pattern B (Nginx Container `:443` Mount)**:
     - *Pattern A:* Configure external ALB listener `:443` (`ELBSecurityPolicy-TLS13-1-2-2021-06` or equivalent), redirect `:80 -> https://...:443` `301`, forward internal traffic to Compose Nginx `:80` over private VPC SG only, and set `WEBAUTHN_ORIGIN=https://<domain>`.
     - *Pattern B:* Mount TLS certs read-only into `nginx` (`/etc/nginx/certs:ro`), publish `"443:443"`, return `301 https://$host$request_uri` on `:80`, configure `:443 ssl; http2 on; ssl_protocols TLSv1.2 TLSv1.3; ssl_prefer_server_ciphers off; ssl_session_tickets off;`, and mount HSTS header.
  2. Update `WEBAUTHN_RP_ID=<domain>`, `WEBAUTHN_ORIGIN=https://<domain>`, `NEXT_PUBLIC_APP_URL=https://<domain>`, and project origins (`project_origins`) to exact HTTPS origin (`AUD-MED-003`).
- **Expected Evidence:** `openssl s_client -connect <domain>:443 -tls1_3` handshake output, SSL Labs / `testssl.sh` grade report, HTTP->HTTPS `301` redirect curl output.
- **Acceptance Criteria:** Plaintext HTTP rejected/redirected `301` externally; TLS 1.0/1.1 disabled; TLS 1.2/1.3 active; WebAuthn ceremonies succeed against HTTPS `WEBAUTHN_ORIGIN`.
- **Blocking Dependencies:** Production DNS, CA TLS certificate, and external hosting topology (`BLOCKED_ON_EXTERNAL_ENVIRONMENT`).

---

### TM-02 — Automated Certificate Renewal & Reload
- **Responsible Role:** SRE / Platform Engineer
- **Required Input:** TM-01 architecture (ACM managed certs OR Certbot/Vault ACME agent).
- **Exact Execution Procedure:**
  1. For managed ACM/Cloudflare: verify DNS validation CNAMEs persist cleanly so zero manual renewal is needed.
  2. For Nginx host ACME/Vault: configure systemd timer / Kubernetes cert-manager rotating certs at 30 days remaining validity and executing `nginx -t && docker compose exec -T nginx nginx -s reload`.
  3. Add expiry probe alerting cleanly when remaining cert TTL `< 21 days` (warning) / `< 7 days` (critical).
- **Expected Evidence:** Dry-run renewal log (`certbot renew --dry-run` or cert-manager `Ready=True`), zero-downtime `nginx -s reload` test output.
- **Acceptance Criteria:** Cert renewal reloads TLS state without dropping active connections or failing healthchecks.
- **Blocking Dependencies:** TM-01.

---

### TM-03 — Secure Reverse-Proxy Headers & Edge Hardening
- **Responsible Role:** AppSec / DevOps Engineer
- **Required Input:** [nginx.conf](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/infrastructure/nginx/nginx.conf) + TLS termination (TM-01).
- **Exact Execution Procedure:**
  1. Preserve existing headers in `nginx.conf` (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy: camera=(self), microphone=(), publickey-credentials-get=(self), geolocation=()`, `server_tokens off;`, `proxy_hide_header X-Powered-By;`).
  2. Add on HTTPS responses (at `:443` server block / ALB response header policy):  
     `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`  
     and define Content-Security-Policy (CSP) tested against Next.js hashed inline scripts/WebAuthn APIs.
  3. Verify `location /v3/api-docs` and `location /swagger-ui` continue returning `404`.
- **Expected Evidence:** `curl -sI https://<domain>/` and `curl -sI https://<domain>/v3/api-docs` output capture.
- **Acceptance Criteria:** All security headers present, `/v3/api-docs` & `/swagger-ui` return `404`, WebAuthn & `FaceCameraScanner` camera permissions continue functioning.
- **Blocking Dependencies:** TM-01 (`HSTS` must only ship on verified HTTPS ingress).

---

### TM-04 — Prometheus Metrics Collection Without PII/Secret Leakage
- **Responsible Role:** Backend Architect + Observability Engineer
- **Required Input:** Telemetry requirements + formal decision on frozen [pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml).
- **Exact Execution Procedure:**
  1. Either: (Option A) attach the OpenTelemetry Java Agent (`-javaagent:/opt/otel/opentelemetry-javaagent.jar` exporting Prometheus metrics on internal-only port `9464` so frozen `pom.xml` remains untouched), OR (Option B) get authorized change approval on `pom.xml` to add `io.micrometer:micrometer-registry-prometheus` + isolate management port (`MANAGEMENT_SERVER_PORT=9090` unreachable from Nginx).
  2. Confirm `/actuator/prometheus` or `:9464/metrics` is reachable **only** from Compose/VPC internal monitoring network (`never` proxied via Nginx).
  3. Enforce metric tag hygiene: expose ONLY bounded cardinality tags (`outcome`, `error_code`, `module`, `http_status`); prohibit `email`, `user_id`, `ip_address`, `token`, or biometric score values in metric labels.
- **Expected Evidence:** Scraped Prometheus target `UP` screenshot/JSON + curl grep proving zero email/UUID/token/vector strings in `/metrics`.
- **Acceptance Criteria:** Metrics scraped cleanly over private internal network with zero PII/secret labels and zero public exposure through Nginx.
- **Blocking Dependencies:** Monitoring cluster (`Prometheus`/`OTel`) + authorization if modifying `pom.xml` (`NOT_IMPLEMENTED` / `BLOCKED_ON_EXTERNAL_ENVIRONMENT`).

---

### TM-05 — SIEM Log Aggregation & Secret Redaction Verification
- **Responsible Role:** SecOps Engineer
- **Required Input:** Container stdout (`json-file` / Fluent Bit / Vector), PostgreSQL logs, Nginx logs, enterprise SIEM (OpenSearch/Splunk/Sentinel).
- **Exact Execution Procedure:**
  1. Ship Docker logs (`backend`, `frontend`, `nginx`, `postgres`, plus optional `biometric-sidecar`) and `security_events` audit summaries into central SIEM with immutable >= 90-day retention (and 7-year compliance retention for WORM erasure proofs).
  2. Configure pre-ingest redaction pipelines dropping accidental header echoes (`Authorization`, `Cookie`, `X-API-Key`, `X-UMD-Signature`).
  3. Run automated SIEM ingest test asserting zero occurrences of regex patterns `pr1\.[0-9a-f-]+`, `devResetToken`, `devVerificationCode`, `whsec_`, `BEGIN .*PRIVATE KEY`, or 512-float embedding arrays.
- **Expected Evidence:** Sample ingested structured log event in SIEM + automated redaction assertion output.
- **Acceptance Criteria:** 100% structured delivery across all services and zero raw tokens, credentials, or biometric vectors persisted in SIEM.
- **Blocking Dependencies:** Enterprise SIEM target & log collector (`NOT_IMPLEMENTED` / `BLOCKED_ON_EXTERNAL_ENVIRONMENT`).

---

### TM-06 — Authentication & Recovery Abuse Alerting
- **Responsible Role:** SOC Analyst + Security Architect
- **Required Input:** SIEM stream (TM-05) & PostgreSQL `security_events` / `recovery_attempts` telemetry.
- **Exact Execution Procedure:** Create real-time SIEM/SQL alert rules for:
  1. `PASSWORD_RESET_DELIVERY_UNAVAILABLE` >= `1` event under `prod` (Critical: broken SMTP/MTA channel blocking fail-closed resets).
  2. `RECOVERY_RATE_LIMIT_EXCEEDED` >= `5` in `5m` per `project_id` or source IP (High: active credential/recovery brute-force).
  3. `RECOVERY_POLICY_BYPASS_BLOCKED` or `PASSWORD_RESET_BLOCKED_BY_POLICY` >= `1` (Critical: attempt to downgrade `HIGH_SECURITY` policy).
  4. `EVALUATION_GATE_SIGNATURE_INVALID` or `EVALUATION_KEY_REVOKED` >= `1` (Critical: tampered or revoked Stage 4.5 attestation submission).
  5. Integrity check query every `5m`: `SELECT COUNT(*) FROM authentication_policies WHERE allow_face_standalone = true;` > authorized baseline count `0` (Critical page immediately).
- **Expected Evidence:** Triggered synthetic alert test screenshots/ticket IDs in staging for each rule (no sensitive tokens included in alert bodies).
- **Acceptance Criteria:** Every security alert triggers PagerDuty/SOC ticket within `<= 2 minutes` cleanly with project/event ID only.
- **Blocking Dependencies:** TM-05.

---

### TM-07 — Webhook Delivery & SSRF Monitoring
- **Responsible Role:** Platform Reliability Engineer + Developer Platform Owner
- **Required Input:** PostgreSQL `webhook_deliveries` telemetry & backend logs.
- **Exact Execution Procedure:**
  1. Query aggregated operational metrics only (never select `payload_json` or `signature_header` in dashboards):  
     - Delivery rate/latency (`duration_ms` p95/p99, `http_status` 2xx vs 4xx/5xx).  
     - Pending retry backlog (`next_retry_at IS NOT NULL AND exhausted_at IS NULL AND delivered_at IS NULL`).  
     - Exhausted dead-letter deliveries (`exhausted_at IS NOT NULL`).
  2. Alert on SSRF rejections logged by `WebhookSigningService` (`Private/loopback/link-local/metadata IP blocked`) >= `3` attempts in `10m` per project (High: SSRF probe detection).
- **Expected Evidence:** Grafana/SIEM webhook SLA dashboard JSON + synthetic dead-letter alert trigger log.
- **Acceptance Criteria:** Retries, exhausted deliveries, latency spikes, and SSRF attempts alert reliably without leaking customer webhook payloads or HMAC headers.
- **Blocking Dependencies:** TM-04, TM-05.

---

### TM-08 — Database, Connection Pool & Container Health Monitoring
- **Responsible Role:** DBA + SRE
- **Required Input:** PostgreSQL exporter metrics, Spring Actuator `/actuator/health`, Compose container stats.
- **Exact Execution Procedure:**
  1. Poll internal `/actuator/health` every `15s` from internal monitoring probe (not through public edge) + PostgreSQL `pg_isready`, replication lag, active vs max connections, and Hikari pool wait times.
  2. Alert on any HTTP `503 PROVIDER_UNAVAILABLE` rate spike (indicates DB/filter fail-closed outage in `TenantSecurityFilter`/`PadStreamController`).
  3. Track container memory/CPU utilization against Compose `mem_limit` / `cpus` bounds (`postgres` `1024m`, `backend` `1536m`, `frontend` `512m`, `nginx` `256m`); alert > `85%` sustained 5m.
  4. If Gate 0-B authorizes Track B sidecar later: monitor sidecar `/health` (`ready`, `katSelfTestPassed`, `modelLifecycleState == ACTIVE`) continuously and alert immediately if `ready != true`.
- **Expected Evidence:** Health dashboard + simulated Hikari/backend down alert test.
- **Acceptance Criteria:** Service outage or DB exhaustion pages on-call within `<= 60s`; `allow_face_standalone` & WORM invariants remain continuously monitored.
- **Blocking Dependencies:** TM-04, TM-05, `AUD-MED-001` staging runtime.
