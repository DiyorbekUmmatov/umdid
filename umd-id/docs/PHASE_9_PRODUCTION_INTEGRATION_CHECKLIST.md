# UMD ID — Production Integration & Operational Readiness Checklist

> **Product:** UMD ID — Modular Multi-Tenant Biometric & Passkey Authentication Platform  
> **Scope:** External production integrations intentionally not fabricated or activated during Phase 9 closure  
> **Policy Invariant:** `allow_face_standalone = false` MUST remain enforced until Gate 0-B clearance and human sign-off  
> **Credentials Policy:** **ZERO** production secrets, SMTP passwords, private keys, or real certificates are committed in this repository

---

## 1. Verified SMTP / Out-of-Band Password-Reset Delivery (`AUD-CRIT-001` Companion Gate)

**Current State (`VERIFIED` fail-closed / `NOT_IMPLEMENTED` MTA adapter):**  
[AuthDeliveryConfiguration.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/AuthDeliveryConfiguration.java) registers [FailClosedPasswordResetDeliveryChannel.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/FailClosedPasswordResetDeliveryChannel.java) via `@ConditionalOnMissingBean(PasswordResetDeliveryChannel.class)`, returning HTTP `503 PASSWORD_RESET_DELIVERY_UNAVAILABLE` with zero token generation or disclosure when no delivery channel exists.

### Production Integration Checklist
- [ ] **Implement & Register Bean:** Implement [PasswordResetDeliveryChannel](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/PasswordResetDeliveryChannel.java) backed by authenticated SMTPS (`587 STARTTLS` / `465 TLS`) or transactional HTTPS provider SDK, returning `isConfigured() == true` only after verifying credentials and sender domain are non-blank.
- [ ] **Verify Transport & Domain Auth:** Configure TLS 1.2+ certificate validation (`mail.smtp.ssl.checkserveridentity=true`), SPF, DKIM signing, and DMARC `p=reject` on the sender domain.
- [ ] **Fail-Closed Degradation Check:** Confirm `isConfigured() == false` or upstream MTA error throws `PasswordResetDeliveryUnavailableException` (`503`) cleanly without leaking `rawResetToken` in HTTP payloads, exception messages, stack traces, or logs.
- [ ] **Parity & Link Hygiene:** Confirm existing and nonexistent emails still return identical public payloads/status from `POST /api/v1/auth/forgot-password`; confirm reset emails transmit one-time links without exposing `pr1.<userId>.<secret>` to analytics proxies.
- [ ] **Smoke Test in Staging `prod` Profile:** Trigger reset for test mailbox, confirm email receipt, complete single-use `POST /api/v1/auth/reset-password`, confirm replay fails `400`, confirm prior refresh/session tokens are invalidated, and inspect server logs for zero plaintext secret leakage.

---

## 2. Stage 4.5 Ed25519 Evaluation-Authority Public-Key Provisioning (`AUD-HIGH-001`)

**Current State (`VERIFIED` fail-closed):**  
[EvaluationAuthorityKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/EvaluationAuthorityKeyRegistry.java) starts empty and fails closed (`EVALUATION_AUTHORITY_UNCONFIGURED`) unless explicit Base64-encoded X.509 SPKI DER Ed25519 public keys are pinned under `app.stage45.evaluation-authority.trusted-public-keys`.

### Production Provisioning Checklist
- [ ] **Offline/HSM Key Ceremony:** Generate an Ed25519 keypair inside an authorized HSM or offline lab authority environment (never store the signing private key in application runtime env vars or Postgres).
- [ ] **Export X.509 SPKI DER Base64 Public Key:** Derive strictly the SubjectPublicKeyInfo (`BEGIN PUBLIC KEY`) Base64 string (strip PEM headers/whitespace) and bind to an immutable `keyId` (e.g., `eval-lab-2026-q4`).
- [ ] **Inject Spring Property Safely:** Configure `APP_STAGE45_EVALUATION_AUTHORITY_TRUSTED_PUBLIC_KEYS` in runtime secrets/env in Spring SpEL map syntax (remember: keep unset in default `docker-compose.yml` rather than empty string `""` so SpEL fallback `{}` remains valid).
- [ ] **Verify Attestation Payload Determinism:** Ensure the signing authority signs exact UTF-8 bytes of [EvaluationGateAttestationCodec.buildCanonicalPayload](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/EvaluationGateAttestationCodec.java#L37-L78) (`UMD-ID-STAGE45-EVAL-GATE-V1` domain separator, truncated UTC second timestamps, stripped-trailing-zero decimal metrics, lowercase 64-hex model & report SHA-256).
- [ ] **Preserve `allow_face_standalone = false` Gate:** Do **not** submit production evaluation gates or flip `allow_face_standalone = true` for any tenant until independent held-out Gate 0-B empirical evaluation (`total_comparisons >= 30000`, `apcer <= 0.02`, `apcer_ci_upper <= 0.05`, `bpcer <= 0.05`, `dataset_disjoint_verified = true`) and explicit human risk acknowledgement are completed.

---

## 3. Cryptographic Key Rotation & Emergency Revocation Procedures

| Cryptographic Subsystem | Active Mechanism Verified in Code | Planned Zero-Downtime Rotation | Emergency Key Compromise Revocation |
| :--- | :--- | :--- | :--- |
| **Stage 4.5 Evaluation Authority** | [EvaluationAuthorityKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/policy/EvaluationAuthorityKeyRegistry.java) (`trustedKeys`, `revokedKeyIds`) | 1) Add `newKeyId` alongside `oldKeyId` in `trusted-public-keys`; 2) Roll cluster; 3) Switch offline signer to `newKeyId`; 4) Remove `oldKeyId` once old gates expire. | Add compromised `keyId` to `app.stage45.evaluation-authority.revoked-key-ids` immediately and rolling-restart backend; invalidate/delete affected `biometric_activation_gates` rows and enforce `allow_face_standalone = false`. |
| **Stage 4.2/4.3 PAD Provenance** | [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) & DB `pad_provenance_keys` | Rotate wrapping key `PAD_MASTER_WRAPPING_KEY` / invoke `rotateKey(newVersion, newKeySecret)` (`pad_provenance_keys` persists versioned wrapped keys). | Invoke `revokeKey(version)` (`PadProvenanceKeyRepository.revokeKeyVersion`); rotate active signing version immediately; reject tokens signed by compromised version across all nodes. |
| **Stage 4.2 Liveness Challenge HMAC** | [ChallengeKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/security/challenge/ChallengeKeyRegistry.java) (`KeyState`: `ACTIVE`, `OVERLAP_VERIFY_ONLY` 900s, `REVOKED`) | Invoke `rotateKey(newVersion, newKeySecret)` to place old key in 15-minute `OVERLAP_VERIFY_ONLY` window while new active key signs challenges (`APP_SECURITY_CHALLENGE_HMAC_KEY`). | Invoke `revokeKey(version)` (`KeyState.REVOKED` overrides overlap immediately) and update `APP_SECURITY_CHALLENGE_HMAC_KEY` with rolling restart across all replicas. |
| **Stage 4.4 Dual-Split Biometric Key Broker** | [BiometricKeyBrokerService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/broker/BiometricKeyBrokerService.java) (`APP_BIOMETRIC_KMS_WRAPPING_KEY`, `APP_BIOMETRIC_BKCS_CUSTODY_KEY`, WORM tombstones) | Re-wrap tenant KMS shares / rotate BKCS custody wrapping secret using controlled migration preserving `share_generation_id`. | Issue WORM erasure tombstone (`trg_prevent_worm_tombstone_mutation`) BEFORE recording permanent entry in `biometric_generation_revocations`; rotate compromised KMS/BKCS secret immediately. |
| **Face Template AES-256-GCM** | `DefaultBiometricKeyProvider` (`BIOMETRIC_ENCRYPTION_KEY`) | Invoke `rotateKey(newVersion, newKeyBytes)` and re-encrypt active `face_profiles` templates lazily or via batch job. | Revoke compromised key version, trigger mandatory re-enrollment for affected users, rotate `BIOMETRIC_ENCRYPTION_KEY` in KMS. |
| **JWT & Webhook Secrets** | `JwtUtils` (`JWT_SECRET`), [WebhookSigningService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/core/developer/WebhookSigningService.java) (`WEBHOOK_SIGNING_MASTER_KEY`) | Rotate `WEBHOOK_SIGNING_MASTER_KEY` with planned re-encryption of `webhook_endpoints` secrets; schedule short maintenance rotation for `JWT_SECRET` (access token TTL `900s`). | Rotate `JWT_SECRET` immediately (forces re-authentication) and rotate `WEBHOOK_SIGNING_MASTER_KEY` + tenant `whsec_` webhook secrets via Developer Portal API. |

---

## 4. Production Secrets Management (`BLOCKED_ON_EXTERNAL_ENVIRONMENT`)

- [ ] **No Plaintext `.env` on Hosts:** Provision all 8 required Compose backend secrets (`DB_PASSWORD`, `JWT_SECRET`, `BIOMETRIC_ENCRYPTION_KEY`, `APP_BIOMETRIC_KMS_WRAPPING_KEY`, `APP_BIOMETRIC_BKCS_CUSTODY_KEY`, `PAD_MASTER_WRAPPING_KEY`, `APP_SECURITY_CHALLENGE_HMAC_KEY`, `WEBHOOK_SIGNING_MASTER_KEY`) via Cloud KMS / AWS Secrets Manager / HashiCorp Vault / Kubernetes ExternalSecrets rather than static files on disk.
- [ ] **Key Entropy Minimums:** Generate >= 256-bit CSPRNG entropy per secret cleanly (`openssl rand -hex 32` / `openssl rand -base64 32`) with strictly distinct values across JWT, DB, biometric encryption, KMS wrapping, BKCS custody, PAD master wrapping, challenge HMAC, and webhook signing.
- [ ] **Startup Validation Guard:** Verify `docker compose --env-file ... config` fails immediately on any missing required `:?` secret and verify [WebhookSigningService](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/core/developer/WebhookSigningService.java#L76-L80) fails startup under `prod` if HTTPS enforcement or SSRF protection is weakened.
- [ ] **CI/VCS Secret Scanning:** Configure pre-commit & CI gitleaks/trufflehog rules rejecting any non-placeholder keys matching `.env.production` patterns before opening remote repositories.

---

## 5. TLS & Reverse-Proxy Configuration (`NOT_IMPLEMENTED` / `BLOCKED_ON_EXTERNAL_ENVIRONMENT`)

- [ ] **TLS 1.2 / 1.3 Termination & HTTPS Redirect:** Configure external L7 load balancer/ingress (or cert-mounted Nginx `:443` server block) with valid CA-signed certs, TLS 1.2+ (`ECDHE`), HTTP `:80 -> https://` `301` redirect, and `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.
- [ ] **Exact WebAuthn & Origin Alignment:** Set `WEBAUTHN_RP_ID=<production-domain>`, `WEBAUTHN_ORIGIN=https://<production-domain>`, `NEXT_PUBLIC_APP_URL=https://<production-domain>`, Spring CORS allowed origins matching production HTTPS origin, and register exact HTTPS origins per SaaS project in `project_origins`.
- [ ] **Reverse-Proxy Hardening (`nginx.conf` Verified Static Baseline):** Preserve `404` blocks on `/v3/api-docs` and `/swagger-ui`, `server_tokens off;`, `proxy_hide_header X-Powered-By;`, `client_max_body_size 10m;`, `X-Forwarded-Proto $scheme;`, and auth rate limiting (`auth_zone`).
- [ ] **Internal Network Isolation:** Confirm Compose `internal: true` network prevents direct external reachability to `postgres:5432`, `backend:8080`, `frontend:3000`, and `biometric-sidecar:8091`; expose only edge ingress.

---

## 6. Operational Monitoring & Incident Response (`NOT_IMPLEMENTED` Observability Stack)

**Current State Note:** [application.yml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/resources/application.yml) exposes Actuator `health,info,metrics` (narrowed to `health,info` in Compose), but no Prometheus registry dependency, Grafana dashboards, centralized SIEM shipping, or PagerDuty alerting rules are currently implemented in the repository (`NOT_IMPLEMENTED`).

### Production Monitoring & IR Readiness Checklist
- [ ] **Metrics & Log Aggregation:** Ship structured JSON logs + PostgreSQL logs to central SIEM with PII/biometric redaction verified; wire Prometheus/OpenTelemetry metrics scraping `/actuator/health` cleanly from internal monitoring subnet.
- [ ] **Critical Security Alerts:** Configure automated high-severity alerts on:
  - `PASSWORD_RESET_DELIVERY_UNAVAILABLE` (unexpected MTA outage under `prod`)
  - `RECOVERY_RATE_LIMIT_EXCEEDED` / `RECOVERY_POLICY_BYPASS_BLOCKED` spikes (`security_events`)
  - `EVALUATION_GATE_SIGNATURE_INVALID` / `EVALUATION_KEY_REVOKED` (`AUD-HIGH-001` tampering indicator)
  - Webhook SSRF rejections & sustained `webhook_deliveries` dead-letter growth
  - Unexpected changes to `authentication_policies.allow_face_standalone = true`
  - Biometric PAD sidecar `ready=false` / SHA-256 mismatch or Hikari `503 PROVIDER_UNAVAILABLE` errors
- [ ] **Incident Response Playbook:**
  - *Credential/Key Leak:* Execute subsystem revocation table (Section 3), invalidate sessions/refresh tokens, rotate tenant API keys.
  - *Standalone Policy Tampering Attempt:* Inspect `security_events` + `biometric_activation_gates`, reset `allow_face_standalone = false` if non-compliant, revoke compromised Stage 4.5 keyId.
  - *Biometric Erasure Audit / Restore Event:* Consult `biometric_worm_tombstones` (`trg_prevent_worm_tombstone_mutation`) + `biometric_generation_revocations` before restoring DB snapshots (`BIOMETRIC_DATA_RESTORE_SAFETY_DESIGN.md`).
