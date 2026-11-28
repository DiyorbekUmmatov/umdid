# UMD ID — Phase 9 SMTP Password-Reset Delivery Production Specification

> **Related Finding:** `AUD-CRIT-001` (Closed Locally / External MTA Pending)  
> **Implementation Status:** Fail-closed default **`VERIFIED`**; concrete SMTP adapter bean **`NOT_IMPLEMENTED`** (`BLOCKED_ON_EXTERNAL_ENVIRONMENT`)  
> **Credentials Policy:** Zero SMTP hostnames, usernames, passwords, API keys, or mock secret strings are included.

---

## 1. Current Verified Contract & Fail-Closed Implementation

Inspected source files:
- [PasswordResetDeliveryChannel.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/PasswordResetDeliveryChannel.java)
- [FailClosedPasswordResetDeliveryChannel.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/FailClosedPasswordResetDeliveryChannel.java)
- [AuthDeliveryConfiguration.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/AuthDeliveryConfiguration.java)
- [AuthBoundaryExceptionHandler.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/AuthBoundaryExceptionHandler.java)
- [AuthService.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/AuthService.java#L592-L826)
- [PasswordResetTokenRepository.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/repository/PasswordResetTokenRepository.java)
- [pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml) (`spring-boot-starter-mail` is currently NOT declared)

### Preserved Security Invariants (Must Never Be Altered)
1. **Fail-Closed Gate:** `AuthService.requestPasswordReset` checks `passwordResetDeliveryChannel == null || !passwordResetDeliveryChannel.isConfigured()` *before* token creation/storage, throwing `PasswordResetDeliveryUnavailableException` -> HTTP `503 PASSWORD_RESET_DELIVERY_UNAVAILABLE`.
2. **Project, Account, Purpose & Email Binding:** Token hash computed as `SHA-256("PASSWORD_RESET_V1|" + projectId + "|" + userId + "|" + normalizedEmail + "|" + rawSecret)` (`TTL = 900s`). Wire token format `pr1.<userId>.<rawSecret>` binds strictly to `TenantContext`/project scope.
3. **Atomic Single-Use Redemption:** `PasswordResetTokenRepository.consumeAtomically(id, now)` enforces single-use under concurrency, followed by `invalidateUnusedByUserId(userId, now)` and full revocation of all active `AuthSession` and `RefreshToken` rows (`revokedReason = "PASSWORD_RESET"`).
4. **Rate Limiting & Anti-Enumeration:** `RecoveryRateLimitAndAuditService.assertPasswordResetNotRateLimited` limits attempts per `projectId`, `email`, and `ipAddress` (`5/15m` standard, `3/15m` high-security); HTTP `POST /api/v1/auth/forgot-password` returns identical status/payload parity for existing vs unknown emails and exposes zero `devResetToken` or verification codes.

---

## 2. Production Bean & Configuration Requirements (Items SMTP-01 through SMTP-05)

### SMTP-01 — Mail Transport Dependency Authorization (`pom.xml`)
- **Responsible Role:** Backend Architect + Release Owner (required because [pom.xml](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/pom.xml) is a frozen baseline file)
- **Required Input:** Decision between Option A (authorized addition of `org.springframework.boot:spring-boot-starter-mail` to `pom.xml`) or Option B (using JDK 21 built-in `java.net.http.HttpClient` against an HTTPS transactional email API such as SES/Postmark/SendGrid to leave frozen `pom.xml` completely unmodified).
- **Exact Execution Procedure:**
  1. If Option B (recommended to preserve frozen `pom.xml` hash `5dfd3451...`): implement a Spring bean `TransactionalHttpsPasswordResetDeliveryChannel` (or via dedicated `prod` adapter module) using JDK 21 `java.net.http.HttpClient` with TLS verification and short connect/request timeouts (`<= 5000ms`).
  2. If Option A: record formal frozen-file modification approval, add `spring-boot-starter-mail` to `pom.xml`, re-hash frozen manifest, and implement `SmtpPasswordResetDeliveryChannel` wrapping `JavaMailSender`.
- **Expected Evidence:** Signed architecture decision note + compiled backend package + passing regression suite.
- **Acceptance Criteria:** Build succeeds cleanly (`exit 0`); zero impact on frozen `WebSecurityConfig.java` or `GlobalExceptionHandler.java`.
- **Blocking Dependencies:** External email provider contract & human authorization (if touching `pom.xml`).

---

### SMTP-02 — Bean Implementation Contract & `@ConditionalOnProperty` Fail-Closed Wiring
- **Responsible Role:** Senior Backend Engineer
- **Required Input:** Verified SMTP/API runtime properties injected purely from environment/secrets manager (never hardcoded defaults):
  - `APP_AUTH_RESET_DELIVERY_ENABLED` (`true` only in authorized staging/prod)
  - `APP_AUTH_RESET_FROM_ADDRESS` (e.g., `noreply@<verified-domain>`)
  - `APP_AUTH_RESET_PUBLIC_BASE_URL` (`https://<verified-domain>` — validated HTTPS in `prod` profile!)
  - Transport credentials (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD` OR `EMAIL_API_ENDPOINT`, `EMAIL_API_TOKEN`)
- **Exact Execution Procedure:**
  1. Register the production bean as `PasswordResetDeliveryChannel` gated on explicit configuration (`@ConditionalOnProperty(prefix = "app.auth.reset-delivery", name = "enabled", havingValue = "true")`), so `@ConditionalOnMissingBean` in [AuthDeliveryConfiguration.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/auth/AuthDeliveryConfiguration.java) falls back to `FailClosedPasswordResetDeliveryChannel` whenever disabled or misconfigured.
  2. Inside `isConfigured()`: validate non-blank host/endpoint, credentials, sender address, AND verify `publicBaseUrl` uses `https://` whenever `Environment.acceptsProfiles(Profiles.of("prod", "production"))`. Return `false` (fail closed!) on any missing field.
  3. Inside `deliverPasswordReset(projectId, userId, email, rawResetToken, expiresAt)`:
     - Double-check `isConfigured()`; throw `PasswordResetDeliveryUnavailableException` on false or transport failure.
     - Construct one-time HTTPS reset link `${publicBaseUrl}/recover?token=${urlEncodedToken}` (or user-copy code/token prompt depending on UI) strictly in the email body; **NEVER** log `rawResetToken`, the reset link, or SMTP password in `INFO`/`WARN`/`ERROR` logs or exceptions.
- **Expected Evidence:** Unit & integration tests mocking transport failure (`503 PASSWORD_RESET_DELIVERY_UNAVAILABLE`), partial config (`isConfigured() == false`), non-HTTPS `publicBaseUrl` rejection in `prod`, and Logback appender check confirming zero token/secret strings in logs.
- **Acceptance Criteria:** Misconfigured or failing SMTP returns HTTP `503` without writing usable tokens; working delivery dispatches email cleanly while HTTP response remains uniform `200` with zero token disclosure.
- **Blocking Dependencies:** SMTP-01 and live MTA credentials/sandbox.

---

### SMTP-03 — Domain DNS Authentication & Transport Security
- **Responsible Role:** Infrastructure / SecOps Engineer
- **Required Input:** Production sending domain, MTA DKIM/SPF records.
- **Exact Execution Procedure:**
  1. Publish restrictive `SPF` TXT record authorizing only production MTA/IPs.
  2. Enable 2048-bit `DKIM` signing on all outbound transactional mail.
  3. Configure `DMARC` (`v=DMARC1; p=reject; sp=reject; aspf=s; adkim=s`).
  4. Require SMTPS (`465`) or `STARTTLS` (`587`) with `mail.smtp.starttls.required=true` & `mail.smtp.ssl.checkserveridentity=true` (or HTTPS TLS 1.2+ for transactional API).
- **Expected Evidence:** DNS lookup outputs (`dig TXT _dmarc.<domain>`, DKIM selector, SPF record) + MTA TLS handshake verification report.
- **Acceptance Criteria:** TLS certificate hostname verification enforced (`no trust-all X509TrustManager`); SPF/DKIM/DMARC pass against test mailbox headers.
- **Blocking Dependencies:** Production DNS zone & transactional email provider onboarding.

---

### SMTP-04 — Preserving Token Security, Binding, Rate Limiting & Session Revocation
- **Responsible Role:** Application Security Reviewer
- **Required Input:** Staging deployment running with `SPRING_PROFILES_ACTIVE=prod` and live sandbox MTA.
- **Exact Execution Procedure:**
  Execute end-to-end tests preserving every `AUD-CRIT-001` & `RL-TENANT-001` invariant:
  1. `POST /api/v1/auth/forgot-password` for registered email & unknown email under same `X-Project-ID` -> verify identical HTTP response & no `devResetToken` / no `code` in body or logs.
  2. Attempt token redemption across a *different* project `X-Project-ID` -> verify rejection (`400`, `PROJECT_SCOPE_MISMATCH`).
  3. Attempt token redemption after `POST /api/v1/auth/reset-password` (replay) & concurrent 4-thread race -> verify strictly `1` success, `3` rejections, and prior sessions/refresh tokens revoked (`401` on `/api/v1/auth/refresh`).
  4. Send > `max-attempts-per-window` (`5` standard / `3` `HIGH_SECURITY`) reset requests in same project -> verify `429 RECOVERY_RATE_LIMIT_EXCEEDED`, while an unrelated second project on same IP remains unaffected (`RL-TENANT-001`).
  5. Temporarily point MTA endpoint to unreachable sink in staging -> verify immediate fail-closed `503 PASSWORD_RESET_DELIVERY_UNAVAILABLE` with zero leaked tokens.
- **Expected Evidence:** Redacted integration test logs, HTTP transcripts, PostgreSQL row state checks (`password_reset_tokens.used_at IS NOT NULL`, `auth_sessions.revoked_reason = 'PASSWORD_RESET'`).
- **Acceptance Criteria:** All 5 security invariants verified end-to-end against live MTA integration without weakening `AuthService` or `RecoveryRateLimitAndAuditService`.
- **Blocking Dependencies:** SMTP-02, SMTP-03.

---

### SMTP-05 — Pre-Go-Live Readiness Sign-Off
- **Responsible Role:** Security Lead & Release Owner
- **Required Input:** Completed evidence from SMTP-01 through SMTP-04 + `AudCrit001*` regression pass.
- **Exact Execution Procedure:** Verify zero credentials committed in codebase/Compose (`git diff`), archive staging MTA verification bundle, confirm `AudCrit001*` + `Phase6*` still pass cleanly (`exit 0`).
- **Expected Evidence:** Archived verification summary and signed operational sign-off entry.
- **Acceptance Criteria:** All checkboxes in Section 1 of [PHASE_9_PRODUCTION_INTEGRATION_CHECKLIST.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_9_PRODUCTION_INTEGRATION_CHECKLIST.md) pass with zero credential leakage.
- **Blocking Dependencies:** SMTP-04 and `AUD-MED-001` staging Compose validation.
