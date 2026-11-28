# UMD ID — Versioned REST API Specification & Endpoint Catalog
**Document Version:** 1.0.0  
**Base URL:** `http://localhost:8080/api/v1`  
**OpenAPI Specification:** Available interactively at `/swagger-ui/index.html`  
**Status:** PHASE 0 Deliverable  

---

## 1. Global Standards & Envelope Formats

All UMD ID APIs use JSON with UTC ISO-8601 timestamps and consistent response envelopes.

### 1.1 Success Envelope
```json
{
  "success": true,
  "message": "Operation completed successfully",
  "data": { ... },
  "timestamp": "2026-11-22T23:25:00Z"
}
```

### 1.2 Error Envelope
```json
{
  "success": false,
  "error": "MODULE_NOT_ACTIVATED",
  "message": "The requested biometric module (UMD_FACE) is not enabled for this project.",
  "timestamp": "2026-11-22T23:25:00Z",
  "validationErrors": null
}
```

---

## 2. Standard Error Code Catalog

| Code | HTTP Status | Description |
| :--- | :--- | :--- |
| `INVALID_CREDENTIALS` | 401 Unauthorized | Email, password, or biometric factor failed verification. |
| `CHALLENGE_EXPIRED` | 401 Unauthorized | The single-use challenge expired or was consumed. |
| `TENANT_ACCESS_DENIED` | 403 Forbidden | The caller does not belong to the target organization or project. |
| `ORIGIN_NOT_ALLOWED` | 403 Forbidden | Request `Origin` header on tenant client APIs (`/auth/*`, `/passkeys/*`, `/face/*`, `/pad/stream/*`) is not registered in `project_origins` (note: frozen monolith CORS restricts browser preflight directly to `localhost:3000`; external SPAs require edge gateway CORS alignment). |
| `MODULE_NOT_ACTIVATED` | 403 Forbidden | The target project has not enabled this feature module. |
| `FACTOR_STEP_REQUIRED` | 402 Precondition | Factor 1 verified, but project policy requires Factor 2 (Face + PAD). |
| `LIVENESS_CHECK_FAILED`| 422 Unprocessable | PAD anti-spoofing algorithm detected static photo or screen replay. |
| `RATE_LIMIT_EXCEEDED`  | 429 Too Many Req | Too many failed attempts; temporary security backoff active. |

---

## 3. Modular Route Groups & Endpoint Definitions

### 3.1 Organization & Project Management (`/api/v1/organizations`, `/api/v1/projects`)
- `POST /organizations`: Create new enterprise tenant.
- `GET /organizations/me`: Retrieve current organization profile and subscription.
- `GET /organizations/{id}/members`: List organization team members and RBAC roles.
- `POST /organizations/{id}/members`: Invite team member with specific role.
- `GET /organizations/{id}/projects`: List projects belonging to the organization.
- `POST /organizations/{id}/projects`: Create a new project (name, identifier, environment).
- `GET /projects/{id}`: Get project details, allowed origins, and active policies.
- `PATCH /projects/{id}/policy`: Configure authentication policy (`STANDARD`, `ADVANCED`, `HIGH_SECURITY`).
- `POST /projects/{id}/credentials`: Generate new Public Client ID and Secret API Key.
- `DELETE /projects/{id}/credentials/{keyId}`: Revoke compromised API key.

### 3.2 Modular Activation System (`/api/v1/modules`)
- `GET /projects/{id}/modules`: List available modules, status, and dependencies.
- `POST /projects/{id}/modules/{name}/activate`: Enable module (e.g. `UMD_PASSKEY`, `UMD_FACE`).
- `POST /projects/{id}/modules/{name}/deactivate`: Disable module (validated against active policy).

### 3.3 Core Authentication & State Machine (`/api/v1/auth`)
- `POST /auth/register`: Register user within a project.
- `POST /auth/login`: Initiate password login or multi-factor transaction.
- `POST /auth/refresh`: Rotate refresh token and obtain new access JWT.
- `POST /auth/logout`: Revoke active session and clear HttpOnly cookies.
- `POST /auth/verify-email`: Confirm email verification token.

### 3.4 UMD Passkey (`/api/v1/passkeys`)
- `POST /passkeys/register/options`: Generate FIDO2 registration challenge for project RP ID; enforces project policy (`required`, `preferred`, `discouraged` user verification; `none`, `direct`, `indirect` attestation).
- `POST /passkeys/register/verify`: Verify WebAuthn attestation; enforces strict origin validation against `project_origins`; extracts and records `userVerified`, `backedUp`, AAGUID, and COSE public key.
- `POST /passkeys/login/options`: Generate WebAuthn assertion challenge; populates `allowCredentials` with active user credentials.
- `POST /passkeys/login/verify`: Verify assertion signature; validates single-use challenge; enforces strict origin check; checks W3C Level 3 signature counter (tolerates zero-counter synchronized passkeys; detects clone rollbacks).
- `GET /passkeys`: List all registered passkeys for the user with backup state and user verification flags.
- `DELETE /passkeys/{id}`: Revoke a specific passkey; enforces Minimum Authenticator Safeguards (prohibits revoking sole passkey if password fallback is disabled and no secondary recovery method is enrolled); logs `PASSKEY_REVOKED` security event with IP and User-Agent.
- `GET /passkeys/playground/config`: Public developer endpoint returning RP ID, server origin, allowed origins, supported attestation formats, and supported UV policies.
- `POST /passkeys/playground/test-registration`: Developer playground endpoint verifying real browser WebAuthn attestation payloads and extracting cryptographic flags (`UP`, `UV`, `BS`, `BE`) with optional `dryRun=true` mode.

### 3.5 UMD Face & PAD Biometrics (`/api/v1/face`)
- `POST /face/enrollment/start`: Issue face enrollment challenge with consent record verification.
- `POST /face/enrollment/complete`: Verify liveness, encrypt 128-d vector with AES-256-GCM, and save profile.
- `POST /face/verification/start`: Issue timed liveness challenge for login transaction.
- `POST /face/verification/complete`: Verify liveness proof, compare vector with enrolled template, and update transaction.
- `GET /face/status`: Get biometric enrollment status and model version.
- `DELETE /face/profile`: Erase and sanitize enrolled biometric vector templates.

### 3.6 UMD Security & Risk Engine (`/api/v1/security`)
- `GET /security/overview`: Retrieve security health score and active factor breakdown.
- `GET /security/sessions`: List active authenticated sessions.
- `DELETE /security/sessions/{id}`: Revoke a specific session.
- `POST /security/logout-all`: Invalidate all active sessions.
- `GET /security/devices`: List recognized trusted devices.
- `GET /security/login-history`: Retrieve login history logs.
- `GET /security/events`: Retrieve security event logs.

### 3.7 UMD Recovery (`/api/v1/recovery`)
- `POST /recovery/initiate`: Request account recovery workflow.
- `POST /recovery/verify-code`: Verify emergency backup recovery code.
- `POST /recovery/replace-passkey`: Authorize passkey replacement after verified recovery.

### 3.8 Developer Integration & Webhooks (`/api/v1/developer`)
- `GET /developer/projects/{id}/webhooks`: List registered webhook endpoints.
- `POST /developer/projects/{id}/webhooks`: Register new webhook endpoint (URL, event subscriptions).
- `POST /developer/projects/{id}/webhooks/test`: Dispatch signed test ping event.
