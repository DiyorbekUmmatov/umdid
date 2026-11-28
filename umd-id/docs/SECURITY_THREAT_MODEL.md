# UMD ID — Security Architecture & Threat Model
**Document Version:** 1.0.0  
**Status:** PHASE 0 Deliverable  
**Framework:** STRIDE + ISO/IEC 30107-3 (Presentation Attack Detection)  

---

## 1. Threat Modeling Overview

As a biometric authentication SaaS platform, UMD ID operates in an adversarial environment where authentication compromises directly impact downstream customer systems. This threat model identifies critical attack vectors across the 6 STRIDE categories and outlines mandatory engineering mitigations.

---

## 2. STRIDE Threat Matrix & Mitigations

| Threat Category | Specific Attack Vector | Target Component | Impact | Mandatory Engineering Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **Spoofing** | 2D Print / Screen Replay / 3D Mask | UMD Face / Camera UI | Unauthorized authentication | Multi-tiered Presentation Attack Detection (PAD) with active motion challenge-response and texture frequency analysis. |
| **Spoofing** | Virtual Camera Stream Injection | WebRTC / MediaDevices | Bypasses physical camera | Client-side hardware device enumeration check + server-side non-deterministic challenge binding with timed capture. |
| **Spoofing** | Passkey Phishing / RP ID Spoofing | WebAuthn Ceremony | Fake domain authentication | Strict browser-enforced RP ID verification (`localhost` in dev, exact FQDN in prod). Server validates origin against project allowlist. |
| **Tampering** | Biometric Vector Modification in Transit | Network API (`/api/v1/face/verification/complete`) | Impersonating enrolled identity | TLS 1.3 in transit + Single-use cryptographic challenges bound to the specific transaction + Server-side HMAC validation. |
| **Tampering** | Biometric Template Alteration at Rest | Database (`face_profiles`) | Compromise stored templates | Authenticated AES-256-GCM encryption with 128-bit authentication tags. Any modified bit causes immediate tag validation failure. |
| **Tampering** | WebAuthn Counter Rollback | `passkey_credentials.signature_counter` | Cloned authenticator usage | Strict counter progression validation: `new_counter > stored_counter`. Anomaly triggers immediate credential revocation and security alert. |
| **Repudiation** | Denying Transaction / Enrollment | Audit Trail | Legal/compliance failure | Immutable audit logging in `audit_logs` and `login_history` with SHA-256 event hashing, client IP, User-Agent, and UTC timestamps. |
| **Information Disclosure** | Biometric Template Exfiltration | Database compromise | Irrevocable biometric compromise | Raw images never stored. 128-d vectors encrypted with AES-256-GCM. Encryption key injected via environment variable outside database. |
| **Information Disclosure** | Cross-Tenant Data Leakage | Tenant Repositories | Competitor data exposure | Server-side `TenantContext` enforcement on all repository queries (`WHERE project_id = :pId`). Negative tests verify cross-tenant access fails. |
| **Information Disclosure** | Secret API Key in Frontend Code | Client SDK / Web Apps | Unauthorized backend API access | Strict separation of Public Client ID (browser-safe, origin-restricted) vs. Secret API Key (server-only, write-restricted). |
| **Denial of Service** | Credential Stuffing / Biometric Brute Force | `/api/v1/auth/login`, `/api/v1/face/*` | Account lockout / high latency | IP-based and user-based adaptive rate limiting. Exponential backoff after 3 failures; 15-minute temporary lock after 5 consecutive failures. |
| **Elevation of Privilege** | Tenant Context Spoofing | Header `X-Project-ID` manipulation | Accessing foreign project data | Server resolves tenant context strictly from validated credentials (API Key or authenticated user's organization memberships). |
| **Elevation of Privilege** | Account Recovery MFA Bypass | Password reset flow | Bypassing biometric policy | High-security projects require multi-step verification (verified backup codes + email verification) to recover; never simple email link. |

---

## 3. Biometric Presentation Attack Defense (PAD)

### 3.1 Attack Instruments Considered (ISO/IEC 30107-3)
1. **Level 1 (Basic):** High-resolution color photographs printed on glossy paper, smartphone/tablet screen displays showing static portraits.
2. **Level 2 (Intermediate):** High-definition video replay on 4K OLED screens, cutout masks with eye/mouth openings, prerecorded deepfake webcam feeds.
3. **Level 3 (Advanced):** High-fidelity 3D latex/silicone realistic masks, animated CGI avatars driven by real-time facial puppetry.

### 3.2 Multi-Stage Liveness & PAD Architecture
```
Camera Capture Frame
       │
       ▼
[Stage 1: Motion Differential Analysis] ──(Fails if static 2D image)──> REJECT
       │ (Passes organic micro-movements)
       ▼
[Stage 2: Spatial Texture & Moire Detection] ──(Detects screen pixel grid)──> REJECT
       │ (Passes natural skin reflectance)
       ▼
[Stage 3: Challenge-Response Protocol] ──(Detects non-interactive video replay)──> REJECT
       │ (Timed blink, nod, or gaze vector matches server prompt)
       ▼
[Stage 4: 1:1 Vector Embedding Comparison] ──(Cosine Similarity >= 0.72)──> AUTHENTICATED
```

---

## 4. Multi-Tenant Isolation Threat Model

### 4.1 Boundary Enforcement
- **Public Client IDs** can only execute operations permitted by project policies (e.g., initiating WebAuthn ceremonies or face scans for approved origins).
- **Secret API Keys** are hashed (SHA-256) upon generation. The plaintext key is shown **once** to the developer during project creation and never displayed again.
- **Project Origins:** Every incoming request must match the registered `allowed_origins` for that project. Requests with missing or untrusted `Origin` headers are rejected with `403 Forbidden`.

---

## 5. Cryptographic Key Management

1. **Biometric Storage Key (`BIOMETRIC_ENCRYPTION_KEY`):**
   - 256-bit AES symmetric key.
   - Kept strictly out of PostgreSQL database records and source code repository.
   - Injected via environment variables or cloud secrets management (e.g., AWS Secrets Manager / HashiCorp Vault / Kubernetes Secrets).
2. **JWT Signing Key (`JWT_SECRET`):**
   - 256-bit HMAC key used for signing short-lived access tokens (15-minute expiration).
3. **Password Hashing:**
   - BCrypt with cost factor 12 (or Argon2id) used for secondary password fallback. Plain SHA-256 is strictly prohibited for password hashing.
4. **Token Hashes:**
   - Session tokens, refresh tokens, and password reset tokens are stored as SHA-256 hashes. If the database is compromised, plaintext tokens cannot be used by an attacker.
