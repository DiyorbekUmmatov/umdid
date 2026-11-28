# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — SECURITY IMPACT ASSESSMENT
## Threat Analysis of Proposed Blocker Resolutions & Frozen Invariant Verification

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_SECURITY_IMPACT_ASSESSMENT`  
**Execution Mode:** STRICT READ-ONLY PLANNING — IMPLEMENTATION NOT AUTHORIZED  
**Audit Date:** 2026-11-25  
**Target:** Cryptographic Boundaries, Challenge Binding, Privacy Hygiene & Availability Controls  
**Mandatory Policy Invariant:** `allow_face_standalone = false` strictly enforced across every option.

---

## 1. Security Assessment Summary

Each recommended Gate 0 decision (`DEC-G0-01` through `DEC-G0-05`) was independently evaluated across eight security properties:
1. Key Confidentiality & Domain Separation
2. Integrity & Anti-Tampering
3. Replay & Cross-Tenant Isolation
4. Untrusted Client Boundaries & Policy Gates (`allow_face_standalone = false`)
5. Non-Disruptive Failure Isolation (FIDO2 Passkey Survivability)
6. Ephemeral Privacy & Residual Disk/Memory Exposure
7. Availability, Decompression Bombs & Noisy-Neighbor DoS
8. Frozen Baseline Blast Radius

---

## 2. Cryptographic & Key Management Impact (`BLK-02`)

### 2.1 Prohibition of Raw Key Material Exposure
* Calling `public PadProvenanceKeyRegistry.decryptKeyMaterial(...)` from an external Stage 4.3 service was **explicitly rejected** because:
  1. It transfers plaintext secret key material into heap structures owned by external classes, widening the blast radius of memory disclosure or future code defects.
  2. It bypasses `PadProvenanceKeyRegistry`'s private `revokedKeys` set and in-memory key-state synchronization cache (`resolveKeyEntry`), creating split-brain revocation risk where an emergency `revokeKey(v)` might fail to invalidate stream verification immediately in single-node or test contexts.

### 2.2 Subkey Domain Separation & Oracle Prevention (`Pattern B-Typed`)
* **Recommended Pattern B-Typed Security Properties:**
  * Inside `PadProvenanceKeyRegistry`, the existing `KeyEntry` stores `secretBytes` (`SHA-256(DOMAIN_SEPARATOR_V2 || ":" || rawSecret)`).
  * An additive internal helper computes strictly domain-separated 256-bit stream verification subkeys, using Version 2 for active Stage 4.3 fenced stream tokens:
    $$K_{\text{stream-v2}, v} = \text{HMAC-SHA256}(\text{key} = K_{\text{entry}, v}, \; \text{data} = \texttt{"UMD-ID-STREAM-VERIFICATION-V2"})$$
  * Because `UMD-ID-STREAM-VERIFICATION-V2` (**29 ASCII bytes**) is cryptographically distinct from both Stage 4.2 `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2` and legacy 19-token `UMD-ID-STREAM-VERIFICATION-V1` (which lacked signed `fencingToken` binding and fails closed via `allowStreamFormatV1 = false`), an HMAC tag produced over a Format V2 stream payload cannot collide with or substitute for Stage 4.2 `PadAssessmentResult` tokens or downgraded V1 payloads.
  * **Zero Signing Oracle (No Raw `byte[]` Payload Parameter):** `PadProvenanceKeyRegistry` exposes strictly typed methods (`signStreamVerificationV2(StreamEvidenceSigningPayloadV2)` and `verifyStreamVerificationSignatureV2(StreamEvidenceSigningPayloadV2, byte[], int)`). It **never** accepts a raw caller `byte[]` payload or domain string, builds the exact **20-token Big-Endian Format V2 payload** inside the registry (`!buf.hasRemaining()`, `min 254 B`) binding `fencingToken >= 1L` alongside `(tenantId, projectId, userId, ceremonyId, streamEvidenceId)`, and eliminates all byte-array oracle surfaces completely.
  * **Lifecycle Symmetry:** Signing enforces `keyState == KeyState.ACTIVE` (rejecting all other states via `UnauthorizedException`); verification enforces `keyState == ACTIVE || (keyState == OVERLAP_VERIFY_ONLY && Instant.now() <= verificationExpiresAt)` and fails closed immediately on `REVOKED`, `RETIRED`, or `null`. Constant-time comparison uses `MessageDigest.isEqual`.
  * **PostgreSQL Replay Isolation (`V9`):** `stream_consumed_evidence` stores `stream_evidence_id UUID PRIMARY KEY` and `fencing_token BIGINT NOT NULL` inside a single atomic CTE alongside `pad_stream_ceremonies` (`INSERT ... ON CONFLICT (stream_evidence_id) DO NOTHING`), isolating stream nonces cleanly from `pad_consumed_assessments`.

---

## 3. Challenge Binding, Timestamp Skew & `CEREMONY_PAD` Security (`BLK-03`)

### 3.1 Ceremony Type Isolation (`CEREMONY_PAD` `0x03`)
* `ChallengeValidationService.issueChallenge(..., "PAD_STREAM", ...)` generates an HMAC-SHA256 SEC-02 token containing `SignedChallengeToken.CEREMONY_PAD` (`0x03`), preventing cross-ceremony substitution with `CEREMONY_FACE_AUTH` (`0x01`) or `CEREMONY_FACE_ENROLL` (`0x02`).
* Because frozen `ChallengeValidationService.verifyAndConsume` L241–243 rejects `CEREMONY_PAD`, the additive `Stage43PadChallengeAdapter` validates tokens through `ChallengeWireCodec.decodeAndVerify`, enforces `token.ceremonyType() == SignedChallengeToken.CEREMONY_PAD` and `stored.getChallengeType().equals("PAD_STREAM")`, validates tenant/project/user/origin/RP-ID claims identically to SEC-02 Steps 7–9, and calls `ChallengeConsumptionService.consumeInIndependentTransaction(...)` (`Propagation.REQUIRES_NEW`).
* **Transaction Rollback Resilience:** Downstream `STREAM_INTEGRITY_UNVERIFIED`, `ATTACK_DETECTED`, or `PROVIDER_TIMEOUT` exceptions roll back only the caller business transaction, **never** restoring the consumed challenge row in `auth_challenges`.

### 3.2 Whole-Second Quantization vs. $10,000\text{ ms}$ Window
* Leaving frozen `ChallengeValidationService.java` L126 untouched causes `auth_challenges.issued_at` to truncate down to whole seconds (`nowEpochSec`), reducing real client time before `(T_received - T_issued) > 10,000 ms` triggers by up to `999 ms`.
* **Security Choice:** Keeping `expiresAt` bounded to 10 seconds at issuance AND recording exact millisecond issuance in an additive `pad_stream_ceremonies` table (or enforcing the conservative unadjusted check `(clock_timestamp() - issued_at) <= 10,000 ms`, which errs strictly on the *safer/shorter* side for replay resistance) introduces **zero replay widening** (`<= 10.0s` strict upper bound). Multi-node clock drift is neutralized by measuring both `T_issued` and `T_received` against PostgreSQL `clock_timestamp()` (or bounded host check + DB consumption timestamp check).

---

## 4. Transport, Multipart Disk-Spill & Privacy Impact (`BLK-04`)

### 4.1 Eliminating Biometric `/tmp` Disk Persistence
* Direct inspection of Spring Boot multipart behavior identifies a critical privacy leak risk: `spring.servlet.multipart.file-size-threshold` defaults to `0 B`, writing uploaded `multipart/form-data` payloads onto OS temp disk (`/tmp`) prior to invoking `@RestController` handlers!
* **Mitigation Impact:**
  * Adopting a single **incremental binary request-body stream (`application/vnd.umd.stream-burst.v1` via `HttpServletRequest.getInputStream()`)** and prohibiting `multipart/form-data` in Track A bypasses servlet multipart temp-file spooling entirely. Raw incoming bytes are read through `BoundedCountingInputStream` (single unambiguous **`8,388,608`-byte / $8\text{ MiB}$** limit -> immediate `abort + HTTP 413`) directly into volatile RAM per frame slot and zeroized on exit — **guaranteeing zero `/tmp` disk writes of biometric imagery**.

### 4.2 Tenant Boundary Enforcement Under `TenantSecurityFilter`
* Inspection of `TenantSecurityFilter.java` L112–116 confirms that requests missing `X-API-Key` and `X-Project-ID` silently fall back to `DEFAULT_PROJECT_ID` (`...0002`) and `DEFAULT_ORG_ID` (`...0001`).
* **Security Mitigation:** `/api/v1/pad/stream/**` (authenticated via JWT `SecurityUser`) MUST verify that:
  1. `TenantContext` organization/project matches `challengeReference` `tenantId`/`projectId` (via `MessageDigest.isEqual`),
  2. When running in non-dev/production profiles (`!env.acceptsProfiles("dev", "test")`), requests omitting explicit tenant provenance (`X-API-Key` or verified org membership for the resolved project) are rejected fail-closed (`403 Forbidden`) rather than silently falling back to the bootstrap default tenant,
  3. Challenge binding strictly verifies authenticated `SecurityUser.getId()` equals `token.userId()`.

---

## 5. DoS, Memory Safety & Stalled-Worker Risk Impact

| Attack Vector | Residual Risk Without Gate 0 Control | Risk After Recommended Gate 0 Control |
| :--- | :--- | :--- |
| **Decompression Bomb ($<8\text{ MB}$ JPEG claiming $16\text{K} \times 16\text{K}$)** | `ImageIO.read` allocates gigabytes before failure (`OOM`). | Stacked pre-decode structural marker scan (`SOF0` 8-bit 3-component only, `[240, 1280] x [240, 720]`) rejects bombs before raster allocation (`400 Bad Request`), using either Pure Java `SOF0` (Opt 2A) or pinned `JPEGImageReaderSpi` (Opt 2B). |
| **Multi-Tenant Thread Starvation & Stale Workers (Cluster-Wide)** | Tenant A floods pods ($M \times 4$), outlives static leases, spoofs release, or commits stale state after GC/partition pause. | `V9` `pad_stream_concurrency_leases` + global `pad_stream_fencing_seq` (`3,000 ms` slice TTL + `1,000 ms` heartbeat up to `12,000 ms`, 256-bit `owner_token_hash`, Step 7 single-statement CTE inside `TransactionTemplate(REQUIRES_NEW)` asserting `rows == 1` with `StaleLeaseFencingException` -> rollback, `429`/`503`) + explicit `application-stage43.yml` HTTP/JDBC bounds + local `pad-evaluator-pool`. *(Physical JVM threads can transiently exceed 4 under GC/OS pauses; only valid DB leases `<= 4` & DB commits are fenced).* |
| **Use-After-Wipe Race on $1500\text{ ms}$ Timeout** | Caller calls `payload.close()` (`Arrays.fill(0)`) at `1500 ms` while worker thread still reads buffer. | Reference-counted `BufferLease` (`retain()`/`release()`) defers `Arrays.fill(0)` until *both* caller and worker reach `finally` (`refCount == 0`). |
| **Account Lockout DoS via Victim Email** | Repeated failed spoof checks lock out victim's primary FIDO2 passkey (`failedLoginAttempts >= 5`). | Stage 4.3 endpoints reject locally (`400`/`401`/`504`) with **zero** calls to `user.setFailedLoginAttempts(...)` and zero mutations to `passkey_credentials`. |
| **Session Forgery / Standalone Face Bypass** | Endpoint accidentally returns JWT / `AuthResponse` on passive `BONA_FIDE`. | `AuthService` is uninjected in `PadStreamController`; `allow_face_standalone = false` immutable in DB and verified on every test. |
