# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — API, TRANSPORT & DATA CONTRACT SPECIFICATION
## Additive `/api/v1/pad/stream/**` Namespace, Streaming Ingestion & Binary Provenance Framing

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_API_AND_DATA_CONTRACT`  
**Execution Mode:** STRICT READ-ONLY PLANNING — IMPLEMENTATION NOT AUTHORIZED  
**Namespace Scope:** Strictly Additive `/api/v1/pad/stream/**` (Zero Changes to `/api/v1/face/**`, `/api/v1/auth/**`, `/api/v1/passkeys/**`, or Frontend)  
**Policy Invariant:** Advisory telemetry & cryptographic evidence only; zero session/JWT issuance (`allow_face_standalone = false`).

---

## 1. API Isolation & Security Authorization Contract

### 1.1 Separation from Frozen Login & Enrollment Endpoints
| Existing Frozen Namespace (Zero Touch) | New Additive Stage 4.3 Namespace | Purpose & Relationship |
| :--- | :--- | :--- |
| `POST /api/v1/face/enrollment/start`<br>`POST /api/v1/face/enrollment/complete` | `POST /api/v1/pad/stream/challenge/start`<br>`POST /api/v1/pad/stream/evaluate` | Existing `/api/v1/face/*` endpoints remain JSON-only (`FaceVerificationCompleteRequest` + 128-d `templateVector`) and untouched. Stage 4.3 endpoints run independently on raw JPEG/MJPEG frame bursts using `CEREMONY_PAD` (`0x03`). |
| `POST /api/v1/face/verification/start`<br>`POST /api/v1/face/verification/complete` | `GET /api/v1/pad/stream/descriptors`<br>`GET /api/v1/pad/stream/health` | Multi-factor binding of passive PAD outputs into unified login decisions is explicitly deferred to **Stage 4.4 (Risk Fusion Engine)**. |

### 1.2 Client Authentication, Authorization & Tenant Enforcement
1. **Authentication Requirement (Preserves Frozen `WebSecurityConfig`):**
   * `WebSecurityConfig` routes all paths outside its explicit public matcher list through `.anyRequest().authenticated()`. Leaving `WebSecurityConfig` untouched automatically enforces **authenticated `SecurityUser` JWT verification** (`JwtAuthenticationFilter` Bearer header or HttpOnly cookie) on all `/api/v1/pad/stream/**` calls.
   * Pre-login anonymous access is **not** opened in Gate 0 / Track A, eliminating unauthenticated public DoS exposure on video decoders while guaranteeing a non-null `SecurityUser.getId()` required by Stage 4.2 `ChallengeConsumptionService` (L74).
2. **Tenant & Project Verification:**
   * Evaluates `TenantContext` resolved by `TenantSecurityFilter` (`X-API-Key` or `X-Project-ID` header).
   * In non-dev/production profiles, callers MUST resolve a tenant project explicitly (`X-API-Key` verified OR authenticated org member via `TenantAuthorizationService`); silent fallback to `DEFAULT_PROJECT_ID` (`...0002`) is rejected with `403 Forbidden`.
   * Module activation check (`ModuleRegistryService.assertModuleActive(projectId, "UMD_PAD")` / `"UMD_FACE"`) is enforced before challenge issuance or evaluation.

---

## 2. Endpoint Contracts

### 2.1 Stream Initiation (`POST /api/v1/pad/stream/challenge/start`)
* **Request Header:** `Authorization: Bearer <jwt>` (or HttpOnly cookie), `X-Project-ID` / `X-API-Key` (required in prod), `Origin` (canonical origin verified).
* **Request Body (`application/json`):**
  ```json
  {
    "sessionId": "550e8400-e29b-41d4-a716-446655440000",
    "consentGranted": true,
    "policyVersion": "v1.0",
    "mediaFormat": "VIDEO_FRAME_STREAM_MJPEG"
  }
  ```
* **Server Processing:**
  * Rejects `consentGranted != true` (`400 Bad Request`).
  * Issues SEC-02 challenge via `ChallengeValidationService.issueChallenge(tenantId, projectId, userId, "PAD_STREAM", email, origin, rpId, sessionId, 11)` -> embeds `SignedChallengeToken.CEREMONY_PAD` (`0x03`), `ttlSeconds = 11` (outer SEC-02 coarse wire ceiling preventing whole-second truncation cutoffs).
  * Atomically records sub-second PostgreSQL `clock_timestamp()` issuance & `expires_at_db = issued_at_db + INTERVAL '10000 milliseconds'` in `pad_stream_ceremonies` (`V9`) for exact $10,000\text{ ms}$ enforcement.
* **Response Body (`200 OK`, wrapped in standard `ApiResponse<T>`):**
  ```json
  {
    "success": true,
    "message": "Stage 4.3 stream verification challenge issued",
    "data": {
      "challengeReference": "<Base64URLPayload.Base64URLHmac>",
      "ceremonyId": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
      "ceremonyType": "PAD_STREAM",
      "maxWindowMs": 10000,
      "maxCompressedPayloadBytes": 8388608,
      "maxFrameWidth": 1280,
      "maxFrameHeight": 720,
      "minFrameWidth": 240,
      "minFrameHeight": 240,
      "minFrames": 5,
      "maxFrames": 30,
      "supportedMediaFormats": ["VIDEO_FRAME_STREAM_MJPEG", "IMAGE_JPEG"]
    }
  }
  ```

### 2.2 Stream Evaluation (`POST /api/v1/pad/stream/evaluate`)

#### Explicit Transport Distinction: Multipart Servlet vs. Streaming Request-Body Ingestion
To enforce Privacy `AC-21` (zero persistent raw images on disk) and prevent chunked/oversized OOM attacks, the Gate 0 specification explicitly separates **Multipart Servlet Buffering** from **Direct Streaming Body Parsing**:

| Transport Mechanism | Parsing Behavior & Disk Exposure | Gate 0 Contract Rule |
| :--- | :--- | :--- |
| **Standard Spring Multipart (`multipart/form-data`)** | `StandardServletMultipartResolver` defaults to `max-file-size = 1 MB` and `file-size-threshold = 0 B`, **spilling uploaded biometric parts to OS `/tmp` disk before controller code executes**. | **Prohibited in Track A (`F04`):** Rejected cleanly to eliminate OS `/tmp` disk exposure (`AC-21`). |
| **Direct Streaming Frame Envelope (`application/vnd.umd.stream-burst.v1`)** | Read incrementally via `HttpServletRequest.getInputStream()` wrapped in `BoundedCountingInputStream`. **Zero temporary disk files ever created; zero full-body byte array retained once decoded.** | **Single Mandated Track A Transport:** Enforces single unambiguous ceiling **`<= 8,388,608` bytes ($8\text{ MiB}$ exact -> immediate `abort + HTTP 413` above limit, with or without `Content-Length`)**. |

#### Streaming Payload Binary Container Format (`UMD-STREAM-BURST-V1`)
* HTTP Headers:
  * `Content-Type: application/vnd.umd.stream-burst.v1`
  * `X-UMD-Challenge-Reference`: SEC-02 `CEREMONY_PAD` token (enabling fast challenge & tenant validation **prior** to reading frame payload bytes!).
  * `X-UMD-Ceremony-Id`, `X-UMD-Session-Id`, `X-UMD-Consent-Granted: true`, `X-UMD-Consent-Policy-Version: v1.0`.
* Binary Stream Body (Big-Endian, read strictly frame-by-frame):
  1. Magic header: 19 ASCII bytes `"UMD-STREAM-BURST-V1"` (`HTTP 400` if mismatch)
  2. `formatVersion`: 4-byte `int` (`1`)
  3. `frameCount` ($N$): 4-byte `int` (enforced $5 \le N \le 30$; rejected `400 FRAME_LIMIT_EXCEEDED` *before* allocating frame queues)
  4. Repeated $i = 0 \dots N-1$ frame records:
     * `sequenceIndex`: 4-byte `int` (client-reported, untrusted `CLIENT_SELF_CONSISTENCY_CHECK`)
     * `clientTimestampMs`: 8-byte `long` (client-reported, untrusted `CLIENT_SELF_CONSISTENCY_CHECK`)
     * `reportedWidth`: 4-byte `int`, `reportedHeight`: 4-byte `int` (pre-checked against `[240, 1280]` x `[240, 720]`)
     * `frameByteLength`: 4-byte `int` (enforced $1 \le \text{len} \le 2,097,152$ bytes and cumulative compressed bytes $\le 8,388,608$)
     * `frameEncodedBytes`: raw JPEG bytes (length = `frameByteLength`). Decoder validates actual SOF header dimensions via `ImageReader` *before* raster allocation (`reportedWidth/Height == actualWidth/Height`, preventing header-spoof bombs!).

---

## 3. Incremental Processing, Backpressure & Response Contract

### 3.1 Bounded Execution Guarantees
* **In-Flight Raw Frames:** Lookahead queue `ArrayBlockingQueue<DecodedFrameSlot>(2)` + 1 active processing frame = **max 3 raw $720\text{p}$ frames simultaneously** ($8,294,400\text{ bytes} \approx 8.2944\text{ MB}$ decimal calculated).
* **Working Set Projection:** $\approx 9.99–12.08\text{ MB}$ per thread (including calculated $0.20–0.79\text{ MB}$ $256 \times 256$ ROI tensors and unmeasured estimated $1.50–3.00\text{ MB}$ decoder/JVM overheads). Explicitly unmeasured until Step 8 JFR load profiling.
* **Cluster & Per-Instance Concurrency Quota:** Cluster-wide per-tenant **valid PostgreSQL lease** limit (**max `4` active DB leases globally per `tenantId`**) is enforced atomically via `V9` PostgreSQL `pad_stream_concurrency_leases` (`3,000 ms` slice TTL, `1,000 ms` atomic `UPDATE` heartbeat up to `12,000 ms` `max_expires_at_db`, SHA-256 `owner_token_hash`, monotonic global `fencing_token` from `pad_stream_fencing_seq`, Step 7 single-statement CTE inside `TransactionTemplate(REQUIRES_NEW)` throwing `StaleLeaseFencingException` if `rows != 1`, `REQUIRES_NEW` release on failure, fail-closed `429`/`503`) alongside each pod's local `pad-evaluator-pool` (`min(16, 2 * cores)` threads, queue `50`). Downstream consumers enforce Format V2 (`UMD-ID-STREAM-VERIFICATION-V2`, `allowStreamFormatV1 = false`), validate HMAC first, derive `verifiedFencingToken` (`>= 1L`) strictly from the verified signed payload (zero unsigned caller parameter), and execute atomic CTE `verifyAndConsumeStreamEvidence` inside one `TransactionTemplate` (`updated == 1 && inserted == 1`, checking `tenant_id`, `project_id`, `user_id`, `completion_fencing_token = :verifiedFencingToken`, `30s` TTL, and zero newer same-user ceremony/fence). *(Neither Opt 2A interrupts nor DB TTL guarantees physical thread preemption; `1,500 ms` cutoff includes queue wait; HTTP/JDBC timeouts bounded in `application-stage43.yml`.)*
* **Timeout & Cooperative Cleanup:** Overall evaluation deadline `1500 ms` (`200 ms` target for continuity checks). Timeout returns `504 Gateway Timeout` immediately while ref-counted `BufferLease` guarantees deterministic `Arrays.fill((byte) 0)` when both caller and worker reach `finally`.

### 3.2 Success Response Body (`200 OK`) — Strictly Advisory
```json
{
  "success": true,
  "message": "Stream and passive PAD assessment completed (advisory only)",
  "data": {
    "allowFaceStandalone": false,
    "sessionIssued": false,
    "advisoryOnly": true,
    "streamVerification": {
      "streamEvidenceId": "c1f3d280-9a1b-4c2d-8e3f-1234567890ab",
      "ceremonyId": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
      "fencingToken": 101,
      "providerId": "uz.umd.pad.stream-verifier.v1",
      "providerVersion": "1.0.0",
      "integrityStatus": "STREAM_VERIFIED",
      "frameCount": 15,
      "verifiedFrameRateFps": 14.8,
      "exactDuplicateCount": 0,
      "maxTimestampGapMs": 112,
      "minTimestampDeltaMs": 48,
      "perceptualFrozenRatio": 0.0,
      "detectedAnomalies": [],
      "serverReceiptTimestamp": "2026-11-25T15:10:02.314Z",
      "domainSeparator": "UMD-ID-STREAM-VERIFICATION-V2",
      "formatVersion": 2,
      "keyVersion": 1,
      "provenanceSignatureBase64": "..."
    },
    "passiveAssessment": {
      "assessmentId": "9a8b7c6d-5e4f-3a2b-1c0d-abcdef123456",
      "providerId": "uz.umd.pad.passive-dsp.v1",
      "providerVersion": "1.0.0",
      "algorithmVersion": "fft-flow-photometric-v1",
      "status": "BONA_FIDE",
      "rawScore": 0.842,
      "scoreSemantics": "HIGHER_IS_BONA_FIDE",
      "calibratedProbability": null,
      "signalAvailability": "COMPLETE",
      "qualityLimitations": [],
      "domainSeparator": "UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2",
      "keyVersion": 1,
      "provenanceSignatureBase64": "..."
    }
  }
}
```
*(Notice: `calibratedProbability` is strictly `null` in Track A; `allowFaceStandalone: false` and `sessionIssued: false` explicitly reflect zero login authority).*

### 3.3 HTTP Error Semantics Matrix (`Stage43PadExceptionHandler`)

| Error Condition | HTTP Status | Error Code (`ErrorResponse.error`) | Account Lockout Triggered? |
| :--- | :---: | :--- | :---: |
| Resolution $> 1280 \times 720$ or $< 240 \times 240$, $N \notin [5,30]$, header-raster mismatch, malformed JPEG, invalid `CEREMONY_PAD`, sequence gap, client timestamp anomaly | **400** | `BAD_REQUEST` / `MALFORMED_PAYLOAD_FORMAT` | **NO** |
| Missing/expired/invalid JWT, forged HMAC provenance/challenge token, expired window $> 10,000\text{ ms}$, `ATTACK_DETECTED` (`SUSPICIOUS_PRESENTATION`), `STREAM_INTEGRITY_UNVERIFIED` | **401** | `UNAUTHORIZED` | **NO** (Passkeys preserved) |
| Cross-tenant token/project mismatch, missing strict tenant provenance, `UMD_PAD` module inactive | **403** | `FORBIDDEN` / `MODULE_NOT_ACTIVATED` | **NO** |
| Compressed request body `> 8,388,608` bytes ($8\text{ MiB}$ exact limit via `BoundedCountingInputStream` / `Content-Length`) | **413** | `PAYLOAD_TOO_LARGE` | **NO** |
| Distributed per-tenant lease quota saturated (`>= 4` global concurrent tenant leases) | **429** | `TENANT_CONCURRENCY_LIMIT_EXCEEDED` | **NO** |
| Per-instance `pad-evaluator-pool` work queue (`50`) saturated, provider offline, or PostgreSQL quota store unavailable | **503** | `PROVIDER_UNAVAILABLE` | **NO** |
| Evaluator or decoder exceeds `1500 ms` deadline (`TimeoutException`) | **504** | `PROVIDER_TIMEOUT` | **NO** |

---

## 4. Additive Data Contracts (`V9` Schema & 20-Token Format V2 Binary Layout)

### 4.1 Additive Format V2 20-Token Canonical Binary Layout (`StreamEvidenceSigningPayloadV2`)
Exact-capacity Big-Endian `ByteBuffer` (`position == capacity`, zero trailing bytes) serializing `2` header tokens + `18` stream evidence fields (`min 254 B`, `max 570 B`; hard codec bound `<= 2048 B`). *(Note: Legacy 19-token Format V1 `"UMD-ID-STREAM-VERIFICATION-V1"`, `aadFormatVersion = 1`, `min 246 B`, remains unmodified as an un-fenced legacy format and MUST be rejected by default `allowStreamFormatV1 = false` at downstream fenced consumers).*
1. `len` (4B int `= 29`) + `"UMD-ID-STREAM-VERIFICATION-V2"` (**29 ASCII bytes**)
2. `formatVersion` (4B BE `int` = `2`)
3. `streamEvidenceId` (16B UUID: MSB 8B + LSB 8B)
4. `tenantId` (16B UUID)
5. `projectId` (16B UUID)
6. `userId` (16B UUID; non-null on JWT Stage 4.3 routes, or 16 zero bytes where unassigned)
7. `ceremonyId` (16B UUID — matches `pad_stream_ceremonies.challenge_id` & `SignedChallengeToken.challengeId`)
8. `sessionId` (4B len + UTF-8 `[1..128]` bytes)
9. `challengeReferenceHash` (4B len `64` + 64 ASCII lowercase SHA-256 hex digest of wire token `^[0-9a-f]{64}$`)
10. `providerId` (4B len + UTF-8 `[1..128]` bytes)
11. `providerVersion` (4B len + UTF-8 `[1..64]` bytes)
12. `integrityStatus.ordinal()` (4B BE `int` `[0..3]`, enum constant order frozen)
13. `verifiedFrameRateFps` (8B BE `Double.doubleToRawLongBits`, `Double.isFinite && >= 0.0`, `-0.0 -> +0.0`)
14. `exactDuplicateCount` (4B BE `int >= 0`)
15. `maxTimestampGapMs` (8B BE `long >= 0`)
16. `minTimestampDeltaMs` (8B BE `long >= 0`)
17. `perceptualFrozenRatio` (8B BE `Double.doubleToRawLongBits`, `Double.isFinite && [0.0, 1.0]`, `-0.0 -> +0.0`)
18. `serverReceiptTimestamp.toEpochMilli()` (8B BE `long >= 0`)
19. `fencingToken` (8B BE signed 64-bit `long`, **strictly `>= 1L`** from `pad_stream_fencing_seq`)
20. `keyVersion` (4B BE `int >= 1`)

### 4.2 Additive Flyway Schema Blueprint (`V9` — Future Implementation Only)
* Table `stream_consumed_evidence` (`stream_evidence_id UUID PRIMARY KEY, provider_id VARCHAR(128) NOT NULL, tenant_id UUID NOT NULL, project_id UUID NOT NULL, challenge_reference_hash VARCHAR(64) NOT NULL, integrity_status VARCHAR(40) NOT NULL, fencing_token BIGINT NOT NULL, consumed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMPTZ NOT NULL`).
* Table `pad_stream_ceremonies` (`challenge_id UUID PRIMARY KEY, tenant_id UUID NOT NULL, project_id UUID NOT NULL, user_id UUID NOT NULL, issued_at_db TIMESTAMPTZ NOT NULL, expires_at_db TIMESTAMPTZ NOT NULL, received_at_db TIMESTAMPTZ NULL, stream_evidence_id UUID NULL UNIQUE, completion_fencing_token BIGINT NULL, completed_at_db TIMESTAMPTZ NULL, used_for_downstream_at_db TIMESTAMPTZ NULL`) for exact PostgreSQL `clock_timestamp()` $10,000\text{ ms}$ millisecond enforcement alongside frozen `V5`, plus Step 7 single-statement CTE completion (`F13`) and downstream consumer acceptance verification (`F14`).
* Sequence `pad_stream_fencing_seq` (`BIGINT START WITH 1 INCREMENT BY 1`) + Table `pad_stream_concurrency_leases` (`lease_id UUID PRIMARY KEY, tenant_id UUID NOT NULL, owner_token_hash CHAR(64) NOT NULL, fencing_token BIGINT NOT NULL DEFAULT nextval('pad_stream_fencing_seq'), instance_id VARCHAR(128) NOT NULL, lease_version BIGINT NOT NULL DEFAULT 1, acquired_at_db TIMESTAMPTZ NOT NULL, expires_at_db TIMESTAMPTZ NOT NULL, max_expires_at_db TIMESTAMPTZ NOT NULL`) indexed on `(tenant_id, expires_at_db)` for atomic multi-instance tenant lease & monotonic fencing (`max 4` valid DB leases globally per `tenant_id`; Step 7 CTE checks `rows == 1` in `TransactionTemplate` so `0`-row outer `UPDATE` rolls back CTE `DELETE`; downstream consumer verifies & consumes in single atomic CTE transaction).
* **Zero `BYTEA` or `BLOB` columns anywhere in schema.**

---

## 5. Future Frontend Camera Capture Boundary (Strictly Deferred)
* [FaceCameraScanner.tsx](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/frontend/components/FaceCameraScanner.tsx) and [api.ts](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/frontend/lib/api.ts) MUST remain untouched during Gate 0 and Stage 4.3 backend execution.
* When a separate companion frontend task is later authorized, the browser client will:
  1. Call `/api/v1/pad/stream/challenge/start` to receive `CEREMONY_PAD` token and server bounds (`maxFrameWidth=1280`, `maxFrameHeight=720`, `maxFrames <= 30`, `maxWindowMs=10000`).
  2. Capture $15–30$ JPEG blobs via `<canvas>` `.toBlob("image/jpeg", 0.85)` at bounded $\le 1280 \times 720$, tag untrusted `sequenceIndex` & `clientTimestampMs`, assemble `UMD-STREAM-BURST-V1` `Uint8Array` in memory (< 8 MB), and `POST` to `/api/v1/pad/stream/evaluate` within the $10\text{ s}$ window.
  3. Treat any UI/browser metrics strictly as transport packaging, never security attestation.
