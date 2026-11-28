# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL DECISION RECORD (F01–F06)
## Normative Engineering Resolutions Prior to Implementation Authorization

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_DECISION_RECORD`  
**Execution Mode:** STRICT READ-ONLY PLANNING — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Final Gate 0 Verdict:** **GATE 0 SIGNED FENCING BINDING VERIFIED — AWAITING HUMAN APPROVAL**  
**Immutable Baselines:** Phase 0–3 (FROZEN), Stage 4.1 (FROZEN), Stage 4.2 (FROZEN except explicitly scoped Pattern B-Typed additive exception — NOT YET AUTHORIZED), Stage 4.4 / 4.5 (UNAUTHORIZED)  
**Mandatory Policy Gate:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. F01 — Track A Dependency Boundary & Actual JPEG JNI Audit

No third-party native/JNI library is permitted inside the authentication JVM in Track A. Bytecode inspection (`javap` on OpenJDK 21) proves that default JDK `javax.imageio` `com.sun.imageio.plugins.jpeg.JPEGImageReader` is **NOT** 100% Pure Java: `JPEGImageReader$1.run()` invokes `System.loadLibrary("javajpeg")`, holds native C pointer `structPointer` (`DisposerRecord`), declares **11 `native` JNI methods**, and enforces single-thread `setThreadLock()` in `abort()`. Additionally, **Java 21 provides zero built-in FFT APIs** (`2D FFT`, `SSIM`, `Optical Flow`, and `Photometric` analyzers are custom Pure Java algorithms built over JDK primitives/arrays, or optional separately approved `JTransforms`).

Therefore, Gate 0 requires **explicit human selection** between **Option 2A (Pure Java `SOF0`)** and **Option 2B (Pinned JDK-Bundled `libjavajpeg` Policy Exception)** — no option is pre-selected:

### 1.1 Exact Dependency & Capability Classification Matrix

| Capability | Track A Selected Mechanism | Classification | Track B / Future Scope (Excluded from Track A) |
| :--- | :--- | :--- | :--- |
| **JPEG Decoding (`Opt 2A` — Zero JNI)** | Bespoke custom Pure Java ITU-T T.81 Baseline `SOF0` 8-bit YCbCr JPEG decoder (`~600–900` LOC, interrupt-checked every 8x8 MCU block) OR separately vetted pure-Java external JAR | **Custom Pure Java** *(zero `System.loadLibrary`, zero native heap)* | Hardware-accelerated / `libjpeg-turbo` JNI decoding (Prohibited in Track A) |
| **JPEG Decoding (`Opt 2B` — Explicit JDK Exception)** | Pinned `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi` bypassing `IIORegistry` classpath scanning (`SOF0` pre-validated, fixed raster reuse, same-thread `IIOReadProgressListener.abort()`, `finally { reader.dispose(); }`) | **JDK-bundled Native/JNI** (`libjavajpeg` inside OpenJDK 21 — **requires explicit Track A policy exception**) | Third-party native JPEG codecs (`libjpeg-turbo`, OpenCV) |
| **MJPEG / Stream Burst Incremental Parsing** | Custom Pure Java `UMD-STREAM-BURST-V1` binary reader over `java.io.InputStream` + `BoundedCountingInputStream` | **JDK built-in I/O + Custom Pure Java** | `VIDEO_BURST_H264` / WebM / AV1 (`javacv-platform` / `FFmpeg` JNI — Deferred Track B dependency) |
| **SHA-256 Frame Byte-Equality** | `java.security.MessageDigest.getInstance("SHA-256")` over raw encoded frame slice (`EXACT_DUPLICATE_FRAME_DETECTED` = payload equality only) | **JDK built-in** (`Java 21`) | N/A |
| **SSIM / NCC Similarity Heuristics** | Custom Pure Java local window luminance ($Y$) mean/variance/covariance loops with `Thread.isInterrupted()` checkpoints | **Custom Pure Java** *(over JDK primitive arrays)* | Learned perceptual similarity (`LPIPS` — Deferred Track B dependency) |
| **2D FFT Frequency Analysis** | Custom Pure Java radix-2 Cooley-Tukey 2D FFT ($\sim 150$ LOC, validated against DFT oracle) on fixed $256 \times 256$ luminance ROI *(Note: Java 21 has NO built-in FFT API! Optional Pure Java external alternative: `com.github.wendykierp:JTransforms:3.1` requires separate Maven approval)* | **Custom Pure Java** *(optional external JAR if `JTransforms` approved)* | Learned spectral CNNs — **Deferred Track B dependency** |
| **Optical-Flow Heuristics** | Custom Pure Java sparse grid-patch Lucas-Kanade optical flow + linear $3 \times 3$ planar homography residual least-squares solver | **Custom Pure Java** *(over JDK `java.lang.Math` / `double[][]`)* | OpenCV (`org.openpnp` / JNI) dense Farnebäck & CNN 68/468 facial landmarkers (**Native/JNI / Deferred Track B dependency**) |
| **Photometric & Specular Reflectance** | Custom Pure Java BT.601 $RGB \to YCbCr$ spatial chromaticity differentials + periocular glare consistency ratio (`calibratedProbability = null`) | **Custom Pure Java** | Multi-spectral IR depth/PPG inference (**Deferred Track B dependency**) |
| **Deep-Learning Neural PAD** | *Explicitly Excluded from Track A* (`calibratedProbability` MUST stay `null`) | **Deferred Track B dependency** | Isolated air-gapped gRPC inference sidecar + verified `.onnx` weights (`modelArtifactSha256`) + Platt/isotonic calibration set + ISO/IEC 30107-3 corpus |

* **Track A `pom.xml` Impact:** **Zero third-party Maven dependencies required** (`0` external JARs added; `pom.xml` clean unless `JTransforms` or an external Pure Java JPEG JAR is explicitly opted into). Note explicitly that Track A **Opt 2B** depends on JDK-bundled `libjavajpeg` JNI and therefore amends `"Zero Native/JNI"` to `"Zero Third-Party Native/JNI — Permit ONLY Pinned JDK libjavajpeg"`.

---

## 2. `F02`/`F20`/`F21` — Pattern B-Typed V2 Cryptographic Capability (`UMD-ID-STREAM-VERIFICATION-V2`)

### 2.1 Explicit Architectural Boundary (Zero `byte[]` Signing Oracle & Signed Fencing Binding)
Direct inspection of Stage 4.2 `PadProvenanceKeyRegistry.java` establishes that `KeyEntry`, `keyStore`, `revokedKeys`, `resolveKeyEntry`, `derive256BitKey`, and `computeHmac` are `private`. Exposing decrypted key material via `public decryptKeyMaterial` to external services is strictly prohibited.
Furthermore, exposing `signStreamVerificationPayload(byte[] canonicalStreamPayload, int keyVersion)` with only prefix checks (`[0..34]`) created an internal byte-array signing oracle risk, and legacy `19`-token `UMD-ID-STREAM-VERIFICATION-V1` (`aadFormatVersion = 1`, `min 246 B`) lacked a signed `fencingToken` (`F20`).

Therefore, **Pattern B-Typed V2 (`F20`–`F21`)** eliminates all raw `byte[]` payload signing parameters AND preserves legacy 19-token Format V1 untouched while introducing versioned **Format V2 (`aadFormatVersion = 2`)**: `PadProvenanceKeyRegistry` accepts **strictly typed, JDK-only domain claims** (`StreamEvidenceSigningPayloadV2` adding strictly positive `long fencingToken >= 1L`), constructs the **exact-capacity 20-token canonical byte buffer (`min 254 B`) inside the registry (`!buf.hasRemaining()`)**, and delegates persistence/replay/Stage 4.3 DTO mapping to `StreamProvenanceService` in `uz.umd.id.biometric.pad.stream`. Downstream consumers default to `allowStreamFormatV1 = false` and reject un-fenced V1 payloads.

> [!WARNING]
> **Explicit Stage 4.2 Additive Exception (NOT YET AUTHORIZED):**  
> Pattern B-Typed V2 requires human sign-off on a **strictly additive, ~80-line typed exception** to frozen Stage 4.2 class `PadProvenanceKeyRegistry.java` + additive `V9` SQL migration. **All existing Stage 4.2 constructors, fields, AAD logic, key rotation/revocation methods, `signAssessment`, and `verifyProvenance` remain 100% behaviorally unchanged, with ZERO imports of Stage 4.3 DTOs or Spring repositories.**

### 2.2 Exact Additive Format V2 Surface on `PadProvenanceKeyRegistry.java` (Stage 4.2 Exception Target)

```java
// Proposed additive constant, JDK-only V2 record, and typed methods on PadProvenanceKeyRegistry.java (ONLY upon Gate 0 approval):
public static final String DOMAIN_SEPARATOR_STREAM_V2 = "UMD-ID-STREAM-VERIFICATION-V2";
private static final byte[] STREAM_V2_DOMAIN_BYTES = DOMAIN_SEPARATOR_STREAM_V2.getBytes(StandardCharsets.US_ASCII); // exact length = 29
private static final int STREAM_INTEGRITY_STATUS_MAX_ORDINAL = 3;
private static final Pattern SHA256_LOWERCASE_HEX = Pattern.compile("^[0-9a-f]{64}$");

/**
 * Deeply immutable JDK-only V2 claims record (zero mutable arrays/collections; zero Stage 4.3 DTO imports).
 * Canonical constructor validates all bounds, enforces fencingToken >= 1L, and normalizes -0.0 IEEE-754 floats to +0.0.
 */
public record StreamEvidenceSigningPayloadV2(
    UUID streamEvidenceId,
    UUID tenantId,
    UUID projectId,
    UUID userId,                   // nullable -> 16 zero bytes when unassigned (JWT routes mandate non-null)
    UUID ceremonyId,               // matches pad_stream_ceremonies.challenge_id & SignedChallengeToken.challengeId
    String sessionId,              // UTF-8 [1..128] bytes
    String challengeReferenceHash, // exact 64 ASCII lowercase hex chars
    String providerId,             // UTF-8 [1..128] bytes
    String providerVersion,        // UTF-8 [1..64] bytes
    int integrityStatusOrdinal,    // [0..3] matching frozen StreamIntegrityStatus order
    double verifiedFrameRateFps,   // finite >= 0.0 (-0.0 normalized to +0.0)
    int exactDuplicateCount,       // >= 0
    long maxTimestampGapMs,        // >= 0L
    long minTimestampDeltaMs,      // >= 0L
    double perceptualFrozenRatio,  // finite [0.0, 1.0] (-0.0 normalized to +0.0)
    Instant serverReceiptTimestamp,// non-null UTC instant -> epoch milliseconds (>= 0L)
    long fencingToken              // strictly >= 1L from pad_stream_fencing_seq
) {
    public StreamEvidenceSigningPayloadV2 {
        Objects.requireNonNull(streamEvidenceId, "streamEvidenceId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
        sessionId = requireUtf8Bounded(sessionId, "sessionId", 128);
        challengeReferenceHash = requireSha256Hex(challengeReferenceHash);
        providerId = requireUtf8Bounded(providerId, "providerId", 128);
        providerVersion = requireUtf8Bounded(providerVersion, "providerVersion", 64);
        if (integrityStatusOrdinal < 0 || integrityStatusOrdinal > STREAM_INTEGRITY_STATUS_MAX_ORDINAL) {
            throw new IllegalArgumentException("integrityStatusOrdinal out of bounds");
        }
        if (!Double.isFinite(verifiedFrameRateFps) || verifiedFrameRateFps < 0.0) {
            throw new IllegalArgumentException("verifiedFrameRateFps must be finite and >= 0");
        }
        verifiedFrameRateFps = (verifiedFrameRateFps == 0.0) ? 0.0 : verifiedFrameRateFps;
        if (exactDuplicateCount < 0 || maxTimestampGapMs < 0L || minTimestampDeltaMs < 0L) {
            throw new IllegalArgumentException("stream counts/deltas must be >= 0");
        }
        if (!Double.isFinite(perceptualFrozenRatio) || perceptualFrozenRatio < 0.0 || perceptualFrozenRatio > 1.0) {
            throw new IllegalArgumentException("perceptualFrozenRatio must be finite within [0.0, 1.0]");
        }
        perceptualFrozenRatio = (perceptualFrozenRatio == 0.0) ? 0.0 : perceptualFrozenRatio;
        Objects.requireNonNull(serverReceiptTimestamp, "serverReceiptTimestamp must not be null");
        if (serverReceiptTimestamp.toEpochMilli() < 0L) {
            throw new IllegalArgumentException("serverReceiptTimestamp must be >= epoch 0");
        }
        if (fencingToken <= 0L) {
            throw new IllegalArgumentException("fencingToken must be >= 1");
        }
    }
}

/**
 * Deeply immutable signature value carrier: compact constructor AND accessor defensively clone the 32-byte array.
 */
public record StreamVerificationSignature(int keyVersion, byte[] hmacSha256) {
    public StreamVerificationSignature {
        if (keyVersion < 1) throw new IllegalArgumentException("keyVersion must be >= 1");
        Objects.requireNonNull(hmacSha256, "hmacSha256 must not be null");
        if (hmacSha256.length != 32) throw new IllegalArgumentException("hmacSha256 must be 32 bytes");
        hmacSha256 = hmacSha256.clone();
    }
    @Override public byte[] hmacSha256() { return hmacSha256.clone(); }
    @Override public boolean equals(Object o) {
        return o instanceof StreamVerificationSignature s && keyVersion == s.keyVersion && Arrays.equals(hmacSha256, s.hmacSha256);
    }
    @Override public int hashCode() { return 31 * Integer.hashCode(keyVersion) + Arrays.hashCode(hmacSha256); }
    @Override public String toString() { return "StreamVerificationSignature[keyVersion=" + keyVersion + ", hmacSha256=<32B>]"; }
}

public int getActiveStreamKeyVersion() {
    return getActiveKeyVersion();
}

/**
 * Signs an oracle-free typed Format V2 stream evidence claim record under the ACTIVE provenance key
 * using the domain-separated 29-byte "UMD-ID-STREAM-VERIFICATION-V2" subkey.
 */
public StreamVerificationSignature signStreamVerificationV2(StreamEvidenceSigningPayloadV2 claims) {
    int keyVersion = getActiveKeyVersion();
    KeyState state = getKeyState(keyVersion);
    if (state != KeyState.ACTIVE) {
        throw new UnauthorizedException("Key version " + keyVersion + " is in state " + state + "; only ACTIVE keys can sign stream evidence");
    }
    KeyEntry entry = resolveKeyEntry(keyVersion);
    if (entry == null) {
        throw new UnauthorizedException("Key version " + keyVersion + " cannot be resolved for stream signing");
    }
    byte[] canonicalPayload = encodeCanonicalStreamPayloadV2(claims, keyVersion); // exact capacity, 20 tokens validated
    byte[] streamSubkey = computeHmac(entry.secretBytes(), STREAM_V2_DOMAIN_BYTES);
    try {
        byte[] sig = computeHmac(streamSubkey, canonicalPayload);
        return new StreamVerificationSignature(keyVersion, sig);
    } finally {
        Arrays.fill(streamSubkey, (byte) 0);
    }
}

/**
 * Constant-time HMAC-SHA256 verification for typed Format V2 stream claims under ACTIVE or valid OVERLAP keys.
 */
public boolean verifyStreamVerificationSignatureV2(StreamEvidenceSigningPayloadV2 claims, byte[] expectedSignature, int keyVersion) {
    if (claims == null || expectedSignature == null || expectedSignature.length != 32 || keyVersion < 1) {
        return false;
    }
    KeyState state = getKeyState(keyVersion);
    if (state != KeyState.ACTIVE && state != KeyState.OVERLAP_VERIFY_ONLY) {
        return false;
    }
    KeyEntry entry = resolveKeyEntry(keyVersion);
    if (entry == null) {
        return false;
    }
    byte[] canonicalPayload;
    try {
        canonicalPayload = encodeCanonicalStreamPayloadV2(claims, keyVersion);
    } catch (IllegalArgumentException e) {
        return false;
    }
    byte[] streamSubkey = computeHmac(entry.secretBytes(), STREAM_V2_DOMAIN_BYTES);
    try {
        byte[] calculated = computeHmac(streamSubkey, canonicalPayload);
        return MessageDigest.isEqual(calculated, expectedSignature);
    } finally {
        Arrays.fill(streamSubkey, (byte) 0);
    }
}
```

#### Mandatory Anti-Oracle & Cryptographic Guards Inside `PadProvenanceKeyRegistry`
1. **No Raw Key Exposure & Zero `byte[]` Oracle:** Neither `entry.secretBytes()` nor `streamSubkey` ever leaves `PadProvenanceKeyRegistry.java`; zero caller `byte[]` payloads or domain strings are accepted (`signStreamVerificationPayload(byte[], int)` is permanently eliminated!).
2. **Domain Subkey Derivation (`Format V2` vs `Legacy Format V1` vs `Stage 4.2 V2`):** Computes `computeHmac(entry.secretBytes(), STREAM_V2_DOMAIN_BYTES)` where `STREAM_V2_DOMAIN_BYTES` is `"UMD-ID-STREAM-VERIFICATION-V2"` (**29 ASCII bytes**) — ensuring cryptographically independent 256-bit subkeys from both Stage 4.2 `UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2` AND legacy 19-token `UMD-ID-STREAM-VERIFICATION-V1` without altering `V7` `pad_provenance_keys`.
3. **Canonical 20-Token Framing (`2` Header Tokens + `18` Evidence Fields, Exact-Capacity `ByteBuffer`, Min `254` B, Max `2048` B):** Validates non-null `streamEvidenceId`, `tenantId`, `projectId`, `ceremonyId`, deterministic 16B Big-Endian UUID encoding (`0L, 0L` when `userId == null`), bounded UTF-8 strings (`sessionId`, 64-char lowercase hex `challengeReferenceHash`, `providerId`, `providerVersion`), frozen `StreamIntegrityStatus` ordinal `[0..3]`, `Double.isFinite` & `-0.0 -> +0.0` normalization on `verifiedFrameRateFps` (`>= 0.0`) & `perceptualFrozenRatio` (`[0.0, 1.0]`), non-negative counts/gaps, `serverReceiptTimestamp.toEpochMilli()` (`>= 0L`), **8B BE signed `fencingToken >= 1L`**, trailing `keyVersion` (`>= 1`), and asserts `!buffer.hasRemaining()` (`0` trailing bytes allowed). Legacy 19-token Format V1 (`min 246 B`) remains untouched and fails closed on downstream fenced consumers (`allowStreamFormatV1 = false`).
4. **`StreamProvenanceService` Replay & Fence Ordering:** Enforces `formatVersion == 2`, binds authoritative `(tenantId, projectId, userId, ceremonyId)`, verifies `MessageDigest.isEqual` BEFORE touching PostgreSQL, derives `:verifiedFencingToken` strictly from `StreamEvidenceSigningPayloadV2.fencingToken()` (zero unsigned caller parameter), and commits single-statement CTE `verifyAndConsumeStreamEvidence` (`pad_stream_ceremonies` + `stream_consumed_evidence`, asserting `insertedRows == 1`).

---

## 3. F03 — `CEREMONY_PAD` Timestamp Semantics (`10,000 ms` Window Resolution)

Direct inspection of `ChallengeValidationService.java` L126–131 shows Stage 4.2 quantizes `auth_challenges.issued_at` and `expires_at` down to **whole seconds** (`Instant.ofEpochSecond(Instant.now().getEpochSecond())`). Relying purely on whole-second `auth_challenges.issued_at` introduces up to **`999 ms` quantization error**, prematurely shortening the $10,000\text{ ms}$ window to $\approx 9.001\text{ s}$ and causing false timeouts.

### 3.1 Normative F03 Timestamp Resolution (Zero Changes to Frozen Stage 4.2)

1. **Is a `V9` Server-Side Timestamp Table Necessary?**  
   **YES — `pad_stream_ceremonies` in `V9` IS REQUIRED** to deliver true millisecond precision against the $10,000\text{ ms}$ deadline without editing frozen Stage 4.2 `ChallengeValidationService.java` or `V5` `auth_challenges`.
2. **Server-Side Authoritative Issue Time (`T_issued_db`):**
   * Captured atomically in PostgreSQL upon `INSERT INTO pad_stream_ceremonies` via SQL `clock_timestamp()` (`TIMESTAMPTZ`, sub-millisecond DB clock truth).
   * Simultaneously calls frozen `ChallengeValidationService.issueChallenge(..., "PAD_STREAM", ..., ttlSeconds = 11)` so the Stage 4.2 outer coarse expiry (`nowEpochSec + 11s`) never prematurely expires before `T_issued_db + 10,000 ms` due to floor truncation!
3. **Millisecond Precision Requirement:**
   * Enforced end-to-end: `expires_at_db = issued_at_db + INTERVAL '10000 milliseconds'`.
4. **Authoritative Clock Source & Skew Behavior:**
   * **Single Monotonic Source:** Both issuance (`issued_at_db`) and receipt/window evaluation (`received_at_db`) use **PostgreSQL primary `clock_timestamp()`** inside database queries.
   * **Zero App-Tier Clock Skew:** Multi-node Spring Boot JVM wall-clock drift (`Instant.now()`) cannot forge, widen, or shrink the window. Client `clientTimestampMs` is never trusted for ceremony lifetime (`CLIENT_SELF_CONSISTENCY_CHECK` only).
5. **Expiry Semantics (`10,000 ms` Gate):**
   * An incoming evaluation request triggers atomic `UPDATE pad_stream_ceremonies p SET received_at_db = t.ts FROM (SELECT clock_timestamp() AS ts) t WHERE p.challenge_id = :id AND p.tenant_id = :tenantId AND p.project_id = :projectId AND p.user_id = :userId AND p.received_at_db IS NULL AND t.ts > p.issued_at_db AND t.ts <= p.expires_at_db`.
   * If `0` rows updated because `t.ts > p.expires_at_db` (elapsed $> 10,000\text{ ms}$), fail closed with **HTTP `401`** (`EXPIRED_CHALLENGE_LIFETIME` / `STREAM_EXPIRED`). *(Also call `ChallengeConsumptionService.consumeInIndependentTransaction` cleanly so even `auth_challenges` is never left lingering reusable after expiry rejection!).*
6. **Challenge Replay & Atomic Consumption Behavior:**
   * Before stream decode/DSP starts, `Stage43PadChallengeAdapter` validates:
     1. SEC-02 wire HMAC & `CEREMONY_PAD` (`0x03`) byte (`ChallengeWireCodec.decodeAndVerify`),
     2. `TenantContext` tenant/project constant-time equality (`MessageDigest.isEqual`),
     3. Authenticated non-null `SecurityUser.getId() == token.userId()`,
     4. Origin & RP-ID label boundaries (`ChallengeOriginValidator`),
     5. Atomic `REQUIRES_NEW` consumption via `pad_stream_ceremonies` + `ChallengeConsumptionService.consumeInIndependentTransaction(...)` (`clock_timestamp()`).
   * Downstream stream failures (`STREAM_INTEGRITY_UNVERIFIED`, `ATTACK_DETECTED`, `504` timeout) never restore either `auth_challenges` or `pad_stream_ceremonies`. Repeat submissions receive `401`.

---

## 4. F04 — Unambiguous Binary Stream Contract & Policy Limits

The prior conflict between an "$8\text{ MB}$ soft limit" and "$15\text{ MB}$ hard limit" is eliminated. **One strict ceiling applies uniformly.**

### 4.1 Single Binary Protocol & Zero Multipart Disk Spill
* **Mandated Transport:** Single binary HTTP request body (`Content-Type: application/vnd.umd.stream-burst.v1`) read incrementally from `HttpServletRequest.getInputStream()` through a byte-counting stream wrapper (`BoundedCountingInputStream`).
* **Why `multipart/form-data` Is Prohibited for Track A:** Spring Boot's `StandardServletMultipartResolver` writes parts to `/tmp` disk whenever `file-size-threshold` (`0 B` default) is exceeded, violating Privacy `AC-21`. Direct binary streaming writes **zero temporary disk files**. *(Spring Boot `spring.servlet.multipart.enabled` does not buffer `application/vnd.umd.stream-burst.v1` at all).*

### 4.2 Unambiguous Normative Parameter Ceiling Table

| Policy Parameter | Single Unambiguous Enforced Limit | Enforcement Point & Rejection Behavior |
| :--- | :--- | :--- |
| **1. Max Compressed Request Bytes** | **`8,388,608` bytes ($8\text{ MiB}$ exact)** | Checked via `Content-Length` header *and* real-time byte counter during socket stream read -> **`HTTP 413 PAYLOAD_TOO_LARGE`**. (Server `max-swallow-size` rejects excess immediately). |
| **2. Max Metadata Header Size** | HTTP Headers $\le 8,192\text{ B}$; Container preamble $\le 64\text{ B}$ + `24 B` fixed header per frame | Tomcat header cap + fixed `ByteBuffer` preamble parser (`HTTP 400`). No free-form arbitrary JSON metadata blobs inside stream body. |
| **3. Max Frame Count ($N$)** | **$N \in [5, 30]$ frames** (Min `5`, Max **`30`**) | Read from fixed preamble `frameCount` before queue allocation -> `HTTP 400 FRAME_LIMIT_EXCEEDED`. |
| **4. Max Frame Dimensions** | Width $\le 1280\text{ px}$, Height $\le 720\text{ px}$ (Min floor $240 \times 240\text{ px}$; recommended $\ge 480 \times 360$) | Checked on frame preamble *and* actual JPEG `SOF` header via `ImageReader.getWidth(0)`/`getHeight(0)` prior to raster allocation -> `HTTP 400 RESOLUTION_OUT_OF_BOUNDS`. |
| **5. Max Decoded Pixels per Frame** | **$921,600\text{ pixels}$** ($1280 \times 720$, exact `width * height <= 921_600L`) | Enforced via exact 64-bit multiplication check prior to decode (`HTTP 400`). |
| **6. Max Total Decoded Bytes** | **In-Flight Simultaneous Max:** **`8,294,400` bytes** ($3 \text{ frames} \times 921,600 \times 3\text{ B}$, i.e., $1$ active + $2$ lookahead)<br>**Cumulative Stream Max (Sequential):** `82,944,000` bytes ($30 \text{ frames} \times 2,764,800\text{ B}$) | Bounded lookahead `ArrayBlockingQueue(2)` + 1 active slot + immediate `BufferLease` zeroization before next dequeue. All 30 frames are **never** held decoded simultaneously. |
| **7. Max Stream Duration** | Server ceremony window $\le \mathbf{10,000\text{ ms}}$ (`clock_timestamp()`); Client span $\le 10,000\text{ ms}$, per-frame delta $[1, 2000]\text{ ms}$ | Expired DB window -> `HTTP 401 STREAM_EXPIRED`. Untrusted client $\Delta t_i \le 0$ or $> 2000\text{ ms}$ -> `HTTP 400` / `STREAM_INTEGRITY_UNVERIFIED`. |
| **8. Max Concurrent Streams / Tenant (Valid DB Leases Cluster-Global)** | **`4` concurrent valid DB leases per `tenantId` globally across cluster** | Hardened `V9` PostgreSQL lease + fencing lifecycle (`pad_stream_fencing_seq` + `pad_stream_concurrency_leases`: `pg_advisory_xact_lock`, `3,000 ms` slice TTL + `1,000 ms` heartbeat up to `12,000 ms` `max_expires_at_db`, 256-bit `owner_token_hash`, Step 7 single-statement CTE inside `TransactionTemplate(REQUIRES_NEW)` throwing `StaleLeaseFencingException` whenever `rows != 1`, `REQUIRES_NEW` release -> **`HTTP 429`** / **`HTTP 503`** fail-closed). *(Distinguishes `<= 4` valid DB leases & fenced commits from physical threads, which can transiently exceed 4 under STW GC/OS/partition/Opt 2B pauses).* |
| **9. Max Concurrent Streams / App Instance (Local Pool)** | **Per-Instance Workers:** `min(16, 2 * cores)` threads; **Local Queue:** `50` (**Max `66` accepted per JVM pod**) | Bounded per-instance `ThreadPoolExecutor` (`pad-evaluator-pool`) + `ArrayBlockingQueue(50)` with `AbortPolicy` -> `HTTP 503 PROVIDER_UNAVAILABLE`. |

### 4.3 Complete Decompression-Bomb Protection (Beyond Dimension Checks)
Dimension checks (`<= 1280x720`) alone are **insufficient** to stop malformed/adversarial JPEGs (`< 2 MiB` bombs triggering multiple progressive scan passes, excessive marker segments, CMYK/ICC allocation spikes, or corrupt Huffman spin). Track A mandates **five stacked defenses**:
1. **Per-Frame Compressed Cap:** `1 <= frameByteLength <= 2,097,152` bytes ($2\text{ MiB}$).
2. **Pre-Decode JPEG Segment Structural Scanner:** Pure-Java byte scanner walks JPEG markers before decode:
   * Requires SOI `FF D8`; allows **ONLY baseline DCT `SOF0` (`FF C0`)**, 8-bit sample precision, `numComponents == 3` YCbCr/RGB; rejects progressive `SOF2`, arithmetic `SOF9/10`, 12/16-bit precision, CMYK 4-component/ICC bloat, and $> 32$ non-essential marker segments!
   * Verifies `actualWidth == reportedWidth` & `actualHeight == reportedHeight`, `[240..1280]` x `[240..720]`, `pixels <= 921_600`.
3. **Explicit Destination Raster Reuse:**
   * **Under Opt 2A (Pure Java `SOF0`):** Decodes directly into `slotReusableRgbBufferedImage`'s backing `byte[2_764_800]` with zero unmanaged native C allocations and MCU-level `Thread.isInterrupted()` checks.
   * **Under Opt 2B (Pinned JDK `JPEGImageReaderSpi`):** Configures `ImageReadParam.setDestination(slotReusableRgbBufferedImage)`, runs synchronous `IIOReadProgressListener` same-thread `abort()`, and calls `reader.dispose()` inside `finally` (never invoking cross-thread `abort()`).
4. **Cooperative Interrupt Hook:** Both Pure Java MCU decode loops and `IIOReadProgressListener` check `Thread.currentThread().isInterrupted() || workerHandle.isCancelled()` continuously.
5. **Isolated $1500\text{ ms}$ Deadline:** Cuts off hung HTTP caller at $1500\text{ ms}$ (`504`).

---

## 5. F05 — `BufferLease` Ownership, Cancellation & Cleanup Lifecycle

### 5.1 State Machine & Lifecycle Contract
`BufferLease` manages each ephemeral decoded `DecodedFrameSlot` (`byte[2_764_800]` max) and incoming per-frame compressed slice cleanly under `AtomicInteger refCount` + `AtomicBoolean cancelled` + `AtomicReference<LeaseState>`:

1. **Allocation (`CREATED`, `refCount = 1`):** Caller/Decoder creates `BufferLease` with `refCount = 1`, bound inside an initial owner `StreamSlotHandle`. All three decoded slots in a stream evaluation are tracked in a bounded evaluation scope list.
2. **Ownership Transfer & Reference Acquisition (`retainHandle()`):** When handing a slot to the `ArrayBlockingQueue(2)` or `pad-evaluator-pool` worker task, the sender invokes `retainHandle()`, atomically incrementing `refCount` (throws `IllegalStateException` if `refCount <= 0` or `state != ACTIVE`). Each holder holds an independent `StreamSlotHandle implements AutoCloseable` backed by `AtomicBoolean closed = new AtomicBoolean(false)` preventing double-release bugs.
3. **Cooperative Cancellation (`cancel()` at `1500 ms`):**
   * On `TimeoutException` at $1500\text{ ms}$, the HTTP orchestrator:
     1) invokes `lease.markCancelled()` (`cancelled.set(true)`),
     2) invokes `countingInputStream.abort()` to stop reading socket bytes,
     3) invokes `workerFuture.cancel(true)` (sending `Thread.interrupt()`),
     4) closes its *own* caller `StreamSlotHandle` (`refCount` decrements from `2` to `1` — **memory stays valid while worker still holds its handle**), and returns **HTTP `504` (`PROVIDER_TIMEOUT`)**.
4. **In-Flight Worker Cancellation Polling:** Every outer pixel row/FFT loop & `IIOReadProgressListener` checks `Thread.currentThread().isInterrupted() || workerHandle.isCancelled()`, breaking cleanly into its `finally` block.
5. **Final Release & Deterministic Zeroization (`refCount == 0`):** Whichever holder finishes *last* (normally worker `finally`, or caller if worker didn't start) drops `refCount.decrementAndGet()` to **`0`**, transitions state atomically to `ZEROIZED`, and wipes:
   `Arrays.fill(rawRgbBytes, (byte) 0); Arrays.fill(roiLumaScratch, 0.0); rawRgbBytes = null;`
6. **Failure Cleanup Guarantee:** `try-with-resources` guarantees `handle.close()` on every `OutOfMemoryError`, `IOException`, validation rejection, or timeout path. Note: `Arrays.fill()` remains documented as best-effort JVM heap zeroization (cannot guarantee erasure of OS swap or GC compacted pages).

### 5.2 Honest Behavior When a Worker Ignores Interruption, Pauses, or Loses Its Lease
* `future.cancel(true)` **does NOT forcefully kill a blocked Java thread**, nor do `System.nanoTime()` checks establish hard physical preemption across STW GC pauses, OS scheduling delays, VM suspension, CPU/scheduler starvation, blocking socket/Hikari/JDBC I/O (`application.yml` leaves Hikari `30s`/Tomcat defaults unset -> must be explicitly bounded in `application-stage43.yml`), or Opt 2B native `libjavajpeg` `readImage()` calls (`abort()` throws `IllegalStateException` cross-thread due to `setThreadLock()`).
* **Exact Runtime Behavior:** `1,500 ms` `CompletableFuture.orTimeout` **includes `ArrayBlockingQueue(50)` wait**, evicts unstarted queued tasks, flips `resultPublished` guard, and returns **`HTTP 504`** (`markCancelled()` stops lease heartbeat). Any worker resuming after queue backlog, pause, partition, or `max_expires_at_db` (`12,000 ms`) fails its Step 7 single-statement PostgreSQL CTE inside `TransactionTemplate(REQUIRES_NEW)` (`rows != 1` -> `status.setRollbackOnly()` + `StaleLeaseFencingException`), cannot commit protected state or publish stale signed responses, and drains cleanly (`BufferLease` zeroes only when `refCount == 0`; `hungWorkerCounter` degrades pod health under Opt 2B stalls).

### 5.3 Concurrency & Race-Condition Test Proof Specifications
1. **`BufferLeaseDelayedTimeoutTest`:** Launches a mock evaluator sleeping past `1500 ms` ignoring `interrupt()`. Verifies HTTP layer returns `504` at $\approx 1500\text{ ms}$, asserts `lease.isZeroized() == false` & byte buffer intact while worker `CountDownLatch` holds, then unblocks worker latch and asserts within `100 ms` that `refCount == 0`, `lease.isZeroized() == true`, and all backing bytes are `0x00`.
2. **`BufferLeaseBarrierContentionTest`:** Coordinates 32 concurrent threads via `CyclicBarrier` executing randomized `retainHandle()`, buffer reads, `markCancelled()`, and double `handle.close()` across 1,000 cycles. Asserts zero NPEs, zero `IllegalStateException` leaks, zero double-decrement underflows, and `100%` zeroization on exit.
3. **`PoolSaturationAndDistributedTenantLeaseTest`:** Pins 4 PostgreSQL leases on Tenant A across two simulated app instances; verifies Tenant A gets `429` globally, verifies active streams streaming past `5,000 ms` renew safely via `1,000 ms` heartbeat up to `12,000 ms`, verifies wrong/missing `owner_token_hash` cannot renew or delete another worker's lease (`0` rows affected), verifies a simulated stale/paused worker holding an expired/replaced **`fencing_token`** deterministically fails Step 7 CTE (`0` rows -> `TransactionTemplate` rollback + `StaleLeaseFencingException`) and cannot publish stale evidence, verifies queue saturation evicts queued timeout tasks cleanly before decode, and verifies fail-closed `503` on DB quota failure / local pool overflow (`> 50`).

---

## 6. F08 / F09–F12 — Final Consolidated Gate 0 Decision Matrix (4-Category Governance Split)

| Decision ID | Decision Subject | Governance Category | Concrete Preserved Options / Design Specification (Zero Auto-Selection) | Frozen-Baseline Impact | Explicit Action / Blocker Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DEC-G0-01A** (`F02`/`F11`) | Track A Baseline `SOF0` JPEG Decoder | **Requires Explicit Human Selection** *(+ Exception if 2B)* | • **Option 2A:** Bespoke Pure Java `SOF0` (`0` JNI, cooperative MCU interrupts; subject to STW GC/OS scheduling limits — no physical hard preemption claim).<br>• **Option 2B:** Pinned JDK `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi` (`libjavajpeg` JNI, blocks uninterruptibly in C `readImage()`). | Zero Stage 4.1–4.2 impact. Opt 2B requires JDK-JNI policy exception. | **AWAITING HUMAN SELECTION (`Opt 2A` or `Opt 2B`)** |
| **DEC-G0-01B** (`F01`/`BLK-01`) | Classical DSP Signals & 2D FFT | **Technically Verified** *(Optional JAR Choice)* | Custom Pure Java radix-2 2D FFT (`0` JARs) or optional Pure Java `JTransforms` + SSIM/NCC, patch optical flow, $YCbCr$ (`calibratedProbability = null`). | Zero Stage 4.1–4.2 impact. | Verified technically; optional `JTransforms` JAR sign-off if preferred. |
| **DEC-G0-01-ML** (`BLK-01`) | Track B Deep-Learning Passive PAD (`ML_PAD`) | **BLOCKED (Unresolved Prerequisites)** | Air-gapped gRPC sidecar + signed `.onnx` weights + held-out calibration + ISO/IEC 30107-3 corpus. | Excluded completely from Track A. | **BLOCKED — Unauthorized & Out of Track A Scope** |
| **DEC-G0-02** (`BLK-02`/`F03`/`F06`/`F07`/`F12`/`F20`/`F21`) | Durable Provenance Signing (`Pattern B-Typed V2`) | **Requires Architecture Exception** *(20-Token Format V2, KAT & Immutability Technically Verified)* | `StreamProvenanceService` + **~80 LOC additive `Pattern B-Typed V2`** on `PadProvenanceKeyRegistry.java` (deeply immutable `StreamEvidenceSigningPayloadV2` binding `fencingToken >= 1L` + dual-cloning `StreamVerificationSignature`, `29`B `"UMD-ID-STREAM-VERIFICATION-V2"`, `aadFormatVersion = 2`, `20`-token BE `min 254 B`, OpenJDK 21 `308`B KAT verified, zero `byte[]` signing oracle; 19-token V1 untouched as legacy `allowStreamFormatV1 = false`) + `V9` `stream_consumed_evidence`. | **Minimal Scoped Exception:** ~80 LOC additive inside `PadProvenanceKeyRegistry.java`; zero Stage 4.3 DTO imports; Stage 4.2 existing methods/AAD/`V1`–`V8` untouched. | **REQUIRES STAGE 4.2 EXCEPTION APPROVAL + `V9` SIGN-OFF** |
| **DEC-G0-03** (`BLK-03`/`F15`) | `CEREMONY_PAD` (`0x03`), Window & Consumption | **Technically Verified** *(At-Most-Once; + `V9`)* | Additive `Stage43PadChallengeAdapter` issuing `CEREMONY_PAD` (`ttlSeconds=11`) + validating via `ChallengeWireCodec`, `ChallengeOriginValidator`, `ChallengeConsumptionService` (`REQUIRES_NEW` atomic `auth_challenges`, separate TX without lease join) + `V9` `pad_stream_ceremonies` (`clock_timestamp()` $10,000\text{ ms}$). Separate Step 2 vs Step 7 TXs -> **NOT end-to-end exactly-once**. | Zero changes to Stage 4.2 challenge classes or `V5`. | Verified technically; requires `V9` table approval. |
| **DEC-G0-04** (`BLK-04`/`F14`/`F17`/`F19`/`F20`/`F22`) | Stream API `/api/v1/pad/stream/**` & Signed Downstream CTE Acceptance | **Technically Verified** *(HTTP Edge Un-Atomic)* | Additive JWT-authenticated streaming endpoint (`8 MiB` exact limit `413`, stacked `SOF0` guard, zero `/tmp` disk spill, zero JWT issuance). HTTP response emits signed `fencingToken`, `formatVersion: 2`, `domainSeparator: "UMD-ID-STREAM-VERIFICATION-V2"`. Consumers validate Format V2 HMAC against authenticated `(tenantId, projectId, userId, ceremonyId)`, derive `verifiedFencingToken` strictly from verified V2 payload (zero unsigned override), and run single-statement CTE `verifyAndConsumeStreamEvidence` inside `TransactionTemplate` (`tenant_id`, `project_id`, `user_id`, `completion_fencing_token = :verifiedFencingToken`, `30s` TTL, zero newer `(tenant_id, user_id)` ceremony/fence, `INSERT stream_consumed_evidence`, asserting `rows == 1`). | Zero changes to `FaceController`, `FaceBiometricService`, `WebSecurityConfig`, `AuthService`, or `frontend/*`. | Verified technically; awaiting Gate 0 sign-off. |
| **DEC-G0-05** (`F05`/`F09`–`F18`: Fencing & Cleanup) | Fenced DB Leases, CTE Rollback & `BufferLease` | **Requires Distributed Quota & `V9` Approval** | `V9` `pad_stream_fencing_seq` + `pad_stream_concurrency_leases` (`max 4` valid DB leases, `3s` slice, `1s` heartbeat up to `12s` cap, `owner_token_hash`, Step 7 single-statement CTE inside `TransactionTemplate(REQUIRES_NEW)` throwing unchecked on `rows != 1`, acyclic lock order, `429`/`503`) + explicit `application-stage43.yml` HTTP (`<= 8,000 ms` / remaining ceremony) & JDBC (`<= 500 ms`) timeouts + `BufferLease` + `pad-evaluator-pool`. | Additive `Stage43PadConfig`, `Stage43PadExceptionHandler`, `application-stage43.yml`, `BufferLease`, and `V9` lease schema (`0` changes to `GlobalExceptionHandler`). | **REQUIRES `V9` + DISTRIBUTED QUOTA APPROVAL** *(Prevents partial CTE commits on `UPDATE 0`; does NOT claim HTTP-to-DB atomicity or physical preemption)* |
