# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL CRYPTOGRAPHIC & RUNTIME TECHNICAL VERIFICATION REPORT
## Independent Audit of `F01`–`F04` Before Human Authorization

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_TECHNICAL_VERIFICATION`  
**Execution Mode:** STRICT READ-ONLY VERIFICATION — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Target Package Audited:** Stage 4.3 Specification Suite, Implementation Readiness Plan & Gate 0 Decision Package  
**Final Verification Verdict:** **GATE 0 TECHNICAL VERIFICATION PASSED — AWAITING HUMAN APPROVAL**  
**Immutable Baselines Preserved:** Phase 0–3 (`FROZEN`), Stage 4.1 (`FROZEN`), Stage 4.2 (`FROZEN` except proposed `Pattern B-Typed` additive exception — NOT YET AUTHORIZED), Stage 4.4 / Stage 4.5 (`UNAUTHORIZED`)  
**Biometric Policy Invariant:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. Verification Summary (`F01`–`F04`)

Before submitting Gate 0 for human authorization, four critical technical areas (`F01`–`F04`) were independently audited against OpenJDK 21 bytecode (`javap`), ASCII/UTF-8 byte encoding, Spring/PostgreSQL cluster execution semantics, and `PadProvenanceKeyRegistry.java` signing boundaries.

All four technical defects discovered in the draft Gate 0 package were resolved cleanly in the specification and Gate 0 decision documents without changing frozen Phase 0–3, Stage 4.1, or Stage 4.2 HMAC formats:

| Verification Item | Original Claim / Defect Identified | Independently Verified Root Truth | Normative Correction Applied | Approval Choice / Waiver Impact |
| :--- | :--- | :--- | :--- | :--- |
| **`F01`: Domain Separator Length & Framing** | Stated `"UMD-ID-STREAM-VERIFICATION-V1"` is `27` ASCII bytes (`!= 27`, `[4..30]`, `MIN=128`), and grouped `providerId` + `providerVersion` into "18 fields". | Exact ASCII/UTF-8 byte count is **`29` bytes** (`0x0000001D`). Splitting `providerId` and `providerVersion` produces **`19` ordered framing tokens** (`2` header tokens + `17` stream evidence fields); minimum canonical payload with 64-char SHA-256 hex digest is **`246` bytes**. | Updated all `27` -> **`29`** bytes and `18-field` -> **`19-token`** framing across Stage 4.3 specs, Readiness, and Gate 0 docs; added exact-capacity zero-trailing-byte invariant & reproducible cross-language KAT vector. Frozen Stage 4.2 HMAC unchanged. | None (spec correction; KAT vector verified). |
| **`F02`: JPEG Decoder JNI Boundary & FFT** | Classified JDK `javax.imageio.ImageIO` / `JPEGImageReader` as `JDK built-in` ("zero native/JNI") and 2D FFT as `JDK built-in`. | OpenJDK `21.0.13.0.2` `javap` bytecode proves `com.sun.imageio.plugins.jpeg.JPEGImageReader` invokes **`System.loadLibrary("javajpeg")`**, allocates native C `structPointer`, exposes 11 native JNI methods, and enforces single-thread `setThreadLock()` in `abort()`. Java 21 has **zero built-in FFT API**. | Replaced misclassifications with **explicit Track A choice**: **Opt 2A** (bespoke Pure Java baseline `SOF0` decoder, strict `0` JNI) OR **Opt 2B** (explicit policy exception permitting *only* JDK-bundled `libjavajpeg` pinned directly to `JPEGImageReaderSpi` + same-thread `IIOReadProgressListener.abort()`). Clarified 2D FFT / SSIM / optical flow are **custom Pure Java** (or optional `JTransforms`). | **Human choice required at Gate 0:** Opt 2A (`0` JNI Pure Java) vs Opt 2B (pinned JDK `libjavajpeg` exception). |
| **`F03`: Pattern B Signing Oracle Resistance** | Proposed `signStreamVerificationPayload(byte[] canonicalStreamPayload, int keyVersion)` checking only prefix bytes `[0..34]`, leaving bytes `[35..N]` unvalidated. | Checking only a prefix of a caller-supplied `byte[]` leaves an **internal raw byte-array signing oracle** surface inside `PadProvenanceKeyRegistry.java`. | Eliminated all `byte[]` payload signing methods permanently; upgraded to **`Pattern B-Typed`**: additive JDK-only `StreamEvidenceSigningPayload` record + typed `signStreamVerification` / `verifyStreamVerificationSignature` building exact canonical bytes inside `PadProvenanceKeyRegistry`. | Requires human sign-off on narrow **`Pattern B-Typed`** Stage 4.2 exception (~65 LOC additive on `PadProvenanceKeyRegistry.java`; zero Stage 4.3 DTO imports or existing-method edits). |
| **`F04`: Multi-Instance Tenant Concurrency** | Stated in-memory `Semaphore(4)`, `min(16, 2 * cores)`, and queue `50` enforce a global `4` concurrent stream limit per tenant across cluster. | In-memory `Semaphore` and `ThreadPoolExecutor` are **per JVM instance only**; an $M$-pod cluster permits $4 \times M$ concurrent streams per tenant. | Clarified `pad-evaluator-pool` and queue `50` as per-instance resource bounds; specified PostgreSQL 16 **`pad_stream_concurrency_leases`** (`V9`) using `pg_advisory_xact_lock`, `clock_timestamp()`, `5,000 ms` TTL crash recovery, and fail-closed `429`/`503`. | Approves adding `pad_stream_concurrency_leases` table to additive `V9` migration (zero Redis needed). |

---

## 2. `F01` — Domain Separator Byte Count & Canonical Binary Framing Verification

### 2.1 Independent ASCII / UTF-8 Length Proof
The Stage 4.3 domain separator string `"UMD-ID-STREAM-VERIFICATION-V1"` decomposes character-by-character as purely 7-bit printable US-ASCII (`U+002D..U+0056`), giving identical byte length in `US-ASCII` and `UTF-8`:

| Segment | `"UMD"` | `"-"` | `"ID"` | `"-"` | `"STREAM"` | `"-"` | `"VERIFICATION"` | `"-"` | `"V1"` | **Total** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Byte Count** | `3` | `1` | `2` | `1` | `6` | `1` | `12` | `1` | `2` | **`29` bytes** |

* **Verified 4-Byte Big-Endian Length Prefix:** `0x0000001D` (`29` signed 32-bit Big-Endian integer).
* **Exact 29-Byte ASCII/UTF-8 Hex:** `554d442d49442d53545245414d2d564552494649434154494f4e2d5631`.
* **Verified via Runtime Command Output:** `DOMAIN_LEN=29`. All prior references citing `27` ASCII bytes have been corrected across all Stage 4.3 specification, readiness, and Gate 0 documents.
* **Stage 4.2 Unchanged Guarantee:** Frozen Stage 4.2 `PadProvenanceKeyRegistry.signAssessment` / `verifyProvenance` and `PadProvenanceAadCodec` (`UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2`, `UMD-ID-KEY-AAD-V2`) remain **100% unchanged** (`buildCanonicalBinaryPayload` L775–818 untouched).

### 2.2 Complete 19-Token Canonical Framing Specification (`ByteOrder.BIG_ENDIAN`)

Why `19` tokens instead of `18`? Original `STREAM_VERIFICATION_SPECIFICATION.md` §6.3 grouped `providerId` and `providerVersion` together on bullet #10. Because length-prefixed serialization encodes each string separately with its own 4-byte length prefix, the exact ordered byte stream comprises **19 canonical tokens**: **2 framing header tokens** + **17 typed stream evidence fields**.

| Order | Token Name | Wire Encoding & Byte Order | Validation Rules & Bounds | Exact Byte Size |
| :---: | :--- | :--- | :--- | :---: |
| **1** | `domainSeparator` | 4B Big-Endian `int` (`29` = `0x0000001D`) + 29B ASCII bytes `"UMD-ID-STREAM-VERIFICATION-V1"` | Fixed compile-time constant inside `PadProvenanceKeyRegistry`. Caller cannot supply. | `33` |
| **2** | `aadFormatVersion` | 4B Big-Endian `int` (`1` = `0x00000001`) | Fixed constant `1`. Caller cannot supply. | `4` |
| **3** | `streamEvidenceId` | 16B raw UUID: `msb` (8B BE `long`) + `lsb` (8B BE `long`) | Non-null `UUID` required. | `16` |
| **4** | `tenantId` | 16B raw UUID (`msb` + `lsb`, BE) | Non-null `UUID` required. | `16` |
| **5** | `projectId` | 16B raw UUID (`msb` + `lsb`, BE) | Non-null `UUID` required. | `16` |
| **6** | `userId` | 16B raw UUID (`msb` + `lsb`, BE) | Nullable (`0L, 0L` = 16 zero bytes when unassigned; note Stage 4.3 JWT routes enforce non-null authenticated user). | `16` |
| **7** | `ceremonyId` | 16B raw UUID (`msb` + `lsb`, BE) | Non-null `UUID` required. | `16` |
| **8** | `sessionId` | 4B BE `int` byte-length $L_s$ + $L_s$ UTF-8 bytes | Non-null, $1 \le L_s \le 128$ UTF-8 bytes (`String` encoded directly with `UTF_8`, no null/control bytes). | `4 + [1..128]` |
| **9** | `challengeReferenceHash` | 4B BE `int` byte-length (`64`) + 64 ASCII bytes | Non-null exact SHA-256 lowercase hex digest of wire challenge token: regex `^[0-9a-f]{64}$`. | `4 + 64 = 68` |
| **10** | `providerId` | 4B BE `int` byte-length $L_p$ + $L_p$ UTF-8 bytes | Non-null, $1 \le L_p \le 128$ UTF-8 bytes. | `4 + [1..128]` |
| **11** | `providerVersion` | 4B BE `int` byte-length $L_v$ + $L_v$ UTF-8 bytes | Non-null, $1 \le L_v \le 64$ UTF-8 bytes. | `4 + [1..64]` |
| **12** | `integrityStatusOrdinal` | 4B BE `int` | Explicit frozen enum mapping: `0=STREAM_VERIFIED`, `1=STREAM_INTEGRITY_UNVERIFIED`, `2=STREAM_QUALITY_DEGRADED`, `3=STREAM_EXPIRED`. Reject outside `[0, 3]`. | `4` |
| **13** | `verifiedFrameRateFps` | 8B BE IEEE-754 `double` (`Double.doubleToRawLongBits`) | Must satisfy `Double.isFinite(v) && v >= 0.0`. Canonicalizes `-0.0` (`0x8000000000000000L`) to `+0.0` (`0x0000000000000000L`). | `8` |
| **14** | `exactDuplicateCount` | 4B BE `int` | Must satisfy `exactDuplicateCount >= 0`. | `4` |
| **15** | `maxTimestampGapMs` | 8B BE `long` | Must satisfy `maxTimestampGapMs >= 0L`. | `8` |
| **16** | `minTimestampDeltaMs` | 8B BE `long` | Must satisfy `minTimestampDeltaMs >= 0L`. | `8` |
| **17** | `perceptualFrozenRatio` | 8B BE IEEE-754 `double` (`Double.doubleToRawLongBits`) | Must satisfy `Double.isFinite(v) && v >= 0.0 && v <= 1.0`. Canonicalizes `-0.0` to `+0.0`. | `8` |
| **18** | `serverReceiptTimestampMs` | 8B BE `long` (`Instant.toEpochMilli()`) | Non-null `Instant`, UTC **millisecond** epoch precision (`>= 0L`). *(Distinct from Stage 4.2 assessment second-precision timestamp).* | `8` |
| **19** | `keyVersion` | 4B BE `int` | Key version resolved from `PadProvenanceKeyRegistry`, must satisfy `keyVersion >= 1`. | `4` |

* **Exact Buffer Sizing & Anti-Trailing-Byte Invariant:** Total serialized byte size lies strictly within **`[246, 562]` bytes** under the UTF-8 byte caps above (minimum: `33 + 4 + 80 + 5 + 68 + 5 + 5 + 4 + 8 + 4 + 8 + 8 + 8 + 8 + 4 = 246` bytes; maximum: `246 + (128-1) + (128-1) + (64-1) = 562` bytes). `ByteBuffer.allocate(exactLength).order(ByteOrder.BIG_ENDIAN)` writes every field sequentially and asserts `!buffer.hasRemaining()` (and any canonical decoder checks exact byte consumption `!buffer.hasRemaining()` + upper bound `<= 2048`), deterministically rejecting truncated, oversized, reordered, duplicated, or trailing-byte payloads.

### 2.3 Reproducible Cross-Language Deterministic Test Vector (KAT)

All bytes, offsets, SHA-256 hash, derived subkey, and HMAC-SHA256 tag below were directly generated and observed by executing the Big-Endian reference script (`SHA-256` & `HMAC-SHA256` over synthetic test secret `0x00..0x1f`, 32 bytes — **strictly for cross-language unit test verification, never used in production**):

#### Vector Input Fields
* `domainSeparator`: `"UMD-ID-STREAM-VERIFICATION-V1"` (`29` bytes) | `aadFormatVersion`: `1`
* `streamEvidenceId`: `11111111-2222-3333-4444-555555555555`
* `tenantId`: `aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee`
* `projectId`: `12345678-90ab-cdef-1234-567890abcdef`
* `userId`: `fedcba98-7654-3210-fedc-ba9876543210`
* `ceremonyId`: `99999999-8888-7777-6666-444444444444`
* `sessionId`: `"sess-stage43-0001"` (`17` bytes)
* `challengeReferenceHash`: `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"` (`64` `'a'`s, `64` bytes)
* `providerId`: `"uz.umd.pad.stream-verifier.v1"` (`29` bytes)
* `providerVersion`: `"1.0.0"` (`5` bytes)
* `integrityStatusOrdinal`: `0` (`STREAM_VERIFIED`) | `verifiedFrameRateFps`: `15.0` (`0x402e000000000000`)
* `exactDuplicateCount`: `0` | `maxTimestampGapMs`: `120` | `minTimestampDeltaMs`: `62`
* `perceptualFrozenRatio`: `0.0` (`0x0000000000000000`)
* `serverReceiptTimestampMs`: `1764096000123` (`2025-11-25T18:40:00.123Z`, `0x0000019abc50c07b`)
* `keyVersion`: `1` (`0x00000001`)

#### Observed Canonical Framing & Cryptographic Outputs
* **Exact Framed Payload Length:** **`300` bytes** (`33 + 4 + 80 + 21 + 68 + 33 + 9 + 4 + 8 + 4 + 8 + 8 + 8 + 8 + 4 = 300`).
* **Header Bytes `[0..36]` (37 B):** `0000001d554d442d49442d53545245414d2d564552494649434154494f4e2d563100000001`
* **Full Canonical Framed Bytes (Hex, 300 B):**
  ```text
  0000001d554d442d49442d53545245414d2d564552494649434154494f4e2d56
  310000000111111111222233334444555555555555aaaaaaaabbbbccccddddee
  eeeeeeeeee1234567890abcdef1234567890abcdeffedcba9876543210fedcba
  98765432109999999988887777666644444444444400000011736573732d7374
  61676534332d3030303100000040616161616161616161616161616161616161
  6161616161616161616161616161616161616161616161616161616161616161
  61616161616161616161616161610000001d757a2e756d642e7061642e737472
  65616d2d76657269666965722e763100000005312e302e3000000000402e0000
  00000000000000000000000000000078000000000000003e0000000000000000
  0000019abc50c07b00000001
  ```
* **SHA-256 of Canonical 300B Payload:** `350ce4b14e91915dabc274c780e68866ef9ca71870d9e68bc4e8c404f8557075`
* **KAT Test `entry.secretBytes()`:** `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
* **Derived Stream Subkey `HMAC-SHA256(entrySecret, STREAM_V1_DOMAIN_BYTES)`:** `9b6f6d6e4d051290fee38d79bd8dd310711f94cb29fccc0a799dc8f70d9eaca3`
* **Expected `HMAC-SHA256(streamSubkey, canonicalPayload)`:** `dff7db12cf3031bd9daa66898c0b02de0927703eec414eb088fff212b195c206`

*(Negative test cases in Java/Python/Go MUST additionally assert rejection of: empty/`null` UUIDs except `userId`, uppercase hex in `challengeReferenceHash`, `NaN`/`Infinity`, `-0.0` bitwise mismatch, `integrityStatusOrdinal == 4`, negative counts/deltas, truncated `len - 1`, and appended trailing byte `len + 1`).*

---

## 3. `F02` — Actual JPEG Decoder Native/JNI Boundary & DSP Dependency Audit

### 3.1 Observed OpenJDK 21 Bytecode Evidence (`javap`)
Prior Gate 0 tables labeled `javax.imageio.ImageIO` / `JPEGImageReader` as `JDK built-in` alongside `"Zero native/JNI dependencies in the authentication JVM"`. Direct bytecode disassembly (`javap -p` and `javap -c -p`) against the host `OpenJDK 21.0.13.0.2` runtime proves that assumption is **false**:

1. **Native Library Load:** `com.sun.imageio.plugins.jpeg.JPEGImageReader$1.run()` explicitly calls `java/lang/System.loadLibrary("javajpeg")`.
2. **Unmanaged C Heap & Native Pointer State:** `com.sun.imageio.plugins.jpeg.JPEGImageReader` holds `private long structPointer`, `private sun.java2d.DisposerRecord disposerRecord`, and `private java.lang.Thread theThread`, and declares **11 `native` JNI methods** (`initReaderIDs`, `initJPEGImageReader`, `setSource`, `readImageHeader`, `setOutColorSpace`, `readImage`, `clearNativeReadAbortFlag`, `abortRead`, `resetLibraryState`, `resetReader`, `disposeReader`).
3. **Cross-Thread Abort Constraint (`setThreadLock()`):** `JPEGImageReader` invokes `setThreadLock()` on entry and `clearThreadLock()` on exit. Bytecode inspection shows `abort()` checks locking thread ownership — calling `reader.abort()` asynchronously from an HTTP timeout watcher thread throws **`IllegalStateException`** rather than halting decode! Synchronous abort works *only* inside `IIOReadProgressListener` callbacks executing on the decoding thread itself, while blocked native calls inside `readImage()` ignore `Thread.interrupt()`.
4. **Classpath `ImageIO` SPI Hijacking Risk:** Calling generic `ImageIO.getImageReadersByFormatName("JPEG")` queries the global mutable `IIORegistry` classpath scanner, allowing any future SPI JAR (including third-party native ImageIO plugins) to intercept JPEG decoding unexpectedly.
5. **Contrast with PNG (`PNGImageReader`):** `javap -p com.sun.imageio.plugins.png.PNGImageReader` shows zero `structPointer` and zero native JNI methods (Pure Java via `java.util.zip.Inflater`), though Track A mandates JPEG/MJPEG streaming for camera bursts rather than PNG payloads.
6. **Java 21 Has Zero Built-In FFT API:** Neither `java.lang.Math` nor any other JDK 21 standard package provides FFT transforms. Track A 2D FFT, SSIM/NCC, sparse Lucas-Kanade/homography optical flow, and $YCbCr$ photometric analyzers are **custom Pure Java implementations** written cleanly over primitive arrays (`double[]` / `byte[]`) — OR `com.github.wendykierp:JTransforms` ONLY if separately approved as a Pure Java external Maven JAR.

### 3.2 Two Mutually Exclusive Track A JPEG Options (For Human Selection at Gate 0)

| Evaluation Criterion | **Option 2A: Strict Zero-JNI Pure Java Baseline `SOF0` Decoder** *(Default Aligned with Strict No-JNI Policy)* | **Option 2B: Explicit Policy Exception Permitting ONLY Pinned JDK `libjavajpeg`** |
| :--- | :--- | :--- |
| **Native JNI Surface** | **Strict Zero (`0` JNI, `0` `System.loadLibrary`, `0` native C heap).** | Uses OpenJDK-bundled `libjavajpeg` **ONLY**; policy explicitly amended from `"Zero Native/JNI"` to `"Zero Third-Party Native/JNI — Permit ONLY Pinned JDK libjavajpeg"`. |
| **Engineering Scope** | Bespoke Pure Java ITU-T T.81 Baseline DCT (`SOF0`) 8-bit YCbCr JPEG decoder (`~600–900` LOC: marker parser + Huffman table + IDCT + YCbCr->RGB) OR separately vetted pure-Java Apache/MIT JPEG JAR. | Minimal wrapper (`~120 LOC`): explicitly constructs **`new com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi().createReaderInstance()`** (bypassing `IIORegistry` classpath hijackers), preceded by Pure Java `SOF0` marker pre-validator. |
| **Timeout / Abort Semantics** | Checks `Thread.currentThread().isInterrupted()` cleanly at every 8x8 MCU block — true cooperative JVM cancellation in microseconds. | Cannot cancel blocked C `readImage()` cross-thread (`IllegalStateException` on `setThreadLock()`); uses same-thread `IIOReadProgressListener.abort()` + `try { ... } finally { reader.dispose(); }`. |
| **Container Memory Safety** | Zero C heap allocations; writes straight into fixed `BufferLease` `byte[2_764_800]` RGB array. | Requires pre-decode marker cap + `ImageReadParam.setDestination(...)` + deterministic `reader.dispose()` in `finally` to reclaim native `structPointer` without waiting for `DisposerRecord` GC. |
| **Recommended Role** | Choose **Opt 2A** if strict **zero-JNI** invariant in the auth JVM is non-negotiable. | Choose **Opt 2B** if avoiding bespoke JPEG Huffman/IDCT codec implementation/maintenance risk is preferred and JDK-bundled `libjavajpeg` under explicit `SOF0` hardening + pinned SPI is acceptable. |

---

## 4. `F03` — Pattern B-Typed: Zero-Oracle Cryptographic Interface Specification

### 4.1 Why the Previous Pattern B `byte[]` Interface Was Rejected
The prior Gate 0 draft exposed:
`public byte[] signStreamVerificationPayload(byte[] canonicalStreamPayload, int keyVersion)`
with prefix validation checking only `[0..34]` (length prefix + domain string + format version). Every byte from index `35` to `4095` remained an arbitrary caller-supplied `byte[]`, turning `PadProvenanceKeyRegistry` into an **internal byte-array signing oracle** capable of minting valid HMAC signatures under `UMD-ID-STREAM-VERIFICATION-V1` over arbitrary malformed/unstructured bytes.

### 4.2 Final Oracle-Free **`Pattern B-Typed`** Contract (`PadProvenanceKeyRegistry.java`)
Raw `byte[]` payload parameters are **eliminated completely**:

```java
// Additive JDK-only value record & typed methods on PadProvenanceKeyRegistry (Stage 4.2 additive exception — NOT YET AUTHORIZED):
public record StreamEvidenceSigningPayload(
    UUID streamEvidenceId,
    UUID tenantId,
    UUID projectId,
    UUID userId,                   // nullable -> serialized deterministically as 16 zero bytes
    UUID ceremonyId,
    String sessionId,              // UTF-8 [1..128]
    String challengeReferenceHash, // exact regex ^[0-9a-f]{64}$
    String providerId,             // UTF-8 [1..128]
    String providerVersion,        // UTF-8 [1..64]
    int integrityStatusOrdinal,    // strict range [0..3]
    double verifiedFrameRateFps,   // Double.isFinite && >= 0.0 (-0.0 -> +0.0)
    int exactDuplicateCount,       // >= 0
    long maxTimestampGapMs,        // >= 0L
    long minTimestampDeltaMs,      // >= 0L
    double perceptualFrozenRatio,  // Double.isFinite && [0.0, 1.0] (-0.0 -> +0.0)
    Instant serverReceiptTimestamp // non-null, UTC epoch-ms >= 0L
) {}

public record StreamVerificationSignature(int keyVersion, byte[] hmacSha256) {}

public int getActiveStreamKeyVersion()
public StreamVerificationSignature signStreamVerification(StreamEvidenceSigningPayload claims)
public boolean verifyStreamVerificationSignature(StreamEvidenceSigningPayload claims, byte[] expectedSignature, int keyVersion)
```

#### Security Guarantees Preserved
1. **No Raw Key Leakage:** `entry.secretBytes()` and transient derived `streamSubkey` (`computeHmac(entry.secretBytes(), STREAM_V1_DOMAIN_BYTES)`) stay strictly inside `PadProvenanceKeyRegistry`; `streamSubkey` is wiped with `Arrays.fill((byte) 0)` in `finally`. `decryptKeyMaterial` stays non-public/never called externally.
2. **Zero Signing Oracle:** Caller cannot specify a domain string, hash/HMAC algorithm, `aadFormatVersion`, `keyVersion` mismatch on signing, or arbitrary payload tail bytes (`!buffer.hasRemaining()` enforced inside registry over `ByteBuffer.allocate(exactLen)`).
3. **Zero Stage 4.3 Coupling:** `StreamEvidenceSigningPayload` imports only standard JDK classes (`java.util.*`, `java.time.Instant`). Zero imports of Stage 4.3 DTOs, entities, or repositories enter `PadProvenanceKeyRegistry.java`; zero constructor changes touch existing Stage 4.2 unit tests.
4. **Full Lifecycle & Atomic Replay:** `signStreamVerification` strictly requires `KeyState.ACTIVE`; `verifyStreamVerificationSignature` allows `ACTIVE` or non-expired `OVERLAP_VERIFY_ONLY`, fails closed on `REVOKED`/`RETIRED`/`null`, compares MACs via `MessageDigest.isEqual`, and executes **before** `StreamProvenanceService` runs `INSERT INTO stream_consumed_evidence (...) ON CONFLICT (stream_evidence_id) DO NOTHING` (`V9`). Note upstream callers (`StreamProvenanceService` / `Stage43PadChallengeAdapter`) MUST verify JWT authentication, `TenantContext` constant-time tenant/project binding, non-null `userId`, and challenge ownership prior to issuing or trusting claims.

---

## 5. `F04` — Multi-Instance Concurrency & Distributed PostgreSQL Quota Architecture

### 5.1 Clarification of Per-Instance vs. Cluster-Global Bounds
Previous documents ambiguously wrote that `ConcurrentHashMap<UUID, Semaphore(4)>` + `pad-evaluator-pool` (`min(16, 2 * cores)`, queue `50`) cap concurrency `"globally"`. Verified Java execution semantics establish:
* `ConcurrentHashMap<UUID, Semaphore(4)>` and `ThreadPoolExecutor` (`min(16, 2 * cores)`, `ArrayBlockingQueue<>(50)`) operate **strictly per application JVM instance (per pod)**.
* Across $M$ horizontally scaled pods behind a load balancer, a per-instance `Semaphore(4)` allows $4 \times M$ concurrent stream evaluations for a single abusive tenant.

### 5.2 Architecture-Compatible Distributed Tenant Quota (`PostgreSQL 16` in `V9`)
Because `pom.xml` deploys PostgreSQL 16 + Flyway (`V1`–`V8`) and includes **zero Redis / distributed cache infrastructure**, distributed tenant concurrency enforcement MUST reside cleanly in **PostgreSQL 16** via additive migration `V9`:

```sql
-- Additive inside V9__stage_4_3_stream_verification.sql (NOT YET AUTHORIZED):
CREATE TABLE pad_stream_concurrency_leases (
    lease_id       UUID PRIMARY KEY,
    tenant_id      UUID NOT NULL,
    instance_id    VARCHAR(128) NOT NULL,
    acquired_at_db TIMESTAMPTZ NOT NULL,
    expires_at_db  TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_pad_stream_leases_tenant_exp
    ON pad_stream_concurrency_leases (tenant_id, expires_at_db);
```

#### Atomic Acquisition, Crash Recovery, Fairness & Fail-Closed Lifecycle
1. **Per-Tenant Serialization (`Propagation.REQUIRES_NEW`):** Executes `SELECT pg_advisory_xact_lock(43, hashtext(CAST(:tenantId AS TEXT)))`. Tenant B acquires/releases independently without blocking behind Tenant A (**strict cross-tenant fairness**).
2. **Stale Crash Lease Purge (`clock_timestamp()`):** `DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = :tenantId AND expires_at_db <= clock_timestamp()`. Any lease orphaned by a crashed/killed JVM pod self-heals automatically upon TTL expiry (`5,000 ms` default TTL $> 1,500\text{ ms}$ HTTP deadline).
3. **Capacity Check & Grant (`max 4` Global Cap):** `SELECT COUNT(*) FROM pad_stream_concurrency_leases WHERE tenant_id = :tenantId`. If `count >= 4`, fail closed immediately with **`HTTP 429` (`TENANT_CONCURRENCY_LIMIT_EXCEEDED`)** before touching `pad-evaluator-pool` or decoding bytes. Otherwise insert lease row with `acquired_at_db = clock_timestamp()` and `expires_at_db = clock_timestamp() + INTERVAL '5000 milliseconds'`.
4. **Deterministic Normal Release:** When stream evaluation completes cleanly (or returns on interrupt), `finally` executes an independent `REQUIRES_NEW` `DELETE FROM pad_stream_concurrency_leases WHERE lease_id = :leaseId`. (If a worker stalls inside uninterruptible C I/O past `1500 ms`, the lease either clears when the worker exits or expires automatically at `5,000 ms`).
5. **Fail-Closed DB Unavailability Policy:** If the lease acquisition transaction fails (`DataAccessException` / DB connection timeout), **NEVER degrade open** to permissive execution — reject immediately with **`HTTP 503 SERVICE UNAVAILABLE` (`PROVIDER_UNAVAILABLE`)**.
6. **Per-Instance CPU/Memory Guard Retained:** Each pod still executes stream decode/DSP inside its local bounded `pad-evaluator-pool` (`min(16, 2 * cores)` threads, `ArrayBlockingQueue(50)` -> **`503`**), preventing local JVM memory/CPU exhaustion even when multiple small tenants hit the same pod.

---

## 6. Consolidated Documentation Fixes Applied (Consistency Matrix)

Every inconsistency flagged by `F01`–`F04` was propagated consistently across all core specs, readiness artifacts, and Gate 0 documents:

* [PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_STREAM_VERIFICATION_SPECIFICATION.md): Updated §6.3 domain length `27 -> 29` ASCII bytes; split item #10 (`providerId` / `providerVersion`) into **19 ordered canonical tokens** (`2` header + `17` evidence fields); noted IEEE-754 `-0.0` normalization and 64-char hex digest.
* [PHASE_4_STAGE_4_3_PROVIDER_CONTRACTS.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_PROVIDER_CONTRACTS.md), [TARGETED_REMEDIATION_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_TARGETED_REMEDIATION_REPORT.md), [FINAL_ACCEPTANCE_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_FINAL_ACCEPTANCE_AUDIT.md): Synchronized `29 ASCII bytes` and `19-token` framing while preserving Stage 4.2 unchanged.
* [IMPLEMENTATION_READINESS_PLAN.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_IMPLEMENTATION_READINESS_PLAN.md), [IMPLEMENTATION_FILE_IMPACT_MATRIX.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_IMPLEMENTATION_FILE_IMPACT_MATRIX.md), [IMPLEMENTATION_READINESS_AUDIT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_IMPLEMENTATION_READINESS_AUDIT.md), [IMPLEMENTATION_RISK_REGISTER.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_IMPLEMENTATION_RISK_REGISTER.md): Updated `29B` / `19-token` framing, Pattern B-Typed oracle elimination, JDK `libjavajpeg` vs Pure Java `SOF0` boundary, custom FFT clarification, and PostgreSQL cluster lease `V9` scope.
* [GATE_0_ARCHITECTURE_DECISIONS.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_ARCHITECTURE_DECISIONS.md), [GATE_0_SECURITY_IMPACT_ASSESSMENT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_SECURITY_IMPACT_ASSESSMENT.md), [GATE_0_API_AND_DATA_CONTRACT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_API_AND_DATA_CONTRACT.md), [GATE_0_FINAL_RECOMMENDATION.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_RECOMMENDATION.md), [GATE_0_FINAL_DECISION_RECORD.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_DECISION_RECORD.md), [GATE_0_SECURITY_CLOSURE_REPORT.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_SECURITY_CLOSURE_REPORT.md), [GATE_0_FINAL_APPROVAL_CHECKLIST.md](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/PHASE_4_STAGE_4_3_GATE_0_FINAL_APPROVAL_CHECKLIST.md): Removed draft note, unified `DEC-G0-01` (`Opt 2A` vs `Opt 2B`), `DEC-G0-02` (`Pattern B-Typed`), `DEC-G0-05` (`pad_stream_concurrency_leases` in `V9`), and verdict.

---

## 7. Remaining Limitations & Required Human Approvals Prior to Implementation

1. **Track A JPEG Decoder Choice Required (`F02` / `DEC-G0-01`):** Human security/architecture approval must select **Option 2A** (bespoke Pure Java `SOF0` decoder — strict `0` JNI) OR **Option 2B** (explicit policy exception permitting *only* pinned JDK-bundled `libjavajpeg` `JPEGImageReaderSpi` — zero third-party JNI).
2. **Stage 4.2 Additive Exception Pending Authorization (`F03` / `DEC-G0-02`):** Pattern B-Typed (~65 LOC additive typed `StreamEvidenceSigningPayload` + 3 typed methods in `PadProvenanceKeyRegistry.java`) remains **NOT YET AUTHORIZED** until explicit human sign-off.
3. **Additive `V9` Flyway Migration Pending Authorization (`V9`):** Creates 3 non-binary metadata/coordination tables (`stream_consumed_evidence`, `pad_stream_ceremonies`, `pad_stream_concurrency_leases`; zero `BYTEA`/`BLOB` columns); `V1`–`V8` checksums remain untouched.
4. **Empirical Calibration & Runtime Measurements Deferred:** Track A keeps `calibratedProbability = null` and avoids asserting measured JFR memory (`~9.99–12.08 MB` calculated/estimated projection) or latency SLA numbers prior to Step 8 JFR load testing.
5. **Strictly Excluded Scopes:** `allow_face_standalone = false` stays immutable; Stage 4.4, Stage 4.5, Passkey flows, `/api/v1/face/*`, and `frontend/*` remain completely outside Stage 4.3 Track A authorization.

---

## 8. Read-Only Audit & Final Gate 0 Verdict

* **Production Java / TypeScript / SQL / Config / Dependency Edits:** **0**.
* **Test Files Modified:** **0**.
* **Cloud / Runtime Infrastructure Changes:** **0**.

```text
================================================================================
         STAGE 4.3 GATE 0 — FINAL TECHNICAL VERIFICATION COMPLETE
================================================================================
  Verification Verdict:  GATE 0 TECHNICAL VERIFICATION PASSED — AWAITING HUMAN APPROVAL
  Execution Mode:        STRICT READ-ONLY (Zero Code / SQL / Config Modified)
  Items Closed (F01-F04):29B Domain + 19-Token KAT | Opt 2A/2B JPEG | Pattern B-Typed | V9 Leases
  Pending Human Sign-Off:DEC-G0-01 (Opt 2A vs 2B) + DEC-G0-02 (Pattern B-Typed Waiver) + V9
  Frozen Baselines:      Phase 0–3 FROZEN, Stage 4.1 FROZEN, Stage 4.2 FROZEN
  Biometric Policy Gate: allow_face_standalone = false (UNCONDITIONALLY ENFORCED)
================================================================================
```
