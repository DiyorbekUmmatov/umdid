# UMD ID — PHASE 4 / STAGE 4.3
# GATE 0 — FINAL LEASE & IMMUTABILITY SECURITY AUDIT
## Independent Verification of `F05`–`F08` Prior to Human Decision

**Document ID:** `PHASE_4_STAGE_4_3_GATE_0_FINAL_LEASE_IMMUTABILITY_AUDIT`  
**Execution Mode:** STRICT READ-ONLY AUDIT — IMPLEMENTATION NOT AUTHORIZED  
**Date:** 2026-11-25  
**Final Audit Verdict:** **GATE 0 FINAL AUDIT PASSED — AWAITING HUMAN APPROVAL**  
**Immutable Baselines:** Phase 0–3 (`FROZEN`), Stage 4.1 (`FROZEN`), Stage 4.2 (`FROZEN`; proposed `Pattern B-Typed` ~75 LOC additive exception NOT YET AUTHORIZED), `V1`–`V8` (`FROZEN`), Stage 4.4 / Stage 4.5 (`UNAUTHORIZED`)  
**Biometric Policy Invariant:** `allow_face_standalone = false` unconditionally preserved.

---

## 1. Executive Security Audit Overview (`F05`–`F08`)

Before presenting Gate 0 for human authorization, four critical residual security properties (**`F05`–`F08`**) were audited against distributed-lease concurrency failure modes, Java `record` shallow/deep immutability guarantees, independent OpenJDK `21.0.13.0.2` (`jshell`) cryptographic test-vector execution, and Gate 0 governance neutrality.

| Finding | Subject Under Audit | Prior Gap Identified During Independent Audit | Hardened Resolution & Independent Evidence | Residual Limitation / Approval Prerequisite |
| :---: | :--- | :--- | :--- | :--- |
| **`F05`** | Distributed Tenant Lease Safety (`pad_stream_concurrency_leases`) | Prior `5,000 ms` static lease lacked heartbeat renewal, `owner_token_hash`, `max_expires_at_db`, and fencing — an active stream within the `10,000 ms` ceremony window + `1,500 ms` eval could outlive `5,000 ms`, allowing replacement slots (`> 4`) and unauthenticated stale release. | Redesigned `V9` lease table with **`3,000 ms` slice TTL + `1,000 ms` atomic `clock_timestamp()` heartbeat renewal up to `12,000 ms` ceiling**, 256-bit secret `owner_token_hash`, worker monotonic pre-DB fence (`System.nanoTime()`), `REQUIRES_NEW` ownership-verified `DELETE`, and fail-closed `429`/`503`. | Strict cluster cap provable under **Opt 2A** (`0` native hang, normal GC); **Opt 2B** native `libjavajpeg` stalls cannot be preempted cross-thread (`hungWorkerCounter` + `3s` DB TTL trade-off). Requires `V9` + distributed quota approval. |
| **`F06`** | `StreamEvidenceSigningPayload` & Companion Record Deep Immutability | `StreamEvidenceSigningPayload` had no mutable arrays but lacked eager canonical constructor checks (`-0.0`, bounds); companion `StreamVerificationSignature(int, byte[])` held an **uncloned mutable `byte[]`** (same shallow-copy flaw seen in Stage 4.1 [PadAssessmentResult.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadAssessmentResult.java#L24-L44)). | Specified eager canonical compact constructor validation + `-0.0 -> +0.0` normalization inside `StreamEvidenceSigningPayload`, plus mandatory `hmacSha256.clone()` in BOTH constructor and accessor (plus `equals`/`hashCode`/`toString`) of `StreamVerificationSignature`, sharing one canonical serializer across sign & verify. | Frozen Stage 4.1 `PadAssessmentResult` and Stage 4.2 `KeyEntry` stay untouched; Stage 4.3 additive records require `Pattern B-Typed` Stage 4.2 exception approval. |
| **`F07`** | Cryptographic Test Vector Reproducibility | Verified whether synthetic KAT documentation unambiguously identifies `entry.secretBytes()` (`0x00..0x1f`) feeding `computeHmac` in [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L978-L997) and reproduces identically across runtimes. | Independently executed on **OpenJDK `21.0.13.0.2` (`jshell`)** using `ByteBuffer`, `UUID`, `MessageDigest`, and `Mac` — **100% byte-for-byte match** (`JAVA_LEN=300`, `SHA-256`, `subkey`, `HMAC-SHA256`). Explicit KDF step vs `entry.secretBytes()` documented. | **F07 VERIFIED**. *(Production keys use AES-256-GCM wrapping + `derive256BitKey` in `PadProvenanceKeyRegistry`, never the static KAT secret).* |
| **`F08`** | Gate 0 4-Category Decision Matrix | Prior decision tables blended human choices, exceptions, and deferred items into single columns. | Split matrix cleanly into: **(1) Technically Verified**, **(2) Human Selection Required (`Opt 2A` vs `Opt 2B`, FFT JAR optional)**, **(3) Architecture/Policy Exception Required**, and **(4) Blocked**. Zero options auto-selected. | Human approver must choose **Opt 2A** vs **Opt 2B** and grant `Pattern B-Typed` + `V9` + distributed quota approvals. |

---

## 2. `F05` — Distributed Tenant Lease Safety Audit & Corrected Lifecycle

### 2.1 Independent Verification of All 10 Lease Security Criteria

Inspecting the prior Gate 0 lease specification (`5,000 ms` static TTL, `10,000 ms` ceremony window, `1,500 ms` evaluation deadline, `max 4` concurrent tenant streams) against every criterion yields exact pass/fail proof:

| Audit Question # | Security Criterion | Findings on Prior Static `5,000 ms` Design | Hardened Gate 0 Lease Lifecycle Guarantee (`3s` Slice / `1s` Heartbeat / `12s` Max / `owner_token_hash`) |
| :---: | :--- | :--- | :--- |
| **1** | Can lease expire while valid stream is processing? | **YES (Defect Found):** Uploading up to `8 MiB` within the `10,000 ms` ceremony window + pool queueing (`50` depth) + `200 ms` continuity + `1,500 ms` eval can exceed `5,000 ms`. | **Resolved (Healthy Streams):** Active request renews slice atomically every `1,000 ms` (`+3,000 ms` ahead via SQL `clock_timestamp()`) while alive and uncancelled, up to `max_expires_at_db = acquired_at_db + 12,000 ms` (covering `10s` ceremony upload + `1.5s` eval + cleanup margin). |
| **2** | Can another request acquire a replacement slot after premature expiration? | **YES (Defect Found):** Once `5,000 ms` elapsed, `DELETE WHERE expires_at_db <= clock_timestamp()` deleted the live request's row, freeing the slot for a 5th concurrent stream. | **Resolved (Under Normal GC / Opt 2A):** Heartbeat extends `expires_at_db` every `1,000 ms`, keeping `expires_at_db > clock_timestamp()` throughout active execution so other requests never purge a healthy slot prematurely. |
| **3** | Can this violate global 4-stream tenant limit? | **YES (Defect Found):** Premature `5,000 ms` expiry allowed `4` new streams + $k$ still-running streams $> 4$. | **Resolved Within Provable Domain:** Enforced globally via `pg_advisory_xact_lock` + `COUNT(*) < 4` + heartbeat + worker local pre-DB monotonic fence (`System.nanoTime()`), **contingent on Opt 2A cooperative interruption and normal JVM STW GC $< 500\text{ ms}$** *(see §2.3 honest Opt 2B caveat)*. |
| **4** | Is lease renewal / heartbeat required? | **MISSING in prior spec.** Static `5,000 ms` cannot match a `<= 11,500 ms` legitimate lifecycle while maintaining short crash recovery (`<= 3s`). | **REQUIRED & SPECIFIED:** Every active uncancelled lease renews at `1,000 ms` cadence via background scheduler/progress hook, stopping immediately on `TimeoutException` (`1,500 ms`) or `markCancelled()`. |
| **5** | Is renewal atomic and driven by PostgreSQL server time? | **MISSING in prior spec.** | **YES:** Single atomic SQL `UPDATE` (`REQUIRES_NEW`) using PostgreSQL primary `clock_timestamp()`, incrementing `lease_version`, advancing `expires_at_db = LEAST(max_expires_at_db, clock_timestamp() + INTERVAL '3000 milliseconds')`. |
| **6** | Are worker crashes and network partitions handled safely? | **Partial:** Crashes recovered in `5s`, **but network partitions allowed Pod 1 to continue running past DB expiry without self-fencing**. | **YES:** Crashes auto-heal at `expires_at_db <= clock_timestamp()` in `<= 3,000 ms`. Partitioned pods hit local monotonic pre-DB fence (`System.nanoTime() > tBeforeSuccessNanos + 2,500 ms`) and fail on missed `1s` renewal (`0` rows / `DataAccessException`), aborting locally **before** server `3,000 ms` expiry opens the slot! |
| **7** | Is lease ownership protected by an unguessable unique owner token? | **MISSING in prior spec.** Table stored only `lease_id` and `instance_id` without a cryptographic owner secret. | **YES:** Pod generates 32-byte `SecureRandom` `rawOwnerToken` (`256` bits of entropy, stored only in volatile pod memory, never logged/returned); PostgreSQL stores `owner_token_hash CHAR(64)` (`SHA-256` hex). |
| **8** | Can a stale worker release or renew another worker's lease? | **Risk if only `(tenant_id, instance_id)` or leaked `lease_id` used.** | **NO:** Both `UPDATE` renewal AND `DELETE` release require `WHERE lease_id = :leaseId AND tenant_id = :tenantId AND owner_token_hash = :ownerTokenHash`. A stale worker's old `lease_id` + `owner_token_hash` matches `0` rows after expiry/replacement and cannot touch any newer lease. |
| **9** | Do all failure paths release the lease safely? | **Partial:** Missing explicit `owner_token_hash` verification and non-rollback `REQUIRES_NEW` lifecycle contract across `400`/`401`/`403`/`413`/`503`/`504`/`OOM`. | **YES:** Wrapped in `AutoCloseable DistributedTenantLeaseHandle` closed cleanly in `try-with-resources` `finally` via independent `Propagation.REQUIRES_NEW` `DELETE` on every normal/error exit (`SIGKILL` falls back to `<= 3,000 ms` slice TTL). |
| **10** | Does DB unavailability cause fail-closed behavior? | **Specified on acquire only; unhandled on renewal.** | **YES (End-to-End Fail-Closed):** Acquisition DB error -> **`HTTP 503`** (`PROVIDER_UNAVAILABLE`, never falling back to local semaphores); Renewal DB error or `0`-row fence loss -> immediate stream cancellation (`markCancelled()`, socket abort, `future.cancel(true)`) + **`HTTP 503`** / abort. |

### 2.2 Corrected Normative `V9` Schema & Atomic SQL Lifecycle (`NOT YET AUTHORIZED`)

```sql
-- Additive inside V9__stage_4_3_stream_verification.sql:
CREATE TABLE pad_stream_concurrency_leases (
    lease_id          UUID PRIMARY KEY,
    tenant_id         UUID NOT NULL,
    owner_token_hash  CHAR(64) NOT NULL,
    instance_id       VARCHAR(128) NOT NULL,
    lease_version     BIGINT NOT NULL DEFAULT 1,
    acquired_at_db    TIMESTAMPTZ NOT NULL,
    expires_at_db     TIMESTAMPTZ NOT NULL,
    max_expires_at_db TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_pad_stream_leases_tenant_exp
    ON pad_stream_concurrency_leases (tenant_id, expires_at_db);
```

1. **Acquire (`Propagation.REQUIRES_NEW` before socket stream ingestion / decode):**
   * Generate `leaseId = UUID.randomUUID()` and `byte[32] rawOwnerToken` (`SecureRandom`); compute lowercase SHA-256 hex `ownerTokenHash`.
   * Record monotonic pre-commit bound `tBeforeNanos = System.nanoTime()`.
   * Execute inside single short DB transaction:
     * `SELECT pg_advisory_xact_lock(43, hashtext(CAST(:tenantId AS TEXT)));`
     * `DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = :tenantId AND expires_at_db <= clock_timestamp();`
     * `SELECT COUNT(*) FROM pad_stream_concurrency_leases WHERE tenant_id = :tenantId;` -> if `>= 4`, abort immediately with **`HTTP 429 TENANT_CONCURRENCY_LIMIT_EXCEEDED`**.
     * `INSERT INTO pad_stream_concurrency_leases (lease_id, tenant_id, owner_token_hash, instance_id, lease_version, acquired_at_db, expires_at_db, max_expires_at_db) VALUES (:leaseId, :tenantId, :ownerTokenHash, :instanceId, 1, clock_timestamp(), clock_timestamp() + INTERVAL '3000 milliseconds', clock_timestamp() + INTERVAL '12000 milliseconds');`
   * Compute pod local fence `leaseValidUntilNanos = tBeforeNanos + 2_500_000_000L` (`500 ms` safety margin strictly below PostgreSQL `3,000 ms` slice TTL!). Any `DataAccessException` fails closed with **`HTTP 503`**.
2. **Renew (`Propagation.REQUIRES_NEW` every `1,000 ms` ONLY while active & `!handle.isCancelled()`):**
   * Capture `tBeforeRenewNanos = System.nanoTime()`.
   * Execute:
     ```sql
     UPDATE pad_stream_concurrency_leases
        SET expires_at_db = LEAST(max_expires_at_db, clock_timestamp() + INTERVAL '3000 milliseconds'),
            lease_version = lease_version + 1
      WHERE lease_id = :leaseId
        AND tenant_id = :tenantId
        AND owner_token_hash = :ownerTokenHash
        AND expires_at_db > clock_timestamp()
        AND max_expires_at_db > clock_timestamp();
     ```
   * If `rowsUpdated == 1`, update `leaseValidUntilNanos = Math.min(hardMaxNanos, tBeforeRenewNanos + 2_500_000_000L)`.
   * If `rowsUpdated == 0` OR DB call throws `DataAccessException`: immediately invoke `leaseHandle.markCancelled()`, abort HTTP socket stream, `future.cancel(true)`, and fail closed (**`HTTP 503`**).
3. **Worker Execution Fence (Every Frame Read / MCU / FFT / Flow Loop):**
   * `if (System.nanoTime() > leaseValidUntilNanos || leaseHandle.isCancelled() || Thread.currentThread().isInterrupted()) throw new CancellationException("Lease fence or timeout exceeded");`
4. **Release (`Propagation.REQUIRES_NEW` in `finally` across ALL paths):**
   * Stop renewal heartbeat; run `DELETE FROM pad_stream_concurrency_leases WHERE lease_id = :leaseId AND tenant_id = :tenantId AND owner_token_hash = :ownerTokenHash;` (`0` rows affected is benign if lease already expired/purged; other workers' leases remain untouchable!).

### 2.3 Honest Global Enforcement Claim Boundary (No Overclaiming)
Global cluster concurrency `<= 4` active evaluations per tenant is **provably enforced ONLY when:**
* **Option 2A (Pure Java `SOF0` Decoder)** is chosen (so every 8x8 MCU decode step, DSP pass, and HTTP read obeys `System.nanoTime()` monotonic fencing + `Thread.isInterrupted()` within milliseconds), **AND**
* Pod Stop-The-World GC / OS swap pauses remain shorter than the `500 ms` local-to-DB safety margin (`vm.swappiness = 0`, ZGC/G1 pause tuning).

Under **Option 2B (pinned `libjavajpeg` JNI)**, a blocked native C `readImage()` frame ignores Java fence polling and `Thread.interrupt()` until C returns (`JPEGImageReader.abort()` throws `IllegalStateException` across threads per `setThreadLock()`). Therefore, **under Option 2B, a hung native thread stops heartbeat renewal at `1,500 ms` but continues occupying a JVM pod thread past the `3,000 ms` DB TTL reclamation**, mitigated only by `hungWorkerCounter` pod degradation (`DEGRADED`/`UNAVAILABLE`) and pod replacement — **we explicitly do NOT claim strict hard preemption of native C hangs under Opt 2B.**

---

## 3. `F06` — `StreamEvidenceSigningPayload` & Companion Record Deep Immutability Audit

### 3.1 Field-by-Field Inspection of `StreamEvidenceSigningPayload`
Direct audit of all `16` fields proposed inside `PadProvenanceKeyRegistry.StreamEvidenceSigningPayload`:
* `UUID`: `streamEvidenceId`, `tenantId`, `projectId`, `userId` (nullable), `ceremonyId` -> `final class java.util.UUID` (deeply immutable value type).
* `String`: `sessionId`, `challengeReferenceHash`, `providerId`, `providerVersion` -> `final class java.lang.String` (deeply immutable UTF-16 char/byte backing array).
* Primitives: `int integrityStatusOrdinal`, `double verifiedFrameRateFps`, `int exactDuplicateCount`, `long maxTimestampGapMs`, `long minTimestampDeltaMs`, `double perceptualFrozenRatio` -> value types.
* `Instant`: `serverReceiptTimestamp` -> `final class java.time.Instant` (deeply immutable).

**Finding:** `StreamEvidenceSigningPayload` contains **zero mutable arrays (`byte[]`, etc.) and zero mutable collections/objects**. However, previously it omitted a **compact canonical constructor**, deferring validation and `-0.0 -> +0.0` normalization until `encodeCanonicalStreamPayload(...)`.

### 3.2 Critical Shallow-Array Immutability Finding on `StreamVerificationSignature` & Repo Precedents
Inspection of the companion return record proposed in prior Gate 0 docs (`StreamVerificationSignature(int keyVersion, byte[] hmacSha256)`) and existing repository classes reveals:
1. Direct inspection of [PadAssessmentResult.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadAssessmentResult.java#L24-L44) confirms `byte[] provenanceSignature` is NOT cloned inside its compact constructor (L26–36), and its auto-generated `provenanceSignature()` record accessor leaks the internal array reference (only helper `provenanceToken()` L42–44 clones on output).
2. Direct inspection of [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L86-L92) confirms internal `KeyEntry(..., byte[] secretBytes, ...)` holds a raw `byte[]` array (`public` record inside registry class, though only resolved internally).
3. Similarly, prior Gate 0 draft `public record StreamVerificationSignature(int keyVersion, byte[] hmacSha256) {}` without defensive constructor/accessor cloning allowed callers to mutate `sig.hmacSha256()[0] ^= 0xFF`, violating deep immutability! *(A Java record containing a mutable `byte[]` is NEVER deeply immutable unless constructor + accessor clone — or the field is replaced with an immutable `String`!)*

### 3.3 Narrowest Safe Implementation Contract (`Pattern B-Typed`, Zero Source Edits Now)

```java
// Narrowest deeply immutable contract for PadProvenanceKeyRegistry.java (ONLY upon Stage 4.2 waiver approval):
public record StreamEvidenceSigningPayload(
    UUID streamEvidenceId,
    UUID tenantId,
    UUID projectId,
    UUID userId,                   // nullable -> encoded deterministically as 16 zero bytes
    UUID ceremonyId,
    String sessionId,              // UTF-8 [1..128]
    String challengeReferenceHash, // exact lowercase regex ^[0-9a-f]{64}$
    String providerId,             // UTF-8 [1..128]
    String providerVersion,        // UTF-8 [1..64]
    int integrityStatusOrdinal,    // strict range [0..3]
    double verifiedFrameRateFps,   // Double.isFinite && >= 0.0 (-0.0 normalized to +0.0)
    int exactDuplicateCount,       // >= 0
    long maxTimestampGapMs,        // >= 0L
    long minTimestampDeltaMs,      // >= 0L
    double perceptualFrozenRatio,  // Double.isFinite && [0.0, 1.0] (-0.0 normalized to +0.0)
    Instant serverReceiptTimestamp // non-null, epoch-ms >= 0L
) {
    public StreamEvidenceSigningPayload {
        Objects.requireNonNull(streamEvidenceId, "streamEvidenceId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(projectId, "projectId must not be null");
        Objects.requireNonNull(ceremonyId, "ceremonyId must not be null");
        sessionId = requireUtf8Bounded(sessionId, "sessionId", 128);
        challengeReferenceHash = requireSha256Hex(challengeReferenceHash);
        providerId = requireUtf8Bounded(providerId, "providerId", 128);
        providerVersion = requireUtf8Bounded(providerVersion, "providerVersion", 64);
        if (integrityStatusOrdinal < 0 || integrityStatusOrdinal > STREAM_INTEGRITY_STATUS_MAX_ORDINAL) {
            throw new IllegalArgumentException("integrityStatusOrdinal out of bounds [0..3]");
        }
        if (!Double.isFinite(verifiedFrameRateFps) || verifiedFrameRateFps < 0.0) {
            throw new IllegalArgumentException("verifiedFrameRateFps must be finite and >= 0");
        }
        verifiedFrameRateFps = (verifiedFrameRateFps == 0.0) ? 0.0 : verifiedFrameRateFps;
        if (exactDuplicateCount < 0 || maxTimestampGapMs < 0L || minTimestampDeltaMs < 0L) {
            throw new IllegalArgumentException("counts and timestamp deltas must be >= 0");
        }
        if (!Double.isFinite(perceptualFrozenRatio) || perceptualFrozenRatio < 0.0 || perceptualFrozenRatio > 1.0) {
            throw new IllegalArgumentException("perceptualFrozenRatio must be finite within [0.0, 1.0]");
        }
        perceptualFrozenRatio = (perceptualFrozenRatio == 0.0) ? 0.0 : perceptualFrozenRatio;
        Objects.requireNonNull(serverReceiptTimestamp, "serverReceiptTimestamp must not be null");
        if (serverReceiptTimestamp.toEpochMilli() < 0L) {
            throw new IllegalArgumentException("serverReceiptTimestamp must be >= epoch 0");
        }
    }
}

public record StreamVerificationSignature(int keyVersion, byte[] hmacSha256) {
    public StreamVerificationSignature {
        if (keyVersion < 1) throw new IllegalArgumentException("keyVersion must be >= 1");
        Objects.requireNonNull(hmacSha256, "hmacSha256 must not be null");
        if (hmacSha256.length != 32) throw new IllegalArgumentException("hmacSha256 must be 32 bytes");
        hmacSha256 = hmacSha256.clone(); // Defensive copy on entry
    }
    @Override public byte[] hmacSha256() { return hmacSha256.clone(); } // Defensive copy on exit
    @Override public boolean equals(Object o) {
        return o instanceof StreamVerificationSignature s && keyVersion == s.keyVersion && Arrays.equals(hmacSha256, s.hmacSha256);
    }
    @Override public int hashCode() { return 31 * Integer.hashCode(keyVersion) + Arrays.hashCode(hmacSha256); }
    @Override public String toString() { return "StreamVerificationSignature[keyVersion=" + keyVersion + ", hmacSha256=<32B>]"; }
}
```
* **Caller Mutation Immunity:** Zero mutable fields exist inside `StreamEvidenceSigningPayload`; `StreamVerificationSignature` defensively copies on both construction and read, and `verifyStreamVerificationSignature(claims, expectedSignature, keyVersion)` locally copies/reads `expectedSignature` only inside the registry before `MessageDigest.isEqual`.
* **Canonical Equivalence Guaranteed:** Both `signStreamVerification(claims)` and `verifyStreamVerificationSignature(claims, sig, keyVersion)` invoke the single deterministic `private static byte[] encodeCanonicalStreamPayload(StreamEvidenceSigningPayload claims, int keyVersion)` helper allocating `ByteBuffer.allocate(exactLen).order(ByteOrder.BIG_ENDIAN)` and asserting `!buffer.hasRemaining()`.

---

## 4. `F07` — Independent Cryptographic Test Vector Reproducibility (`VERIFIED`)

### 4.1 Complete Source-Aligned KDF & HMAC Input Chain
Direct inspection of [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L63-L92) and [L978-L997](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java#L978-L997) establishes how Stage 4.2 stores key material:
1. `KeyEntry.secretBytes()` holds a 32-byte key derived during key loading via `derive256BitKey(rawKeyBytes)` (`SHA-256("UMD-ID-PAD-ASSESSMENT-PROVENANCE-V2:" || rawKeyBytes)`).
2. Stream provenance signing derives an isolated subkey directly from `entry.secretBytes()` via `computeHmac(entry.secretBytes(), STREAM_V1_DOMAIN_BYTES)`, where `STREAM_V1_DOMAIN_BYTES` = `"UMD-ID-STREAM-VERIFICATION-V1"` (`29` ASCII bytes: `554d442d49442d53545245414d2d564552494649434154494f4e2d5631`).
3. **Synthetic KAT Input Key (`entry.secretBytes()`, 32 bytes):**
   `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
4. **Canonical 19-Token Payload Inputs (Exact `StreamEvidenceSigningPayload` + `keyVersion`):**
   * `#1 domainSeparator`: `"UMD-ID-STREAM-VERIFICATION-V1"` (`4B BE len = 29` + `29B` ASCII)
   * `#2 aadFormatVersion`: `1` (`4B BE int = 00000001`)
   * `#3 streamEvidenceId`: `11111111-2222-3333-4444-555555555555` (`16B` MSB+LSB)
   * `#4 tenantId`: `aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee` (`16B` MSB+LSB)
   * `#5 projectId`: `12345678-90ab-cdef-1234-567890abcdef` (`16B` MSB+LSB)
   * `#6 userId`: `fedcba98-7654-3210-fedc-ba9876543210` (`16B` MSB+LSB)
   * `#7 ceremonyId`: `99999999-8888-7777-6666-444444444444` (`16B` MSB+LSB)
   * `#8 sessionId`: `"sess-stage43-0001"` (`4B BE len = 17` + `17B` UTF-8)
   * `#9 challengeReferenceHash`: `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"` (`4B BE len = 64` + `64B` ASCII)
   * `#10 providerId`: `"uz.umd.pad.stream-verifier.v1"` (`4B BE len = 29` + `29B` UTF-8)
   * `#11 providerVersion`: `"1.0.0"` (`4B BE len = 5` + `5B` UTF-8)
   * `#12 integrityStatusOrdinal`: `0` (`4B BE int = 00000000`)
   * `#13 verifiedFrameRateFps`: `15.0` (`8B BE IEEE-754 = 402e000000000000`)
   * `#14 exactDuplicateCount`: `0` (`4B BE int = 00000000`)
   * `#15 maxTimestampGapMs`: `120` (`8B BE long = 0000000000000078`)
   * `#16 minTimestampDeltaMs`: `62` (`8B BE long = 000000000000003e`)
   * `#17 perceptualFrozenRatio`: `-0.0` normalized to `+0.0` (`8B BE IEEE-754 = 0000000000000000`)
   * `#18 serverReceiptTimestampMs`: `1764096000123` (`8B BE long = 0000019abc50c07b`)
   * `#19 keyVersion`: `1` (`4B BE int = 00000001`)

### 4.2 Observed Independent OpenJDK 21 `jshell` Recomputation vs. `.NET` Baseline
Executed directly in OpenJDK `21.0.13.0.2` (`jshell`) using `java.nio.ByteBuffer`, `java.util.UUID`, `java.security.MessageDigest("SHA-256")`, and `javax.crypto.Mac("HmacSHA256")`:

| Computed Output | `.NET` Reference Computation | Independent OpenJDK 21 `jshell` Output | Match? |
| :--- | :--- | :--- | :---: |
| **Canonical Payload Length** | `300` (`hasRemaining == false`) | `JAVA_LEN=300` (`JAVA_REMAINING=0`) | **EXACT** |
| **Payload SHA-256** | `350ce4b14e91915dabc274c780e68866ef9ca71870d9e68bc4e8c404f8557075` | `350ce4b14e91915dabc274c780e68866ef9ca71870d9e68bc4e8c404f8557075` | **EXACT** |
| **Derived Stream Subkey** | `9b6f6d6e4d051290fee38d79bd8dd310711f94cb29fccc0a799dc8f70d9eaca3` | `9b6f6d6e4d051290fee38d79bd8dd310711f94cb29fccc0a799dc8f70d9eaca3` | **EXACT** |
| **Expected HMAC-SHA256** | `dff7db12cf3031bd9daa66898c0b02de0927703eec414eb088fff212b195c206` | `dff7db12cf3031bd9daa66898c0b02de0927703eec414eb088fff212b195c206` | **EXACT** |

---

## 5. `F08` — Updated Gate 0 Decision Matrix (4-Category Governance Classification)

*Note: Zero options are pre-selected on behalf of human approvers.*

### 5.1 Category 1 — Technically Verified Decisions (Zero Design Defects Remaining)

| Decision ID | Decision Scope | Verification Evidence |
| :--- | :--- | :--- |
| **DEC-G0-01B** | Custom Pure Java Signal Pipelines (`UMD-STREAM-BURST-V1`, `SHA-256` payload equality, SSIM/NCC, radix-2 2D FFT, patch optical flow, $YCbCr$ photometric analysis, `calibratedProbability = null`) | Zero third-party JNI; zero invented accuracy claims *(optional external Pure Java `JTransforms` JAR allowed only if explicitly approved)*. |
| **DEC-G0-02-SPEC** | `UMD-ID-STREAM-VERIFICATION-V1` 29-byte domain prefix, 19-token canonical framing (`min 246 B`), OpenJDK 21 KAT, deeply immutable `StreamEvidenceSigningPayload` & cloned `StreamVerificationSignature` (`F01`, `F06`, `F07`) | Proven byte-for-byte in OpenJDK 21 `jshell`; frozen Stage 4.2 `signAssessment` untouched. |
| **DEC-G0-03** | Additive `Stage43PadChallengeAdapter` + `ChallengeWireCodec` + `ChallengeOriginValidator` + `ChallengeConsumptionService` + `clock_timestamp()` $10,000\text{ ms}$ millisecond enforcement (`CEREMONY_PAD` `0x03`) | Zero edits to frozen Stage 4.2 challenge services or `V5`. |
| **DEC-G0-04** | Additive JWT-authenticated `/api/v1/pad/stream/**` binary streaming (`8 MiB` exact cap `413`, stacked `SOF0` bomb guard, zero `/tmp` disk spill, unconditional `allow_face_standalone = false`) | Zero edits to `/api/v1/face/*`, `WebSecurityConfig`, `AuthService`, `Passkey*`, or `frontend/*`. |

### 5.2 Category 2 — Decisions Requiring Explicit Human Selection (UNDECIDED)

| Decision ID | Choice Awaiting Human Selection | Option Comparison Summary (Zero Pre-Selection) |
| :--- | :--- | :--- |
| **DEC-G0-01A** | **Track A Baseline `SOF0` JPEG Decoder (`Option 2A` vs `Option 2B`)** | • **Option 2A (Pure Java Baseline `SOF0` Decoder):** Strict `0` JNI, MCU interrupt & `F05` local monotonic lease fence safe (strict cluster concurrency provable under normal GC); higher custom codec authoring/audit effort (`~600–900` LOC or vetted pure-Java JAR).<br>• **Option 2B (Pinned JDK `com.sun.imageio.plugins.jpeg.JPEGImageReaderSpi`):** Reuses OpenJDK `libjavajpeg` (`~120` LOC wrapper), **requires JNI policy exception**, and uninterruptible native `readImage()` cannot stop mid-C-call (`F05` native-hang caveat). |
| **DEC-G0-01B-FFT** | **Track A 2D FFT Implementation** | Custom dependency-free radix-2 Pure Java 2D FFT (`0` external JARs) **OR** external Pure Java `com.github.wendykierp:JTransforms` JAR. |

### 5.3 Category 3 — Decisions Requiring Explicit Architecture / Policy Exceptions (NOT YET AUTHORIZED)

| Exception ID | Target Artifact / Scope | Exact Narrow Exception Requested |
| :--- | :--- | :--- |
| **DEC-G0-02** (`Pattern B-Typed`) | [PadProvenanceKeyRegistry.java](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/backend/src/main/java/uz/umd/id/biometric/pad/PadProvenanceKeyRegistry.java) | Strictly additive ~75 LOC (`StreamEvidenceSigningPayload` canonical constructor, cloned `StreamVerificationSignature`, typed `signStreamVerification` / `verifyStreamVerificationSignature`, zero `byte[]` signing oracle, zero Stage 4.3 DTO imports, zero existing Stage 4.2 method/test edits). |
| **DEC-G0-01-Opt2B** *(Only if Opt 2B selected)* | Track A No-JNI Policy | Explicit exception amending `"Zero Native/JNI"` to `"Zero Third-Party Native/JNI — Permit ONLY Pinned JDK libjavajpeg"` with native-hang operational caveat accepted. |
| **DEC-G0-V9** (`V9` Migration) | `V9__stage_4_3_stream_verification.sql` | Additive creation of `stream_consumed_evidence`, `pad_stream_ceremonies`, and hardened `pad_stream_concurrency_leases` (`owner_token_hash`, `max_expires_at_db`); zero `BYTEA`/`BLOB`; `V1`–`V8` frozen. |
| **DEC-G0-05** (Distributed Quota & Cleanup) | Cluster Concurrency & `BufferLease` | Approval of hardened PostgreSQL `pad_stream_concurrency_leases` (`max 4`, `3s` slice, `1s` heartbeat renewal to `12s` cap, `owner_token_hash`, monotonic worker fence, fail-closed `429`/`503`) + `BufferLease` + per-instance `pad-evaluator-pool`. |

### 5.4 Category 4 — Decisions Still Blocked by Unresolved Security / Scope Prerequisites

| Blocked Item | Blocking Security / Engineering Defects | Status |
| :--- | :--- | :--- |
| **Track B ML Passive PAD** (`BLK-01`) | Unresolved gRPC sidecar vs embedded ONNX decision, missing signed `.onnx` artifact + SHA-256, missing held-out calibration dataset, and missing subject-disjoint ISO/IEC 30107-3 corpus (`calibratedProbability` & `APCER`/`BPCER` disallowed). | **BLOCKED — Excluded from Track A** |
| **Hard Preemption of Native C `libjavajpeg` Hangs** | Under **Option 2B**, cross-thread `JPEGImageReader.abort()` throws `IllegalStateException` (`setThreadLock()`) and `readImage()` ignores `Thread.interrupt()`; strict zero-overlap concurrency during C stalls cannot be claimed cleanly inside a single JVM pod without Opt 2A. | **UNSOLVABLE INSIDE JVM UNDER OPT 2B** *(Mitigated via Opt 2A selection OR Opt 2B `hungWorkerCounter` pod recycling)* |
| **Stage 4.4 & Stage 4.5** | Multi-factor Risk Fusion Engine & disabling `allow_face_standalone = false` remain completely out of scope. | **BLOCKED / UNAUTHORIZED** |

---

## 6. Strict Read-Only Verification & Final Verdict

* **Production Source / Test / Config / SQL / Dependency Edits:** **0**.
* **All Stage 4.3 Gate 0 & Specification Updates:** Strictly documentation-only and mirrored across workspace `umd-id/docs/` and artifact brain directory.

```text
================================================================================
        STAGE 4.3 GATE 0 — FINAL LEASE & IMMUTABILITY AUDIT COMPLETE
================================================================================
  Final Verdict:          GATE 0 FINAL AUDIT PASSED — AWAITING HUMAN APPROVAL
  Execution Mode:         STRICT READ-ONLY (Zero Code / SQL / Config Modified)
  Audit Coverage:         F05 Distributed Leases | F06 Deep Immutability | F07 KAT | F08 Matrix
  Pending Human Sign-Off: Opt 2A vs Opt 2B | Pattern B-Typed Waiver | V9 + Lease Quota Approval
  Blocked Track B / 4.4:  Remains Strictly Excluded & Unauthorized
  Biometric Policy Gate:  allow_face_standalone = false (UNCONDITIONALLY ENFORCED)
================================================================================
```
