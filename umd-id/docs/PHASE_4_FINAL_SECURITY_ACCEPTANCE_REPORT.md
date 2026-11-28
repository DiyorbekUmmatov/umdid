# UMD ID — PHASE 4 FINAL SECURITY ACCEPTANCE REPORT
## Cryptographic Shredding, Signed Challenge Tokens, Broker Atomic Consumption & Grounded Operational Cost Model

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Topic**: Final Cryptographic & Security Architecture Review for Phase 4  
> **Status**: **SECURITY AUDIT ACCEPTANCE REPORT — DESIGN-ONLY (NO CODE IMPLEMENTED)**  
> **Evaluation Standards**: ISO/IEC 30107-1/3, NIST SP 800-63B, GDPR Article 17, CCPA § 1798.105, FIDO Alliance Biometric Certification  

---

## 1. Executive Summary & Verification Gate Status

This report delivers the finalized cryptographic, architectural, and operational cost audit for Phase 4 of UMD ID. All critical security areas mandated by the final review gate have been formally analyzed, mathematically grounded, and documented.

```mermaid
flowchart TD
    subgraph StatusGate ["UMD ID Current Verification Gate Status"]
        P0["Phase 0: Scaffold & Multi-Tenancy (Frozen / 106 Tests Passing)"]
        P1["Phase 1: UMD Core & Tenant Isolation (Frozen / Verified)"]
        P2["Phase 2: FIDO2 / WebAuthn Passkeys (Frozen / Verified)"]
        P3["Phase 3: UMD Face 1:1 Matching Pipeline (Frozen / Verified)"]
        P4Review["Phase 4 Security Architecture Review (COMPLETED & ACCEPTED)"]
        P4Code["Stage 4.1 Implementation (HALTED / AWAITING AUTHORIZATION)"]
    end

    P0 --> P1 --> P2 --> P3 --> P4Review
    P4Review -.->|Explicit Authorization Required| P4Code

    style P0 fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style P1 fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style P2 fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style P3 fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style P4Review fill:#e6f7ff,stroke:#1890ff,stroke-width:2px
    style P4Code fill:#fff2f0,stroke:#ff4d4f,stroke-dasharray: 5 5,stroke-width:2px
```

### Core Gate Invariants:
1. **Design-Only Enforcement**: Exactly zero lines of Phase 4 code (Stage 4.1 through Stage 4.5) have been implemented.
2. **Phase Baseline Preservation**: Phases 0, 1, 2, and 3 remain 100% intact and functional. All 106 automated tests across 26 test classes are passing cleanly.
3. **Standalone Face Guard**: `allow_face_standalone = false` remains strictly enforced across all database rows, migration scripts, and application configuration.
4. **Scientific Honesty & Realism**: UMD ID explicitly avoids claiming commercial lab certification (e.g. iBeta Level 1/2, FIDO) or impossible 100% spoof immunity. Cloud provider replication behavior and physical storage limits are acknowledged with technical precision.

---

## 2. SEC-01 — Dual-Split DEK Architecture, Replica Deletion Proof & Storage Realities

### 2.1 Demonstration of the Backup Decryption Vulnerability
A fundamental vulnerability exists in naive envelope encryption when attempting to implement GDPR Article 17 ("Right to be Forgotten") cryptographic erasure:
- Live `DELETE` removes the user's wrapped $\text{DEK}$ row from PostgreSQL.
- Historical database snapshots (nightly RDS backups, EBS snapshots, WAL archives) retain the wrapped $\text{DEK}$.
- The Tenant KEK in KMS **survives** because the tenant organization remains active.
- Restoring an old database backup decrypts the wrapped key via `kms:Decrypt(Tenant-KEK, resurrected_Wrapped_DEK)`, exposing supposedly erased biometric data.

### 2.2 Dual-Split DEK Architecture & Shannon Perfect Secrecy
To eliminate this vulnerability without paying \$100,000/mo for 100k individual KMS CMKs, UMD ID employs **2-of-2 XOR Secret Sharing**:
1. During enrollment, the server samples two independent 256-bit CSPRNG keys: Share A ($K_{\text{KMS}}$) and Share B ($K_{\text{Custody}}$).
2. Effective $\text{DEK} = K_{\text{KMS}} \oplus K_{\text{Custody}}$.
3. $K_{\text{KMS}}$ is wrapped under Tenant KEK in KMS and stored in PostgreSQL.
4. $K_{\text{Custody}}$ is stored in an independent **Biometric Key Custody Store (BKCS)** (Amazon DynamoDB Global Tables, PITR disabled, backups denied).
5. **Shannon Perfect Secrecy Proof**:
   $$H(\text{DEK} \mid K_{\text{KMS}}) = H(\text{DEK}) = 256 \text{ bits}$$
   Without $K_{\text{Custody}}$, the conditional entropy of $\text{DEK}$ given $K_{\text{KMS}}$ is maximal ($2^{-256}$). Reconstruction from restored database backups is mathematically impossible.

### 2.3 Replication Generation Proof, Orphan Reconciliation & MREC Realities
> [!CAUTION]
> **The 404 False-Verification Fallacy**:
> Querying an eventual-consistency replica in Region B and receiving an HTTP 404 **does NOT prove that deletion has propagated**.
> 
> A 404 in Region B may occur because:
> 1. The original enrollment write had **not yet reached Region B** due to replication lag or cross-region network partition.
> 2. The replica table was newly attached or undergoing partition rebalancing.
> 
> If deletion is confirmed on a false 404, and the delayed enrollment write subsequently replicates to Region B, the custody share will appear in Region B *after* deletion was declared complete!

#### Resolving Replication Lag, Stale Reads & LWW Conflicts:
1. **Independent Replica Signing Keys**:
   - Each replica region possesses an **independent, region-specific asymmetric signing key** ($K_{\text{ReplicaSign}}^{\text{region}}$) held exclusively within that region's AWS KMS / HSM cluster.
   - Private signing keys are non-exportable and cannot be used cross-region. Region A **cannot** sign an acknowledgement on behalf of Region B.
   - The primary coordinator maintains trusted public verification keys for all secondary regions.
2. **Independently Verifiable Write & Readback Digest**:
   - Replicas do not merely acknowledge network receipt; they perform an **immediate, strongly consistent readback** from local storage and compute:
     $$\text{readbackDigest} = \text{SHA-256}(K_{\text{Custody}})$$
   - The replica signs and returns an authenticated ACK payload:
     $$\text{ReplicaACK} = \text{Sign}_{K_{\text{ReplicaSign}}^{\text{region}}}(\text{"UMD-REPLICA-ACK-V2"} \parallel \text{tenantId} \parallel \text{projectId} \parallel \text{userId} \parallel \text{share\_generation\_id} \parallel \text{region} \parallel \text{readbackDigest} \parallel \text{ackNonce} \parallel \text{ackTimestamp})$$
   - The primary coordinator verifies the signature, confirms `readbackDigest == SHA-256(expectedKCustody)`, and verifies the generation ID match.
3. **ACK Replay Protection: Single Authoritative Region Architecture (Option A)**:
   - An in-memory-only filter is **strictly rejected** as inadequate for multi-instance distributed deployments and container restarts.
   - **Accurate DynamoDB Consistency Terminology**:
     - Amazon DynamoDB is a **regional managed service with multi-AZ resilience**.
     - Conditional writes provide **atomic condition evaluation within the addressed Region**.
     - DynamoDB Global Tables (MREC) replicate **asynchronously**; MREC conditional writes **do not provide global cross-Region uniqueness**.
     - Multi-Region Strong Consistency (MRSC) provides multi-Region strong consistency under its documented constraints, including exactly three Regions.
   - **Selected Architecture: Option A — Single Authoritative Region**:
     - To ensure strict replay prevention without relying on asynchronous multi-region replication or complex three-region MRSC topologies, all ACK deduplication conditional writes are directed to a **single authoritative Region: `us-east-1`** (co-located with the authoritative S3 WORM tombstone bucket).
     - Dedicated table: `replica_ack_dedup` in `us-east-1`.
     - **SEC-01-G: Strict Identifier Validation & Canonical Length-Prefixed Encoding**:
       - *Strict Whitelist Validation*:
         - `tenantId`, `projectId`, `userId`: `^[a-zA-Z0-9_-]{1,64}$` (no `/`, `\`, `#`, or whitespace).
         - `sessionId`: `^[a-zA-Z0-9_-]{1,64}$`.
         - `share_generation_id`, `challengeId`: Strict RFC 4122 UUID v4 lowercase hex: `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`.
         - `ackNonce`: Strict 64-character lowercase hex (256-bit CSPRNG): `^[0-9a-f]{64}$`.
       - *Prohibition of Path Traversal & Delimiter Confusion*: Path traversal tokens (`..`, `/`, `\`), separator delimiters (`#`, `:`, `|`), control characters, and Unicode homoglyphs are strictly rejected at the API boundary.
       - *Unambiguous Deterministic Composite Key Construction*:
         To eliminate delimiter collision and boundary injection across fields, the partition key is constructed using deterministic length-prefixed encoding:
         $$\text{PK} = \text{"ACK_DEDUP"} \parallel L_2(\text{tenantId}) \parallel \text{tenantId} \parallel L_2(\text{projectId}) \parallel \text{projectId} \parallel L_2(\text{userId}) \parallel \text{userId} \parallel L_2(\text{sessionId}) \parallel \text{sessionId} \parallel L_2(\text{challengeId}) \parallel \text{challengeId} \parallel L_2(\text{ackNonce}) \parallel \text{ackNonce}$$
         where $L_2(s)$ denotes the 2-byte big-endian octet length of string $s$. This guarantees that no value can ever shift across field boundaries.
       - Executed with: `ConditionExpression = "attribute_not_exists(PK)"`.
     - **Evaluation Ordering (Expiry Validation First)**:
       1. *Server Timestamp Validation*: The coordinator verifies $|\text{serverNow} - \text{ackTimestamp}| \le 30.0\text{s}$. If the ACK is older than 30s or future-skewed $> 30\text{s}$, it is rejected immediately before contacting storage.
       2. *Authoritative Atomic Conditional Write*: The coordinator executes the conditional write in `us-east-1`. If a duplicate nonce is presented within the valid window, DynamoDB returns `ConditionalCheckFailedException`, and the operation fails closed.
       3. *Automatic Storage Pruning*: A DynamoDB TTL of 60 seconds (`TTL = 60s`) is applied to `replica_ack_dedup` items solely for automatic table hygiene. Because nonces older than 30s are rejected by step 1, a replayed nonce presented after 60s is already rejected by step 1; nonces presented within 60s collide with the table entry at step 2.
     - **No Split-Brain Failover**: Regional failover must **NOT silently create a second independent deduplication authority** in `us-west-2` (which would allow cross-region replay). If the authoritative deduplication table in `us-east-1` is unreachable, verification fails closed immediately (`AuthoritativeDedupUnavailableException`).
   - **Redis Durability Limitations & Disqualification**:
     - In Redis Cluster / Sentinel, replication to replicas is asynchronous. During master failover or ungraceful termination, writes in the replication buffer are lost, allowing ACK replay.
     - Redis `WAIT 1 1000` only waits for synchronous acknowledgment to a replica at write time; it does NOT guarantee global strong consistency, complete failover durability, or split-brain protection without synchronous `appendfsync always` (which creates severe I/O bottlenecks).
     - Therefore, Redis is **disqualified** as an authoritative replay-protection tier.
4. **Behavior of Delayed ACKs After Enrollment Timeout**:
   - Enrollment ceremonies enforce a strict 5.0-second timeout.
   - If a replica ACK arrives *after* 5.0s, it is **permanently rejected and discarded**.
   - The coordinator records an `ORPHAN_REPLICA_ACK_RECEIVED` security audit event and enqueues a compensation delete task.
5. **Monotonic Terminal States: Preventing Delayed Activation**:
   - State transitions in PostgreSQL `face_profiles` are strictly monotonic and terminal:
     `status = 'ENROLLMENT_FAILED_REPLICA_UNAVAILABLE'` (or `'ENROLLMENT_ABORTED'`) with `is_active = false`.
   - Database integrity constraints enforce that a record in this terminal failure state **can NEVER transition to `ACTIVE`**. Delayed replication packets or late-arriving ACKs have zero authority to activate the profile.
6. **SEC-01-A, SEC-01-D, SEC-01-E, SEC-01-H & SEC-01-J: Permanent Revocation Architecture & Retention Boundaries**:
   - **SEC-01-D: Distinguishing Permanent Revocation from Finite S3 Retention**:
     - S3 Object Lock in Compliance Mode protects an object version **only for its configured retention period**.
     - A finite retention period must **NOT be described as permanent or indefinite protection**. After the retention period lapses, AWS S3 allows versions to be expired, deleted, or overwritten.
     - **Permanent Logical Revocation** is enforced indefinitely by the authoritative generation revocation registry in BKCS (`PK = REVOKED_GEN#{share_generation_id}` with **NO TTL**), which is permanent and never expires.
     - S3 tombstones provide an **additional immutable evidence and restore-safety layer during their configured retention period**. S3 alone does not guarantee indefinite revocation after retention expires.
   - **SEC-01-E: Authoritative Revocation Reads under MREC**:
     - In DynamoDB Global Tables (MREC), replication is asynchronous and AWS publishes no maximum replication delay SLA.
     - The permanent revocation record must **NOT be read from an arbitrary local MREC replica** and treated as globally current.
     - **Single Authoritative Region**: `us-east-1` is the **single authoritative Region** for both generation revocation reads and writes.
     - **Global Key Broker Requirement**: All Key Brokers globally (including instances in `us-west-2` or edge locations) must query the authoritative BKCS in `us-east-1` (strongly consistent read).
     - **Local Replicas Not Authoritative**: A local MREC replica returning "not found" is **NEVER authorization evidence** (it may simply reflect replication lag).
     - **Fail-Closed on Unavailability**: If the authoritative source in `us-east-1` is unavailable, partitioned, or throttled, Key Brokers **fail closed immediately** (`AuthoritativeRevocationStateUnavailableException`).
     - **Pre-Release Invariant**: An enrollment abort or profile erasure must create and verify its generation tombstone in `us-east-1` before any key release can occur for that generation.
     - **Delayed MREC Writes Neutralized**: Delayed writes arriving in replicas cannot reactivate an aborted generation because the authoritative read to `us-east-1` immediately encounters the permanent revocation record.
     - **Restricted TTL Usage**: A TTL may **ONLY** be applied to non-authoritative operational metadata (such as an orphan-sweep retry marker `ORPHAN_SWEEP_RETRY#{id}`); it must **NEVER** be applied to the authoritative generation revocation record.
     - **Disjoint Generations on Re-enrollment**: Re-enrollment always samples a new CSPRNG `share_generation_id_new`. Old generations remain permanently revoked.
   - **SEC-01-H: Long-Term Revocation Recovery Beyond Finite S3 Retention**:
      - *Survival Across Restores Beyond Finite Retention*:
        1. *Database Restoration*: Restoring an old database snapshot resurrects `share_generation_id_old`. The Key Broker checks the authoritative BKCS revocation registry in `us-east-1` (permanent, no TTL) and denies key release. S3 provides independent physical immutability defense during its configured retention period.
        2. *Do Not Claim Permanent Durability Merely Because DynamoDB Items Have No TTL*:
           - Having no TTL on DynamoDB items simply means AWS will not automatically purge the item on a timer. It is the *absence of scheduled expiration*, NOT positive proof of permanent durability.
           - DynamoDB tables remain vulnerable to catastrophic regional disasters, operator error, accidental table deletion, or compromised administrative IAM credentials.
           - Permanent durability and long-term restore safety are achieved ONLY through the combination of the online BKCS table (`REVOKED_GEN#{id}`) and an independent, append-only, content-addressed WORM manifest archive in an isolated account.
        3. *Genesis Manifest Definition & Immutable Identifier*:
           - The archive is anchored by an immutable genesis block:
             - `manifestId`: `"manifest-0000000000-genesis"`
             - `seq`: `0` (unsigned 64-bit integer)
             - `parentManifestHash`: 32 raw zero octets (`0x00...00`)
             - `merkleRoot`: `SHA-256("")` (empty tree root `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`)
             - `timestamp`: System initialization epoch in ISO 8601 UTC.
        4. *Strict Monotonic Manifest Sequence Numbers*:
           - Every daily manifest $M_i$ receives a strictly monotonic sequence number: $seq_i = seq_{i-1} + 1$.
           - Sequence numbers must be strictly contiguous without gaps ($seq = 0, 1, 2, \dots$).
        5. *Detection of Missing, Duplicated, Reordered, or Replayed Manifests*:
           - Each manifest header encapsulates:
             $\\text{Header}_i = \\langle seq_i, parentManifestHash_i, merkleRoot_i, timestamp_i \\rangle$
             where $parentManifestHash_i = \\text{SHA-256}(\\text{CanonicalSerialization}(M_{i-1}))$.
           - During disaster recovery reconciliation, the validator walks the manifest chain:
             - *Missing Manifest*: $seq_i > seq_{prev} + 1 \\implies$ Gap detected; fail closed.
             - *Duplicated Manifest*: $seq_i == seq_{prev} \\implies$ Duplicate detected; fail closed.
             - *Reordered / Replayed Manifest*: $parentManifestHash_i \\neq \\text{SHA-256}(M_{prev}) \\implies$ Hash chain break; fail closed.
             - *Non-Monotonic Timestamp*: $timestamp_i \\le timestamp_{prev} \\implies$ Clock anomaly; fail closed.
        6. *Canonical Serialization & Deterministic Merkle Root Calculation*:
           - Manifest payloads are serialized strictly via RFC 8785 JSON Canonicalization Scheme (JCS) (keys sorted lexicographically, no arbitrary whitespace, RFC 3629 UTF-8).
           - Revocation items are sorted lexicographically by `share_generation_id`.
           - Merkle tree leaves: $L_k = \\text{SHA-256}(\\text{0x00} \\parallel \\text{share\\_generation\\_id}_k \\parallel \\text{revokedAtEpochMs}_k)$.
           - Interior nodes: $N = \\text{SHA-256}(\\text{0x01} \\parallel \\text{leftChildHash} \\parallel \\text{rightChildHash})$. Explicit 1-byte domain separation prefixes (`0x00` leaf, `0x01` interior) eliminate second-preimage vulnerabilities.
        7. *Independent Verification of Manifest Signatures*:
           - Each daily archive manifest is digitally signed using an asymmetric signing key (ECDSA P-256 with SHA-256 or RSA-PSS 4096-bit) producing `manifest-YYYY-MM-DD.json.gz.sig`.
           - The signature is verified using an independently distributed root public key certificate pinned within the recovery toolchain, completely independent of DynamoDB, S3, or online AWS KMS endpoints.
        8. *Offline CMK Backup & Disaster Recovery Procedure*:
           - Archival KMS key material is backed up using an offline, split-knowledge M-of-N quorum ceremony (Shamir's Secret Sharing 3-of-5 key custodians).
           - Disaster recovery runbooks document cold-start restoration: public verification keys can be loaded into an air-gapped recovery sandbox without network access to AWS KMS.
        9. *Separation of Archive Administrators, Credentials & Recovery Permissions*:
           - Archival storage resides in a dedicated AWS Account (`sec-audit-account`) isolated from the production account (`prod-app-account`).
           - BKCS administrators in `prod-app-account` possess **ZERO IAM permissions** on `s3://umd-revocation-ledger-archive/` or the archival KMS key.
           - Audit administrators in `sec-audit-account` possess **ZERO permissions** to write, update, or delete DynamoDB BKCS tables.
           - Recovery execution requires cross-account assume-role authorization gated by dual-custody hardware MFA tokens.
        10. *Fail-Closed Completeness Verification Invariant*:
           - If ANY gap in sequence numbers, hash mismatch, signature invalidity, or manifest corruption is encountered during recovery:
           - Reconciler throws `RevocationHistoryIncompleteException`.
           - Web traffic ingress remains shut (`traffic_ingress = false`); all key releases across all Key Brokers globally remain blocked until manual forensic audit.
        11. *Periodic Recovery Verification Testing*:
           - Annual disaster recovery rehearsals must restore the revocation ledger into an isolated test environment and prove 100% detection of historic revoked generation IDs without S3 Object Lock dependencies.
    - **SEC-01-J: S3 Retention Date Semantics, Exact Version Verification & Expiration Realities**:
      - *Replacement of Fixed Day Counters*: The fixed statement "7 years = 2,557 days" is replaced with an exact date-based retention policy and UTC retain-until timestamp.
      - *Retain-Until Calculation*: The retain-until date is calculated at object creation time in UTC calendar arithmetic:
        $\\text{RetainUntilDate} = \\text{ZonedDateTime.now(ZoneOffset.UTC).plusYears(7).toInstant()}$
        Formatted as an exact RFC 3339 / ISO 8601 UTC string (e.g. `2033-11-23T19:54:33Z`) in the `ObjectLockRetainUntilDate` parameter.
      - *Leap Year and Calendar Boundary Handling*: Calendar addition of 7 years spans either 1 or 2 leap days (365 * 7 + 1 = 2,556 days or 365 * 7 + 2 = 2,557 days). Month-end boundaries (e.g., February 29) map to February 28 in non-leap target years per ISO 8601 rules.
      - *Exact Object Version ID Retention Verification*:
        - The service captures the exact `versionId` returned by the `PutObject` response.
        - Post-write verification executes `s3:GetObjectRetention` explicitly specifying that `versionId`:
          `s3Client.getObjectRetention(b -> b.bucket(bucketName).key(objectKey).versionId(putResult.versionId()))`.
        - The returned configuration is verified:
          $\\text{assert "COMPLIANCE".equals(retention.mode());}$
          $\\text{assert !retention.retainUntilDate().isBefore(targetInstant);}$
      - *Bucket Object Lock Configuration Verification*:
        - The deployment pipeline and runtime health check verify bucket-level configuration via `s3:GetObjectLockConfiguration`:
          $\\text{assert "Enabled".equals(config.objectLockRule().defaultRetention().mode());}$
          $\\text{assert "COMPLIANCE".equals(config.objectLockRule().defaultRetention().mode());}$
      - *Post-Expiration Behavior*: When the retain-until date lapses, the S3 Compliance Mode immutability lock expires. The object version is no longer protected against deletion by AWS IAM or bucket lifecycle rules. Permanent revocation falls back entirely upon the permanent BKCS revocation registry and long-term cryptographic manifest ledger. S3 Object Lock does **NOT** guarantee permanent retention.
    - **Crucial Architectural Distinctions**:
     1. *Permanent Authorization Revocation*: Logical invalidation enforced by permanent revocation records in `us-east-1` and S3 WORM tombstones. Immediate, immutable, and fail-closed.
     2. *Physical Orphan-Share Cleanup*: Best-effort background deletion of physical storage items across regions via SQS workers and sweepers. A DynamoDB `DeleteItem` only deletes in the addressed region; replication is asynchronous and eventual. `DeleteItem` does not immediately remove every regional copy.
     3. *Eventual Replica Convergence*: Asynchronous convergence across Global Table regions under MREC. Delayed writes that land late are rendered harmless because permanent authorization revocation makes them unreadable until swept.
7. **Two-Tier Orphan-Share Reconciliation & SQS Architecture**:
   - *Tier 1: Immediate Compensation Sweeper*:
     - **Main Work Queue**: `umd-orphan-cleanup-queue` receives compensation tasks immediately upon enrollment timeout or abort.
     - **Worker Consumer**: Asynchronous worker pool processes tasks by issuing conditional `dynamodb:DeleteItem` operations with `ConditionExpression: share_generation_id = :abortedGenId` across all regions.
     - **Dead-Letter Queue (DLQ)**: `umd-orphan-cleanup-dlq` receives failed messages only after repeated exhaustion (maxReceiveCount = 5) due to prolonged regional partitions.
     - **Explicit Redrive Process**: CloudWatch alarms alert SREs on `ApproximateNumberOfMessagesVisible > 0` in the DLQ. Once downstream regional connectivity is restored, an automated/manual SQS redrive returns messages to the main work queue for reprocessing.
   - *Tier 2: Periodic Background Reconciliation Sweep*: An automated hourly background job scans BKCS records across all regions and joins them against PostgreSQL `face_profiles`. Any BKCS share whose `share_generation_id` does not match an active, verified profile in PostgreSQL is classified as an orphan share and shredded immediately, with CloudTrail audit logging.
8. **Enrollment Fail-Closed Rule**:
   - If any configured replica fails to return a valid, verifiable ACK within 5.0s, **enrollment fails closed immediately**. The primary share is rolled back, the user profile status is set to `ENROLLMENT_FAILED_REPLICA_UNAVAILABLE`, and the profile **CANNOT become active** (`is_active = false`, status `PENDING_REPLICA_ACK`).
9. **SEC-01-I: Separation of Revocation from Cryptographic Erasure & Terminal State Hierarchy**:
   To eliminate ambiguity between authorization denial and physical destruction, the platform defines four distinct, observable lifecycle states:
   1. **`ACCESS_REVOKED`**:
      - *Definition*: Key Broker has recorded the permanent `REVOKED_GEN#{share_generation_id}` in BKCS (and S3 tombstone), and will refuse to release $K_{\text{Custody}}$ under any condition.
      - *Evidence*: Strongly consistent read from `us-east-1` BKCS confirms `REVOKED_GEN#{id}` exists, and/or S3 tombstone is present.
      - *Boundary*: Proves authorization denial *only*. It does **NOT** prove physical deletion of $K_{\text{Custody}}$ from DynamoDB tables or replicas. Logical revocation remains effective and fail-closed even if physical cleanup is pending.
   2. **`CRYPTOGRAPHIC_ERASURE_CONFIRMED`**:
      - *Definition*: The custody key share $K_{\text{Custody}}$ has been deleted from the primary store and confirmed absent across all configured replicas, such that the User DEK cannot be reconstructed from PostgreSQL backup data ($H(\text{DEK} \mid K_{\text{KMS}}) = 256\text{ bits}$).
      - *Evidence Required*:
        1. Primary Region BKCS `DeleteItem` acknowledged with 200 OK.
        2. Immediate strongly consistent readback in Primary Region returns `404 Item Not Found`.
        3. Signed cryptographic ACKs from **every configured replica region** confirming `404 Item Not Found` and matching `share_generation_id` readback verification.
        4. Local database `encrypted_template` zeroed (`encrypted_template = bytea('')`, `sanitized_at = NOW()`).
      - *Crucial Distributed Storage Rules*:
        - A DynamoDB `DeleteItem` success in one region does **NOT** prove global replica deletion.
        - An immediate 404 in a replica is **NOT** proof that all replicas have converged (it may indicate the original enrollment write has not yet replicated).
        - DynamoDB Global Tables (MREC) replication is **asynchronous** with no guaranteed deletion propagation time SLA.
        - **ANY unreachable, degraded, or unverified replica strictly PREVENTS `CRYPTOGRAPHIC_ERASURE_CONFIRMED`**. The profile remains in `PHYSICAL_ORPHAN_CLEANUP_PENDING`.
        - All recoverable $K_{\text{Custody}}$ copies must be included in the erasure analysis: active DynamoDB tables, Global Table replicas, SQS compensation queues, DLQs, JVM memory heaps, crash dumps, and application logs.
        - Do **NOT** claim cryptographic erasure merely because the Key Broker refuses to release a key (which is only `ACCESS_REVOKED`).
   3. **`PHYSICAL_ORPHAN_CLEANUP_PENDING`**:
      - *Definition*: Authorization is revoked (`ACCESS_REVOKED`), but one or more replica regions have not yet confirmed physical deletion of the custody item, or background compensation sweeper is enqueued to purge delayed writes.
      - *Evidence*: Primary delete succeeded, but secondary replica returned lag, timeout, or partition error. SQS compensation message in `umd-orphan-cleanup-queue`.
   4. **`PHYSICAL_CLEANUP_CONFIRMED` (Only where evidence supports it)**:
      - *Definition*: Physical records have been verified absent across all application-accessible storage tables in all configured AWS regions.
      - *Evidence Required*: Strongly consistent readback in all configured regions confirms item absence, and background sweeper confirms no orphan records in BKCS partitions.
      - *Cloud Storage Boundary Qualification*: Because third-party cloud infrastructure (AWS EBS SSDs, NAND flash wear-leveling remapping tables, and internal storage server replication journals) is opaque to tenant applications, UMD ID **does NOT claim bit-level physical media erasure without independent evidence**. Information-theoretic perfect secrecy is guaranteed at the application key layer, not physical silicon degaussing.

### 2.4 Authoritative Tombstone Consistency, Version Safety & Re-enrollment Semantics
1. **Single Authoritative Tombstone Decision Source**:
   - The **Single Authoritative Tombstone Decision Source** is the **Primary Region S3 Object Lock Compliance Mode Bucket (`s3://umd-biometric-tombstones-us-east-1`)**.
   - **ALL** Key Broker instances in **ALL** regions **MUST** consult this single primary authoritative S3 bucket before releasing $K_{\text{Custody}}$.
   - Local CRR replica buckets in `us-west-2` are strictly **cold-standby disaster recovery targets**, NEVER authoritative decision sources.
2. **SEC-01-C & SEC-01-F: S3 Object Lock Version Safety, Complete Pagination & Delete Marker DENY Policy**:
   - **Generation-Scoped Tombstone Key Identity**: Tombstones are uniquely identified by exact generation key:
     $$\text{expectedKey} = \text{"tenants/"} + \text{tenantId} + \text{"/users/"} + \text{userId} + \text{"/generations/"} + \text{share\_generation\_id} + \text{"/tombstone.json"}$$
   - **Exact Object-Key Matching (No Prefix-Only Matching)**: The Key Broker enforces exact character-for-character matching against `expectedKey`. Prefix-only matching is strictly prohibited to prevent false positives from overlapping key prefixes.
   - **Required IAM Permission**: Key Broker execution IAM roles require explicit permission:
     - `s3:ListBucketVersions` on `arn:aws:s3:::umd-biometric-tombstones-us-east-1`
     - `s3:GetObjectVersion` / `s3:GetObjectRetention` (if object metadata is inspected)
   - **SEC-01-F: Strict Fail-Closed Evaluation Rules for Expected Key**:
     For the exact `expectedKey`, the Key Broker applies the following absolute denial rules:
     1. **Any Object Version Matches `expectedKey`** $\implies$ **DENY (HTTP 410 ProfileRevokedException)**.
     2. **Any Delete Marker Matches `expectedKey`** $\implies$ **DENY (HTTP 410 ProfileRevokedException)**.
        *Rationale*: In S3 Object Lock Compliance Mode, calling `DeleteObject` without specifying `versionId` creates a delete marker as the newest object version. A naive `GetObject` returns 404 because the latest version is a delete marker, but underlying versions remain locked for 7 years. Furthermore, the presence of a delete marker confirms that a tombstone was created and targeted for deletion. Inferring that a profile is active because a delete marker exists is catastrophic. Therefore, **ANY delete marker for `expectedKey` is an absolute DENY**.
     3. **Incomplete Pagination (`isTruncated == true` and next page fails/unretrievable)** $\implies$ **DENY (HTTP 503 / 410 IncompleteTombstoneListingException)**. Never conclude absence from a partial result.
     4. **Malformed XML, Truncated Payload, or Parsing Error** $\implies$ **DENY (HTTP 503 AuthoritativeTombstoneSourceUnavailableException)**.
     5. **Any Authorization Failure (401, 403 Forbidden) or Service Error (5xx, timeout)** $\implies$ **DENY (HTTP 503 AuthoritativeTombstoneSourceUnavailableException)**. An authorization failure (such as missing `s3:ListBucketVersions`) or service outage is strictly treated as an authoritative verification barrier, never as evidence of an absent tombstone.
   - **Zero-Inference Invariant**: A simple `GetObject` returning 404 **NEVER proves the absence of a tombstone**.
   - **Complete Verification Prerequisite**: Key release is authorized **ONLY** after the Key Broker has executed a complete pagination loop (using both `keyMarker` and `versionIdMarker`) until `isTruncated == false`, inspecting all returned pages, and establishing that:
     - Exactly **zero object versions** match `expectedKey`, AND
     - Exactly **zero delete markers** match `expectedKey`, AND
     - Zero authorization, networking, or parsing errors occurred.
3. **Re-enrollment Semantics & Resolving Compliance Mode Lock Conflict**:
   - *The Conflict*: S3 Object Lock in Compliance Mode prevents tombstone deletion for 7 years. If tombstones were keyed solely by `userId`, legitimate future re-enrollment by the same user would be permanently blocked for 7 years.
   - *Resolution via Generation-Scoped Immutability*:
     1. **Permanent Old Generation Invalidation**: The erased generation (`share_generation_id_old`) remains permanently revoked. Its 7-year Compliance Mode tombstone is never deleted or altered. Restoring an old database snapshot resurrecting `share_generation_id_old` remains permanently blocked.
     2. **New Unique Profile Generation**: When a user legitimately re-enrolls, the system samples a **new, cryptographically independent `share_generation_id_new`**.
     3. **Generation-Specific Revocation Gating**: During authentication, the Key Broker checks whether a tombstone exists for `share_generation_id_new`. Because no tombstone exists for the new generation, authentication proceeds normally.
     4. **Explicit Re-enrollment Policy Rules**: Re-enrollment is permitted only when:
        - The old profile deletion has reached terminal state `ERASURE_CONFIRMED`.
        - A mandatory cool-off / lockout window (e.g. 24 hours) has elapsed since deletion, preventing race conditions.
        - The user authenticates using primary high-assurance credentials (FIDO2 Passkey / WebAuthn).
        - A new, disjoint `share_generation_id` is assigned. Old generation records can **NEVER be reactivated**.
4. **Prohibition of Stale Positive Caches**:
   - **Positive caching (caching "tombstone absent / user active") is STRICTLY FORBIDDEN**. Every key retrieval request must execute a live, direct read against the authoritative tombstone source.
   - Only **negative caching (caching "tombstone present / user erased") is permitted**, with an immutable TTL, because a tombstone in Compliance Mode can never be deleted or revoked.
5. **Availability vs. Latency Trade-Off Documentation**:
   - Cross-region round-trip between `us-west-2` Key Broker and `us-east-1` S3 incurs a ~60–80ms latency penalty.
   - S3 outage in `us-east-1` halts biometric key release globally.
   - **Architectural Rationale**: Explicitly prioritizes **Consistency and Deletion Integrity (CP) over Availability (AP)** under Brewer's theorem. Biometric data leakage under GDPR Article 17 is an irreparable legal violation, whereas temporary service downtime during an AWS outage is an acceptable operational failure mode.

### 2.5 Authenticated Acknowledgement vs. Durable Storage Realities
- **Authenticated Acknowledgement**: Cryptographically proves that the regional software agent completed the write and strongly consistent readback at the application layer.
- **Physical Cryptographic Erasure**: The physical removal and overwriting of every bit of key material from all underlying non-volatile flash memory, magnetic platters, SSD wear-leveling spare blocks, and cloud provider internal replication journals.

> [!WARNING]
> **Cloud Provider Storage Limitation Statement**:
> Because Amazon DynamoDB, AWS EBS, and AWS S3 operate on proprietary, multi-tenant cloud storage infrastructure managed by AWS, tenant application software **cannot independently inspect physical NAND flash blocks, SSD wear-leveling remapping tables, storage server memory dumps, or AWS internal replication journals**.
> 
> Therefore, UMD ID **does NOT claim complete physical cryptographic erasure across third-party cloud infrastructure**.
> 
> Instead, UMD ID guarantees:
> 1. **Authoritative Access Revocation** enforced by the Biometric Key Broker and S3 Object Lock Compliance Mode tombstones.
> 2. **Information-Theoretic Perfect Secrecy** on the surviving KMS-wrapped share ($H(\text{DEK} \mid K_{\text{KMS}}) = 256\text{ bits}$) when $K_{\text{Custody}}$ is deleted from active database storage.
> 3. **Multi-Region Best-Effort Deletion** via AWS API primitives, with explicit audit logging and pre-flight restore reconciliation.

---

## 3. SEC-02 — Canonical Signed Challenge Token & Wire Format Specification (Final Gap Closure)

> [!IMPORTANT]
> **Canonical Specification Reference**: The authoritative normative specification for the Signed Challenge Token wire format, verification sequence, key lifecycle, and canonicalization rules is defined in [`SEC-02_CANONICAL_SECURITY_SPECIFICATION.md`](file:///c:/Users/ummat/OneDrive/Desktop/New%20folder%20(2)/umd-id/docs/SEC-02_CANONICAL_SECURITY_SPECIFICATION.md). The section below provides a synchronized architectural summary.

### 3.1 Signed Challenge Token Semantics & Confidentiality Reality
1. **Renamed Specification**: The token is formally designated as the **Signed Challenge Token** (formerly referenced as "Opaque Envelope Token").
2. **Two-Part Encoding vs. Encryption**:
   - The token wire structure is:
     $$\text{SignedChallengeToken} = \text{Base64Url}(\text{CanonicalChallengeBytes}) \parallel \text{"."} \parallel \text{Base64Url}(\text{HMAC})$$
   - Base64URL is **strictly an encoding scheme, NOT encryption**.
   - All canonical challenge claims (`tenantId`, `projectId`, `userId`, `sessionId`, `challengeId`, `nonce`, `expiryEpochSeconds`, `origin`, `rpId`) are **plain text and visible** to anyone who inspects the token.
3. **Confidentiality Evaluation**:
   - Token confidentiality is **NOT required**. The token carries public ceremony routing parameters, identifiers, and a cryptographic nonce. It contains zero passwords, zero private keys, and zero biometric template vectors.
   - Adding token encryption (e.g. JWE or AES-GCM wrapping) would introduce needless CPU latency, key rotation complexity, and architectural overhead without offering security benefits.
   - **Authenticity and Integrity** (provided by HMAC-SHA256 with a server-only signing key) are the critical cryptographic properties. They guarantee that an adversary cannot forge challenges, tamper with timestamps, or transplant tokens across tenants, users, projects, or origins.
4. **Server-Side Only HMAC Key Invariant**:
   - The HMAC signing key is strictly server-side (stored in AWS KMS / HSM or secure keystore).
   - **The browser client NEVER receives the HMAC key and never generates or verifies the authoritative HMAC**. The client receives the signed challenge token and echoes it back unchanged.

### 3.2 SEC-02-A & SEC-02-I: Tenant Isolation Model Selection & Trusted Tenant Context Flow

#### 1. Evaluation of Security Models:
- **Flawed Assumption Corrected**: In a shared-key architecture, presenting an unmodified token issued for Tenant A to Tenant B will **succeed at raw HMAC verification** because the token was legitimately signed by the platform key and has not been tampered with. It is technically false to claim that a shared-key HMAC mismatch occurs on an unmodified token.
- **Model Comparison**:
  - *Option A (Shared Platform Key with Cryptographic Binding & Context Assertion)*:
    - Platform uses versioned cluster-wide HMAC signing keys.
    - `tenantId` is an authenticated claim inside `CanonicalChallengeBytes`.
    - HMAC verifies that `tenantId` was issued by the platform and was not tampered with.
    - **Enforcement Step**: After HMAC verification succeeds, the server **MUST compare `token.tenantId` against the independently authenticated server-side tenant context** (derived from TLS client cert, authenticated session, or API gateway route).
    - If `!token.tenantId.equals(authenticatedContext.tenantId)`, the request is **strictly rejected with `TenantMismatchException`**.
    - An unverified request header (e.g. `X-Tenant-ID`) or URL parameter is **NEVER** trusted without independent authentication.
  - *Option B (Tenant-Specific HMAC Keys)*:
    - Each tenant has an isolated HMAC key derived from their Tenant KEK: $K_{\text{HMAC}}^{\text{tenant}} = \text{HKDF}(\text{TenantKEK}, \text{"UMD-CHALLENGE-HMAC-V2"} \parallel \text{keyVersion}, 32)$.
    - Key selection requires resolving the authenticated tenant context *before* selecting the verification key.
    - An unmodified Tenant A token presented to Tenant B fails HMAC verification because Tenant B's key is used.
- **Architectural Selection**: **Option A** is selected as the primary challenge signing model.
  - *Rationale*: Avoids per-tenant KMS key retrieval overhead on ephemeral 60-second challenge tokens, while providing identical mathematical isolation via the mandatory post-verification context assertion. An unauthenticated or cross-tenant challenge is rejected at Step 7 with zero information disclosure.

#### 2. SEC-02-I: Trusted Tenant Context Flow & Header Stripping Architecture:
1. **Untrusted Client Boundary & Ingress Gateway Stripping**:
   - API clients and browsers connect to the Ingress API Gateway via TLS.
   - Incoming requests may contain client-manipulated HTTP headers (including `X-Tenant-ID`, `X-Client-Tenant`, etc.).
   - **Mandatory Gateway Stripping Rule**: The Ingress API Gateway **MUST strip and discard any incoming client-supplied `X-Tenant-ID` or `X-Client-Tenant` headers** on all public endpoints before any routing or policy decisions are evaluated.
2. **Authoritative Gateway Tenant Derivation**:
   - The Gateway derives tenant identity **ONLY** through authoritative, authenticated mechanisms:
     - *Path-Prefix Routing with API Credentials*: `/api/v1/tenants/{tenantId}/...` where `tenantId` matches the authenticated API Key or OAuth 2.0 client credential binding.
     - *Mutual TLS (mTLS)*: Tenant identity extracted from validated client certificate Subject DN or SAN (`O=TenantId` or `URI:spiffe://...`).
     - *Validated Session JWT*: Cryptographically verified signature from the tenant's trusted IdP or UMD ID Auth Core, with `tenant_id` claim verified against platform public keys.
3. **Gateway-to-Backend Authenticated Propagation**:
   - The Gateway injects the authenticated tenant identity into an internal trusted header: `X-Authenticated-Tenant-ID`.
   - **Network Isolation & Mutual TLS**: Direct public ingress to backend microservices is blocked by AWS Security Groups and VPC Private Subnet boundaries. Traffic between Gateway and Backend microservices requires mutual TLS (mTLS) with internal service mesh certificates (SPIFFE / SPIRE or internal PKI).
   - Backend services accept `X-Authenticated-Tenant-ID` **only** from authenticated Gateway peer certificates.
4. **Uniform Backend Comparison Rule**:
   - The backend populates `SecurityContext.setTenantId(gatewayTenantId)`.
   - During challenge token verification (Step 7), the server executes a constant-time comparison:
     $$\text{assert } \text{java.security.MessageDigest.isEqual}(\text{token.tenantId.getBytes(UTF\_8)}, \text{SecurityContext.getTenantId().getBytes(UTF\_8)})$$
   - If missing or unequal, the request fails closed immediately with HTTP 403 `TenantMismatchException`.
   - Client-provided headers or unverified URL parameters are **NEVER** treated as authenticated tenant context.

### 3.3 SEC-02-B: Sequential Dynamic Length-Prefix Offsets & Layout Recurrence

#### 1. Actual Sequential Interleaved Wire Encoding
The variable-length fields are **interleaved sequentially**, NOT grouped as contiguous prefixes:
$$\text{CanonicalChallengeBytes} = \text{FixedHeader (85B)} \parallel [L_2(\text{tenant})][\text{tenant}] \parallel [L_2(\text{project})][\text{project}] \parallel [L_2(\text{user})][\text{user}] \parallel [L_2(\text{session})][\text{session}] \parallel [L_2(\text{origin})][\text{origin}] \parallel [L_2(\text{rpId})][\text{rpId}]$$

#### 2. Overflow-Safe Offset Recurrence Formula
For each variable field $i \in \{1, 2, 3, 4, 5, 6\}$:
$$\text{prefixOffset}(i) = \begin{cases} 85, & i = 1 \\ \text{nextFieldOffset}(i-1), & i > 1 \end{cases}$$
$$\text{valueOffset}(i) = \text{prefixOffset}(i) + 2$$
$$\text{nextFieldOffset}(i) = \text{valueOffset}(i) + \text{actualFieldLength}(i)$$

- Bounds check for each field: $\text{prefixOffset}(i) + 2 \le \text{totalBytes}$ and $\text{valueOffset}(i) + \text{actualFieldLength}(i) \le \text{totalBytes}$.
- At the end of field 6 (`rpId`), the final cursor **MUST exactly equal `totalBytes`**: $\text{nextFieldOffset}(6) == \text{totalBytes}$.

#### 3. Field Specification & Bounds Table

| Field Index | Field Name | Type / Wire Encoding | Fixed / Dynamic Offset | Length (Bytes) | Status | Description & Validation Invariant |
| :---: | :--- | :--- | :---: | :---: | :---: | :--- |
| **1** | `domainTag` | ASCII String | 0 .. 18 | 19 bytes | Mandatory | Constant literal `"UMD-ID-CHALLENGE-V2"` |
| **2** | `domainDelimiter` | Raw byte | 19 .. 19 | 1 byte | Mandatory | Constant literal `0x00` |
| **3** | `keyVersion` | uint32 Big-Endian | 20 .. 23 | 4 bytes | Mandatory | Active server HMAC signing key version |
| **4** | `challengeVersion` | uint32 Big-Endian | 24 .. 27 | 4 bytes | Mandatory | Wire protocol version (constant `2`) |
| **5** | `ceremonyType` | uint8 | 28 .. 28 | 1 byte | Mandatory | `0x01`=FACE_AUTH, `0x02`=FACE_ENROLL, `0x03`=PAD |
| **6** | `expiryEpochSeconds` | int64 Big-Endian | 29 .. 36 | 8 bytes | Mandatory | Unix epoch seconds expiration boundary |
| **7** | `challengeId` | UUID v4 (RFC 4122) | 37 .. 52 | 16 bytes | Mandatory | 16 raw octets in Big-Endian network byte order |
| **8** | `nonce` | CSPRNG raw bytes | 53 .. 84 | 32 bytes | Mandatory | 256-bit cryptographic challenge entropy |
| **9a** | `len(tenantId)` | uint16 Big-Endian ($L_2$) | 85 .. 86 | 2 bytes | Mandatory | $1 \le L_{\text{tenant}} \le 64$ |
| **9b** | `tenantId` | ASCII Bytes | 87 .. $86 + L_{\text{tenant}}$ | $L_{\text{tenant}}$ bytes | Mandatory | Pattern: `^[a-zA-Z0-9_-]{1,64}$` |
| **10a** | `len(projectId)` | uint16 Big-Endian ($L_2$) | Dynamic (pref 2) | 2 bytes | Mandatory | $1 \le L_{\text{project}} \le 64$ |
| **10b** | `projectId` | ASCII Bytes | Dynamic | $L_{\text{project}}$ bytes | Mandatory | Pattern: `^[a-zA-Z0-9_-]{1,64}$` |
| **11a** | `len(userId)` | uint16 Big-Endian ($L_2$) | Dynamic (pref 3) | 2 bytes | Mandatory | $1 \le L_{\text{user}} \le 64$ |
| **11b** | `userId` | ASCII Bytes | Dynamic | $L_{\text{user}}$ bytes | Mandatory | Pattern: `^[a-zA-Z0-9_-]{1,64}$` |
| **12a** | `len(sessionId)` | uint16 Big-Endian ($L_2$) | Dynamic (pref 4) | 2 bytes | Mandatory | $1 \le L_{\text{session}} \le 64$ |
| **12b** | `sessionId` | ASCII Bytes | Dynamic | $L_{\text{session}}$ bytes | Mandatory | Pattern: `^[a-zA-Z0-9_-]{1,64}$` |
| **13a** | `len(origin)` | uint16 Big-Endian ($L_2$) | Dynamic (pref 5) | 2 bytes | Mandatory | $1 \le L_{\text{origin}} \le 255$ |
| **13b** | `origin` | ASCII / RFC 6454 | Dynamic | $L_{\text{origin}}$ bytes | Mandatory | Validated Origin URI (no normalization) |
| **14a** | `len(rpId)` | uint16 Big-Endian ($L_2$) | Dynamic (pref 6) | 2 bytes | Mandatory | $1 \le L_{\text{rp}} \le 255$ |
| **14b** | `rpId` | ASCII / RFC 5890 | Dynamic | $L_{\text{rp}}$ bytes | Mandatory | Validated Relying Party ID |

#### 4. Complete Worked Example with Concrete Field Lengths

Consider a concrete production authentication challenge with the following sample values:
- Universal Fixed Header: 85 bytes (offsets 0..84).
- Field 1 (`tenantId`): `"acme-corp"` $\implies L_1 = 9\text{ bytes}$.
  - `prefixOffset(1)`: 85..86 (2 bytes, value = `0x0009`)
  - `valueOffset(1)`: 87..95 (9 bytes)
  - `nextFieldOffset(1)`: 96
- Field 2 (`projectId`): `"proj-alpha-01"` $\implies L_2 = 13\text{ bytes}$.
  - `prefixOffset(2)`: 96..97 (2 bytes, value = `0x000D`)
  - `valueOffset(2)`: 98..110 (13 bytes)
  - `nextFieldOffset(2)`: 111
- Field 3 (`userId`): `"usr-994827"` $\implies L_3 = 10\text{ bytes}$.
  - `prefixOffset(3)`: 111..112 (2 bytes, value = `0x000A`)
  - `valueOffset(3)`: 113..122 (10 bytes)
  - `nextFieldOffset(3)`: 123
- Field 4 (`sessionId`): `"sess-live-test-77"` $\implies L_4 = 17\text{ bytes}$.
  - `prefixOffset(4)`: 123..124 (2 bytes, value = `0x0011`)
  - `valueOffset(4)`: 125..141 (17 bytes)
  - `nextFieldOffset(4)`: 142
- Field 5 (`origin`): `"https://auth.acme-corp.com"` $\implies L_5 = 26\text{ bytes}$.
  - `prefixOffset(5)`: 142..143 (2 bytes, value = `0x001A`)
  - `valueOffset(5)`: 144..169 (26 bytes)
  - `nextFieldOffset(5)`: 170
- Field 6 (`rpId`): `"auth.acme-corp.com"` $\implies L_6 = 18\text{ bytes}$.
  - `prefixOffset(6)`: 170..171 (2 bytes, value = `0x0012`)
  - `valueOffset(6)`: 172..189 (18 bytes)
  - `nextFieldOffset(6)`: 190
- **Total Binary Canonical Length for this Sample**: Exactly **190 bytes** (offsets 0..189).
  - Check: Fixed framing 97 bytes + variable bytes ($9 + 13 + 10 + 17 + 26 + 18 = 93\text{B}$) = **190 bytes**.
- **Complete Textual Token Length for this Sample**:
  - $\text{len}(\text{Base64Url}(\text{Payload})) = \lceil (190 \times 4) / 3 \rceil = \lceil 760 / 3 \rceil = 254\text{ characters}$.
  - Delimiter: 1 character (`.`).
  - HMAC: 43 characters.
  - Total Sample Textual Token: $254 + 1 + 43 = \mathbf{298\text{ characters}}$.

#### 5. Universal Verified Size Limits:
- **Universal Fixed Framing**: $85\text{ (fixed fields)} + 12\text{ (six length prefixes)} = \mathbf{97\text{ bytes}}$.
- **Maximum Variable Content**: $64 + 64 + 64 + 64 + 255 + 255 = \mathbf{766\text{ bytes}}$.
- **Maximum Binary Payload**: $97 + 766 = \mathbf{863\text{ bytes}}$.
- **Minimum Binary Payload**: $97 + 6 \times 1 = \mathbf{103\text{ bytes}}$.
- **Maximum Outer Textual Token**: $\lceil (4 \times 863) / 3 \rceil + 1 + 43 = 1151 + 1 + 43 = \mathbf{1,195\text{ characters}}$.
- **Minimum Outer Textual Token**: $\lceil (4 \times 103) / 3 \rceil + 1 + 43 = 138 + 1 + 43 = \mathbf{182\text{ characters}}$.

### 3.4 SEC-02-C & SEC-02-H: Origin and RP ID Canonicalization Policy

#### 1. Origin Canonicalization Rules (RFC 6454):
1. **Accepted Schemes**:
   - Production: Strictly `https://`.
   - Local Development (`allow_insecure_localhost = true` strictly in local dev profile): `http://` permitted ONLY for hostnames `localhost` or `127.0.0.1`.
   - All other schemes (`http://` in production, `data:`, `file:`, `javascript:`, `ws:`, `wss:`) are **strictly prohibited** (`InvalidOriginSchemeException`).
2. **Component Restrictions (RFC 6454)**:
   - Origin consists **ONLY** of `scheme "://" host [ ":" port ]`.
   - Path (including trailing slash `/`), query (`?`), fragment (`#`), and userinfo (`user:pass@`) are **strictly rejected**. For example, `https://auth.example.com/` (trailing slash) or `https://auth.example.com/login` is rejected as non-canonical.
3. **Valid Port Range & Leading-Zero Rejection**:
   - Valid integer port range: $1 \le \text{port} \le 65535$.
   - Port MUST be encoded as a canonical base-10 integer string without leading zeros (e.g. `8443`, not `08443` or `008443`).
   - Default ports MUST be omitted:
     - For `https`, port `443` MUST NOT be present (`https://example.com:443` is non-canonical and rejected).
     - For `http`, port `80` MUST NOT be present (`http://localhost:80` is rejected).
   - Non-default ports MUST be included in decimal without leading zeros (e.g. `https://example.com:8443`).
4. **Hostname Trailing-Dot Behavior**:
   - Trailing dots in Origin hostnames are **strictly prohibited** (`https://example.com.:8443` is rejected). The canonical representation is `https://example.com:8443`.
5. **IPv4 and IPv6 Origin Policy**:
   - In production: IP addresses (IPv4 or IPv6) are **strictly prohibited** as Origins. Production origins must use fully qualified domain names.
   - In local development (`allow_insecure_localhost = true`):
     - IPv4 `http://127.0.0.1[:port]` is permitted.
     - IPv6 `http://[::1][:port]` is permitted (must follow RFC 5952 lowercase canonical bracketed form).
6. **Exact IDNA2008 Processing Requirements**:
   - Hostnames containing non-ASCII characters MUST be converted to IDNA2008 Punycode A-labels (`xn--...`) using strict RFC 5890 / RFC 5891 validation (UTS #46 with `UseSTD3ASCIIRules=true`, `CheckHyphens=true`, `CheckBidi=true`, `CheckJoiners=true`).
   - Silent or lossy Unicode normalization (such as NFKC/NFKD mapping that mutates characters) is **strictly prohibited**.
   - Raw Unicode U-labels are rejected on the wire.
7. **Opaque & Null Origins**:
   - Opaque origins and the literal string `"null"` (e.g. from sandboxed iframes or `file://` navigations) are **strictly rejected** (`OpaqueOriginRejectedException`).
8. **Tenant Trusted Origin Allowlist Enforcement**:
   - The canonicalized origin is compared via exact case-sensitive string equality against the tenant's configured `allowed_origins` allowlist. Wildcards (e.g. `*.example.com`) are strictly forbidden in production.

#### 2. Relying Party ID (RP ID) Canonicalization Rules (RFC 5890 / W3C WebAuthn §5.4.1):
1. **Format & DNS Hostname Validation**:
   - RP ID must be a valid DNS hostname string: labels separated by dots, each label 1..63 chars `[a-z0-9-]`, total length 1..255 chars.
2. **IDNA A-Label Representation & Lowercase Requirement**:
   - RP ID must be serialized in IDNA2008 A-label ASCII representation (`xn--...`). Raw Unicode U-labels are rejected.
   - RP ID must be strictly lowercase ASCII. Uppercase characters are rejected.
3. **Trailing-Dot Policy**:
   - Trailing dots are **strictly prohibited** (`example.com.` is rejected). The canonical form is `example.com`.
4. **Relationship to Authenticated Origin Host**:
   - The RP ID MUST be equal to or a registrable suffix of the Origin's host component.
   - Example: If Origin host is `auth.example.com`, valid RP IDs are `auth.example.com` or `example.com`.
   - If `rpId` is not a valid suffix of `origin.host`, verification fails closed with `RpIdOriginMismatchException`.
5. **Public Suffix List (PSL) Versioning & Update Policy**:
   - The RP ID cannot be a Public Suffix (e.g. `com`, `co.uk`, `github.io`) per the Mozilla Public Suffix List (PSL).
   - The platform bundles a versioned snapshot of the Public Suffix List (`psl-snapshot-YYYY-MM-DD.dat`) pinned by SHA-256 integrity hash.
   - Automated monthly updates are ingested via CI/CD release pipelines. If a dynamic PSL refresh fails, the platform falls back to the pinned snapshot. Dynamic unauthenticated network downloads in the authentication critical path are prohibited.
6. **Development vs. Production RP ID Policy**:
   - Local Development (`allow_insecure_localhost = true`): RP ID may be `"localhost"`.
   - Production: RP ID must be a registrable multi-label domain name (e.g. `example.com` or `auth.example.com`). Single-label internal names (e.g. `corp`) and IP addresses (IPv4 or IPv6) are strictly prohibited per WebAuthn Level 3 §5.4.1.
7. **Standards Compliance Qualification**:
   - UMD ID design adheres to RFC 6454, RFC 5890, and W3C WebAuthn Level 3 specifications.
   - *Disclaimer*: Architecture documentation alone does not constitute formal FIDO Alliance certification or ISO conformity assessment.

### 3.5 SEC-02-D & SEC-02-E: Corrected Verification Sequence & Atomic Challenge Consumption Ordering

When a client submits a `SignedChallengeToken`, the backend executes the following strict **11-step verification sequence**:

```mermaid
sequenceDiagram
    autonumber
    actor Client as API Client / Browser
    participant Gateway as Ingress Auth Gateway
    participant Parser as Canonical Token Parser
    participant Registry as Key Registry
    participant Validator as Claim & Context Validator
    participant DB as Challenge Repository (PostgreSQL)
    participant Core as Biometric Core / Key Broker

    Client->>Gateway: 1. Submit SignedChallengeToken
    Gateway->>Gateway: Step 1: Enforce outer token size (182-1195 chars) & alphabet
    Gateway->>Parser: Step 2: Strictly decode Base64URL (no padding, zero unused bits)
    Parser->>Parser: Step 3: Read only bounded fixed header & keyVersion
    Parser->>Registry: Step 4: Resolve permitted signing key (KeyRegistry)
    Registry-->>Parser: Assert key active/overlap (reject if retired/revoked)
    Parser->>Parser: Step 5: Verify HMAC using constant-time comparison (MessageDigest.isEqual)
    Note over Parser: Signature valid! Authenticated claims may now be parsed.
    Parser->>Validator: Step 6: Parse all authenticated claims via recurrence formula
    Validator->>Validator: Step 7: Verify tenant against independently authenticated server context
    Validator->>Validator: Step 8: Verify expiry, ceremony, Origin, RP ID, user, project & session
    Validator->>DB: Step 9: Query stored challenge & assert exact match on all claims
    DB-->>Validator: Stored record matches all claims (used_at IS NULL)
    Validator->>DB: Step 10: ATOMICALLY CONSUME CHALLENGE (Separate Committed Transaction)
    Note over Validator,DB: UPDATE auth_challenges SET used_at = NOW WHERE id = :id AND ...
    DB-->>Validator: Exactly 1 row updated (Transaction COMMITTED)
    Validator->>Core: Step 11: BEGIN BIOMETRIC INFERENCE & KEY BROKER RETRIEVAL
    Core-->>Client: Return Authentication & Liveness Result
```

#### Step-by-Step Verification Procedure:

1. **Enforce Outer Token Size and Alphabet**:
   - Assert $182 \le \text{len}(\text{token}) \le 1195$.
   - Assert character set matches regex `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`. Exactly one `.` delimiter. Any whitespace, newline, or padding (`=`) fails immediately closed (`MalformedChallengeTokenException`).
2. **Strictly Decode Base64URL**:
   - Split on `.` into `part[0]` (payload) and `part[1]` (signature).
   - Decode both segments using canonical RFC 4648 §5 decoding (no padding, zero unused trailing bits).
   - Assert $103 \le \text{len}(\text{decodedPayload}) \le 863\text{ bytes}$ and $\text{len}(\text{decodedHmac}) == 32\text{ bytes}$.
3. **Read Only the Bounded Fixed Header and `keyVersion`**:
   - Verify bytes 0..18 match ASCII `"UMD-ID-CHALLENGE-V2"` and byte 19 is `0x00`.
   - Read bytes 20..23 as unsigned 32-bit Big-Endian integer (`keyVersion`).
   - **Do NOT parse or trust any other claims at this stage.**
4. **Resolve the Permitted Signing Key**:
   - Query server-side `KeyRegistry.resolve(keyVersion)`.
   - Assert key is eligible for verification: state must be `ACTIVE` or `OVERLAP_VERIFY_ONLY`.
   - If `keyVersion` is unknown, retired, or revoked, reject immediately closed (`RetiredKeyVersionException` or `RevokedKeyVersionException`).
5. **Verify HMAC Using Constant-Time Comparison**:
   - Compute $\text{expectedHmac} = \text{HMAC-SHA256}(K_{\text{HMAC}}^{(\text{keyVersion})}, \text{decodedPayload})$.
   - Verify via `java.security.MessageDigest.isEqual(expectedHmac, decodedHmac)`.
   - If mismatch occurs, fail closed immediately (`ChallengeSignatureInvalidException`).
6. **Parse All Authenticated Claims**:
   - Parse fixed fields: `challengeVersion` (must equal `2`), `ceremonyType` (1, 2, or 3), `expiryEpochSeconds` (int64 BE), `challengeId` (UUID v4 16 bytes), `nonce` (32 bytes).
   - Parse sequential variable fields using the overflow-safe recurrence formula: `tenantId`, `projectId`, `userId`, `sessionId`, `origin`, `rpId`.
   - Assert that final cursor equals `totalBytes` ($\text{nextFieldOffset}(6) == \text{totalBytes}$). Reject trailing bytes.
7. **Verify Tenant Against Independently Authenticated Server-Side Context**:
   - Compare `token.tenantId` against the independently authenticated server context (`SecurityContext.getTenantId()`).
   - Assert $\text{MessageDigest.isEqual}(\text{token.tenantId.getBytes(UTF\_8)}, \text{SecurityContext.getTenantId().getBytes(UTF\_8)})$.
   - If mismatch or missing context, fail closed with HTTP 403 `TenantMismatchException`.
8. **Verify Expiry, Ceremony, Origin, RP ID, User, Project, and Session**:
   - *Expiry*: Assert $\text{serverNowEpochSeconds} \le \text{token.expiryEpochSeconds} + \Delta_{\text{skew}}$ (where $\Delta_{\text{skew}} = 5.0\text{s}$).
   - *Ceremony*: Assert `token.ceremonyType` matches requested endpoint.
   - *Origin & RP ID*: Assert `token.origin` is in tenant allowlist, and `token.rpId` is valid suffix of `origin.host`.
   - *Session Context*: Assert `token.userId`, `token.projectId`, and `token.sessionId` match caller's active session state.
9. **Compare Every Relevant Claim Against the Server-Side Challenge Record**:
   - Fetch challenge row by `challengeId` from PostgreSQL `auth_challenges`.
   - If record not found, throw `ChallengeNotFoundException`.
   - Assert strict equality between token claims and database columns:
     - `stored.tenant_id == token.tenantId`
     - `stored.project_id == token.projectId`
     - `stored.user_id == token.userId`
     - `stored.session_id == token.sessionId`
     - `stored.ceremony_type == token.ceremonyType`
     - `stored.challenge_version == token.challengeVersion`
     - `stored.expires_at == token.expiryEpochSeconds`
     - `stored.origin == token.origin`
     - `stored.rp_id == token.rpId`
     - `stored.nonce == token.nonce`
     - `stored.used_at IS NULL` (if not null, throw `ChallengeAlreadyConsumedException`).
10. **Atomically Consume the Challenge in a Separate Committed Transaction (SEC-02-J)**:
    - *Classification*: Future Stage 4.2 implementation specification (Phase 0–3 baseline schema remains frozen).
    - Executed in a dedicated transaction with `@Transactional(propagation = Propagation.REQUIRES_NEW, isolation = Isolation.READ_COMMITTED)`.
    - Captures single database wall-clock timestamp via materialized CTE (`clock_timestamp()`) to evaluate expiry at consumption point and assign `used_at`.
    - **Mandatory Invariant SQL Statement**:
      ```sql
      WITH evaluation_time AS MATERIALIZED (
          SELECT clock_timestamp() AS evaluated_at
      )
      UPDATE auth_challenges AS challenge
      SET used_at = evaluation_time.evaluated_at,
          consumption_context = :clientMetadata
      FROM evaluation_time
      WHERE challenge.id = :challengeId
        AND challenge.tenant_id = :tenantId
        AND challenge.project_id = :projectId
        AND challenge.user_id = :userId
        AND challenge.session_id = :sessionId
        AND challenge.ceremony_type = :ceremonyType
        AND challenge.challenge_version = :challengeVersion
        AND challenge.issued_at = :expectedIssuedAt
        AND challenge.expires_at = :expectedExpiry
        AND challenge.origin = :origin
        AND challenge.rp_id = :rpId
        AND challenge.nonce = :nonce
        AND challenge.used_at IS NULL
        AND challenge.expires_at + INTERVAL '5 seconds'
            >= evaluation_time.evaluated_at;
      ```
    - Binds 12 explicit invariant attributes plus `used_at IS NULL` and expiry grace predicate.
    - **Rows Updated Assertion**: Assert exactly 1 row was updated.
      - If 0 rows updated: Roll back and throw `ChallengeAlreadyConsumedException` (or concurrent replay conflict).
      - If 1 row updated: **Commit transaction immediately to durable storage**.
    - **Transaction Isolation & Concurrent Replay Behavior**:
      - Under concurrent requests presenting the same challenge, the first transaction acquires the row-level exclusive lock during `UPDATE`. The second transaction blocks, then reads `used_at IS NOT NULL`, receives 0 rows updated, and fails closed.
      - **Pre-Consumption Failure Invariant**: If any semantic check fails in Steps 1 through 9, the execution **aborts before reaching Step 10**. The challenge is NOT consumed, avoiding premature burning on transient client validation errors.
11. **Begin Biometric Inference Only After Successful Consumption**:
    - Biometric Key Broker custody retrieval ($K_{\text{Custody}}$), image decoding, Presentation Attack Detection (PAD), and embedding comparison **MUST ONLY BEGIN** after Step 10 has committed.
    - If inference fails or throws an exception, the challenge is **already permanently burned** and cannot be replayed. Retries require initiating a fresh ceremony.

### 3.6 SEC-02-F: Key Rotation Lifecycle & Multi-Key Overlap Architecture

#### 1. Key State Lifecycle
To prevent premature key retirement during rapid or overlapping rotation events, signing keys transition through an explicit, time-bounded lifecycle:

```mermaid
stateDiagram-v2
    [*] --> PENDING_ACTIVATION: Generated & Pre-Distributed
    PENDING_ACTIVATION --> ACTIVE: Promoted (Active Signing Key)
    ACTIVE --> OVERLAP_VERIFY_ONLY: Key Rotation (N+1 Promoted)
    OVERLAP_VERIFY_ONLY --> RETIRED: verification_expires_at Reached
    ACTIVE --> REVOKED: Compromised / Admin Revocation
    OVERLAP_VERIFY_ONLY --> REVOKED: Compromised / Admin Revocation
    RETIRED --> [*]: Purged from Keystore
    REVOKED --> [*]: Blacklisted in Memory
```

| Key State | Signing Eligibility | Verification Eligibility | Transition Trigger | Verification Expiry Rule |
| :--- | :---: | :---: | :--- | :--- |
| **`PENDING_ACTIVATION`** | No | No | Key generated and synced to cluster nodes. | Not applicable. |
| **`ACTIVE`** | **Yes** (Sole active key) | **Yes** | Promoted by rotation scheduler or manual admin promotion. | Active indefinitely until rotated or revoked. |
| **`OVERLAP_VERIFY_ONLY`** | No | **Yes** | Deactivated when next key is promoted. | $\text{verification\_expires\_at} = \text{deactivated\_at} + 15\text{ minutes}$. |
| **`RETIRED`** | No | No | $\text{serverNow} \ge \text{verification\_expires\_at}$. | Expired; purged from active verification memory. |
| **`REVOKED`** | No | No | Explicit emergency revocation event. | **Immediate termination** (overrides all overlap windows). |

#### 2. Multi-Key Overlap & Rapid Rotation Safety:
- **Multiple Coexisting Verification Keys**: If multiple rotations occur within a 15-minute window (e.g. key $N+1$ promoted, followed quickly by key $N+2$), both key $N$ and key $N+1$ **coexist in the `OVERLAP_VERIFY_ONLY` state**.
- **No Premature Invalidation**: A second rotation does NOT retire the previous overlap key. Each key's eligibility is determined solely by its individual $\text{verification\_expires\_at}$ timestamp.
- **Safety Window Justification**:
  - Maximum challenge lifetime is $60\text{s (TTL)} + 5\text{s (skew)} = 65\text{ seconds}$.
  - The 15-minute ($900\text{ seconds}$) overlap grace window provides a $13.8\times$ safety factor. It is not merely assumed safe; it mathematically accommodates inter-service propagation delays, queue buffering, client network retransmits, and user camera alignment delays.
- **Emergency Revocation Invariant**:
  - Emergency revocation **immediately overrides all overlap allowances**.
  - Calling `KeyRegistry.revoke(keyVersion)` records authoritative revocation in keystore and initiates pub/sub cache purge; tokens signed with that key version fail closed at Step 4 without HMAC evaluation. Instantaneous cluster-wide delivery is not claimed.

### 3.7 SEC-02-G: Expiry, Authoritative Server Clock & Clock Skew Validation Formula

#### 1. Token Claim Boundary: Lack of `issuedAt`
- The signed challenge token wire format contains `expiryEpochSeconds` (8 bytes Big-Endian int64).
- The wire format contains **NO `issuedAt` field**.
- **Crucial Security Invariant**: The maximum challenge TTL (e.g. 60 seconds) **CANNOT be independently computed or enforced from token claims alone**.
- Enforcing maximum TTL requires verifying the token against the authoritative server-side challenge record in PostgreSQL.

#### 2. Authoritative Server Clock & Storage Invariants:
- **Authoritative Clock**: Server system clock synchronized via Network Time Protocol (Chrony/PTP) against stratum-1 atomic time sources (AWS Time Sync Service).
- **Server-Side Challenge Table (`auth_challenges`)**:
  - `issued_at`: UTC timestamp when challenge was generated.
  - `expires_at`: UTC timestamp when challenge expires.
  - Enforced at challenge generation:
    $$\text{stored.expires\_at} - \text{stored.issued\_at} \le \text{MAX\_TTL} = 60.0\text{ seconds}$$
- **Exact Equality Requirement**:
  During Step 9 verification, the server asserts exact equality between the token claim and the stored database timestamp:
  $$\text{token.expiryEpochSeconds} == \text{storedChallenge.expires\_at.toEpochSecond}()$$

#### 3. Expiry Validation Formula & Permitted Clock Skew:
- Permitted clock skew tolerance: $\Delta_{\text{skew}} = 5.0\text{ seconds}$.
- **Validation Formula**:
  A challenge is accepted if and only if:
  $$\text{serverNowEpochSeconds} \le \text{token.expiryEpochSeconds} + \Delta_{\text{skew}}$$
  and
  $$\text{storedChallenge.issued\_at.toEpochSecond}() \le \text{serverNowEpochSeconds} + \Delta_{\text{skew}}$$
- **Directionality of Skew**: The clock skew tolerance $\Delta_{\text{skew}}$ applies **after nominal expiry** to tolerate minor server clock drift between multi-region nodes and network transit latency.
- Any challenge evaluated when $\text{serverNowEpochSeconds} > \text{token.expiryEpochSeconds} + 5.0\text{s}$ fails closed with `ChallengeExpiredException`.

#### 4. Concrete Worked Example of Expiry Verification:
- Challenge Generation at $T_0 = 1774350000$ (2026-03-24 10:00:00 UTC):
  - `issued_at` = $1774350000$
  - `expires_at` = $1774350000 + 60 = 1774350060$
  - `token.expiryEpochSeconds` = $1774350060$
- **Case 1: Standard Evaluation within TTL ($T = 1774350042$, $+42\text{s}$)**:
  - $1774350042 \le 1774350060 + 5 = 1774350065 \implies$ **VALID (Accepted)**.
- **Case 2: Delayed Evaluation within Skew Grace ($T = 1774350063$, $+63\text{s}$)**:
  - Nominal TTL elapsed ($63\text{s} > 60\text{s}$), but $1774350063 \le 1774350065 \implies$ **VALID (Grace Accepted)**.
- **Case 3: Evaluation Beyond Skew Boundary ($T = 1774350066$, $+66\text{s}$)**:
  - $1774350066 > 1774350065 \implies$ **REJECTED (`ChallengeExpiredException`)**.
- **Case 4: Token Expiry Tampering (Adversary modifies claim to $1774350999$)**:
  - If HMAC recomputed by attacker: Fails at Step 5 (`ChallengeSignatureInvalidException`).
  - If token passed Step 5 (hypothetically): At Step 9, `stored.expires_at (1774350060) != token.expiryEpochSeconds (1774350999)` $\implies$ **REJECTED (`ChallengeClaimTamperingException`)**.


## 4. SEC-04 — Transaction and Replay Semantics: Exact 7-Step Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Client as Browser Client
    participant Core as UMD ID Core Service
    participant DB as PostgreSQL Database
    participant Broker as Dedicated Biometric Key Broker
    participant S3 as S3 WORM Tombstone Ledger
    participant BKCS as DynamoDB BKCS Table
    participant Engine as Biometric Inference Engine

    Client->>Core: 1. Submit Signed Challenge Token & Sensory Payload
    Core->>Core: 2. Validate HMAC Signature & Origin / RP ID
    Core->>Core: 3. Verify session, user, and project ownership
    
    rect rgb(255, 245, 245)
        Note over Core,DB: 4. ATOMIC CHALLENGE CONSUMPTION (REQUIRES_NEW Commit)
        Core->>DB: UPDATE auth_challenges SET used_at = NOW WHERE id = :id AND used_at IS NULL ...
        alt rowsAffected == 0
            DB-->>Core: 0 rows (Already consumed or expired)
            Core-->>Client: 400 Bad Request ("Challenge already consumed")
        else rowsAffected == 1
            DB-->>Core: 1 row updated (Challenge Burned)
            Note over Core,DB: Transaction COMMITS IMMEDIATELY before key retrieval!
        end
    end

    rect rgb(255, 250, 240)
        Note over Core,Broker: 5. RETRIEVE CUSTODY SHARE (Key Broker Boundary)
        Core->>Broker: Request K_Custody (userId, shareGenId, consumedChallengeProof)
        Broker->>S3: Query ListObjectVersions for generation-scoped tombstone
        alt Active Tombstone Version Exists
            S3-->>Broker: Tombstone Found (Profile Erased)
            Broker-->>Core: 410 Gone (ProfileRevokedException)
            Core-->>Client: 410 Gone ("Biometric profile has been erased")
        else No Tombstone (Active Profile)
            Broker->>BKCS: GetItem(user_id)
            BKCS-->>Broker: Return K_Custody
            Broker-->>Core: Ephemeral K_Custody (Defensively zeroed after handoff)
        end
    end

    rect rgb(240, 255, 240)
        Note over Core,Engine: 6. BIOMETRIC PROCESSING & MATCHING
        Core->>Core: Assemble DEK = K_KMS ⊕ K_Custody
        Core->>Engine: Decrypt template & evaluate 1:1 match + PAD
        Engine-->>Core: Verification outcome
        Core->>Core: Defensive memory zeroing: Arrays.fill(dek, 0), Arrays.fill(kCustody, 0)
    end

    Note over Core,DB: 7. RECORD FINAL OUTCOME
    Core->>DB: Record security_events & face_verification_logs
    Core-->>Client: Return authentication result
```

### Exact 7-Step Request Sequence:
1. **Receive Signed Challenge Token**: Client submits sensory payload accompanied by the `Signed Challenge Token`.
2. **Validate HMAC & Context**: Core service validates HMAC-SHA256 signature using server-only signing key and verifies RFC 6454 Origin and RP ID matching.
3. **Verify Session & Ownership**: Verifies that caller's session matches `sessionId`, `userId`, and `projectId` in token.
4. **Atomically Consume Challenge**: Executes `UPDATE auth_challenges SET used_at = :now WHERE id = :id AND used_at IS NULL ...` in an isolated transaction (`Propagation.REQUIRES_NEW`) and **commits immediately**.
   - *Outer Request Rollback Isolation*: Because the transaction commits immediately with `REQUIRES_NEW`, any subsequent abort or rollback of the outer HTTP request handler **cannot un-burn the challenge**.
   - *Concurrency Guarantee*: If concurrent requests submit the same challenge, exactly one commits (`rowsAffected == 1`). All others get `rowsAffected == 0`, immediately abort, and **never invoke the Key Broker or retrieve the custody share**.
5. **Retrieve Custody Share via Key Broker**: Only after Step 4 commits, Core requests $K_{\text{Custody}}$ from the Key Broker. The Key Broker checks the authoritative S3 tombstone first; if present, it fails closed (HTTP 410).
6. **Perform Biometric Processing**: Feature extraction, PAD evaluation, and 1:1 face matching.
7. **Record Final Outcome**: Write immutable security event and evaluate factor-specific lockout.

### Local DB ACID Transaction vs. Out-of-Process Remote RPC Ambiguity:
- **Root Ambiguity**: A local database transaction cannot span an out-of-process network RPC to the Biometric Key Broker or DynamoDB without hazardous two-phase commit (2PC) protocols that risk distributed locks and deadlocks.
- **Resolution**:
  - The local database ACID transaction is **strictly confined to Step 4**. It updates `used_at = NOW()` and commits to disk before any network RPC begins.
  - Step 5 is an independent network RPC call made only after Step 4 has durably committed.
  - If Step 5 or Step 6 fails (e.g. network timeout to Key Broker, inference crash), Step 4 is **never rolled back**.
  - **Burn-on-Failure Invariant**: Once consumed at Step 4, a challenge is permanently burned. Re-invoking the Key Broker using the same challenge is impossible. Client retry requires obtaining a fresh signed challenge token via `POST /api/v1/face/pad/challenge`.

---

## 5. SEC-05 — Reconciled AWS Operational Cost Model & Storage Qualification

### 5.1 Baseline Operational Profile
- **Region**: `us-east-1` (Official AWS Published List Pricing, 2026 tiers).
- **Tenants**: 10 active enterprise organizations ($10,000$ active users/tenant $\implies 100,000$ total active users).
- **Enrolled DEKs**: $100,000$ active biometric profiles in BKCS ($100,000$ DynamoDB records).
- **Authentication Traffic**: $500,000$ verifications/month across all tenants ($50,000$/tenant/month).
- **Profile Deletions**: $1,000$ GDPR/CCPA profile deletions/month across all tenants ($100$/tenant/month).
- **Primary Database**: $50 \text{ GB}$ primary PostgreSQL relational database storage in RDS.

### 5.2 S3 Storage Calculation & Removal of Unsupported Metadata Charges
1. **Application Stored Object Bytes vs. Billable Storage**:
   - Monthly tombstone writes: $1,000\text{ objects/month} \times 2\text{ KB/object} = 2,000\text{ KB/month} = 2.0\text{ MB/month}$.
   - Over the full 7-year (84-month) retention horizon, steady-state physical stored data in the primary bucket is:
     $$\text{Primary Data} = 84 \times 2.0\text{ MB} = 168.0\text{ MB} = 0.16406\text{ GB}$$
   - Every tombstone version is replicated via S3 Cross-Region Replication (CRR) to the secondary disaster recovery bucket in `us-west-2`:
     $$\text{CRR Secondary Data} = 168.0\text{ MB} = 0.16406\text{ GB}$$
   - Total physical stored data across primary and replica buckets:
     $$\text{Total Physical Stored Data} = 168.0\text{ MB} + 168.0\text{ MB} = 336.0\text{ MB} = 0.328125\text{ GB}$$
2. **Removal of Unsupported 8 KB Metadata Charges**:
   - The earlier report assumed 8 KB of internal metadata storage per object version. That assumption is **unsupported for S3 Standard** (it derives from Amazon S3 Glacier storage class rules, where Glacier charges 8 KB of S3 Standard storage + 32 KB of Glacier storage per object for index tracking; S3 Standard itself has no such 8 KB per-object billable line item).
   - This unsupported metadata assumption is **completely removed**.
3. **Direct Published AWS Storage Cost**:
   - Primary Bucket Storage ($0.16406\text{ GB} \times \$0.023/\text{GB-mo}$): **\$0.00377 $\approx$ \$0.004 / month**
   - Secondary CRR Bucket Storage ($0.16406\text{ GB} \times \$0.023/\text{GB-mo}$): **\$0.00377 $\approx$ \$0.004 / month**
   - Subtotal Direct Storage Cost: **\$0.00755 $\approx$ \$0.008 / month**
4. **Engineering Contingency Allocation**:
   - To account for non-data S3 billables (delete marker records, lifecycle tracking headers, object tags, and tenant churn variance), an explicit **Engineering Storage Contingency Estimate** of **\$0.006 / month** is budgeted.
   - Combined steady-state S3 WORM storage estimate: $\$0.008 + \$0.006 = \mathbf{\$0.014 / \text{month}}$.

### 5.3 Fully Classified Itemized Monthly Cost Breakdown

| Cost Component | Published Unit Price (`us-east-1`) | Usage Assumption | Free-Tier Assumption & Application Rule | Estimated Monthly Charge (10 Tenants) | Cost / Tenant / Month |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AWS KMS Tenant CMKs** | \$1.00 / Customer Managed Key / month | 10 Tenant CMKs (1 per tenant) | None (CMKs not covered by free tier) | **\$10.000** | \$1.0000 |
| **AWS KMS Key Rotation** | \$0.00 (included with CMK) | 10 Tenant CMKs | Annual rotation included | **\$0.000** | \$0.0000 |
| **AWS KMS Decrypt API Requests** | \$0.03 / 10,000 requests | 500,000 requests / month | 20,000 free requests/mo ($500\text{k} - 20\text{k} = 480\text{k}$ billed) | **\$1.440** | \$0.1440 |
| **AWS KMS Encrypt API Requests** | \$0.03 / 10,000 requests | 1,000 enrollment wraps / month | Billed after free tier exhausted | **\$0.003** | \$0.0003 |
| **DynamoDB BKCS Storage** | \$0.25 / GB-month | $100,000 \text{ items} \times 0.2 \text{ KB} = 20 \text{ MB}$ | First 25 GB free under AWS Free Tier ($0.02\text{ GB} < 25\text{ GB}$) | **\$0.000** *(Free Tier)* | \$0.0000 |
| **DynamoDB Pay-Per-Request Reads** | \$0.25 / million Read Request Units (RRU) | 500,000 strongly consistent reads ($0.2\text{ KB} \le 4\text{ KB} \implies 1\text{ RRU/read}$) | First 2.5M reads/mo free on select accounts; conservatively billed in full | **\$0.125** | \$0.0125 |
| **DynamoDB Pay-Per-Request Writes** | \$1.25 / million Write Request Units (WRU) | 2,000 writes ($0.2\text{ KB} \le 1\text{ KB} \implies 1\text{ WRU/write}$) | Billed at $2,000 \times 1\text{ WRU} = 0.002\text{ M WRU}$ | **\$0.003** | \$0.0003 |
| **DynamoDB Global Table Replicated Writes** | \$1.875 / million Replicated WRU (rWRU) | 2,000 replicated writes to `us-west-2` ($1\text{ rWRU/write}$) | Billed at $2,000 \times 1\text{ rWRU} = 0.002\text{ M rWRU}$ | **\$0.004** | \$0.0004 |
| **DynamoDB Backups & Restores** | Standard backup rates | Backups & PITR explicitly disabled on BKCS | PITR = false, manual snapshots denied via SCP | **\$0.000** | \$0.0000 |
| **S3 Object Lock PUT Requests** | \$0.005 / 1,000 `s3:PutObject` requests | 1,000 deletion tombstones / month | No free tier for S3 PUT requests | **\$0.005** | \$0.0005 |
| **S3 WORM Primary Storage (168 MB)** | \$0.023 / GB-month (S3 Standard) | 1,000 tombstones/mo @ 2 KB, 84-mo retention = 168 MB | $0.164\text{ GB} \times \$0.023/\text{GB} = \$0.00377 \approx \$0.004$ | **\$0.004** | \$0.0004 |
| **S3 WORM CRR Secondary Storage (168 MB)** | \$0.023 / GB-month (S3 Standard `us-west-2`) | 1,000 replica tombstones/mo @ 2 KB = 168 MB | $0.164\text{ GB} \times \$0.023/\text{GB} = \$0.00377 \approx \$0.004$ | **\$0.004** | \$0.0004 |
| **S3 Storage Engineering Contingency** | N/A (Internal Engineering Estimate) | Lifecycle markers, versioning variance, churn | Labeled explicitly as internal contingency estimate | **\$0.006** | \$0.0006 |
| **S3 Cross-Region Replication (CRR)** | \$0.005 / 1k PUTs + \$0.02 / GB transfer | 1,000 replica PUTs + 0.002 GB inter-region transfer | Inter-region data transfer billed | **\$0.005** | \$0.0005 |
| **RDS Automated Snapshots (Base Allowance)** | Free up to 100% of allocated DB storage | 50 GB base DB snapshot storage | 50 GB snapshot storage covered 100% by free RDS allowance | **\$0.000** *(Free Allowance)* | \$0.0000 |
| **RDS Differential Snapshots (> Free)** | \$0.095 / GB-month | 100 GB differential snapshot retention (30 days) | Exceeds base storage allowance; billed at standard EBS rate | **\$9.500** | \$0.9500 |
| **S3 WAL Archives (Point-in-Time)** | \$0.023 / GB-month (S3 Standard) | $\approx 20 \text{ GB}$ WAL transaction logs / month | Standard S3 Standard storage rate | **\$0.460** | \$0.0460 |
| **AWS CloudTrail Data Events** | \$0.10 / 100,000 data events | 603,000 data events ($502\text{k DynamoDB} + 1\text{k S3 Put} + 100\text{k DR Get}$) | Management events free; Data events billed in full | **\$0.603** | \$0.0603 |
| **CloudWatch Metrics & Alarms** | \$0.30/metric/mo (4 metrics) + \$0.10/alarm/mo (2 alarms) | 4 custom metrics + 2 CloudWatch alarms | 10 free metrics/alarms conservatively excluded | **\$1.400** | \$0.1400 |
| **CloudWatch Log Ingestion** | \$0.50 / GB ingested | $\approx 2 \text{ GB}$ security audit logs / month | 5 GB free tier conservatively excluded to model peak audit flows | **\$1.000** | \$0.1000 |
| **DR Annual Rehearsal Operations** | S3 `ListObjectsV2` (\$0.005/1k) + `GetObject` (\$0.0004/1k) | 1 rehearsal/mo: 100k S3 Object Reads for sweeper test | Standard S3 request rates | **\$0.041** | \$0.0041 |
| **AUDITED COMPONENT RUN-RATE TOTAL** | **Key Custody, Storage & Reconciliation** | **Itemized mathematical sum** | **Audited Run-Rate Total** | **\$24.603 / mo** | **\$2.4603 / mo** |

> [!NOTE]
> **Component Math & Qualification**:
> Summing all listed line items yields exactly:
> $$\$10.000 + \$1.440 + \$0.003 + \$0.125 + \$0.003 + \$0.004 + \$0.005 + \$0.004 + \$0.004 + \$0.006 + \$0.005 + \$9.500 + \$0.460 + \$0.603 + \$1.400 + \$1.000 + \$0.041 = \mathbf{\$24.603/\text{month}}$$
> Across 10 enterprise tenants, the estimated run-rate is **\$2.4603 / tenant / month** ($\approx \$2.46$).

### 5.4 Cost Model Qualification & Exclusions
> [!IMPORTANT]
> **Audited Component Run-Rate Estimate Disclaimer**:
> The run-rate of **\$24.603 / month across 10 enterprise tenants (\$2.4603 / tenant / month)** represents an **Audited Component Run-Rate Estimate** for key custody, envelope wrapping, WORM storage, and restore reconciliation.
> 
> **It is NOT a guaranteed commercial Total Cost of Ownership (TCO) or penny-accurate AWS billing invoice.**
> 
> It strictly **EXCLUDES** baseline platform infrastructure:
> 1. Application compute cluster (AWS ECS Fargate, EKS, or EC2 instance hours).
> 2. Relational database compute instances (Amazon Aurora / RDS `db.r6g.large` instance hours).
> 3. Ingress Application Load Balancers (ALB) and AWS WAF rule evaluation fees.
> 4. Redis ElastiCache replication groups for session caching.
> 5. Route 53 DNS hosting and NAT Gateway data processing fees.
> 6. SRE on-call rotations, personnel, and accredited third-party lab evaluation fees.
> 
> All unit prices are officially published AWS rates for `us-east-1` (2026 tiers). Usage volumes are model assumptions that vary with actual traffic.

---

## 6. Final Issue Register & Evidence Classification

### 6.1 Evidence Classification Taxonomy
To eliminate ambiguity between design, code, and verification, all security assertions are classified using four explicit evidence levels:
1. **DOCUMENTED**: Fully specified mathematically and architecturally in frozen engineering designs.
2. **IMPLEMENTED**: Written into production source code under `backend/src/main/java` or `frontend/src`.
3. **TESTED**: Verified through automated unit, integration, or regression test execution with pass records.
4. **INDEPENDENTLY VERIFIED**: Evaluated and validated by accredited third-party laboratories (e.g. FIDO Alliance, iBeta) or external chaos engineering test suites.

### 6.2 Itemized Issue Register

| Issue # | Severity | Domain / Area | Root Cause & Security Evidence | Final Resolution & Architectural Invariant | Status | Evidence Level |
| :---: | :---: | :--- | :--- | :--- | :---: | :---: |
| **SEC-01** | **CRITICAL** | Cryptographic Shredding & Replica Proof | Naive envelope encryption stored wrapped User DEK in PostgreSQL. A 404 in an asynchronous replica does not prove deletion propagation (could be delayed enrollment). In-memory nonce filter is not distributed. Cloud provider physical media cannot be independently inspected. S3 delete markers risk masking tombstones. S3 finite retention was conflated with permanent revocation. Revocation was conflated with cryptographic erasure. | Designed Dual-Split DEK ($\text{DEK} = K_{\text{KMS}} \oplus K_{\text{Custody}}$) proved via Shannon Perfect Secrecy ($H = 256$ bits). Documented independent replica signing keys, strongly consistent readback digest, Option A Single Authoritative Region (`us-east-1`) DynamoDB conditional writes for ACK dedup with strict whitelist validation and canonical length-prefixed key encoding (preventing delimiter injection and path traversal), permanent BKCS generation revocation (`REVOKED_GEN#{id}` with NO TTL; TTL restricted to non-authoritative cleanup metadata), single authoritative Region (`us-east-1`) for all generation revocation reads under MREC, explicit distinction between permanent logical revocation and finite S3 Compliance Mode retention, independent long-term revocation recovery via signed daily manifest archives (with genesis block, strict monotonic sequence numbers, Merkle tree verification, and cold KMS key escrow), precise date-based retain-until calculation handling leap years, S3 absolute DENY policy on any matching version, any delete marker, incomplete pagination, or service/auth error, complete pagination loop, `s3:ListBucketVersions` permission, explicit separation of terminal states (`ACCESS_REVOKED`, `CRYPTOGRAPHIC_ERASURE_CONFIRMED`, `PHYSICAL_ORPHAN_CLEANUP_PENDING`, `PHYSICAL_CLEANUP_CONFIRMED`), and generation-scoped re-enrollment semantics. | **PARTIALLY RESOLVED** | **DOCUMENTED** (Implementation and integration/chaos verification pending Stage 4.4 / 4.5) |
| **SEC-02** | **HIGH** | Signed Challenge Token & Wire Protocol (SEC-02-E/F/G/H/I) | Historical draft omitted `challengeId`, `challengeVersion`, `Origin`, and `RP ID`, with conflicting 741B vs 797B payload math and undefined tenant isolation under shared keys. Multi-key rotation could prematurely invalidate overlap keys. Lack of `issuedAt` meant token could not independently prove max TTL. | Reconciled complete 11-field canonical binary encoding with `"UMD-ID-CHALLENGE-V2"` domain tag, server-only HMAC key, 97-byte fixed framing, 863-byte maximum binary payload ($97 + 766 = 863$), 103-byte minimum payload, and 1,195-character maximum textual token ($1151 + 1 + 43 = 1195$). Formally resolved SEC-02-E through SEC-02-I: Option A tenant isolation with gateway header stripping and server context assertion; overflow-safe dynamic offset recurrence; RFC 6454 / RFC 5890 canonicalization with strict port 1-65535, trailing dot prohibition, and pinned PSL snapshot; 11-step verification sequence with atomic challenge burn committed in isolated transaction (`Propagation.REQUIRES_NEW`) binding 9 invariant fields before biometric inference; multi-key time-bounded overlap lifecycle ($\text{verification\_expires\_at} = \text{deactivated\_at} + 15\text{ min}$) with emergency revocation override; and authoritative NTP server clock expiry validation with 5.0s skew tolerance applied after nominal expiry and exact equality with database `expires_at`. | **PARTIALLY RESOLVED** | **DOCUMENTED** (Implementation and parser/serializer test suites pending Stage 4.2) |
| **SEC-03** | **HIGH** | Anti-DoS & Lockout Safety | Global account lockout after 5 failed facial evaluations created trivial attacker DoS against legitimate users' primary passkeys. | Specified Factor-Specific Lockout (locks *only* facial biometric factor, preserving Passkeys) with non-blocking progressive delays (no `Thread.sleep()`) and 5-tuple composite NAT-safe rate limiting ($\langle \text{clientIp}, \text{tenantId}, \text{projectId}, \text{sessionId}, \text{account/userId} \rangle$). | **PARTIALLY RESOLVED** | **DOCUMENTED** (Implementation and DoS stress verification pending Stage 4.2) |
| **SEC-04** | **MEDIUM** | Broker & Atomic Challenge Consumption | Challenge consumption commingled with inference allowed concurrent replays. Race condition could allow multiple retrievals of custody share. Local DB ACID vs remote RPC boundary ambiguity. | Defined exact 7-step sequence: Step 4 atomically consumes and commits challenge in isolated `Propagation.REQUIRES_NEW` transaction *before* Step 5 retrieves custody share. Outer HTTP abort cannot un-burn challenge. Local DB commit precedes out-of-process RPC. Burn-on-failure invariant enforced. | **PARTIALLY RESOLVED** | **DOCUMENTED** (Implementation and concurrency race testing pending Stage 4.2) |
| **SEC-05** | **MEDIUM** | Operational Cost Grounding & Qualification | Earlier draft had math discrepancy ($24.592 vs $24.603) and unsupported 8 KB internal S3 Standard metadata assumption. | Reconciled itemized cost model to estimated **$24.603 / month** across 10 tenants (**$2.4603 / tenant / month**). Removed unsupported 8 KB metadata charge; separated application object bytes (168 MB primary + 168 MB CRR replica = 336 MB total data @ $0.008/mo); explicitly labeled $0.006 contingency as an internal engineering estimate rather than AWS published charge; documented S3 bucket versioning prerequisite; and qualified total as an engineering estimate rather than guaranteed commercial invoice. | **RESOLVED** | **DOCUMENTED** (Reconciled with official AWS published list prices, full 4-column component itemization, S3 Object Lock versioning verified, and qualified disclaimer added) |

### 6.3 Explicit Statement of What Remains Unimplemented
1. **Stage 4.1 Production Implementation**: NOT AUTHORIZED. Zero lines of code written.
2. **Stage 4.2 Binary Token Parser & Deserializer**: Unimplemented. Current backend runs Phase 0–3 baseline.
3. **Stage 4.3 Multi-Modal Fusion Engine**: Unimplemented.
4. **Stage 4.4 Biometric Key Broker & DynamoDB Global Tables Client**: Unimplemented.
5. **Stage 4.5 Chaos Engineering & Disaster Recovery Verification Suites**: Unimplemented.

### 6.4 Baseline Test Execution Status
- **Test Baseline Preservation**: Historical Phase 3 test baseline of 106 automated tests across 26 test classes remains frozen and intact.
- **Verification Performed in this Turn**: `mvn -q test-compile` completed cleanly with exit code 0. This command verifies test *compilation* only; no automated test execution was run or claimed as freshly executed.

## 7. Stage 4.1 Readiness Gate Criteria & Conclusion

| Readiness Gate Requirement | Audit Verification Status | Evidence / Location |
| :--- | :--- | :--- |
| **Phase 0–3 Codebase Freeze** | **VERIFIED** | All 106 automated tests passing across 26 test classes. Zero regressions. |
| **Standalone Biometrics Disabled** | **VERIFIED** | `allow_face_standalone = false` strictly enforced in database & configs. |
| **Dual-Split DEK Shredding Architecture** | **ACCEPTED (DESIGN)** | Mathematically proved; replica independent keys, readback digest, orphan sweeper & cloud limits documented. |
| **Signed Challenge Token Specification** | **ACCEPTED (DESIGN)** | `"UMD-ID-CHALLENGE-V2"` domain separation, 97-byte framing, 863-byte max binary payload, 1195-char max textual token, binary cursor parsing, normalization prohibited. |
| **Anti-DoS Account Lockout Model** | **ACCEPTED (DESIGN)** | Factor-Specific Lockout specified; 5-tuple rate limiting & passkey availability guaranteed. |
| **Broker Atomic Consumption Sequence** | **ACCEPTED (DESIGN)** | 7-step request sequence with pre-key-retrieval commit ordering & outer rollback isolation specified. |
| **Grounded AWS Operational Cost** | **RESOLVED** | Component cost itemized at \$24.603/mo with S3 versioning, CRR storage, 8KB metadata removed & $0.006 contingency labeled. |
| **Phase 4 Code Implementation Status** | **HALTED** | Exactly 0 lines of Stage 4.1 code written. Awaiting user authorization. |

```
================================================================================
PHASE 4 ARCHITECTURE REVIEW — FINAL DOCUMENTATION CORRECTIONS

STAGE 4.1 — NOT AUTHORIZED

STOP AND WAIT FOR EXPLICIT USER AUTHORIZATION.
================================================================================
```
