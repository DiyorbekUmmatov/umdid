# UMD ID — BIOMETRIC DATA RESTORE SAFETY & CRYPTOGRAPHIC ERASURE DESIGN
## Technical Architecture for GDPR Article 17 Erasure, Dual-Split DEK Key Management, DynamoDB Replication Realities & S3 WORM Tombstones

> **Product**: UMD ID — Modular Multi-Tenant Biometric Authentication SaaS Platform  
> **Topic**: Biometric Template Lifecycle, Cryptographic Shredding, Cloud Provider Storage Realism & Post-Restore Disaster Recovery  
> **Status**: **SECURITY DESIGN SPECIFICATION — DESIGN-ONLY (NO CODE IMPLEMENTED)**  
> **Target Regulations & Standards**: GDPR Article 17 ("Right to be Forgotten"), CCPA § 1798.105, NIST SP 800-88 Rev 1 (Guidelines for Media Sanitization), FIPS 140-3  

---

## 1. Executive Summary & Problem Statement

In a multi-tenant facial biometric platform, biometric templates are classified as Special Category Personal Data (GDPR Article 9). When a user requests deletion (`DELETE /api/v1/face/profile`), the platform must guarantee that:
1. The biometric template cannot be decrypted or reconstructed in the active database.
2. Disaster recovery events (restoring a nightly database backup, EBS snapshot, or point-in-time WAL archive taken prior to the deletion request) **cannot resurrect or expose the deleted biometric template**.
3. Deletion intent is permanently and immutably recorded in a tamper-proof ledger that survives catastrophic database rollbacks.

### The Architectural Conflict
- Automated database backups (Amazon RDS snapshots, continuous WAL archiving) capture full database state to ensure Disaster Recovery (DR) and business continuity.
- GDPR Article 17 mandates that erased personal data must not be processed or resurrected after deletion.
- Standard envelope encryption patterns store wrapped per-user Data Encryption Keys ($\text{DEK}$) in the same relational database that is backed up. When a historical backup is restored, the wrapped $\text{DEK}$ is resurrected. Because the wrapping Tenant Key Encryption Key ($\text{KEK}$) in AWS KMS remains active for surviving users of that organization, calling `kms:Decrypt(Tenant-KEK, resurrected_Wrapped_DEK)` **succeeds**, exposing the erased template.

This document specifies UMD ID's two-layer defense:
1. **Layer 1: Dual-Split DEK Architecture (Split-Key Secret Sharing)**: Guarantees that even if an old database backup is restored, decryption of the erased template is mathematically impossible due to Shannon Perfect Secrecy ($H(\text{DEK} \mid K_{\text{KMS}}) = 256\text{ bits}$).
2. **Layer 2: External Immutable Tombstone Ledger & Authoritative Key Broker Revocation**: An append-only Write-Once-Read-Many (WORM) storage ledger in AWS S3 Object Lock (Compliance Mode) that acts as the authoritative gatekeeper for all key retrieval operations and automatically sanitizes resurrected database records during restore bootstrap.

---

## 2. Threat Modeling & Data Resurrection Vectors

```mermaid
flowchart TD
    subgraph ActiveProd ["Active Production Environment"]
        UserReq["GDPR Art 17 Deletion Request"] --> CoreApp["UMD ID Core Service"]
        CoreApp -->|1. Write S3 WORM Tombstone FIRST| Tombstone["Immutable S3 WORM Tombstone\n(Compliance Mode / 7-Yr Retention)"]
        CoreApp -->|2. Delete Share B| BKCS["DynamoDB BKCS (Primary)\nStores K_Custody\nPITR & Backups DISABLED"]
        CoreApp -->|3. Zero live template| LiveDB[("Live PostgreSQL Database\nZeroes encrypted_template")]
    end

    subgraph NightlyBackups ["Pre-Erasure Historical Backups"]
        Day0Snapshot[("RDS Snapshot (Day -30)\nContains Ciphertext & Wrapped K_KMS")]
        WALArchive[("Continuous WAL Archives (S3)\nContains Past Insert Records")]
    end

    subgraph DRScenario ["Disaster Recovery Restoration (Day +60)"]
        RestoreOp["Restore Day -30 Snapshot into New DB Cluster"] --> RestoredDB[("Restored Database Cluster\nResurrects Wrapped K_KMS & Ciphertext")]
        RestoredDB --> DecryptAttempt["Adversary / Routine Query\nAttempts Template Decryption"]
        DecryptAttempt --> KMSCall["Call AWS KMS: kms:Decrypt(Tenant-KEK, K_KMS) -> Succeeded!"]
        KMSCall --> BrokerCheck["Biometric Key Broker:\n1. Check Authoritative S3 Tombstone Ledger\n2. Query BKCS for K_Custody"]
        Tombstone -.->|Authoritative Block| BrokerCheck
        BKCS -.->|Share Permanently Gone (404)| BrokerCheck
        BrokerCheck --> FailClosed["BLOCKED & IMPOSSIBLE:\nTombstone Prohibits Retrieval;\nK_Custody is Gone (H = 256 bits)"]
    end

    style Tombstone fill:#f6ffed,stroke:#52c41a,stroke-width:2px
    style BKCS fill:#fff2f0,stroke:#ff4d4f,stroke-width:2px
    style FailClosed fill:#f6ffed,stroke:#52c41a,stroke-width:2px
```

---

## 3. Cryptographic Shredding & Dual-Split DEK Architecture

### 3.1 The Backup Decryption Vulnerability in Naive Envelope Encryption
In standard envelope encryption:
$$\text{Ciphertext}_{\text{Template}} = \text{AES-GCM-256}(\text{Template}, \text{DEK}, \text{AAD}, \text{IV})$$
$$\text{WrappedDEK} = \text{KMS-Encrypt}(\text{Tenant-KEK}, \text{DEK})$$

When `DELETE FROM face_profiles WHERE user_id = :userId` is executed, the live row containing $\text{WrappedDEK}$ is deleted. However:
1. Automated daily RDS snapshots retain $\text{WrappedDEK}$ for up to 35 days (or years in long-term compliance archives).
2. The Tenant KEK in KMS **remains active** because the tenant organization is still operating.
3. If an old backup is restored, the deleted user's row is resurrected. Calling `kms:Decrypt(Tenant-KEK, restored_WrappedDEK)` **succeeds**, decrypting the template.
4. **Architectural Invariant**: A platform cannot claim cryptographic erasure if the wrapping key survives and historical database snapshots retain the wrapped DEK.

---

### 3.2 Evaluation of Key Hierarchy Alternatives

| Alternative Hierarchy | Mechanism | Shredding Guarantee | Operational & Cost Feasibility | Architectural Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Alt 1: Independent KMS CMK per User** | Each user has an individual AWS KMS Customer Managed Key (`arn:aws:kms:...:key/user-{uuid}`). Deleted via `kms:ScheduleKeyDeletion`. | **Cryptographically Absolute**. When CMK is purged in KMS HSM, no restored backup can ever decrypt the template. | **Commercially Unviable**. AWS KMS charges \$1.00/month per CMK. 100,000 users costs **\$100,000/month** in key fees alone. Exceeds default KMS quotas (10k keys). | **REJECTED** (Cost-prohibitive) |
| **Alt 2: Naive Single-Key Envelope Encryption** | User-DEK wrapped by Tenant KEK; wrapped DEK stored solely in PostgreSQL. | **Zero Shredding Guarantee**. Restoring an old database backup resurrects the wrapped DEK, which the surviving Tenant KEK can decrypt. | Negligible cost (\$1.00/tenant/mo), but fails GDPR Article 17 cryptographic erasure requirements. | **REJECTED** (Security & Compliance Failure) |
| **Alt 3: Dedicated Vault Transit per User** | Self-hosted or managed HashiCorp Vault Transit Engine with individual named keys per user. Keys purged via Vault API. | **Cryptographically Absolute**. Purging the named key in Vault destroys key material permanently; DB backups hold only ciphertext. | Requires operating a high-availability Vault cluster with dedicated HSM/storage backends. Operational complexity is high ($500–$1,500/mo). | **VIABLE ALTERNATIVE** (For dedicated enterprise on-prem) |
| **Alt 4: Dual-Split DEK Architecture (Split-Key Secret Sharing)** | Effective $\text{DEK} = K_{\text{KMS}} \oplus K_{\text{Custody}}$. $K_{\text{KMS}}$ is wrapped under Tenant KEK in DB. $K_{\text{Custody}}$ is stored in an independent **Biometric Key Custody Store (BKCS)** with independent backup lifecycle. | **Cryptographically Absolute**. On deletion, $K_{\text{Custody}}$ is purged from BKCS. Without $K_{\text{Custody}}$, $K_{\text{KMS}}$ has 256 bits of Shannon entropy (information-theoretically unbreakable). | Highly grounded cloud cost (\$24.603/mo total for 10 tenants $\approx \$2.46/\text{tenant/mo}$), zero per-user KMS fee, decoupled from PostgreSQL backups. | **SELECTED ARCHITECTURE** |

---

### 3.3 Dual-Split DEK Specification (2-of-2 XOR Secret Sharing)

#### 1. Independent Share Generation:
During biometric enrollment, the server samples two independent 256-bit random keys using a cryptographically secure pseudo-random number generator (`java.security.SecureRandom`, backed by native OS entropy `/dev/urandom` or Windows `BCryptGenRandom`):
- Sample Share A ($K_{\text{KMS}}$): 32 random bytes uniformly drawn from $\{0, 1\}^{256}$.
- Sample Share B ($K_{\text{Custody}}$): 32 random bytes uniformly drawn from $\{0, 1\}^{256}$.
- Generate Generation ID: Sample unique 256-bit CSPRNG UUID `share_generation_id`.
- Both shares and the generation ID are sampled independently; neither is derived from user attributes, passwords, or predictable inputs.

#### 2. Exact XOR Reconstruction and Key Length:
- Length Invariant: Both $K_{\text{KMS}}$ and $K_{\text{Custody}}$ MUST be strictly **32 bytes (256 bits)**. Zero-padding, truncation, or variable-length key arrays are strictly rejected with `CryptographicConfigurationException`.
- The effective Data Encryption Key ($\text{DEK}$) is reconstructed via bitwise XOR:
  ```java
  byte[] dek = new byte[32];
  for (int i = 0; i < 32; i++) {
      dek[i] = (byte) (kKms[i] ^ kCustody[i]);
  }
  ```

#### 3. AES-256-GCM Integration & Authenticated Context Binding (AAD):
- **Cipher**: `AES/GCM/NoPadding` with 256-bit key length.
- **Initialization Vector (IV/Nonce)**: Unique 96-bit (12 bytes) CSPRNG nonce generated per encryption ceremony. Nonce reuse under AES-GCM destroys authenticity; nonces are stored alongside ciphertext.
- **Authentication Tag**: 128-bit authentication tag.
- **Additional Authenticated Data (AAD)**: Contextually bound to prevent cross-tenant, cross-project, or cross-user template swapping:
  ```
  AAD = "UMD-ID-TEMPLATE-AAD-V1" (22 bytes ASCII) || 0x00 ||
        tenantId (16 bytes UUID Big-Endian) ||
        projectId (16 bytes UUID Big-Endian) ||
        userId (16 bytes UUID Big-Endian) ||
        templateVersion (4 bytes Big-Endian uint32)
  ```
  Any tampering with tenant, project, user, or version IDs causes decryption to fail authentication with `AEADBadTagException`.

---

### 3.4 Mathematical Proof of Cryptographic Shredding
Let the secret User DEK be a random variable $\mathbf{S} \in \{0, 1\}^{256}$.  
Let the custody key share be a random variable $\mathbf{K} \in \{0, 1\}^{256}$ chosen uniformly at random:
$$P(\mathbf{K} = k) = \frac{1}{2^{256}} \quad \forall k \in \{0, 1\}^{256}$$
The surviving share is $\mathbf{C} = \mathbf{S} \oplus \mathbf{K}$.

By Claude Shannon's Information-Theoretic Perfect Secrecy theorem (Shannon, 1949):
For any observed ciphertext share $c \in \{0, 1\}^{256}$ and any candidate DEK $s \in \{0, 1\}^{256}$:
$$P(\mathbf{C} = c \mid \mathbf{S} = s) = P(\mathbf{S} \oplus \mathbf{K} = c \mid \mathbf{S} = s) = P(\mathbf{K} = s \oplus c) = \frac{1}{2^{256}}$$
Applying Bayes' theorem:
$$P(\mathbf{S} = s \mid \mathbf{C} = c) = \frac{P(\mathbf{C} = c \mid \mathbf{S} = s) P(\mathbf{S} = s)}{P(\mathbf{C} = c)} = \frac{\frac{1}{2^{256}} P(\mathbf{S} = s)}{\sum_{s'} \frac{1}{2^{256}} P(\mathbf{S} = s')} = P(\mathbf{S} = s)$$

The conditional entropy of the User DEK given the surviving share is maximal:
$$H(\mathbf{S} \mid \mathbf{C}) = H(\mathbf{S}) = 256 \text{ bits}$$

**Conclusion**: Knowledge of the surviving share $K_{\text{KMS}}$, even combined with unlimited computational power and access to the surviving Tenant KEK in AWS KMS, yields **zero information** about the User DEK. Decrypting the biometric template from a restored database backup is mathematically impossible.

---

### 3.5 SEC-01: Multi-Region Replication Proof, Orphan Reconciliation & Storage Realities

#### 1. The 404 False-Verification Fallacy:
Querying an eventual-consistency replica in Region B and receiving an HTTP 404 **does NOT prove that deletion has propagated**.
- A 404 in Region B may occur because the original enrollment `PutItem` had **not yet reached Region B** due to replication lag, cross-region network congestion, or transit buffers.
- If deletion is confirmed on a false 404, and the delayed enrollment write subsequently replicates to Region B, the custody share will appear in Region B *after* deletion was declared complete.

#### 2. Authenticated Replication Generation Proof Protocol:
To prove deletion propagation rather than mere item absence, enrollment requires positive cryptographic and readback verification from every configured replica:
1. **Unique Generation ID**: Every enrollment ceremony samples a unique CSPRNG 256-bit UUID `share_generation_id`.
2. **Independent Replica Signing Keys**:
   - Each replica region possesses an **independent, region-specific signing key** ($K_{\text{ReplicaSign}}^{\text{region}}$) held exclusively within that region's AWS KMS / HSM cluster.
   - Private signing keys are non-exportable and cannot be used cross-region. Region A **cannot** sign an acknowledgement on behalf of Region B.
   - The primary coordinator maintains the set of trusted public verification keys (or region-specific HMAC verification credentials) for all configured secondary regions.
3. **Independently Verifiable Write & Readback Digest**:
   - Upon receiving the replicated share write, the replica agent does not merely acknowledge network receipt.
   - It performs an **immediate, strongly consistent readback** from the local DynamoDB storage partition and computes a cryptographic digest of the persisted share material:
     $$\text{readbackDigest} = \text{SHA-256}(K_{\text{Custody}})$$
   - The replica signs and returns an authenticated ACK payload:
     $$\text{ReplicaACK} = \text{Sign}_{K_{\text{ReplicaSign}}^{\text{region}}}(\text{"UMD-REPLICA-ACK-V2"} \parallel \text{tenantId} \parallel \text{projectId} \parallel \text{userId} \parallel \text{share\_generation\_id} \parallel \text{region} \parallel \text{readbackDigest} \parallel \text{ackNonce} \parallel \text{ackTimestamp})$$
   - The primary coordinator verifies the signature against the region's public key, confirms `readbackDigest == SHA-256(expectedKCustody)`, and verifies the generation ID match.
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
   - If a replica ACK arrives *after* the 5.0s window has expired (or after the primary coordinator has initiated rollback or client abort), the delayed ACK is **permanently rejected and discarded**.
   - The coordinator records an `ORPHAN_REPLICA_ACK_RECEIVED` security audit event and enqueues an asynchronous compensation delete task targeting that specific replica.
5. **Monotonic Terminal States: Preventing Delayed Activation**:
   - State transitions in the PostgreSQL relational store (`face_profiles`) are strictly monotonic and terminal:
     `status = 'ENROLLMENT_FAILED_REPLICA_UNAVAILABLE'` (or `'ENROLLMENT_ABORTED'`) with `is_active = false`.
   - Database integrity constraints enforce that a record in this terminal failure state **can NEVER transition to `ACTIVE`**. Delayed replication packets or late-arriving ACKs have zero authority to resurrect or activate the profile.
6. **SEC-01-A, SEC-01-D, SEC-01-E, SEC-01-H & SEC-01-J: Permanent Revocation vs. Finite S3 Retention & Authoritative MREC Reads**:
   - **SEC-01-D: Distinguishing Permanent Revocation from Finite S3 Retention**:
     - S3 Object Lock in Compliance Mode protects an object version **only for its configured retention period**.
     - A finite retention period must **NOT be described as permanent or indefinite protection**. After the retention period lapses, AWS S3 allows versions to be expired, deleted, or overwritten.
     - **Permanent Logical Revocation** is enforced indefinitely by the authoritative generation revocation registry in BKCS (`PK = REVOKED_GEN#{share_generation_id}` with **NO TTL**), which is permanent and never expires.
     - S3 tombstones provide an **additional immutable evidence and restore-safety layer during their configured retention period**. S3 alone does not guarantee indefinite revocation after retention expires.
     - **Survival Across Restores Beyond Finite Retention**:
       1. *Database Restoration*: Restoring an old database snapshot resurrects `share_generation_id_old`. The Key Broker checks the authoritative BKCS revocation registry in `us-east-1` (permanent, no TTL) and denies key release. S3 provides independent physical immutability defense during its configured retention period.
       2. *Backup Recovery / DR*: If BKCS is restored, pre-flight restore reconciliation inspects the S3 WORM audit ledger and repopulates missing permanent revocation records in BKCS before traffic ingress opens.
       3. *Regional Recovery*: Secondary regions fail closed on key retrieval until authoritative single-region revocation state in `us-east-1` is verified.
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
8. **Fail-Closed Activation Invariant**:
   - If ANY configured replica is unavailable, partitioned, or fails to return a valid, verifiable ACK within the 5.0-second timeout:
     - The enrollment ceremony **fails closed immediately**.
     - The coordinator issues immediate compensation rollbacks on the primary BKCS table and any partial replicas.
     - **Strict Activation Rule**: A biometric profile's status remains `PENDING_REPLICA_ACK` and **CANNOT BE USED FOR AUTHENTICATION** (`is_active = false`) until ALL configured replica ACKs are verified and confirmed durable.
9. **SEC-01-I: Separation of Revocation from Cryptographic Erasure & Terminal State Hierarchy**:
   To eliminate ambiguity between authorization denial and physical destruction, the platform defines four distinct, observable lifecycle states:
   1. **`ACCESS_REVOKED`**:
      - *Definition*: Key Broker has recorded the permanent `REVOKED_GEN#{share_generation_id}` in BKCS (and S3 tombstone), and will refuse to release $K_{\text{Custody}}$ under any condition.
      - *Evidence*: Strongly consistent read from `us-east-1` BKCS confirms `REVOKED_GEN#{id}` exists, and/or S3 tombstone is present.
      - *Boundary*: Proves authorization denial *only*. It does **NOT** prove physical deletion of $K_{\text{Custody}}$ from DynamoDB tables or replicas.
   2. **`CRYPTOGRAPHIC_ERASURE_CONFIRMED`**:
      - *Definition*: The custody key share $K_{\text{Custody}}$ has been deleted from the primary store and confirmed absent, such that the User DEK cannot be reconstructed from PostgreSQL backup data ($H(\text{DEK} \mid K_{\text{KMS}}) = 256\text{ bits}$).
      - *Evidence Required*:
        1. Primary Region BKCS `DeleteItem` acknowledged with 200 OK.
        2. Immediate strongly consistent readback in Primary Region returns `404 Item Not Found`.
        3. Signed cryptographic ACKs from **every configured replica region** confirming `404 Item Not Found` and matching `share_generation_id` readback verification.
        4. Local database `encrypted_template` zeroed (`encrypted_template = bytea('')`, `sanitized_at = NOW()`).
      - *Crucial Rule*: Do **NOT** claim cryptographic erasure merely because the Key Broker refuses to release a key (which is only `ACCESS_REVOKED`).
   3. **`PHYSICAL_ORPHAN_CLEANUP_PENDING`**:
      - *Definition*: Authorization is revoked (`ACCESS_REVOKED`), but one or more replica regions have not yet confirmed physical deletion of the custody item, or background compensation sweeper is enqueued to purge delayed writes.
      - *Evidence*: Primary delete succeeded, but secondary replica returned lag, timeout, or partition error. SQS compensation message in `umd-orphan-cleanup-queue`.
   4. **`PHYSICAL_CLEANUP_CONFIRMED` (Only where evidence supports it)**:
      - *Definition*: Physical records have been verified absent across all application-accessible storage tables in all configured AWS regions.
      - *Evidence Required*: Strongly consistent readback in all configured regions confirms item absence, and background sweeper confirms no orphan records in BKCS partitions.
      - *Cloud Storage Boundary Qualification*: Because third-party flash storage hardware and replication journals are opaque, UMD ID does not claim physical bit-level degaussing across AWS flash media.

#### 3. Authoritative Tombstone Consistency, Version Safety & Re-enrollment Semantics:
To ensure that stale replica reads, LWW conflicts, or asynchronous replication lag can never expose key material:
1. **Single Authoritative Decision Source**:
   - The **Single Authoritative Tombstone Decision Source** is the **Primary Region S3 Object Lock Compliance Mode Bucket (`s3://umd-biometric-tombstones-us-east-1`)**.
   - **ALL** Key Broker instances in **ALL** regions (including `us-west-2` or edge locations) **MUST** consult this single primary authoritative S3 bucket before releasing $K_{\text{Custody}}$.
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
   - **Positive caching (caching "tombstone absent / user active") is STRICTLY FORBIDDEN**. Every single key retrieval request must execute a live, direct read against the authoritative tombstone source.
   - Only **negative caching (caching "tombstone present / user erased") is permitted**, with an immutable TTL, because a tombstone in Compliance Mode can never be deleted or revoked.
5. **Fail-Closed on Authoritative Source Unavailability**:
   - If the primary S3 bucket in `us-east-1` is unreachable, the Key Broker **fails closed immediately** (returns HTTP 503 Service Unavailable or HTTP 410 Gone; `AuthoritativeTombstoneSourceUnavailableException`). Under no circumstances may the Key Broker fall back to a local CRR replica or release $K_{\text{Custody}}$ without authoritative verification.
6. **Availability vs. Latency Trade-Off Documentation**:
   - **Cross-Region Latency Penalty**: A Key Broker operating in `us-west-2` querying the authoritative `us-east-1` S3 bucket incurs a ~60–80ms cross-region network round-trip overhead on biometric key retrieval.
   - **Availability Coupling**: A regional outage affecting `us-east-1` S3 halts biometric key releases across all regions.
   - **Architectural Rationale**: This is an explicit, deliberate choice under Brewer's CAP theorem: **Consistency and Deletion Integrity (CP) are strictly prioritized over Availability (AP)**. Under privacy regulations (GDPR Article 17, CCPA § 1798.105), serving biometric data for an erased user is an unacceptable privacy violation and legal liability, whereas temporary service unavailability during a major cloud outage is an acceptable operational failure mode.
7. **S3 Same-Region Strong Consistency vs. Asynchronous Cross-Region Replication (CRR)**:
   - AWS S3 provides **read-after-write strong consistency** for all `PUT` and `DELETE` requests **within the same region** (since December 2020). Writing a tombstone to `us-east-1` is immediately visible to any subsequent read directed at `us-east-1`.
   - S3 Cross-Region Replication (CRR) between regions is **asynchronous** and provides **eventual consistency** with no zero-lag guarantee. Therefore, secondary CRR replica buckets cannot be used for synchronous authorization gates.

#### 4. Authenticated Acknowledgement vs. Durable Storage Realities:
- **Authenticated Acknowledgement**: Cryptographically proves that the regional software agent completed the write and strongly consistent readback at the application layer.
- **Durable Storage Realities & Physical Erasure**: An authenticated ACK is **NOT** a mathematical guarantee that the physical storage media (third-party NAND flash, wear-leveling remapping tables, physical media) will never suffer silent corruption or cloud provider journaling artifacts.

> [!WARNING]
> **Cloud Provider Storage Limitation Statement**:
> Because Amazon DynamoDB, AWS EBS, and AWS S3 operate on proprietary, multi-tenant cloud storage infrastructure managed by AWS, tenant application software **cannot independently inspect physical NAND flash blocks, SSD wear-leveling spare blocks, storage server memory dumps, or AWS internal replication journals**.
> 
> Therefore, UMD ID **does NOT claim complete physical cryptographic erasure across third-party cloud infrastructure**.
> 
> Instead, UMD ID guarantees:
> 1. **Authoritative Access Revocation** enforced by the Biometric Key Broker and S3 Object Lock Compliance Mode tombstones.
> 2. **Information-Theoretic Perfect Secrecy** on the surviving KMS-wrapped share ($H(\text{DEK} \mid K_{\text{KMS}}) = 256\text{ bits}$) when $K_{\text{Custody}}$ is deleted from active database storage.
> 3. **Multi-Region Best-Effort Deletion** via AWS API primitives, with explicit audit logging and pre-flight restore reconciliation.

---

### 3.6 Dedicated Biometric Key Broker Boundary & Request Sequence

> [!CAUTION]
> **IAM LeadingKeys Limitation**:
> AWS IAM `dynamodb:LeadingKeys` partitions table access strictly by partition key prefix (e.g. `tenantId`). It does **not** enforce user-level authorization within a tenant. Any service principal with `dynamodb:GetItem` could theoretically read *any* user's custody share within that tenant.

To eliminate this vulnerability, UMD ID routes all BKCS operations through an isolated **Biometric Key Broker Service**.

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
        Core->>Broker: Request K_Custody (userId, consumedChallengeProof)
        Broker->>S3: Check Authoritative Tombstone Ledger for userId
        alt Active Tombstone Exists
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

#### Exact 7-Step Request Sequence & Transaction Ordering:
1. **Receive Signed Challenge Token**: Client submits sensory payload accompanied by the `Signed Challenge Token`.
2. **Validate HMAC & Context**: Core service validates HMAC-SHA256 signature using server-only signing key and verifies RFC 6454 Origin and RP ID matching.
3. **Verify Session & Ownership**: Verifies that caller's session matches `sessionId`, `userId`, and `projectId` in token.
4. **Atomically Consume Challenge**:
   - Executes `UPDATE auth_challenges SET used_at = :now WHERE id = :id AND used_at IS NULL ...` in an isolated database transaction (`Propagation.REQUIRES_NEW`).
   - **COMMITS IMMEDIATELY**: This database transaction commits *before* any Key Broker RPC is dispatched.
   - **Outer Rollback Isolation**: If the outer HTTP request subsequently aborts, times out, or throws an exception, the outer rollback CANNOT restore the consumed challenge; `used_at = :now` remains permanently committed on disk.
   - **Concurrency Guarantee**: Multiple parallel requests presenting the identical token race at Step 4. Exactly one transaction commits (`rowsAffected == 1`). All concurrent contenders fail closed and **never invoke the Key Broker or retrieve the custody share**.
5. **Retrieve Custody Share via Key Broker**:
   - Key Broker retrieval is **strictly impossible before successful challenge consumption**. The Key Broker requires proof of atomic consumption and verifies that `used_at IS NOT NULL` in the database before proceeding.
   - The Key Broker checks the authoritative S3 tombstone first; if present, it fails closed (HTTP 410).
6. **Perform Biometric Processing**: Feature extraction, PAD evaluation, and 1:1 face matching.
7. **Record Final Outcome**: Write immutable security event and evaluate factor-specific lockout.

#### Ambiguity Resolution Between Local DB ACID and Key Broker Network RPC:
- The database update at Step 4 is a **local, synchronous ACID transaction commit**.
- The Key Broker call at Step 5 is an **out-of-process network RPC**.
- Because the local DB commit happens *before* the network RPC, a network timeout or crash during the Key Broker call leaves the challenge permanently consumed (`used_at IS NOT NULL`).
- This is an intentional **fail-closed burn-on-failure invariant**: it prevents replay attacks under all failure modes. The client must start a fresh ceremony handshake by calling `POST /api/v1/face/pad/challenge`.

---

### 3.7 Audit Storage, CloudTrail Scope & Runtime Memory Claims

#### 1. S3 Security Audit Bucket & Account Separation:
- **Dedicated Security Account**: The security audit bucket `s3://umd-security-audit-ledger-*` resides in a dedicated AWS Account (`sec-audit-account`) isolated from the production application account (`prod-app-account`).
- **Object Lock Compliance Mode & Versioning**:
  - AWS Object Lock mandates that **S3 Bucket Versioning is permanently enabled**.
  - Bucket-level default retention set to `COMPLIANCE` for 7 years (`RetainUntilDate = ZonedDateTime.now(ZoneOffset.UTC).plusYears(7).toInstant()`).
  - Explicit per-object-version retention applied on `PutObject`: `ObjectLockMode: COMPLIANCE`, `ObjectLockRetainUntilDate: timestamp`.
  - In Compliance Mode, no AWS identity—including the AWS Account Root user—can overwrite, delete, or shorten retention on any object version until the retention date has passed. MFA Delete is enforced on the bucket configuration.
  - S3 Object Lock provides tamper-proof immutability during this 7-year window; permanent revocation beyond this window is guaranteed by the BKCS permanent revocation registry and the long-term cryptographic manifest archive (SEC-01-H).
- **Cross-Account Immutability**: Production service roles possess `s3:PutObject` only; they have zero permissions to delete, overwrite, or modify lifecycle rules on the audit bucket.

#### 2. CloudTrail Data Events Scope:
AWS CloudTrail data events are enabled specifically for:
1. `AWS::DynamoDB::Table`: `arn:aws:dynamodb:*:*:table/umd_biometric_key_custody` (Data events: `GetItem`, `DeleteItem`, `PutItem`).
2. `AWS::S3::Object`: `arn:aws:s3:::umd-biometric-tombstones-*/*` (Data events: `PutObject`, `GetObject`).
3. Total monthly audited events: **603,000 events** ($500\text{k GetItem} + 2\text{k Delete/Put} + 1\text{k S3 PutObject} + 100\text{k DR GetObject}$).

#### 3. Log, Trace & Core Dump Key Exposure Defenses:
- **JVM Crash Dumps**: Containers enforce `-XX:-HeapDumpOnOutOfMemoryError` and `-XX:+DisableAttachMechanism`.
- **OS Core Dumps**: Container entrypoint sets `ulimit -c 0` to prevent core dump generation.
- **Container Host Isolation**: Container security context enforces `readOnlyRootFilesystem: true`, drops `CAP_SYS_PTRACE`, and disables privilege escalation. Container host runs with `swap = 0`.
- **Log Masking**: Logback layout employs regex pattern replacers to redact 64-character hex strings and base64 byte arrays with `[REDACTED_KEY_MATERIAL]`.

#### 4. Scientific Realism on Runtime Memory Hygiene:
> [!NOTE]
> **Best-Effort Memory Hygiene vs. Managed Runtime Reality**:
> In managed, garbage-collected runtimes (Java Virtual Machine HotSpot / OpenJDK), executing `Arrays.fill(bytes, (byte) 0)` is a **best-effort in-process memory hygiene practice**, NOT mathematical proof that every in-memory copy has been erased.
> 
> JIT compilation, escape analysis, thread stack allocation, and GC compaction algorithms (e.g. G1 / ZGC copying objects to survivor spaces) can leave unreferenced ephemeral copies of byte arrays in young generation heap pages until subsequent garbage collection cycles reclaim and overwrite those memory blocks.
> 
> UMD ID implements defensive zeroing to minimize the key exposure window, but does not claim hardware-grade memory destruction without hardware enclave isolation (e.g. AWS Nitro Enclaves).

---

### 3.8 Exhaustive Audit of All Potential Surviving Share Copies

| Storage Tier / Potential Copy | Risk Analysis & Resurrection Vector | Engineering Control & Invariant |
| :--- | :--- | :--- |
| **DynamoDB Point-In-Time Recovery (PITR)** | If PITR is enabled, an administrator could restore the DynamoDB table to 5 minutes prior to deletion, resurrecting $K_{\text{Custody}}$. | **PITR IS EXPLICITLY DISABLED** (`PointInTimeRecoveryEnabled = false`) on the BKCS table. |
| **DynamoDB On-Demand Backups** | AWS Backup or manual snapshots could preserve table state. | `dynamodb:CreateBackup` is denied across all IAM policies and AWS Organizations SCPs. |
| **DynamoDB S3 Exports** | Exporting table data to S3 would leave unencrypted parquet/JSON files. | `dynamodb:ExportTableToPointInTime` is denied across all IAM policies. |
| **DynamoDB Global Table Replicas** | Lagging replicas could temporarily retain deleted items. | Deletions verified against replication watermark; authoritative S3 WORM tombstone ledger blocks any stale key retrieval. |
| **In-Memory Caches (Redis / Caffeine)** | Caching $K_{\text{Custody}}$ in Redis would persist keys beyond profile deletion. | **NO CACHING ALLOWED**. $K_{\text{Custody}}$ is fetched on-demand per ceremony; caching in Redis or JVM caches is strictly prohibited. |
| **Application Logs & Metrics** | Accidental logging of keys during deserialization or exceptions. | Logback masking filters redact 256-bit hex strings and byte arrays; exceptions carry zero key material. |
| **OS Memory Swapping / Paging** | OS paging out JVM heap pages to disk swap partitions. | Container hosts run with swap memory disabled (`swap = 0`). |
| **JVM Heap Dumps on Crash** | Crash dumps saving heap contents to persistent disk. | `-XX:-HeapDumpOnOutOfMemoryError` and `ulimit -c 0` configured in container entrypoint. |

---

### 3.9 The Corrected Distributed Erasure Saga

```mermaid
sequenceDiagram
    autonumber
    actor User as Subject (GDPR Art 17)
    participant Core as UMD ID Core Service
    participant DB as PostgreSQL Database
    participant S3 as S3 Object Lock (WORM)
    participant BKCS_A as DynamoDB BKCS (us-east-1)
    participant BKCS_B as DynamoDB BKCS (us-west-2)
    participant SQS as Compensation SQS Queue

    User->>Core: DELETE /api/v1/face/profile
    Core->>DB: 1. UPDATE face_profiles SET deletion_status = 'PENDING_ERASURE' WHERE user_id = :id
    Note over Core,DB: IMMEDIATELY BLOCKS all new biometric authentications & re-enrollments!

    Core->>S3: 2. PutObject(generations/{shareGenId}/tombstone.json) (Compliance Mode WORM)
    S3-->>Core: 3. 200 OK (Tombstone durably locked in S3 WORM storage FIRST)

    Core->>BKCS_A: 4. PutItem(PK = REVOKED_GEN#{shareGenId}, NO TTL) & DeleteItem(PK = USER#{userId}) on Primary Region
    BKCS_A-->>Core: 200 OK (Permanent revocation recorded & primary share purged)
    Core->>DB: 5. UPDATE face_profiles SET deletion_status = 'ACCESS_REVOKED'
    Note over Core,DB: SEC-01-I: Authorization revoked; Key Broker refuses key release under any circumstance

    Core->>BKCS_B: 6. Query Replica Endpoint (GetItem us-west-2 with generation check)
    alt Replica confirms 404 Absent & generation check verified
        BKCS_B-->>Core: 404 NOT FOUND (Replication confirmed)
        Core->>DB: 7. UPDATE face_profiles SET deletion_status = 'CRYPTOGRAPHIC_ERASURE_CONFIRMED'
        Note over Core,DB: SEC-01-I: DEK reconstruction mathematically impossible (H = 256 bits)
    else Replica lag / unreachable / unverified watermark
        Core->>DB: 7. UPDATE face_profiles SET deletion_status = 'PHYSICAL_ORPHAN_CLEANUP_PENDING'
        Core->>SQS: Enqueue compensation task in umd-orphan-cleanup-queue
        Note over Core: SQS sweeper polls until confirmed; erasure NEVER reported confirmed until all replicas verify!
    end

    Core->>DB: 8. Sanitize active record: encrypted_template = bytea(''), sanitized_at = NOW()
    Core-->>User: Return Deletion Status (CRYPTOGRAPHIC_ERASURE_CONFIRMED or PHYSICAL_ORPHAN_CLEANUP_PENDING)
```

#### Idempotency, Retries & Concurrent Re-Enrollment Rules:
1. **Idempotency & Observable Terminal States (SEC-01-I)**:
   Repeated `DELETE` calls inspect current state:
   - If `CRYPTOGRAPHIC_ERASURE_CONFIRMED` or `PHYSICAL_CLEANUP_CONFIRMED`, returns HTTP 200/204 with the original timestamp.
   - If `ACCESS_REVOKED` or `PHYSICAL_ORPHAN_CLEANUP_PENDING`, re-triggers replica verification probe and returns current progress.
   - Prohibit claiming cryptographic erasure merely because the Key Broker refuses to release a key (which is only `ACCESS_REVOKED`).
2. **DynamoDB DeleteItem Regional Propagation Realities**:
   - A DynamoDB `DeleteItem` on `BKCS_A` (`us-east-1`) deletes the physical record **only within the addressed Region**.
   - Under DynamoDB Global Tables (MREC), replication to secondary replicas is **asynchronous**; `DeleteItem` does **NOT** immediately remove every regional copy.
   - During replication lag, the permanent authorization revocation record (`REVOKED_GEN#{shareGenId}`) in BKCS and the immutable S3 WORM tombstone in `us-east-1` strictly prevent any Key Broker from exposing or releasing the key (`ACCESS_REVOKED`).
3. **Concurrent Re-Enrollment Rejection & Disjoint Generations**:
   - Any enrollment attempt (`POST /api/v1/face/enroll`) checks `deletion_status` and queries the S3 tombstone ledger. If status is `PENDING_ERASURE`, `ACCESS_REVOKED`, `PHYSICAL_ORPHAN_CLEANUP_PENDING`, or `CRYPTOGRAPHIC_ERASURE_CONFIRMED`, the request is **strictly rejected with HTTP 409 Conflict** until the 24-hour cool-off has elapsed and the user re-authenticates via Passkey.
   - Re-enrollment **always creates a completely new, unique CSPRNG `share_generation_id_new`**. Old generations remain permanently revoked.
4. **Partial Failure & Regional Outage**:
   - If S3 WORM write fails $\implies$ abort immediately; BKCS share is NOT deleted; profile remains un-erased.
   - If primary BKCS delete succeeds but replica verification times out $\implies$ profile transitions to `PHYSICAL_ORPHAN_CLEANUP_PENDING`. An SQS retry queue polls the replica every 30 seconds until 404 and generation proof are confirmed. Erasure is NEVER marked `CRYPTOGRAPHIC_ERASURE_CONFIRMED` until verified.

---

## 4. Layer 2: External Immutable Tombstone Ledger & Post-Restore Reconciliation

### 4.1 Tombstone Ledger Specification & Retention Semantics (SEC-01-J & SEC-01-H)
- **Storage Target**: Append-only Write-Once-Read-Many (WORM) storage bucket: AWS S3 Standard with Object Lock in **Compliance Mode**.
- **Precise Retain-Until Date Calculation (SEC-01-J)**:
  - Default retention set to 7 calendar years calculated at creation time:
    $$\text{RetainUntilDate} = \text{ZonedDateTime.now(ZoneOffset.UTC).plusYears(7).toInstant()}$$
  - Applied explicitly on `PutObject` via `ObjectLockRetainUntilDate` in ISO 8601 UTC format.
  - Accommodates leap year variations (2,556 or 2,557 days depending on calendar leap days) and month-end mapping per ISO 8601 rules.
- **Immutability & Versioning**: S3 Bucket Versioning is permanently active. In Compliance Mode, no AWS identity—not even the AWS root account—can overwrite or delete tombstone objects until retention expires.
- **Post-Expiration & Long-Term Source of Truth (SEC-01-H)**:
  - S3 Object Lock provides tamper-proof immutability during its configured 7-year retention period; it does NOT provide indefinite or permanent retention.
  - Permanent logical revocation is anchored indefinitely by the BKCS revocation registry (`PK = REVOKED_GEN#{share_generation_id}` with NO TTL) and the independent daily cryptographic manifest archive (`s3://umd-revocation-ledger-archive/manifest-YYYY-MM-DD.json.gz.sig`) verified with SHA-256 Merkle trees.

### 4.2 Pre-Flight Bootstrap Reconciliation Hook & Fail-Closed Gate
When an automated disaster recovery restoration occurs, a pre-flight bootstrap hook runs in single-user maintenance mode **before** web ingress traffic is opened:

1. **Reconciliation Manifest Scanning**:
   The reconciler queries S3 Object Lock for all deletion tombstones issued between the restored backup snapshot timestamp and current time:
   `SELECT tombstone_user_id FROM s3_worm_tombstones WHERE timestamp >= :snapshotTime;`
2. **Database Zeroing**:
   For every identified tombstone, the reconciler executes:
   ```sql
   UPDATE face_profiles 
   SET encrypted_template = bytea(''), encryption_iv = bytea(''), encryption_tag = bytea(''), 
       sanitized_at = :tombstoneTimestamp, deletion_status = 'ERASED', deletion_reason = 'Post-restore WORM tombstone reconciliation'
   WHERE user_id = :tombstoneUserId;
   ```
3. **Storage Compaction**:
   `VACUUM FULL face_profiles;` purges dead tuples from restored heap pages.
4. **Fail-Closed Policy**:
   If the pre-flight reconciliation hook encounters S3 connection errors, DNS failure, or database timeouts, **the restore bootstrap pipeline halts with exit code 1**. The load balancer never opens traffic to an un-reconciled database cluster.

---

## 5. SEC-05: Audited Component Cost Model & Qualification

### 5.1 Deployment Sizing Assumptions
- **Tenants**: 10 Enterprise SaaS Organizations ($10,000$ active users/tenant $\implies 100,000$ total active users).
- **Biometric Profiles**: $100,000$ active enrolled DEKs in BKCS ($100,000$ DynamoDB records).
- **Authentication Traffic**: $500,000$ biometric verifications/month across all tenants ($50,000$/tenant/month).
- **Enrollment / Deletion Churn**: $1,000$ new enrollments/mo, $1,000$ profile erasures/mo.
- **Relational Database**: $50 \text{ GB}$ primary PostgreSQL storage in AWS RDS.
- **Region**: `us-east-1` (Official AWS Published List Pricing, 2026 tiers).

### 5.2 Itemized Cost Classification Table

Every cost component is explicitly classified by published unit price, usage assumption, free-tier deduction, and estimated monthly charge:

| Cost Component | Published Unit Price (`us-east-1`) | Usage Assumption | Free-Tier Allowance & Applied Rule | Estimated Monthly Charge (10 Tenants) | Cost / Tenant / Month |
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

### 5.3 Detailed Reconciliation of S3 Storage & Removal of Unsupported Metadata Assumptions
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

### 5.4 Cost Model Qualification & Exclusions
> [!IMPORTANT]
> **Audited Component Run-Rate vs. Production Infrastructure TCO**:
> The run-rate of **\$24.603 / month across 10 enterprise tenants (\$2.4603 / tenant / month, rounded to $\approx \$2.46$)** represents an **audited component estimate** for key custody, envelope wrapping, WORM storage, and restore reconciliation.
> 
> **It is NOT a guaranteed commercial Total Cost of Ownership (TCO).**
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
