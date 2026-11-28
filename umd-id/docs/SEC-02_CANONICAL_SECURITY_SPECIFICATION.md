# UMD ID — SEC-02 CANONICAL SECURITY SPECIFICATION
## Signed Challenge Token Wire Format, Verification Pipeline, Key Lifecycle & Tenant Binding

---

| Specification Attribute | Canonical Specification Value |
| :--- | :--- |
| **Protocol Designation** | `UMD-ID-CHALLENGE-V2` |
| **Document Version** | `1.0.0-CANONICAL` |
| **Last Review Date** | `2026-11-23` |
| **Security Classification** | `CONFIDENTIAL — SECURITY ARCHITECTURE SPECIFICATION` |
| **Authority** | Single Authoritative Source of Truth for Challenge Wire Semantics |
| **Target Regulations & Standards** | RFC 2119, RFC 4648, RFC 5890, RFC 6454, RFC 8174, RFC 8785, W3C WebAuthn Level 3, FIPS 198-1 |
| **Implementation State** | **DOCUMENTATION-COMPLETE — IMPLEMENTATION-PENDING** |

---

## 1. Normative Terminology & Scope

### 1.1 Normative Language (RFC 2119 / RFC 8174)
The key words "**MUST**", "**MUST NOT**", "**REQUIRED**", "**SHALL**", "**SHALL NOT**", "**SHOULD**", "**SHOULD NOT**", "**RECOMMENDED**", "**NOT RECOMMENDED**", "**MAY**", and "**OPTIONAL**" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals.

### 1.2 Scope & Exclusions
- **In Scope**:
  1. The binary wire format, Base64URL serialization, and size invariants of the `SignedChallengeToken`.
  2. The strict 11-step verification sequence executed by the authentication core.
  3. The shared platform HMAC key model (Option A), gateway tenant stripping, and internal mTLS propagation.
  4. The atomic challenge consumption database transaction and concurrency isolation model.
  5. The absolute time-bounded key rotation, overlap, and emergency revocation lifecycle.
  6. Origin and RP ID canonicalization, RFC 6454 parsing, UTS #46 / IDNA2008 encoding, and Public Suffix List rules.
  7. Expiry, server clock synchronization, and clock skew validation formulas.
- **Out of Scope (Explicit Exclusions)**:
  1. Internal machine learning algorithms and neural network architectures for Presentation Attack Detection (PAD).
  2. WebAuthn authenticator firmware implementation and CTAP2 hardware transport.
  3. Physical silicon erasure of multi-tenant cloud provider non-volatile storage media.
  4. Phase 0–3 relational database tables and frozen migrations.

### 1.3 Security Assumptions
1. **Server Clock Synchronization**: All cluster nodes maintain host clocks synchronized via Network Time Protocol (Chrony/PTP) against stratum-1 atomic time sources (AWS Time Sync Service) with maximum drift $\le 50\text{ ms}$.
2. **KMS & Keystore Integrity**: Server-side HMAC keys are held in hardware security modules or secure key management systems with strict access policies.
3. **Network Boundary**: Microservices within the backend VPC are isolated from public ingress. Ingress occurs exclusively via authenticated reverse proxy gateways over mutual TLS (mTLS).
4. **Adversary Capabilities**: The adversary controls the client device, network transit (Man-in-the-Middle), and browser runtime. The adversary cannot compromise server-side private keys or break SHA-256 / HMAC primitives.

### 1.4 Threat Model Summary
- **Threat 1: Cross-Tenant Token Transplantation**: An adversary captures a valid token issued for Tenant A and presents it to Tenant B. Mitigated by cryptographic binding of `tenantId` in the signed binary payload and server-side Step 7 assertion against independently authenticated context.
- **Threat 2: Challenge Replay & Concurrency Races**: An adversary captures a valid token and sensory payload, presenting it simultaneously across parallel HTTP connections. Mitigated by Step 10 atomic consumption in an isolated transaction (`Propagation.REQUIRES_NEW`, `Isolation.READ_COMMITTED`) with conditional row locks burning the challenge before inference begins.
- **Threat 3: Token Expiry Tampering**: An adversary edits the token payload to extend validity. Mitigated by HMAC-SHA256 signature and Step 9 exact equality check against the authoritative database `expires_at` column.
- **Threat 4: Origin & RP ID Phishing / Spoofing**: An adversary initiates authentication on a deceptive domain (e.g. `evil-example.com`) and presents it to the backend. Mitigated by strict RFC 6454 / RFC 5890 canonicalization, tenant allowlists, Public Suffix List enforcement, and label-boundary-safe suffix checks (`originHost == rpId || originHost.endsWith("." + rpId)`).
- **Threat 5: Parser Malleability & Integer Overflows**: An adversary presents crafted length prefixes to induce buffer overflows or delimiter confusion. Mitigated by strict unsigned 16-bit integer validation, rigid cursor recurrence, and the invariant that the final cursor must strictly equal `totalBytes`.

---

## 2. SEC-02-A & SEC-02-I: Tenant Isolation Model & Trusted Context Flow

### 2.1 Selected Platform HMAC Model: Option A
The platform employs **Option A: Shared Platform Key with Cryptographic Binding & Context Assertion**.

```mermaid
flowchart TD
    subgraph ClientTier ["Untrusted Client Boundary"]
        Client["Browser Client / API Caller\n(May send forged headers)"]
    end

    subgraph IngressTier ["AWS Edge / Ingress API Gateway"]
        Gateway["API Gateway\n1. STRIP incoming X-Tenant-ID\n2. Authenticate credentials (mTLS / OAuth)\n3. Derive authoritative tenantId\n4. Inject X-Authenticated-Tenant-ID"]
    end

    subgraph ServiceMesh ["Private Backend VPC (mTLS Protected)"]
        Backend["UMD ID Backend Service\n1. Validate Gateway peer mTLS cert\n2. Populate SecurityContext.tenantId\n3. Step 5: Verify HMAC (validates token.tenantId integrity)\n4. Step 7: Assert MessageDigest.isEqual(token.tenantId, SecurityContext.tenantId)"]
    end

    Client -->|Public TLS (Untrusted)| Gateway
    Gateway -->|Internal mTLS Mesh (Trusted)| Backend

    style Client fill:#fff2f0,stroke:#ff4d4f,stroke-width:2px
    style Gateway fill:#e6f7ff,stroke:#1890ff,stroke-width:2px
    style Backend fill:#f6ffed,stroke:#52c41a,stroke-width:2px
```

1. **Cryptographic Binding**: The `tenantId` is an explicit, length-prefixed authenticated claim inside the canonical binary payload. It is covered by the HMAC-SHA256 signature. An adversary cannot modify `tenantId` without invalidating the 256-bit signature.
2. **Shared HMAC Reality**: Because all tenants on a cluster share the platform HMAC key ($K_{\text{HMAC}}$), an unmodified token issued for Tenant A will **pass raw HMAC verification** if submitted to Tenant B. Therefore, **HMAC verification alone does NOT prevent cross-tenant presentation**.
3. **Mandatory Step 7 Assertion**: Tenant isolation is strictly enforced at **Step 7** of the verification sequence, after HMAC verification succeeds:
   $$\text{assert } \text{java.security.MessageDigest.isEqual}(\text{token.tenantId.getBytes(UTF\_8)}, \text{SecurityContext.getTenantId().getBytes(UTF\_8)})$$
   If `token.tenantId` does not match `SecurityContext.getTenantId()`, or if the server context is missing, the request **MUST fail closed immediately** with HTTP 403 `TenantMismatchException`.

### 2.2 SEC-02-I: Trusted Ingress Identity Propagation
1. **Header Stripping**: The Ingress API Gateway **MUST strip and discard** any client-supplied `X-Tenant-ID`, `X-Client-Tenant`, or related routing headers before processing.
2. **Authoritative Derivation**: The Gateway derives tenant identity **exclusively** from authenticated credentials:
   - Route path mapping `/api/v1/tenants/{tenantId}/...` matched against authenticated API Key / OAuth 2.0 client credentials.
   - Mutual TLS (mTLS) client certificate Subject Distinguished Name (DN) or Subject Alternative Name (SAN).
   - Validated session JWT signed by the tenant's trusted IdP or UMD ID Auth Core.
3. **Internal Propagation**: The Gateway injects the derived tenant identity into the internal header `X-Authenticated-Tenant-ID`.
4. **Network Isolation**: Direct public internet access to backend microservices is blocked by AWS VPC security groups. Backend microservices accept `X-Authenticated-Tenant-ID` **only** from authenticated Gateway peer certificates over internal mTLS.
5. **No Client Trust**: Client-supplied headers, request bodies, or query parameters are **NEVER** trusted as proof of tenant identity.

---

## 3. SEC-02-B: Canonical Binary Wire Format & Mathematical Invariants

### 3.1 Binary Payload Structure
The signed challenge token wire representation consists of two Base64URL-encoded segments separated by an ASCII period (`.`):
$$\text{SignedChallengeToken} = \text{Base64Url}(\text{CanonicalChallengeBytes}) \parallel \text{"."} \parallel \text{Base64Url}(\text{HMAC})$$

The `CanonicalChallengeBytes` payload consists of an 85-byte universal fixed header followed by six sequentially interleaved, length-prefixed variable fields:

```
CanonicalChallengeBytes = 
  domainTag (19 bytes ASCII literal "UMD-ID-CHALLENGE-V2") ||
  domainDelimiter (1 byte raw 0x00) ||
  keyVersion (4 bytes Big-Endian uint32) ||
  challengeVersion (4 bytes Big-Endian uint32, constant 2) ||
  ceremonyType (1 byte uint8: 0x01=FACE_AUTH, 0x02=FACE_ENROLL, 0x03=PAD) ||
  expiryEpochSeconds (8 bytes Big-Endian int64) ||
  challengeId (16 bytes raw UUID v4 Big-Endian octets) ||
  nonce (32 bytes raw CSPRNG entropy) ||
  len(tenantId) (2 bytes Big-Endian uint16) || tenantId (ASCII bytes) ||
  len(projectId) (2 bytes Big-Endian uint16) || projectId (ASCII bytes) ||
  len(userId) (2 bytes Big-Endian uint16) || userId (ASCII bytes) ||
  len(sessionId) (2 bytes Big-Endian uint16) || sessionId (ASCII bytes) ||
  len(origin) (2 bytes Big-Endian uint16) || origin (RFC 6454 ASCII bytes) ||
  len(rpId) (2 bytes Big-Endian uint16) || rpId (RFC 5890 ASCII bytes)
```

### 3.2 Sequential Dynamic Recurrence Relation
Variable-length fields are **interleaved sequentially** with their respective 2-byte length prefixes ($L_2$):
- They are **NOT** stored as a contiguous 12-byte block of prefixes.
- For each variable field index $i \in \{1, 2, 3, 4, 5, 6\}$:
  $$\text{prefixOffset}(i) = \begin{cases} 85, & i = 1 \\ \text{nextFieldOffset}(i-1), & i > 1 \end{cases}$$
  $$\text{valueOffset}(i) = \text{prefixOffset}(i) + 2$$
  $$\text{nextFieldOffset}(i) = \text{valueOffset}(i) + \text{actualFieldLength}(i)$$

### 3.3 Independent Size Recalculation & Invariant Proofs
1. **Universal Fixed Framing**:
   $$\text{Fixed Header} = 19\text{ (tag)} + 1\text{ (delim)} + 4\text{ (keyVer)} + 4\text{ (chalVer)} + 1\text{ (ceremony)} + 8\text{ (expiry)} + 16\text{ (UUID)} + 32\text{ (nonce)} = 85\text{ bytes}$$
   $$\text{Variable Field Prefixes} = 6 \times 2\text{ bytes} = 12\text{ bytes}$$
   $$\mathbf{\text{Fixed Framing Total}} = 85 + 12 = \mathbf{97\text{ bytes}}$$
2. **Variable Field Content Bounds**:
   - `tenantId`: $1 \le L_1 \le 64\text{ bytes}$
   - `projectId`: $1 \le L_2 \le 64\text{ bytes}$
   - `userId`: $1 \le L_3 \le 64\text{ bytes}$
   - `sessionId`: $1 \le L_4 \le 64\text{ bytes}$
   - `origin`: $1 \le L_5 \le 255\text{ bytes}$
   - `rpId`: $1 \le L_6 \le 255\text{ bytes}$
   $$\text{Min Variable Content} = 6 \times 1 = \mathbf{6\text{ bytes}}$$
   $$\text{Max Variable Content} = 64 + 64 + 64 + 64 + 255 + 255 = \mathbf{766\text{ bytes}}$$
3. **Binary Payload Bounds**:
   $$\mathbf{\text{Min Binary Payload}} = 97 + 6 = \mathbf{103\text{ bytes}}$$
   $$\mathbf{\text{Max Binary Payload}} = 97 + 766 = \mathbf{863\text{ bytes}}$$
4. **Base64URL Textual Token Bounds (RFC 4648 §5, No Padding)**:
   - Delimiter: 1 character (`.`)
   - HMAC-SHA256 signature: 32 raw bytes $\implies \lceil (32 \times 4) / 3 \rceil = \mathbf{43\text{ characters}}$
   - Payload textual length:
     $$\text{Min Payload Text} = \lceil (103 \times 4) / 3 \rceil = \lceil 412 / 3 \rceil = \mathbf{138\text{ characters}}$$
     $$\text{Max Payload Text} = \lceil (863 \times 4) / 3 \rceil = \lceil 3452 / 3 \rceil = \mathbf{1151\text{ characters}}$$
   - Complete outer token length:
     $$\mathbf{\text{Min Complete Token}} = 138 + 1 + 43 = \mathbf{182\text{ characters}}$$
     $$\mathbf{\text{Max Complete Token}} = 1151 + 1 + 43 = \mathbf{1,195\text{ characters}}$$
5. **Rigid Parsing Rules**:
   - **Integer Overflow Protection**: The parser must verify that $\text{prefixOffset}(i) + 2 \le \text{totalBytes}$ and $\text{valueOffset}(i) + L_i \le \text{totalBytes}$ using 32-bit unsigned math.
   - **Canonical Base64URL**: Any padding characters (`=`), whitespace, or non-zero unused trailing bits **MUST be rejected immediately**.
   - **Trailing Bytes Invariant**: At the end of field 6 (`rpId`), the cursor **MUST strictly equal** `totalBytes`:
     $$\text{nextFieldOffset}(6) == \text{totalBytes}$$
     If trailing bytes exist, the parser **MUST fail closed** (`MalformedChallengePayloadException`).

---

## 4. SEC-02-C, SEC-02-H & SEC-02-L: Origin, RP ID, IDNA & Public Suffix List Specification

### 4.1 RFC 6454 Origin Canonicalization Rules
1. **Permitted Schemes**:
   - Production: Strictly `https://`.
   - Local Development (`allow_insecure_localhost = true` strictly within the dev profile): `http://` permitted ONLY for hostnames `localhost`, `127.0.0.1`, and `[::1]`.
   - All other schemes (`data:`, `file:`, `javascript:`, `ws:`, `wss:`) are **strictly prohibited** (`InvalidOriginSchemeException`).
2. **Component Structure**:
   - An origin consists **ONLY** of `scheme "://" host [ ":" port ]`.
   - Path (including trailing slash `/`), query (`?`), fragment (`#`), and userinfo (`user:pass@`) **MUST be rejected as non-canonical**.
3. **Port Normalization**:
   - Valid integer port range: $1 \le \text{port} \le 65535$.
   - Port MUST be encoded in base-10 without leading zeros (`8443`, not `08443`).
   - Default ports MUST be omitted: port 443 for `https` and port 80 for `http` **MUST NOT be present** (`https://example.com:443` is non-canonical and rejected).
4. **Hostname Casing & Trailing Dots**:
   - Hostnames MUST be lowercase ASCII.
   - Trailing dots are **strictly prohibited** (`https://example.com.` is rejected).
5. **IP Address Policy**:
   - In production: IP addresses (IPv4 or IPv6) are **strictly prohibited** as Origins and RP IDs.
   - In local development: `http://127.0.0.1[:port]` and `http://[::1][:port]` (RFC 5952 bracketed format) are permitted.
6. **Opaque & Null Origins**:
   - Opaque origins and the literal string `"null"` are strictly rejected (`OpaqueOriginRejectedException`).
7. **Tenant Origin Allowlist**:
   - The canonicalized origin is matched via exact case-sensitive string equality against the tenant's configured `allowed_origins` allowlist. Wildcards (`*.example.com`) are prohibited in production.

### 4.2 SEC-02-H: IDNA2008 & UTS #46 Specification
1. **Selected Standard**: Unicode Technical Standard #46 (UTS #46) non-transitional processing mode for IDNA2008 compatibility.
2. **Processing Invariants**:
   - `UseSTD3ASCIIRules = true` (enforces strict ASCII syntax).
   - `CheckHyphens = true` (rejects leading/trailing hyphens and hyphens at positions 3–4 unless `xn--`).
   - `CheckBidi = true` (enforces bidirectional text rules).
   - `CheckJoiners = true` (validates zero-width joiners/non-joiners).
3. **Wire Representation**: Non-ASCII domains MUST be converted to IDNA2008 Punycode A-labels (`xn--...`) prior to token generation. Raw Unicode U-labels on the wire are rejected.
4. **Normalization Prohibition**: Silent Unicode normalization (NFKC / NFKD mapping that mutates characters) is **strictly prohibited**.

### 4.3 SEC-02-H: Public Suffix List (PSL) Policy & Snapshot Integrity vs. Authenticity
1. **Provenance & Suffix Prohibition**: The platform validates that an RP ID is not a Public Suffix (e.g. `com`, `co.uk`, `github.io`) using Mozilla's Public Suffix List (publicsuffix.org). RP IDs must satisfy applicable registrable domain rules (must contain at least one label below the public suffix).
2. **Integrity vs. Authenticity Distinction**:
   - **Integrity**: Verified via SHA-256 hash pinning against a known digest (`psl-snapshot-YYYY-MM-DD.dat.sha256`).
   - **Publisher Authenticity**: Verified cryptographically via GPG/detached signatures from the Mozilla PSL release team and TLS certificate pinning of the authorized distribution repository. An unverified SHA-256 digest alone proves integrity relative to a known digest, NOT authenticity of the publisher.
3. **Update Pipeline & Validation**: Automated monthly updates are ingested via CI/CD pipelines. The pipeline verifies publisher digital signatures *before* computing the SHA-256 build pin. Dynamic, unauthenticated online PSL fetching during authentication runtime is **strictly prohibited**.
4. **Stale Snapshot & Fail-Closed Policy**: If an automated update fails, the platform falls back to the pinned snapshot. If the pinned snapshot file is missing, corrupted, or unparseable, the production authentication path **MUST fail closed immediately** (`PublicSuffixListUnavailableException`).

### 4.4 SEC-02-L: Label-Boundary-Safe RP ID Matching & Test Vectors
To prevent false-prefix vulnerabilities (e.g. `evil-example.com` matching `example.com`), the RP ID comparison **MUST be label-boundary-safe**:
$$\text{originHost.equals(rpId)} \lor \text{originHost.endsWith("." + rpId)}$$

#### Test Vectors Matrix (5 Positive, 5 Negative):

| Vector ID | Origin String | RP ID String | Environment Mode | Expected Result | Technical Security Rationale |
| :---: | :--- | :--- | :---: | :---: | :--- |
| **POS-1** | `https://auth.example.com` | `auth.example.com` | Production | **VALID** | Exact hostname match; valid multi-label domain. |
| **POS-2** | `https://login.auth.example.com` | `example.com` | Production | **VALID** | Valid parent domain registrable suffix with label-boundary separator (`.`). |
| **POS-3** | `https://auth.example.com:8443` | `auth.example.com` | Production | **VALID** | Valid non-default port in range $1..65535$; port omitted from RP ID. |
| **POS-4** | `https://xn--auth--d5a.example.com` | `example.com` | Production | **VALID** | Valid IDNA2008 Punycode A-label host matching registrable parent domain. |
| **POS-5** | `http://localhost:3000` | `localhost` | Development | **VALID** | Localhost development exception with valid non-default port. |
| **NEG-1** | `https://evil-example.com` | `example.com` | Production | **REJECTED** | False string suffix: lacks label-boundary dot (`.`). Boundary check fails closed. |
| **NEG-2** | `https://my-app.github.io` | `github.io` | Production | **REJECTED** | Public Suffix List violation: `github.io` is a public suffix, not a registrable domain. |
| **NEG-3** | `https://auth.example.com` | `com` | Production | **REJECTED** | Top-Level Domain (TLD) violation: `com` is a public suffix. |
| **NEG-4** | `https://auth.example.com` | `auth.example.com.` | Production | **REJECTED** | Trailing dot in RP ID: trailing dots are strictly prohibited. |
| **NEG-5** | `https://192.168.1.100:8443` | `192.168.1.100` | Production | **REJECTED** | IP address in production: IP addresses are strictly prohibited as production RP IDs. |

---

## 5. SEC-02-D & SEC-02-F: Key Lifecycle & HMAC Verification

### 5.1 Absolute Time-Bounded Key Lifecycle States
Signing keys transition through five deterministic, time-bounded lifecycle states:

```mermaid
stateDiagram-v2
    [*] --> PENDING_ACTIVATION: Generated & Distributed to Nodes
    PENDING_ACTIVATION --> ACTIVE: Key Promotion Ceremony
    ACTIVE --> OVERLAP_VERIFY_ONLY: Key Rotation (Next Key Promoted)
    OVERLAP_VERIFY_ONLY --> RETIRED: verification_expires_at Reached
    ACTIVE --> REVOKED: Emergency Revocation
    OVERLAP_VERIFY_ONLY --> REVOKED: Emergency Revocation
    RETIRED --> [*]: Purged from Memory
    REVOKED --> [*]: Blacklisted in Cluster Cache
```

| State Name | Signing Eligible | Verification Eligible | Entry Trigger | Verification Expiry Rule |
| :--- | :---: | :---: | :--- | :--- |
| **`PENDING_ACTIVATION`** | No | No | Key generated and synced across cluster nodes. | Not applicable. |
| **`ACTIVE`** | **Yes** (Sole key) | **Yes** | Promoted by rotation scheduler or operator. | Active indefinitely until rotated or revoked. |
| **`OVERLAP_VERIFY_ONLY`** | No | **Yes** | Deactivated when key $N+1$ is promoted. | $\text{verification\_expires\_at} = \text{deactivated\_at} + 15\text{ minutes}$. |
| **`RETIRED`** | No | No | $\text{serverNow} \ge \text{verification\_expires\_at}$. | Expired; purged from active verification memory. |
| **`REVOKED`** | No | No | Explicit emergency revocation event. | **Immediate termination** (overrides all overlap windows). |

### 5.2 Multi-Key Overlap & Rapid Rotation Invariants
1. **Multiple Coexisting Verification Keys**: If multiple rotations occur within a 15-minute window (e.g. key $N+1$ promoted, followed quickly by key $N+2$), both key $N$ and key $N+1$ **coexist in the `OVERLAP_VERIFY_ONLY` state**.
2. **No Premature Invalidation**: A second rotation does NOT retire the previous overlap key. Each key's eligibility is determined solely by its individual $\text{verification\_expires\_at}$ timestamp.
3. **Safety Window Justification**: Maximum challenge lifetime is $60\text{s (TTL)} + 5\text{s (skew)} = 65\text{ seconds}$. The 15-minute ($900\text{ seconds}$) overlap grace window provides a $13.8\times$ safety factor.
4. **Emergency Revocation Override**: Calling `KeyRegistry.revoke(keyVersion)` updates cluster cache and permanently rejects tokens signed with that key version at Step 4, immediately overriding all overlap allowances.

### 5.3 SEC-02-K: Emergency Key Revocation Semantics, State Model & Acknowledgement Protocol
1. **Authoritative Key Registry as Single Source of Truth**:
   - The authoritative key registry (AWS KMS / encrypted database keystore) is the **sole normative source of truth** for key revocation.
   - Revocation becomes effective in the platform **when and only when** it is durably committed in the authoritative registry (`REVOCATION_COMMITTED`).
   - A cached `ACTIVE` state **MUST NEVER override an authoritative `REVOKED` state**.
2. **Four-State Revocation Propagation Model**:
   - **`REVOCATION_COMMITTED`**: The authoritative key registry has durably committed the revocation. The key is rejected by every verification path that can establish authoritative status.
   - **`REVOCATION_PROPAGATION_PENDING`**: The authoritative revocation is committed, but one or more nodes in the required-node membership set have not yet returned an authenticated invalidation acknowledgement.
   - **`REVOCATION_PROPAGATION_UNKNOWN`**: The state of one or more required nodes cannot be established due to network partition, timeout, node failure, or missing acknowledgement.
   - **`REVOCATION_PROPAGATION_CONFIRMED`**: Every node in the explicitly defined required-node membership set has acknowledged cache invalidation for the exact key version and revocation event ID.
3. **Mandatory Revocation Invariants & Elimination of TTL Substitution**:
   - **TTL Expiration Never Proves Propagation**: Cache TTL expiration **MUST NOT substitute for a node acknowledgement** and **MUST NOT transition `PENDING` or `UNKNOWN` into `CONFIRMED`**. A missing acknowledgement remains missing evidence.
   - **Ordinary Cache TTL Boundary**: The 10.0-second cache TTL is strictly an upper bound on cache freshness. It is **NOT** proof of revocation.
   - **Fail-Closed on Unreachable State**: A node that is partitioned, disconnected, or unable to establish authoritative revocation state **MUST fail closed immediately** (`KeystoreUnavailableException`). It MUST NOT continue serving authentication traffic from a stale cached `ACTIVE` state.
   - **Restarted Node Invariant**: A restarted node initializes with a cold cache and **MUST load the authoritative revocation registry before accepting authentication traffic**. A node restart creates a new node incarnation and requires a fresh acknowledgement.
   - **Pub/Sub Role**: Asynchronous pub/sub is an **acceleration mechanism for cache eviction**, NOT a durable source of truth. Delivery within milliseconds is not guaranteed.
4. **Node Acknowledgement Structure**:
   Every node acknowledgement is cryptographically signed and binds:
   $\text{NodeACK} = \langle \text{revocationEventId}, \text{keyVersion}, \text{nodeId}, \text{nodeIncarnationId}, \text{registryRevision}, \text{ackTimestamp}, \text{cachePurgedResult} \rangle$
5. **Required-Node Membership Set**:
   Global propagation is evaluated against an immutable **membership epoch snapshot** ($M_{\text{epoch}}$) recorded at the moment of revocation commit. If any node in $M_{\text{epoch}}$ fails to ACK, status remains `REVOCATION_PROPAGATION_PENDING` or `REVOCATION_PROPAGATION_UNKNOWN`. Global propagation is NEVER declared confirmed if the membership set is incomplete.

---

## 6. SEC-02-G: Timestamp Precision, Normalization Sequence & Expiry Model

### 6.1 Canonical Timestamp Representation & Whole-Second Normalization
1. **Single Canonical Wire Representation**: Integer Unix epoch seconds (signed 64-bit Big-Endian integer, range $\ge 0$). Timezone is strictly UTC.
2. **Normative Whole-Second Generation Sequence**:
   To eliminate rounding discrepancies between token claims and database storage, both timestamps are normalized to whole UTC seconds **before persistence and token construction**:
   1. Obtain authoritative generation timestamp from host system clock.
   2. Normalize to integer Unix epoch seconds using an explicit floor operation: $\text{issued\_at\_sec} = \lfloor \text{currentTimeMillis}() / 1000 \rfloor$.
   3. Set `issued_at` to that normalized whole second.
   4. Set `expires_at = issued_at + TTL_SECONDS`, where $1 \le \text{TTL\_SECONDS} \le 60$.
   5. Persist both timestamps in PostgreSQL as `TIMESTAMP WITH TIME ZONE` (`timestamptz`) with exact whole-second precision (zero fractional seconds).
   6. Construct token `expiryEpochSeconds` from that exact integer: $\text{token.expiryEpochSeconds} = \text{expires\_at\_sec}$.
   7. Never independently round token expiry and database expiry through separate conversion paths.
3. **Defensive PostgreSQL Floor Conversion**:
   If a stored timestamp in PostgreSQL must be converted to integer epoch seconds, it **MUST** use an explicit floor expression:
   ```sql
   FLOOR(EXTRACT(EPOCH FROM expires_at))::BIGINT
   ```
   *(Direct `::BIGINT` casting without `FLOOR` is strictly prohibited because PostgreSQL numeric-to-integer casting rounds to nearest rather than truncating).*
4. **Authoritative Creation Invariants**:
   - $\text{expires\_at} - \text{issued\_at}$ MUST be an exact integer number of seconds.
   - $1 \le \text{expires\_at} - \text{issued\_at} \le 60\text{ seconds}$.
   - Token `expiryEpochSeconds` MUST exactly equal the persisted whole-second `expires_at` epoch second.
   - No floating-point conversions and no locale-dependent string formatting.

### 6.2 Conceptual Separation: Node Time vs. Database Time, Skew vs. Latency
1. **Database Time is Authoritative**:
   - The PostgreSQL atomic consumption statement evaluates expiry against the database wall-clock time (`clock_timestamp()`).
   - The application node clock is used **solely for Step 8 preliminary checks** and **MUST NOT override** the database's authoritative decision at Step 10.
2. **Clock Synchronization (NTP)**:
   - Synchronizing cluster node and database host clocks via NTP against stratum-1 atomic time (AWS Time Sync Service) is an **operational prerequisite**, not a substitute for database-authoritative evaluation.
3. **Clock Skew vs. Network Latency**:
   - **Clock Skew**: The instantaneous phase offset between two physical clocks (bounded by NTP to $\le 50\text{ms}$).
   - **Network Transit Latency**: The physical elapsed time for packet transit across networks.
   - Network latency is **NOT** clock skew. Both are accommodated within the 5.0-second post-expiry grace window, but they are conceptually and architecturally distinct.
4. **Whole-Second Persistence vs. Sub-Second Evaluation Precision**:
   - Whole-second timestamp persistence does NOT restrict database wall-clock evaluation precision.
   - The database evaluation timestamp `clock_timestamp()` retains sub-second (microsecond) precision and is compared against the exact whole-second expiry plus the 5-second grace window:
     `challenge.expires_at + INTERVAL '5 seconds' >= evaluation_time.evaluated_at`.
5. **Future-Dated Protection**:
   - If a challenge presents $\text{stored.issued\_at.toEpochSecond}() > \text{nodeNow} + 5.0\text{s}$, the node rejects it at Step 8 (`FutureDatedChallengeException`).

### 6.3 Concrete Worked Example
Challenge generated at $T_0 = 1774350000$ (2026-03-24 10:00:00 UTC):
- `issued_at` = $1774350000$, `expires_at` = $1774350060$, `token.expiryEpochSeconds` = $1774350060$.
- **Case 1 (Prompt Evaluation, $+42\text{s}$)**: Database `clock_timestamp()` = $1774350042.125 \le 1774350060 + 5 = 1774350065 \implies$ **VALID (Consumed)**.
- **Case 2 (Delayed Transit within Skew Grace, $+63\text{s}$)**: Database `clock_timestamp()` = $1774350063.850 \le 1774350065 \implies$ **VALID (Grace Consumed)**.
- **Case 3 (Evaluation Beyond Skew Boundary, $+66\text{s}$)**: Database `clock_timestamp()` = $1774350066.010 > 1774350065 \implies$ **REJECTED (0 rows updated, `ChallengeExpiredException`)**.
- **Case 4 (Adversary Tampering with Expiry Claim)**: Adversary alters token claim to $1774350999$. Fails at Step 5 (`ChallengeSignatureInvalidException`). If signature passed, Step 9 detects mismatch ($1774350060 \neq 1774350999$) and fails closed (`ChallengeClaimTamperingException`).

---

## 7. SEC-02-E & SEC-02-J: Corrected 11-Step Verification Sequence & Atomic Consumption

```mermaid
sequenceDiagram
    autonumber
    actor Client as API Client / Browser
    participant Gateway as Ingress API Gateway
    participant Parser as Canonical Token Parser
    participant Registry as Key Registry
    participant Validator as Claim & Context Validator
    participant DB as PostgreSQL (auth_challenges)
    participant Core as Biometric Core / Key Broker

    Client->>Gateway: 1. Submit SignedChallengeToken
    Gateway->>Gateway: Step 1: Enforce outer token size (182-1195 chars) & alphabet
    Gateway->>Parser: Step 2: Strictly decode Base64URL (no padding, zero unused bits)
    Parser->>Parser: Step 3: Read only bounded fixed header & keyVersion
    Parser->>Registry: Step 4: Resolve permitted signing key (must be ACTIVE or OVERLAP)
    Registry-->>Parser: Return valid key material (or reject if RETIRED/REVOKED)
    Parser->>Parser: Step 5: Verify HMAC using constant-time comparison (MessageDigest.isEqual)
    Note over Parser: Signature valid! Authenticated claims may now be parsed.
    Parser->>Validator: Step 6: Parse all authenticated claims via recurrence formula
    Validator->>Validator: Step 7: Verify tenant against independently authenticated server context
    Validator->>Validator: Step 8: Verify expiry, ceremony, Origin, RP ID, user, project & session
    Validator->>DB: Step 9: Query stored challenge & assert exact match on all claims (used_at IS NULL)
    DB-->>Validator: Stored record matches all claims
    Validator->>DB: Step 10: ATOMICALLY CONSUME CHALLENGE (Separate Committed Transaction)
    Note over Validator,DB: UPDATE auth_challenges SET used_at = NOW WHERE id = :id AND ...
    DB-->>Validator: Exactly 1 row updated (Transaction COMMITTED)
    Validator->>Core: Step 11: BEGIN BIOMETRIC INFERENCE & KEY BROKER RETRIEVAL
    Core-->>Client: Return Authentication & Liveness Result
```

### 7.1 Detailed 11-Step Verification Pipeline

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
   - Assert key state is either `ACTIVE` or `OVERLAP_VERIFY_ONLY`.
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
   - Compare `token.tenantId` against `SecurityContext.getTenantId()`.
   - Assert $\text{java.security.MessageDigest.isEqual}(\text{token.tenantId.getBytes(UTF\_8)}, \text{SecurityContext.getTenantId().getBytes(UTF\_8)})$.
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
    - **Architecture Classification**: Future Stage 4.2 implementation specification (Phase 0–3 baseline schema remains frozen).
    - **Distinction Between Step 9 and Step 10**: Step 9 is an advisory preliminary SELECT; Step 10 is the **authoritative atomic UPDATE**. A challenge passing Step 9 may expire before Step 10 executes; Step 10 strictly re-evaluates expiry at the exact consumption instant.
    - **Single Authoritative Evaluation Timestamp**: To prevent discrepancy between the recorded consumption timestamp and the expiry predicate, and to avoid PostgreSQL `CURRENT_TIMESTAMP` (which freezes at transaction start), the statement captures `clock_timestamp()` once using a materialized Common Table Expression (CTE).
    - Executed with `@Transactional(propagation = Propagation.REQUIRES_NEW, isolation = Isolation.READ_COMMITTED)`.
    - **Normative Future SQL Model**:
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
    - **Explicit Enumeration of Invariant Predicates**:
      The statement binds exactly twelve invariant challenge attributes:
      1. `challenge.id = :challengeId`
      2. `challenge.tenant_id = :tenantId`
      3. `challenge.project_id = :projectId`
      4. `challenge.user_id = :userId`
      5. `challenge.session_id = :sessionId`
      6. `challenge.ceremony_type = :ceremonyType`
      7. `challenge.challenge_version = :challengeVersion`
      8. `challenge.issued_at = :expectedIssuedAt`
      9. `challenge.expires_at = :expectedExpiry`
      10. `challenge.origin = :origin`
      11. `challenge.rp_id = :rpId`
      12. `challenge.nonce = :nonce`
      Plus two mandatory state predicates:
      - `challenge.used_at IS NULL`
      - `challenge.expires_at + INTERVAL '5 seconds' >= evaluation_time.evaluated_at`
    - **Rows Updated Assertion**: Assert exactly 1 row was updated.
      - If 0 rows updated: Roll back and throw `ChallengeAlreadyConsumedException` (or `ChallengeExpiredAtConsumptionException`). Key Broker retrieval and inference are **strictly blocked**.
      - If 1 row updated: **Commit transaction immediately to durable storage**.
    - **Transaction Isolation & Concurrent Replay Behavior**:
      - Under concurrent requests, the first transaction acquires the row-level exclusive lock. The second transaction blocks, then reads `used_at IS NOT NULL`, receives 0 rows updated, and fails closed. Exactly one request succeeds.
    - **Post-Commit Failure Invariant**: If inference fails or throws an exception after Step 10 commits, the challenge **remains permanently burned**. Retries require initiating a fresh ceremony.
11. **Begin Biometric Inference Only After Successful Consumption**:
    - Biometric Key Broker custody retrieval ($K_{\text{Custody}}$), image decoding, Presentation Attack Detection (PAD), and embedding comparison **MUST ONLY BEGIN** after Step 10 has committed.
    - If inference fails or throws an exception, the challenge is **already permanently burned** and cannot be replayed. Retries require initiating a fresh ceremony.

---

## 8. SEC-02-M: Final Cross-System Consistency

| System Subsystem | Interaction with SEC-02 | Consistency Invariant & Non-Contradiction Proof | Status |
| :--- | :--- | :--- | :---: |
| **SEC-01 Dual-Split DEK Key Management** | Challenge consumption unlocks $K_{\text{Custody}}$ share release from Key Broker. | $K_{\text{Custody}}$ retrieval is authorized ONLY after Step 10 transaction commits. Shannon Perfect Secrecy ($H = 256$ bits) is completely unaffected by challenge format. | **ALIGNED** |
| **BKCS Permanent Revocation Registry** | Generation revocation check before share release. | Key Broker checks `us-east-1` BKCS `REVOKED_GEN#{id}` (no TTL) after challenge consumption. If revoked, share retrieval fails closed (HTTP 410). | **ALIGNED** |
| **S3 WORM Tombstones** | Compliance Mode tombstone check. | S3 Object Lock tombstones checked during Key Broker retrieval; 7-year retention boundary honored; generation-scoped keys prevent lock conflict. | **ALIGNED** |
| **Phase 2 Passkey Credentials** | Passkeys serve as primary recovery & enrollment credential. | Challenge wire format supports `ceremonyType = 0x01` (AUTH), `0x02` (ENROLL), `0x03` (PAD). Factor-specific lockout preserves Passkey availability. | **ALIGNED** |
| **Phase 3 Biometric Pipeline** | Standalone biometrics disabled invariant. | `allow_face_standalone = false` strictly preserved. Biometrics cannot be evaluated without passing primary authentication or step-up. | **ALIGNED** |
| **PostgreSQL Database Schema** | Phase 0–3 baseline schema vs Phase 4 columns. | Phase 0–3 `auth_challenges` table has baseline columns. Stage 4.2 Flyway migration adds dedicated audit columns (`origin`, `rp_id`, `nonce`, etc.) before Stage 4.2 tests run. | **ALIGNED** |

---

## 9. Explicit Unresolved-Risk Register (Implementation & Deployment Blockers)

| Risk ID | Severity | Category | Risk Description | Safe Interim Architectural Rule | Required Future Evidence to Close |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **RISK-01** | High | Code Implementation | Stage 4.2 Binary Token Parser & Deserializer does not exist in production code. | Production traffic continues using frozen Phase 3 challenge baseline; Phase 4 endpoints are not exposed. | Completion of Stage 4.2 code implementation and unit test suite passing 100% of boundary test vectors. |
| **RISK-02** | High | Database Schema | PostgreSQL `auth_challenges` table does not yet have dedicated columns for `origin`, `rp_id`, `nonce`, and `consumption_context`. | Current queries use `consumeChallengeAtomically` on baseline columns (`id`, `usedAt`, `expiresAt`); Stage 4.2 Flyway migration required. | Authorize Stage 4.2 Flyway migration adding immutable audit columns and index on `id, used_at`. |
| **RISK-03** | Medium | Concurrency | Concurrent replay behavior under high load has not been empirically proven with multi-threaded benchmarks. | Isolated `Propagation.REQUIRES_NEW` transaction with conditional UPDATE predicate provides mathematical serializability. | Multi-threaded JMeter / Gatling race test execution demonstrating zero double-consumption across 10,000 concurrent attempts. |
| **RISK-04** | Medium | Key Registry | In-memory cluster cache eviction latency (pub/sub) has not been measured under production network partitions. | Cluster cache TTL capped at 10.0 seconds; nodes fail closed if keystore is unreachable. | Empirical measuring of revocation propagation across all nodes in multi-region staging environment. |
| **RISK-05** | Low | PSL Maintenance | Mozilla Public Suffix List evolves over time as new TLDs are registered. | Bundled SHA-256 pinned snapshot file prevents dynamic unauthenticated network downloads during authentication. | Automated monthly CI/CD snapshot refresh pipeline with digital signature validation. |

---

## 10. Document Change History

| Version | Date | Author / Reviewer | Scope of Changes | Status |
| :---: | :---: | :---: | :--- | :---: |
| **`0.9.0-DRAFT`** | 2026-11-23 | Architecture Review | Initial Phase 4 challenge token specification with 86B fixed header assumption. | Superseded |
| **`0.9.5-RECON`** | 2026-11-23 | Security Audit | Reconciled 97B framing, Option A tenant binding, 863B max payload, and dynamic offset recurrence. | Superseded |
| **`1.0.0-CANONICAL`** | 2026-11-23 | Security Consolidation | Initial canonical specification. | Superseded |
| **`1.1.0-TARGETED-CLOSURE`** | 2026-11-23 | Targeted Defect Closure | Targeted defect closure. | Superseded |
| **`1.2.0-FINAL-MICRO-CLOSURE`** | 2026-11-23 | Micro-Defect Closure | Final closure of SEC-02-K and SEC-02-G: Eliminated TTL substitution for revocation propagation; added REVOCATION_PROPAGATION_UNKNOWN; signed node ACK binding nodeIncarnationId; whole-second timestamp normalization sequence before persistence; defensive PostgreSQL `FLOOR(EXTRACT(EPOCH FROM ...))::BIGINT`. | **APPROVED CANONICAL** |
