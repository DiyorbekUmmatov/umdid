# UMD ID — PHASE 4 / STAGE 4.2
# AES-256-GCM ADDITIONAL AUTHENTICATED DATA (AAD) FORMAT V2 SPECIFICATION

**Document ID:** `PHASE_4_STAGE_4_2_AAD_FORMAT_V2_SPECIFICATION`  
**Execution Mode:** SPECIFICATION & CRYPTOGRAPHIC DESIGN  
**Target:** PAD Provenance Key Registry (`PadProvenanceKeyRegistry`)  
**Security Standard:** NIST SP 800-38D (Galois/Counter Mode - GCM) & RFC 5116 (AEAD)

---

## 1. Scope & Objective

This document defines the normative binary framing, byte layouts, validation constraints, and cryptographic binding rules for Additional Authenticated Data (AAD) in the UMD ID PAD Provenance Key Registry.

AAD Format V2 replaces the legacy delimiter-based Format V1 to guarantee:
1. **Delimiter-Collision Freedom**: Complete immunity to field injection or boundary manipulation.
2. **Domain Separation**: Unambiguous isolation from other cryptographic systems in UMD ID.
3. **Strong Identity Binding**: Cryptographic attachment of the authoritative PostgreSQL primary key (`id` UUID).
4. **Canonical Determinism**: Exactly one valid representation for any metadata tuple.

---

## 2. Binary Framing Specification

AAD Format V2 is serialized as an immutable, contiguous byte stream using Big-Endian (`ByteOrder.BIG_ENDIAN`) byte ordering.

### 2.1 Complete Binary Layout

| Field Offset | Field Name | Data Type | Encoding / Format | Value / Example | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **00..03** | `domain_length` | `int32` (4B) | Big-Endian signed int | `17` | Length in bytes of the domain separator string. |
| **04..20** | `domain_separator`| `byte[17]` | US-ASCII / UTF-8 | `"UMD-ID-KEY-AAD-V2"` | Cryptographic domain separator string (exact 17 bytes). |
| **21..24** | `aad_format_version`| `int32` (4B) | Big-Endian signed int | `2` | AAD framing specification version. |
| **25..32** | `key_id_msb` | `int64` (8B) | Big-Endian signed long | `uuid.getMostSignificantBits()` | Most significant 64 bits of primary key UUID. |
| **33..40** | `key_id_lsb` | `int64` (8B) | Big-Endian signed long | `uuid.getLeastSignificantBits()` | Least significant 64 bits of primary key UUID. |
| **41..44** | `key_version` | `int32` (4B) | Big-Endian signed int | `1`, `2`, ... (`> 0`) | Monotonically increasing key version. |
| **45..48** | `purpose_length` | `int32` (4B) | Big-Endian signed int | `P = len(key_purpose)` | Byte length of `key_purpose` ($1 \le P \le 64$). |
| **49..49+P-1**| `key_purpose` | `byte[P]` | UTF-8 string | `"PAD_ASSESSMENT_PROVENANCE"` | Validated purpose identifier. |
| **49+P..52+P** | `scope_length` | `int32` (4B) | Big-Endian signed int | `S = len(tenant_scope)` | Byte length of `tenant_scope` ($1 \le S \le 64$). |
| **53+P..52+P+S**| `tenant_scope` | `byte[S]` | UTF-8 string | `"GLOBAL"`, `"tenant-123"` | Validated tenant scope identifier. |
| **53+P+S..56+P+S**| `algorithm_length`| `int32` (4B) | Big-Endian signed int | `A = len(algorithm)` | Byte length of `algorithm` ($A = 10$). |
| **57+P+S..56+P+S+A**| `algorithm` | `byte[A]` | UTF-8 string | `"HmacSHA256"` | Validated operational algorithm name (10 bytes). |

### 2.2 Sizing, Allocation & Capacity Formula

The binary encoding length is computed dynamically per metadata tuple as:
$$\text{Total Length} = 4 + 17 + 4 + 16 + 4 + 4 + P + 4 + S + 4 + A = 57 + P + S + A$$

- **Fixed Overhead:** $57$ bytes (sum of fixed prefixes, domain separator, version, UUID, and length fields).
- **Minimum Size ($P=1, S=1, A=10$):** $57 + 1 + 1 + 10 = 69$ bytes.
- **Default Baseline Size ($P=25, S=6, A=10$):** $57 + 25 + 6 + 10 = 98$ bytes (for `"PAD_ASSESSMENT_PROVENANCE"`, `"GLOBAL"`, `"HmacSHA256"`).
- **Maximum Bound ($P=64, S=64, A=10$):** $57 + 64 + 64 + 10 = 195$ bytes.

The codec allocates an exact-size buffer (`ByteBuffer.allocate(totalLen)`) matching the computed `totalLen`. It never uses a static oversized buffer or zero-padding. The returned byte array has length exactly equal to `totalLen`.

---

## 3. Pre-Construction Whitelist Validation Rules

Prior to byte serialization or Cipher execution, all parameters are strictly validated by `PadProvenanceAadCodec.validateMetadataCommon()`. If any check fails, an `IllegalArgumentException` is immediately thrown (failing closed).

1. **`keyId` (UUID)**:
   - Must not be `null`.
   - Serialized as exact 16 raw bytes (`msb` + `lsb`).
2. **`keyVersion` (Integer)**:
   - Must be strictly positive: `keyVersion > 0`.
3. **`keyPurpose` (String)**:
   - Must not be `null` or blank.
   - Max length: 64 characters.
   - Whitelist regex: `^[A-Za-z0-9_-]{1,64}$`.
   - Delimiters (`:`, `|`, `/`, `;`), whitespace, and control characters are strictly forbidden.
4. **`tenantScope` (String)**:
   - Must not be `null` or blank.
   - Max length: 64 characters.
   - Whitelist regex: `^[A-Za-z0-9_.-]{1,64}$`.
   - Delimiters (`:`, `|`, `/`, `;`), whitespace, and control characters are strictly forbidden.
5. **`algorithm` (String)**:
   - Must not be `null` or blank.
   - Value must strictly equal `"HmacSHA256"`.
   - **Operational Semantics**: Identifies the cryptographic algorithm of the wrapped key material (HMAC-SHA256 provenance signing), **NOT** the envelope encryption cipher (which is AES-256-GCM). Authenticating `"HmacSHA256"` in AAD cryptographically locks the wrapped secret to HMAC-SHA256, preventing algorithm-confusion and key-reuse attacks.

---

## 4. Cryptographic Algorithm Distinction & Binding Semantics

To prevent any ambiguity, the two distinct cryptographic operations and algorithm roles are defined:

| Cryptographic Tier | Algorithm / Cipher | Implementation Details | Key Material Used | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Envelope Encryption (Wrapping)** | `AES-256-GCM` (`AES/GCM/NoPadding`) | NIST SP 800-38D, 12-byte random IV, 128-bit authentication tag | 256-bit `masterWrappingKey` (derived from environment/config) | Encrypts and authenticates secret key at rest in PostgreSQL. |
| **Operational Provenance Signing** | `HmacSHA256` (`Mac.getInstance("HmacSHA256")`) | RFC 2104, 256-bit digest | 256-bit derived secret key (the wrapped payload) | Computes and verifies 17-field PAD assessment provenance signatures. |

### Why `HmacSHA256` is Included in AAD:
1. **Algorithm Binding:** Under RFC 5116 (AEAD) and NIST SP 800-38D, envelope encryption must authenticate all metadata that defines how the plaintext key material may be used.
2. **Key-Repurposing Protection:** An attacker cannot export or transplant the encrypted secret into another cryptographic subsystem (e.g. attempting to use the secret as an AES cipher key or HMAC-SHA512 key).
3. **Fail-Closed Verification:**
   - Pre-cipher: `PadProvenanceAadCodec.validateMetadataCommon` rejects any algorithm identifier other than `"HmacSHA256"` with `IllegalArgumentException`.
   - Decryption: If an altered algorithm identifier is passed to `decryptKeyMaterial`, the GCM authentication tag verification fails closed with `SecurityException`.

---

## 4. Formal Proof of Delimiter-Collision Freedom

### Theorem:
Let $M_1 = (id_1, v_1, p_1, s_1, a_1)$ and $M_2 = (id_2, v_2, p_2, s_2, a_2)$ be two distinct metadata tuples satisfying the validation constraints. Then:
$$\text{AAD}_{V2}(M_1) \neq \text{AAD}_{V2}(M_2)$$

### Proof:
1. Every variable-length field $F \in \{domain, purpose, scope, algorithm\}$ is prefixed by its exact byte length $L_F \in \mathbb{Z}_{\ge 1}$ as a 4-byte big-endian integer.
2. Because each field offset is uniquely determined by the cumulative sum of preceding explicit lengths, the stream can be parsed unambiguously from left to right without scanning for delimiters.
3. If $M_1 \neq M_2$, there exists at least one component where $M_1$ and $M_2$ differ:
   - If $id_1 \neq id_2$, the 16-byte raw UUID at fixed byte offset $[25..40]$ differs.
   - If $v_1 \neq v_2$, the 4-byte integer at fixed byte offset $[41..44]$ differs.
   - If lengths of purpose, scope, or algorithm differ, the corresponding 4-byte length prefixes differ.
   - If lengths are equal but contents differ, the byte values within the field bounds differ.
4. Thus, $\text{AAD}_{V2}(M_1)$ and $\text{AAD}_{V2}(M_2)$ cannot collide. Q.E.D.

---

## 5. AEAD Authentication Tag Verification Semantics

Under NIST SP 800-38D:
- The Master Wrapping Key encrypts raw provenance key material using AES-256 in GCM mode with a 12-byte (96-bit) cryptographically secure random IV and 128-bit authentication tag.
- `cipher.updateAAD(aadV2)` processes the AAD through the GHASH polynomial authenticator.
- Any modification to ciphertext, IV, wrapping key, or AAD causes `javax.crypto.AEADBadTagException` during `cipher.doFinal()`.
- The registry catches this and wraps it in `java.lang.SecurityException`, preventing unauthorized access.
- **Strict Anti-Downgrade Defense**: If a stored entity indicates `aad_format_version = 2`, `decryptKeyMaterial` verifies using Format V2 AAD only. If verification fails, it fails closed immediately and **NEVER** attempts fallback to Format V1.
