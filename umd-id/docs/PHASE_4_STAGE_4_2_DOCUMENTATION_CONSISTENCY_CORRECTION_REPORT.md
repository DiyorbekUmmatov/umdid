# UMD ID — PHASE 4 / STAGE 4.2
# DOCUMENTATION CONSISTENCY CORRECTION REPORT
## AAD V2 Maximum Buffer Size & Cryptographic Algorithm Semantics

**Document ID:** `PHASE_4_STAGE_4_2_DOCUMENTATION_CONSISTENCY_CORRECTION_REPORT`  
**Execution Mode:** STRICT DOCUMENTATION-ONLY  
**Status:** **ACCEPTED & CONSISTENT (PASS)**  
**Target:** Phase 4 / Stage 4.2 Durable PAD Provenance Key Registry  
**Audit Context:** Post-Audit Documentation Alignment (`PHASE_4_STAGE_4_2_FINAL_INDEPENDENT_SECURITY_ACCEPTANCE_AUDIT.md`)

---

## 1. Executive Summary

Following the completion and unconditional **PASS** verdict of the Stage 4.2 Final Independent Security Acceptance Audit, an independent documentation review identified two specific documentation ambiguities that required rigorous clarification:

1. **Maximum Buffer Size Discrepancy**: Earlier documentation drafts referenced an upper bound of `191 bytes` for the Canonical AAD Format V2 binary framing, whereas the actual mathematical layout under documented maximum field lengths calculates to exactly **195 bytes**.
2. **Cryptographic Algorithm Semantics Ambiguity**: Documentation referenced `HmacSHA256` alongside `AES-256-GCM` without explicitly delineating their operational tiers, creating potential confusion between the storage envelope wrapping cipher and the operational key algorithm.

This report documents the mathematical verification, source code inspection, and formal corrections executed across all Stage 4.2 specification and audit documentation. **Zero lines of Java source code, tests, Flyway migrations, database records, or runtime configurations were modified.**

---

## 2. Technical Inspection & Root Cause Analysis

### 2.1 Inspection of Codec Buffer Allocation (`PadProvenanceAadCodec.java`)

Source inspection of `PadProvenanceAadCodec.buildAadV2(...)` (lines 65–99):

```java
byte[] domainBytes = DOMAIN_SEPARATOR.getBytes(StandardCharsets.UTF_8); // "UMD-ID-KEY-AAD-V2" (17 bytes)
byte[] purposeBytes = keyPurpose.getBytes(StandardCharsets.UTF_8);
byte[] scopeBytes = tenantScope.getBytes(StandardCharsets.UTF_8);
byte[] algBytes = algorithm.getBytes(StandardCharsets.UTF_8); // "HmacSHA256" (10 bytes)

int totalLen = 4 + domainBytes.length
        + 4 // aadFormatVersion
        + 16 // keyId (UUID: 8 bytes MSB + 8 bytes LSB)
        + 4 // keyVersion
        + 4 + purposeBytes.length
        + 4 + scopeBytes.length
        + 4 + algBytes.length;

ByteBuffer buffer = ByteBuffer.allocate(totalLen);
buffer.order(ByteOrder.BIG_ENDIAN);
...
return buffer.array();
```

#### Exact Arithmetic Breakdown

The canonical binary framing consists of 9 sequential segments:

| Segment # | Field Description | Binary Type / Encoding | Value / Constraint | Exact Byte Length |
| :---: | :--- | :--- | :--- | :---: |
| **1** | Domain Separator Length Prefix | 4-byte signed integer (Big-Endian) | Fixed: `17` | 4 bytes |
| **2** | Domain Separator String | ASCII/UTF-8 byte sequence | Fixed: `"UMD-ID-KEY-AAD-V2"` | 17 bytes |
| **3** | AAD Format Version | 4-byte signed integer (Big-Endian) | Fixed: `2` | 4 bytes |
| **4** | Key Primary Key UUID | 16-byte raw binary | 8B MSB + 8B LSB | 16 bytes |
| **5** | Key Sequence Version | 4-byte signed integer (Big-Endian) | Integer $> 0$ | 4 bytes |
| **6** | Purpose Length Prefix | 4-byte signed integer (Big-Endian) | Integer $1 \le P \le 64$ | 4 bytes |
| **7** | Key Purpose String | UTF-8 byte sequence | `^[A-Za-z0-9_-]{1,64}$` | $P$ bytes ($1 \le P \le 64$) |
| **8** | Tenant Scope Length Prefix | 4-byte signed integer (Big-Endian) | Integer $1 \le S \le 64$ | 4 bytes |
| **9** | Tenant Scope String | UTF-8 byte sequence | `^[A-Za-z0-9_.-]{1,64}$` | $S$ bytes ($1 \le S \le 64$) |
| **10** | Algorithm Length Prefix | 4-byte signed integer (Big-Endian) | Fixed: `10` | 4 bytes |
| **11** | Key Algorithm String | UTF-8 byte sequence | Fixed: `"HmacSHA256"` | 10 bytes |

$$\text{Total Length} = 4 + 17 + 4 + 16 + 4 + 4 + P + 4 + S + 4 + A$$
$$\text{Fixed Overhead} = 4 + 17 + 4 + 16 + 4 + 4 + 4 + 4 = 57 \text{ bytes}$$
$$\text{Total Length} = 57 + P + S + A \text{ bytes}$$

Under permitted parameter sizes ($A = 10$ for `"HmacSHA256"`):
- **Minimum Size** ($P=1, S=1$): $57 + 1 + 1 + 10 = \mathbf{69\text{ bytes}}$.
- **Default Production Size** ($P=25$ [`"PAD_ASSESSMENT_PROVENANCE"`], $S=6$ [`"global"`]): $57 + 25 + 6 + 10 = \mathbf{98\text{ bytes}}$.
- **Maximum Possible Size** ($P=64, S=64$): $57 + 64 + 64 + 10 = \mathbf{195\text{ bytes}}$.

#### Root Cause of the 191-Byte Statement
In the initial draft of the specification, the calculation inadvertently omitted one 4-byte length prefix:
$$45\text{ (fixed framing)} + 64 + 4 + 64 + 4 + 10 = 191\text{ bytes}$$
This omitted the 4-byte length prefix for the purpose field ($195 - 4 = 191$). The actual implementation dynamically sums all 6 length prefixes and content arrays, yielding 195 bytes when both $P=64$ and $S=64$.

#### Buffer Allocation Semantics
`ByteBuffer.allocate(totalLen)` allocates exactly `totalLen` bytes on each execution. It is **not** a static 191-byte or 195-byte fixed buffer; rather, 195 bytes is the **mathematical maximum bound** enforced by regex constraints `{1,64}`. There are zero trailing or padding bytes in the output array.

---

### 2.2 Inspection of Cryptographic Algorithm Semantics (`PadProvenanceKeyRegistry.java`)

Source code inspection confirms two distinct cryptographic tiers operating in tandem:

```
+---------------------------------------------------------------------------------------------------+
| STORAGE ENVELOPE ENCRYPTION TIER (At Rest in PostgreSQL)                                          |
| Cipher: AES-256-GCM (Transformation: "AES/GCM/NoPadding")                                          |
| Master Wrapping Key: 256-bit AES Key (KMIP / KMS / Env-provisioned)                               |
| Initialization Vector: 12-byte cryptographically secure random IV per row                         |
| Tag: 128-bit GCM authentication tag                                                               |
| AAD Payload: Binary AAD Format V2 (domain, version, keyId, keyVersion, purpose, scope, algorithm) |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v Decrypts to
+---------------------------------------------------------------------------------------------------+
| OPERATIONAL KEY MATERIAL TIER (In-Memory Runtime Execution)                                       |
| Secret Key: 256-bit raw HMAC secret key material                                                  |
| Operational Algorithm: "HmacSHA256" (Constant: PadProvenanceKeyRegistry.ALGORITHM_HMAC_SHA256)   |
| Assessment Signatures: computeHmac(secretKey, canonicalAssessmentPayload)                          |
| Output: 32-byte HMAC-SHA256 provenance signature in biometric evaluation response                  |
+---------------------------------------------------------------------------------------------------+
```

#### Why `"HmacSHA256"` is Bound in AAD
In compliance with **NIST SP 800-38D** and **RFC 5116 (AEAD)** best practices:
1. **Algorithm Binding**: Authenticating `"HmacSHA256"` ensures that the wrapped key material cannot be decrypted and repurposed under an alternate cipher or operational mode (e.g., as an AES key or HMAC-MD5 key).
2. **Context Integrity**: The algorithm identifier is cryptographically committed to the ciphertext tag. If an attacker tampers with the `algorithm` column in the database, AES-GCM decryption immediately fails (`AEADBadTagException` / `SecurityException`).

---

## 3. Inventory of Documentation Corrections

| Document | Section | Prior Text | Corrected Text |
| :--- | :--- | :--- | :--- |
| `docs/PHASE_4_STAGE_4_2_AAD_FORMAT_V2_SPECIFICATION.md` | Section 2.1 | `Total Length (Max): 191 bytes` | `Total Length (Max): 195 bytes` with exact sequential byte offsets [0..194] |
| `docs/PHASE_4_STAGE_4_2_AAD_FORMAT_V2_SPECIFICATION.md` | Section 2.2 | *(Omitted)* | Added complete sizing, allocation, and capacity formulas ($57 + P + S + A$) |
| `docs/PHASE_4_STAGE_4_2_AAD_FORMAT_V2_SPECIFICATION.md` | Section 3 item 5 | `"HmacSHA256"` | Clarified that `"HmacSHA256"` is the operational signing algorithm bound in AAD |
| `docs/PHASE_4_STAGE_4_2_AAD_FORMAT_V2_SPECIFICATION.md` | Section 4 | *(Implicit)* | Added complete Cryptographic Algorithm Distinction & Binding Semantics table |
| `docs/PHASE_4_STAGE_4_2_FINAL_INDEPENDENT_SECURITY_ACCEPTANCE_AUDIT.md` | Section 3.1 | `Total Format V2 Size: Up to 191 bytes` | `Total Format V2 Size: Up to 195 bytes (dynamic allocation, zero padding)` |
| `docs/PHASE_4_STAGE_4_2_FINAL_INDEPENDENT_SECURITY_ACCEPTANCE_AUDIT.md` | Section 3.2 | `Bounded: Max size is strictly bounded to 191 bytes` | `Bounded: Max size is strictly bounded to 195 bytes ($57 + 64 + 64 + 10$)` |
| `docs/PHASE_4_STAGE_4_2_FINAL_INDEPENDENT_SECURITY_ACCEPTANCE_AUDIT.md` | Section 4 | `algorithm` row | Clarified algorithm usage binding and operational distinction |
| `docs/PHASE_4_STAGE_4_2_FINAL_INDEPENDENT_SECURITY_ACCEPTANCE_AUDIT.md` | Section 6 | Integer overflow row: 191 bytes | Integer overflow row: `totalLen` is bounded to at most 195 bytes ($57 + 64 + 64 + 10$) |
| `docs/PHASE_4_STAGE_4_2_AAD_CANONICALIZATION_REMEDIATION.md` | Section 2.1 | Basic field list | Added exact sizing formula ($57 + P + S + A = 195$ max) and cryptographic algorithm separation |

All corresponding artifact mirror files in the brain directory were synchronously updated.

---

## 4. Frozen Boundaries & Security Verification

| Boundary / Policy | Required Status | Audited Status | Compliance |
| :--- | :--- | :--- | :---: |
| **Phase 0–3** | FROZEN | Untouched (no diffs) | **PASS** |
| **Stage 4.1** | ACCEPTED & FROZEN | Untouched (no diffs) | **PASS** |
| **Stage 4.2 Code / Tests / SQL** | NO MODIFICATIONS | Zero code changes | **PASS** |
| **Stage 4.3 (Passive Anti-Spoofing)** | NOT AUTHORIZED | Not initiated | **PASS** |
| **Stage 4.4 (Risk Fusion Engine)** | NOT AUTHORIZED | Not initiated | **PASS** |
| **Stage 4.5 (Standalone Face)** | NOT AUTHORIZED | Not initiated | **PASS** |
| **`allow_face_standalone`** | `false` (Mandatory) | Enforced across all configs | **PASS** |
| **Backend Test Suite** | 210 passing tests | 210 passing tests (100% Pass) | **PASS** |
| **Live Backend Process** | Operational | Actuator `http://localhost:8080/actuator/health` is `UP` | **PASS** |

---

## 5. Formal Conclusion

The documentation consistency correction is complete. The exact maximum buffer capacity of **195 bytes** and the operational distinction between **AES-256-GCM envelope encryption** and **HmacSHA256 assessment provenance signing** are now fully harmonized across all specifications, remediation reports, and independent security audits.

No further Stage 4.2 tasks remain open. Phase 4 / Stage 4.2 is fully completed, verified, and documented.
