# UMD ID WebAuthn Attestation Guide & Compatibility Specification

## 1. Overview

In WebAuthn (W3C Recommendation / FIDO2), **Attestation** is the cryptographic mechanism by which an authenticator proves its provenance, device model, hardware security level, and authenticity to the Relying Party (RP).

During registration (`navigator.credentials.create`), the authenticator generates an asymmetric key pair and signs the attested credential data using an **Attestation Private Key** provisioned during factory manufacturing.

---

## 2. Attestation Statement Formats & Verification Status

UMD ID's WebAuthn engine (backed by `com.webauthn4j`) provides tiered verification of W3C attestation statement formats:

| Format Identifier | Typical Authenticators | Cryptographic Verification Status in Phase 2 | Trust Requirements for Full PKI Chain |
| :--- | :--- | :--- | :--- |
| **`none`** | All platform passkeys (iCloud Keychain, Google Password Manager, Windows Hello) | **Fully Cryptographically Verified**. Validates CBOR structure, public key COSE parameters, and absence of statement. | No external trust anchor required. Recommended for Consumer SaaS. |
| **`packed` (Self-Attestation)** | Security keys without manufacturer cert | **Fully Cryptographically Verified**. Verifies ECDSA/RSA signature made by the new credential key over `authData + clientDataHash`. | No external root CA required. |
| **`packed` (`x5c` Cert Chain)** | YubiKey 5 Series, Feitian BioPass | **Parsed & Leaf Signature Verified**. Structural syntax validated and signature verified against leaf certificate. | Requires Yubico Root CA or FIDO MDS3 BLOB for full PKI trust anchor chain validation. |
| **`fido-u2f`** | Legacy FIDO U2F tokens | **Parsed & Leaf Signature Verified**. Structure validated per FIDO U2F 1.0. | Requires FIDO Alliance U2F root trust chain. |
| **`apple`** | Apple Secure Enclave (Touch ID / Face ID) | **Parsed & Leaf Certificate Validated**. Extracts Apple OID extension and validates signature over `authData + clientDataHash`. | Requires Apple WebAuthn Root CA trust anchor. |
| **`android-key`** | Android Hardware-backed KeyStore (TEE / StrongBox) | **Parsed & Extension Validated**. Parses KeyStore extension (`1.3.6.1.4.1.11129.2.1.17`) for hardware isolation. | Requires Google Android Root CA trust anchor. |
| **`tpm`** | Windows Hello Enterprise TPM 2.0 | **Parsed & Structure Validated**. Decodes `TPMS_ATTEST` structure signed by TPM AIK. | Requires OEM TPM Endorsement Key (EK) Root CA. |

> [!WARNING]
> **Attestation Trust Anchor Limitation**: In Phase 2, third-party formats (`apple`, `android-key`, `tpm`, and `packed` with `x5c`) are parsed and cryptographically validated up to the leaf certificate. Full cryptographic trust anchor verification to vendor root certificates is not claimed until local PKI root stores or the FIDO MDS3 synchronization pipeline is activated.

---

## 3. Privacy, Browser Constraints, and Sync Passkeys

### 3.1 Why Modern Browsers Anonymize Attestation
To prevent cross-site user fingerprinting and tracking via unique hardware certificates:
1. When a Relying Party requests `attestation: "direct"` or `"enterprise"` in standard consumer browser contexts, Chrome, Safari, and Firefox display a prominent privacy warning:
   > *"This site is asking to identify your security device model. Do you want to allow this?"*
2. If the user denies or if the browser blocks it, the browser silently substitutes the attestation statement with format `"none"` or replaces the authenticator's AAGUID with all zeros (`00000000-0000-0000-0000-000000000000`).

### 3.2 Multi-Device Synchronized Passkeys
Synchronized passkeys (Apple iCloud Keychain, Google Password Manager, 1Password, Bitwarden):
- Always produce format `"none"` attestation statements.
- Deliver an AAGUID identifying the passkey provider (e.g. `ea9b0474-be52-4737-9717-1f70d6a32854` for Google Password Manager on Android, or all zeros for iCloud Keychain).
- Do not produce factory hardware certificates because the private key is securely synchronized across the user's end-to-end encrypted keychain.
- **Architectural Directive for UMD ID**: Relying party configurations requiring `attestation: "direct"` will exclude synchronized passkeys and should only be enabled for high-assurance enterprise security policies requiring dedicated FIDO hardware tokens.

---

## 4. FIDO Alliance Metadata Service (MDS3) Integration Plan

### 4.1 Architecture
The FIDO Alliance provides the **FIDO Metadata Service (MDS3)**, a centralized cryptographically signed repository of authenticator metadata covering over 800 certified authenticator models.

UMD ID's production MDS3 pipeline will consist of:
1. **Periodic Synchronization Daemon**:
   - Downloads the MDS3 BLOB (`https://mds.fidoalliance.org/`) every 24 hours.
   - Validates the BLOB JWS signature against the FIDO Alliance Root Certificate.
   - Extracts metadata statements indexed by `AAGUID` (for FIDO2) and `AAID` (for U2F).
2. **Metadata Cache & Repository**:
   - Stores authenticator metadata: vendor name, model name, FIDO Authenticator Certification Level (`L1`, `L2`, `L3`, `L3+`), biometric false acceptance rates (FAR), and hardware protection capabilities.
3. **Revocation & Compromise Checking**:
   - Checks `statusReports` in MDS3 for status indicators:
     - `USER_VERIFICATION_BYPASS`
     - `ATTESTATION_KEY_COMPROMISE`
     - `REVOKED`
   - If an authenticator model's status is revoked, UMD ID automatically denies registration and flags existing credentials for administrative review.

---

## 5. User Verification (UV) & Backup State Flags (W3C WebAuthn Level 3)

During authenticator response verification, UMD ID decodes the authenticator data flags byte according to the W3C WebAuthn Level 3 specification:

```
+----+----+----+----+----+----+----+----+
| ED | AT | RFU| BS | BE | UV | RFU| UP |
|  7 |  6 |  5 |  4 |  3 |  2 |  1 |  0 |
+----+----+----+----+----+----+----+----+
```

- **Bit 0 (`0x01`) — User Present (UP)**: Authenticator verified local user presence (physical touch, button press). Mandatory for all WebAuthn operations.
- **Bit 1 (`0x02`) — RFU1**: Reserved for future use (must be 0).
- **Bit 2 (`0x04`) — User Verified (UV)**: Authenticator verified user identity via biometrics (fingerprint/face) or device PIN. Enforced strictly when policy requires `userVerification: "required"`.
- **Bit 3 (`0x08`) — Backup Eligibility (BE)**: Authenticator is capable of backing up the credential across multiple devices (multi-device synchronized passkey capability).
- **Bit 4 (`0x10`) — Backup State (BS)**: Passkey is currently backed up in an external cloud sync system (e.g. Apple iCloud Keychain, Google Password Manager).
- **Bit 5 (`0x20`) — RFU2**: Reserved for future use (must be 0).
- **Bit 6 (`0x40`) — Attested Credential Data (AT)**: Indicates whether attested credential data (AAGUID, credential ID, and COSE public key) is included. Present during registration.
- **Bit 7 (`0x80`) — Extension Data Included (ED)**: Indicates whether authenticator extension outputs are included.

### 5.1 Consistency Rule
Per W3C WebAuthn Level 3 Section 6.1: A passkey cannot have Backup State (`BS=1`) without Backup Eligibility (`BE=1`). If `BS=1` and `BE=0` is received, UMD ID rejects the registration with `400 Bad Request`.
