# UMD ID — PHASE 4 / STAGE 4.3
# PRIVACY & DATA GOVERNANCE SPECIFICATION
## Biometric Data Minimization, Ephemeral Processing & Memory Lifecycles

**Document ID:** `PHASE_4_STAGE_4_3_PRIVACY_AND_DATA_GOVERNANCE`  
**Execution Mode:** STRICT ARCHITECTURE SPECIFICATION (DOCUMENTATION-ONLY)  
**Status:** **DESIGN PROPOSAL — PENDING INDEPENDENT ARCHITECTURE AUDIT**  
**Target:** UMD ID Biometric Platform — Privacy & Data Protection Subsystem  
**Regulatory Alignment:** GDPR (Articles 5, 9, 17, 32), ISO/IEC 24745 (Biometric Information Protection)  
**Core Invariant:** Zero persistent raw biometric media storage by default.

---

## 1. Executive Summary & Privacy Principles

The processing of human facial imagery constitutes the handling of **special category biometric data** under global privacy frameworks (GDPR Art. 9, CCPA, CPRA). Stage 4.3 implements strict architectural safeguards founded on four immutable principles:

1. **Strict Ephemeral Processing:** Raw facial frames, video streams, and uncompressed pixel buffers exist solely in transient volatility during the active evaluation window.
2. **Data Minimization:** Only mathematical abstractions, quality descriptors, advisory scores, and cryptographic provenance signatures are persisted. No raw imagery is ever saved to persistent databases or object stores.
3. **Transparent Memory Hygiene:** Memory zeroization is applied across all processing layers, accompanied by explicit technical documentation of residual hardware memory limits.
4. **User Consent & Auditability:** Explicit consent assertions (`ConsentAssertion`) must accompany all PAD evaluation requests.

---

## 2. Sensory Data Flow & Lifecycle Boundaries

```
+---------------------------------------------------------------------------------------------------+
| CLIENT BROWSER / DEVICE                                                                           |
| - Captures camera stream into ephemeral MediaStreamTrack                                          |
| - Transmits encrypted TLS 1.3 payload to Backend API                                              |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v HTTPS POST /api/v1/biometric/face/verify
+---------------------------------------------------------------------------------------------------+
| SERVER INGESTION LAYER (Ephemeral Heap Memory)                                                    |
| - Deserializes request into PresentationPayload                                                   |
| - Buffer lifespan: strictly bounded to request thread execution (< 1500 ms)                       |
+---------------------------------------------------------------------------------------------------+
                                                  |
                        +-------------------------+-------------------------+
                        |                                                   |
                        v                                                   v
+-----------------------------------------------+   +-----------------------------------------------+
| PASSIVE PAD & STREAM ANALYSIS (Ephemeral)     |   | BIOMETRIC RECOGNITION (Ephemeral)             |
| - Computes 2D FFT, optical flow, model logits |   | - Aligns face crop, extracts 512-d embedding  |
| - Produces signed PadAssessmentResult         |   | - Compares embedding to enrolled template     |
+-----------------------------------------------+   +-----------------------------------------------+
                        |                                                   |
                        +-------------------------+-------------------------+
                                                  |
                                                  v Explicit try-finally / AutoCloseable
+---------------------------------------------------------------------------------------------------+
| MEMORY DESTRUCTION (Immediate Cleanup)                                                           |
| - Calls PresentationPayload.close() -> Arrays.fill(sensoryBuffer, (byte) 0)                      |
| - Native inference sessions release off-heap tensor handles                                       |
| - Buffers unreferenced; reclaimed by immediate JVM GC                                             |
+---------------------------------------------------------------------------------------------------+
                                                  |
                                                  v Only Metadata Persisted
+---------------------------------------------------------------------------------------------------+
| POSTGRESQL PERSISTENCE (Auditable Metadata Only)                                                  |
| - Persists: assessment_id, status, scores, quality limitations, HMAC provenance signature         |
| - ZERO RAW IMAGES, ZERO BITMAPS, ZERO SENSORY BYTES PERSISTED                                     |
+---------------------------------------------------------------------------------------------------+
```

---

## 3. Memory Hygiene & The Physical Erasure Reality

### 3.1 Best-Effort Zeroization Mechanism
The `PresentationPayload` and stream ingestion components implement `AutoCloseable`:
```java
@Override
public synchronized void close() {
    if (!closed && sensoryBuffer != null) {
        Arrays.fill(sensoryBuffer, (byte) 0);
        sensoryBuffer = null;
        closed = true;
    }
}
```

### 3.2 Technical Limits of `Arrays.fill()`: Residual Risk Documentation
> [!CRITICAL]
> **Engineering Honesty Requirement:** It is a violation of cryptographic and memory-safety truth to claim that calling `Arrays.fill()` guarantees complete physical erasure of biometric data from hardware.

The architecture explicitly documents the following **unavoidable residual memory risks**:
1. **JVM Garbage Collection Compaction:** The JVM garbage collector (e.g., G1, ZGC) may copy byte arrays to new memory addresses during survivor/tenuring cycles prior to `close()`. The original memory address is marked dead but its physical bits are not immediately zeroed.
2. **Operating System Virtual Memory Paging:** Under high system memory pressure, the OS kernel may page out JVM heap regions containing raw image bytes to swap files or pagefiles on disk (`swapfile.sys` / `swap partition`).
3. **Native & Off-Heap Allocations:** Deep learning runtimes (ONNX Runtime, CUDA, TensorRT) allocate unmanaged off-heap buffers and GPU VRAM. Zeroing JVM arrays does not automatically overwrite intermediate native tensors or GPU memory until driver contexts are freed.
4. **CPU Cache Lines & Registers:** Intermediate image computations linger in L1/L2/L3 hardware cache lines until overwritten by subsequent memory traffic.

### 3.3 Mitigations for Residual Memory Risks
* **Linux `mlock()` / Swappiness Tuning:** Production Kubernetes worker nodes hosting PAD services must configure `vm.swappiness = 0` or enforce memory locking to prevent memory paging to disk.
* **Heap Dump Sanitization:** JVM flags must disable automatic heap dumps on crash in production environments:
  `-XX:-HeapDumpOnOutOfMemoryError`
* **Dedicated Short-Lived Worker Processes:** Deep learning inference runtimes run in worker pools that regularly cycle memory contexts to force operating system page reclaim.

---

## 4. Third-Party Provider Isolation & Governance

When third-party PAD providers (e.g., commercial or external inference microservices) are integrated:
1. **No External Training Rights:** Provider agreements and platform contracts strictly prohibit third-party vendors from storing, logging, or utilizing client biometric payloads for model training or secondary purposes.
2. **Air-Gapped & On-Premises Execution:** All PAD provider models must execute locally within the customer's tenant boundary or dedicated container cluster; raw biometric frames must **never** be transmitted to unvetted external public SaaS endpoints.
3. **Network Isolation:** Provider containers operate with strict egress firewall rules forbidding outbound internet communication.

---

## 5. Logging, Tracing & Crash Dump Sanitization

### 5.1 Strict Masking in Application Logs
To prevent accidental leakage of biometric data into monitoring platforms (Elasticsearch, Datadog, CloudWatch):
* **Masked `toString()` Implementation:**
  ```java
  @Override
  public String toString() {
      return "PresentationPayload[format=" + format + ", size=" + size + " bytes (BUFFER_MASKED)]";
  }
  ```
* **Zero Sensory Dumps:** Loggers must never output base64 image strings, raw landmark coordinate arrays, or unmasked feature vectors.
* **Audit Metadata Only:** Logs record exclusively: `tenantId`, `userId`, `ceremonyId`, `assessmentId`, `status`, `durationMs`, and `failureCategory`.

### 5.2 Crash Dumps and Core Dumps
* Linux core dumps (`core_pattern`) must be disabled or routed to a volatile RAM-backed null sink (`/dev/null`) on inference worker nodes.
* Diagnostic logs must never capture raw request HTTP entity bodies.

---

## 6. PostgreSQL Persistence, Backups & Deletion Compliance

### 6.1 Database Schema Invariants
The PostgreSQL database persists only non-reversible audit records:
* `face_verification_logs`: Records verification timestamp, match score, PAD status, IP address, and passkey binding.
* `pad_consumed_assessments`: Records `assessment_id` (UUID), `challenge_reference`, and `consumed_at`.
* `pad_provenance_keys`: Stores encrypted wrapping keys (no user data).
* **Zero Binary Columns:** No table in the UMD ID database schema contains columns of type `BYTEA` or `BLOB` holding raw facial imagery or video streams.

### 6.2 Database Backups & Replicas
Because the database contains zero sensory media, database backups (WAL logs, pg_dump, RDS snapshots) present **zero risk** of biometric image leakage.

### 6.3 GDPR Article 17 (Right to Erasure) Compliance
When a user exercises their Right to Erasure:
1. The user's `FaceProfile` record (encrypted template embedding) is permanently deleted.
2. The user's biometric consent record is revoked.
3. Historical audit log records are pseudonymized (removing `userId` and user identifiers while retaining cryptographically sealed cryptographic event hashes for platform compliance).
4. Because no raw video or images were stored, deletion is immediate, complete, and irreversible.
