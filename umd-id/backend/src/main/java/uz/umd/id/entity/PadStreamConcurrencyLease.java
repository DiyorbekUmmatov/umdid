package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * Distributed cluster-wide per-tenant concurrency lease entity with SHA-256 owner secret & monotonic fencing token.
 */
@Entity
@Table(name = "pad_stream_concurrency_leases")
public class PadStreamConcurrencyLease {

    @Id
    @Column(name = "lease_id", nullable = false, updatable = false)
    private UUID leaseId;

    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Column(name = "owner_token_hash", nullable = false, length = 64)
    private String ownerTokenHash;

    @Column(name = "fencing_token", nullable = false)
    private long fencingToken;

    @Column(name = "instance_id", nullable = false, length = 128)
    private String instanceId;

    @Column(name = "lease_version", nullable = false)
    private long leaseVersion = 1L;

    @Column(name = "acquired_at_db", nullable = false, updatable = false)
    private Instant acquiredAtDb;

    @Column(name = "expires_at_db", nullable = false)
    private Instant expiresAtDb;

    @Column(name = "max_expires_at_db", nullable = false)
    private Instant maxExpiresAtDb;

    public PadStreamConcurrencyLease() {}

    public UUID getLeaseId() { return leaseId; }
    public void setLeaseId(UUID leaseId) { this.leaseId = leaseId; }

    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }

    public String getOwnerTokenHash() { return ownerTokenHash; }
    public void setOwnerTokenHash(String ownerTokenHash) { this.ownerTokenHash = ownerTokenHash; }

    public long getFencingToken() { return fencingToken; }
    public void setFencingToken(long fencingToken) { this.fencingToken = fencingToken; }

    public String getInstanceId() { return instanceId; }
    public void setInstanceId(String instanceId) { this.instanceId = instanceId; }

    public long getLeaseVersion() { return leaseVersion; }
    public void setLeaseVersion(long leaseVersion) { this.leaseVersion = leaseVersion; }

    public Instant getAcquiredAtDb() { return acquiredAtDb; }
    public void setAcquiredAtDb(Instant acquiredAtDb) { this.acquiredAtDb = acquiredAtDb; }

    public Instant getExpiresAtDb() { return expiresAtDb; }
    public void setExpiresAtDb(Instant expiresAtDb) { this.expiresAtDb = expiresAtDb; }

    public Instant getMaxExpiresAtDb() { return maxExpiresAtDb; }
    public void setMaxExpiresAtDb(Instant maxExpiresAtDb) { this.maxExpiresAtDb = maxExpiresAtDb; }
}
