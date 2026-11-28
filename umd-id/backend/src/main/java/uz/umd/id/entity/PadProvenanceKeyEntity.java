package uz.umd.id.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

/**
 * PadProvenanceKeyEntity
 *
 * Durable entity storing envelope-encrypted PAD assessment provenance key material
 * and authoritative lifecycle states in PostgreSQL.
 */
@Entity
@Table(name = "pad_provenance_keys")
public class PadProvenanceKeyEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id = UUID.randomUUID();

    @Column(name = "key_version", nullable = false, unique = true)
    private int keyVersion;

    @Column(name = "key_state", nullable = false, length = 32)
    private String keyState;

    @Column(name = "key_purpose", nullable = false, length = 64)
    private String keyPurpose = "PAD_ASSESSMENT_PROVENANCE";

    @Column(name = "tenant_scope", nullable = false, length = 64)
    private String tenantScope = "GLOBAL";

    @Column(name = "algorithm", nullable = false, length = 32)
    private String algorithm = "HmacSHA256";

    @Column(name = "encrypted_key_bytes", nullable = false)
    private byte[] encryptedKeyBytes;

    @Column(name = "encryption_iv", nullable = false)
    private byte[] encryptionIv;

    @Column(name = "aad_format_version", nullable = false)
    private int aadFormatVersion = 2;

    @Column(name = "activated_at", nullable = false)
    private Instant activatedAt = Instant.now();

    @Column(name = "verification_expires_at", nullable = false)
    private Instant verificationExpiresAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public PadProvenanceKeyEntity() {}

    public PadProvenanceKeyEntity(int keyVersion, String keyState, String keyPurpose, String tenantScope,
                                  String algorithm, byte[] encryptedKeyBytes, byte[] encryptionIv,
                                  int aadFormatVersion, Instant activatedAt, Instant verificationExpiresAt) {
        this.keyVersion = keyVersion;
        this.keyState = keyState;
        this.keyPurpose = keyPurpose;
        this.tenantScope = tenantScope;
        this.algorithm = algorithm;
        this.encryptedKeyBytes = encryptedKeyBytes;
        this.encryptionIv = encryptionIv;
        this.aadFormatVersion = aadFormatVersion;
        this.activatedAt = activatedAt;
        this.verificationExpiresAt = verificationExpiresAt;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    public PadProvenanceKeyEntity(int keyVersion, String keyState, String keyPurpose, String tenantScope,
                                  String algorithm, byte[] encryptedKeyBytes, byte[] encryptionIv,
                                  Instant activatedAt, Instant verificationExpiresAt) {
        this(keyVersion, keyState, keyPurpose, tenantScope, algorithm, encryptedKeyBytes, encryptionIv, 2, activatedAt, verificationExpiresAt);
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public int getKeyVersion() { return keyVersion; }
    public void setKeyVersion(int keyVersion) { this.keyVersion = keyVersion; }

    public String getKeyState() { return keyState; }
    public void setKeyState(String keyState) { this.keyState = keyState; }

    public String getKeyPurpose() { return keyPurpose; }
    public void setKeyPurpose(String keyPurpose) { this.keyPurpose = keyPurpose; }

    public String getTenantScope() { return tenantScope; }
    public void setTenantScope(String tenantScope) { this.tenantScope = tenantScope; }

    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }

    public byte[] getEncryptedKeyBytes() { return encryptedKeyBytes; }
    public void setEncryptedKeyBytes(byte[] encryptedKeyBytes) { this.encryptedKeyBytes = encryptedKeyBytes; }

    public byte[] getEncryptionIv() { return encryptionIv; }
    public void setEncryptionIv(byte[] encryptionIv) { this.encryptionIv = encryptionIv; }

    public int getAadFormatVersion() { return aadFormatVersion; }
    public void setAadFormatVersion(int aadFormatVersion) { this.aadFormatVersion = aadFormatVersion; }

    public Instant getActivatedAt() { return activatedAt; }
    public void setActivatedAt(Instant activatedAt) { this.activatedAt = activatedAt; }

    public Instant getVerificationExpiresAt() { return verificationExpiresAt; }
    public void setVerificationExpiresAt(Instant verificationExpiresAt) { this.verificationExpiresAt = verificationExpiresAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
