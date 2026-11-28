package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.entity.PadProvenanceKeyEntity;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PadProvenanceKeyRepository extends JpaRepository<PadProvenanceKeyEntity, UUID> {

    Optional<PadProvenanceKeyEntity> findByKeyVersion(int keyVersion);

    @Query("SELECT k FROM PadProvenanceKeyEntity k WHERE k.keyPurpose = :keyPurpose AND k.tenantScope = :tenantScope AND k.keyState = 'ACTIVE'")
    Optional<PadProvenanceKeyEntity> findActiveKey(
            @Param("keyPurpose") String keyPurpose,
            @Param("tenantScope") String tenantScope);

    @Query("SELECT k FROM PadProvenanceKeyEntity k WHERE k.keyPurpose = :keyPurpose AND k.tenantScope = :tenantScope ORDER BY k.keyVersion DESC")
    List<PadProvenanceKeyEntity> findAllByPurposeAndScope(
            @Param("keyPurpose") String keyPurpose,
            @Param("tenantScope") String tenantScope);

    @Modifying(clearAutomatically = true)
    @Transactional
    @Query("UPDATE PadProvenanceKeyEntity k SET k.keyState = 'OVERLAP_VERIFY_ONLY', k.verificationExpiresAt = :expiresAt, k.updatedAt = CURRENT_TIMESTAMP " +
           "WHERE k.keyPurpose = :keyPurpose AND k.tenantScope = :tenantScope AND k.keyState = 'ACTIVE'")
    int demoteActiveKey(
            @Param("keyPurpose") String keyPurpose,
            @Param("tenantScope") String tenantScope,
            @Param("expiresAt") Instant expiresAt);

    @Modifying(clearAutomatically = true)
    @Transactional
    @Query("UPDATE PadProvenanceKeyEntity k SET k.keyState = 'REVOKED', k.verificationExpiresAt = :revokedAt, k.updatedAt = CURRENT_TIMESTAMP " +
           "WHERE k.keyVersion = :keyVersion")
    int revokeKeyVersion(
            @Param("keyVersion") int keyVersion,
            @Param("revokedAt") Instant revokedAt);

    @Modifying(clearAutomatically = true)
    @Transactional
    @Query("UPDATE PadProvenanceKeyEntity k SET k.keyState = 'RETIRED', k.updatedAt = CURRENT_TIMESTAMP " +
           "WHERE k.keyState = 'OVERLAP_VERIFY_ONLY' AND k.verificationExpiresAt < :now")
    int retireExpiredKeys(@Param("now") Instant now);
}
