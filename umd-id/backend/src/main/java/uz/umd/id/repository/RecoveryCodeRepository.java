package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.RecoveryCode;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface RecoveryCodeRepository extends JpaRepository<RecoveryCode, UUID> {

    Optional<RecoveryCode> findByCodeHash(String codeHash);

    List<RecoveryCode> findAllByUserIdAndUsedAtIsNullAndRevokedAtIsNullOrderByCreatedAtAsc(UUID userId);

    long countByUserIdAndUsedAtIsNullAndRevokedAtIsNull(UUID userId);

    @Query("SELECT COALESCE(MAX(rc.batchVersion), 0) FROM RecoveryCode rc WHERE rc.user.id = :userId")
    int findMaxBatchVersionByUserId(@Param("userId") UUID userId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RecoveryCode rc SET rc.usedAt = :now, rc.usedIp = :ip, rc.usedUserAgent = :ua " +
           "WHERE rc.id = :id AND rc.usedAt IS NULL AND rc.revokedAt IS NULL")
    int consumeAtomically(
            @Param("id") UUID id,
            @Param("now") Instant now,
            @Param("ip") String ip,
            @Param("ua") String ua);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RecoveryCode rc SET rc.revokedAt = :now, rc.revokedReason = :reason " +
           "WHERE rc.user.id = :userId AND rc.usedAt IS NULL AND rc.revokedAt IS NULL")
    int revokeAllUnusedForUser(
            @Param("userId") UUID userId,
            @Param("now") Instant now,
            @Param("reason") String reason);
}
