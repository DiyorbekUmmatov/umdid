package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.RecoveryCeremony;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface RecoveryCeremonyRepository extends JpaRepository<RecoveryCeremony, UUID> {

    Optional<RecoveryCeremony> findByCeremonyTokenHash(String ceremonyTokenHash);

    List<RecoveryCeremony> findTop20ByUserIdOrderByCreatedAtDesc(UUID userId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RecoveryCeremony c SET c.state = 'COMPLETED', c.completedAt = :now, c.newPasskeyId = :passkeyId " +
           "WHERE c.id = :id AND c.state IN ('AUTHORIZED', 'PASSKEY_ENROLLMENT_REQUIRED') AND c.expiresAt > :now")
    int markPasskeyReplacementCompletedAtomically(
            @Param("id") UUID id,
            @Param("passkeyId") UUID passkeyId,
            @Param("now") Instant now);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE RecoveryCeremony c SET c.state = 'COMPLETED', c.completedAt = :now " +
           "WHERE c.id = :id AND c.state = 'AUTHORIZED' AND c.expiresAt > :now")
    int markPasswordRecoveryCompletedAtomically(
            @Param("id") UUID id,
            @Param("now") Instant now);
}
