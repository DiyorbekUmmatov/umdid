package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.ConsentRecord;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ConsentRecordRepository extends JpaRepository<ConsentRecord, UUID> {
    List<ConsentRecord> findAllByUserIdAndRevokedAtIsNull(UUID userId);
    Optional<ConsentRecord> findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(UUID userId, String consentType);
}
