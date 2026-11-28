package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.TrustedDevice;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface TrustedDeviceRepository extends JpaRepository<TrustedDevice, UUID> {
    List<TrustedDevice> findAllByUserIdOrderByLastSeenAtDesc(UUID userId);
    Optional<TrustedDevice> findByUserIdAndDeviceFingerprint(UUID userId, String deviceFingerprint);
    long countByUserIdAndIsTrustedTrueAndRevokedAtIsNull(UUID userId);
    long countByUserIdAndRevokedAtIsNull(UUID userId);
}
