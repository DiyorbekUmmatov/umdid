package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.RefreshToken;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {
    Optional<RefreshToken> findByTokenHash(String tokenHash);
    List<RefreshToken> findAllByFamilyIdAndRevokedAtIsNull(UUID familyId);
    List<RefreshToken> findAllBySessionIdAndRevokedAtIsNull(UUID sessionId);
    List<RefreshToken> findAllByUserIdAndRevokedAtIsNull(UUID userId);
}
