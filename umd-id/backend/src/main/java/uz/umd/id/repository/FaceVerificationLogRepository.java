package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.FaceVerificationLog;

import java.util.List;
import java.util.UUID;

@Repository
public interface FaceVerificationLogRepository extends JpaRepository<FaceVerificationLog, UUID> {
    List<FaceVerificationLog> findAllByUserIdOrderByCreatedAtDesc(UUID userId);
}
