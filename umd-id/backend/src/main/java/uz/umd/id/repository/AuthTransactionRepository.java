package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.AuthTransaction;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface AuthTransactionRepository extends JpaRepository<AuthTransaction, UUID> {
    Optional<AuthTransaction> findByTransactionToken(String transactionToken);
    Optional<AuthTransaction> findByProjectIdAndTransactionToken(UUID projectId, String transactionToken);
    List<AuthTransaction> findAllByProjectIdAndState(UUID projectId, String state);
}
