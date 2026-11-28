package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.WebhookEndpoint;

import java.util.List;
import java.util.UUID;

@Repository
public interface WebhookEndpointRepository extends JpaRepository<WebhookEndpoint, UUID> {
    List<WebhookEndpoint> findAllByProjectIdOrderByCreatedAtDesc(UUID projectId);
    List<WebhookEndpoint> findAllByProjectIdAndActiveTrue(UUID projectId);
}
