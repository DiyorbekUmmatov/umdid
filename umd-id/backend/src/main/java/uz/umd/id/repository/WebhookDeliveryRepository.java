package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.WebhookDelivery;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface WebhookDeliveryRepository extends JpaRepository<WebhookDelivery, UUID> {
    List<WebhookDelivery> findTop50ByProjectIdOrderByCreatedAtDesc(UUID projectId);
    List<WebhookDelivery> findTop30ByEndpointIdOrderByCreatedAtDesc(UUID endpointId);
    Optional<WebhookDelivery> findByEndpointIdAndIdempotencyKey(UUID endpointId, String idempotencyKey);
    List<WebhookDelivery> findTop50ByStatusAndNextRetryAtBeforeOrderByNextRetryAtAsc(String status, Instant now);
}
