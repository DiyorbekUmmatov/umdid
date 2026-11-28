package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.OrganizationMember;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface OrganizationMemberRepository extends JpaRepository<OrganizationMember, UUID> {
    Optional<OrganizationMember> findByOrganizationIdAndUserId(UUID organizationId, UUID userId);
    List<OrganizationMember> findAllByOrganizationId(UUID organizationId);
    List<OrganizationMember> findAllByUserId(UUID userId);
    boolean existsByOrganizationIdAndUserId(UUID organizationId, UUID userId);
    void deleteByOrganizationIdAndUserId(UUID organizationId, UUID userId);
}
