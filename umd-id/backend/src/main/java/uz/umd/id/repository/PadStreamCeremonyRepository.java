package uz.umd.id.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import uz.umd.id.entity.PadStreamCeremony;

import java.util.UUID;

@Repository
public interface PadStreamCeremonyRepository extends JpaRepository<PadStreamCeremony, UUID> {
}
