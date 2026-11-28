package uz.umd.id.consent;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.SecurityDtos.ConsentActionRequest;
import uz.umd.id.dto.SecurityDtos.ConsentDto;
import uz.umd.id.entity.ConsentRecord;
import uz.umd.id.entity.User;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.exception.UnauthorizedException;
import uz.umd.id.repository.ConsentRecordRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.security.SecurityUser;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/consent")
@Tag(name = "Privacy & Consent", description = "User privacy consents, policy versions, and consent revocation")
public class ConsentController {

    private final ConsentRecordRepository consentRepository;
    private final UserRepository userRepository;

    public ConsentController(ConsentRecordRepository consentRepository, UserRepository userRepository) {
        this.consentRepository = consentRepository;
        this.userRepository = userRepository;
    }

    @GetMapping
    @Operation(summary = "List all active consent records for current user")
    public ResponseEntity<ApiResponse<List<ConsentDto>>> getConsents(@AuthenticationPrincipal SecurityUser principal) {
        List<ConsentDto> list = consentRepository.findAllByUserIdAndRevokedAtIsNull(principal.getId())
                .stream()
                .map(c -> new ConsentDto(
                        c.getId(),
                        c.getConsentType(),
                        c.getPolicyVersion(),
                        c.isGranted(),
                        c.getCreatedAt()
                ))
                .toList();
        return ResponseEntity.ok(ApiResponse.ok("Consents retrieved", list));
    }

    @PostMapping
    @Operation(summary = "Record or update consent")
    @Transactional
    public ResponseEntity<ApiResponse<ConsentDto>> grantConsent(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody ConsentActionRequest request,
            HttpServletRequest servletRequest) {
        User user = userRepository.findById(principal.getId()).orElseThrow();

        // Revoke prior consent of same type if present
        consentRepository.findFirstByUserIdAndConsentTypeAndRevokedAtIsNullOrderByCreatedAtDesc(user.getId(), request.consentType())
                .ifPresent(existing -> {
                    existing.setRevokedAt(Instant.now());
                    consentRepository.save(existing);
                });

        ConsentRecord record = new ConsentRecord(
                user,
                request.consentType(),
                request.policyVersion(),
                request.granted(),
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader(HttpHeaders.USER_AGENT)
        );
        consentRepository.save(record);

        ConsentDto dto = new ConsentDto(record.getId(), record.getConsentType(), record.getPolicyVersion(), record.isGranted(), record.getCreatedAt());
        return ResponseEntity.ok(ApiResponse.ok("Consent updated successfully", dto));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Revoke consent record")
    @Transactional
    public ResponseEntity<ApiResponse<String>> revokeConsent(
            @AuthenticationPrincipal SecurityUser principal,
            @PathVariable("id") UUID consentId) {
        ConsentRecord record = consentRepository.findById(consentId)
                .orElseThrow(() -> new ResourceNotFoundException("Consent record not found"));

        if (!record.getUser().getId().equals(principal.getId())) {
            throw new UnauthorizedException("Cannot revoke consent for another user");
        }

        record.setRevokedAt(Instant.now());
        consentRepository.save(record);

        return ResponseEntity.ok(ApiResponse.ok("Consent revoked", "Revoked"));
    }
}
