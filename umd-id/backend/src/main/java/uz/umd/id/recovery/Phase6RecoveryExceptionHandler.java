package uz.umd.id.recovery;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import uz.umd.id.auth.AuthController;
import uz.umd.id.exception.GlobalExceptionHandler.ErrorResponse;

import java.time.Instant;
import java.util.Map;

/**
 * Scoped Phase 6 exception handler mapping recovery abuse rate limiting (429)
 * and policy violation blocks (403) without altering frozen {@code GlobalExceptionHandler}.
 */
@RestControllerAdvice(assignableTypes = {
        PublicRecoveryController.class,
        SecurityRecoveryController.class,
        AuthController.class
})
@Order(Ordered.HIGHEST_PRECEDENCE)
public class Phase6RecoveryExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(Phase6RecoveryExceptionHandler.class);

    @ExceptionHandler(RecoveryRateLimitException.class)
    public ResponseEntity<ErrorResponse> handleRateLimited(RecoveryRateLimitException ex) {
        log.warn("Phase 6 recovery rate limit triggered ({}): {}", ex.getScope(), ex.getMessage());
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header("Retry-After", String.valueOf(ex.getRetryAfterSeconds()))
                .body(new ErrorResponse(
                        429,
                        "RECOVERY_RATE_LIMIT_EXCEEDED",
                        ex.getMessage(),
                        Instant.now(),
                        Map.of(
                                "scope", ex.getScope() != null ? ex.getScope() : "RECOVERY",
                                "retryAfterSeconds", String.valueOf(ex.getRetryAfterSeconds())
                        )
                ));
    }

    @ExceptionHandler(RecoveryPolicyViolationException.class)
    public ResponseEntity<ErrorResponse> handlePolicyViolation(RecoveryPolicyViolationException ex) {
        log.warn("Phase 6 recovery policy violation blocked ({}): {}", ex.getPolicyMode(), ex.getMessage());
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(new ErrorResponse(
                        403,
                        ex.getErrorCode(),
                        ex.getMessage(),
                        Instant.now(),
                        Map.of("policyMode", ex.getPolicyMode() != null ? ex.getPolicyMode() : "HIGH_SECURITY")
                ));
    }
}
