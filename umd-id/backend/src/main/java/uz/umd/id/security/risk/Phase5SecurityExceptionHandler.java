package uz.umd.id.security.risk;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import uz.umd.id.auth.AuthController;
import uz.umd.id.biometric.FaceController;
import uz.umd.id.exception.GlobalExceptionHandler.ErrorResponse;
import uz.umd.id.passkey.PasskeyController;
import uz.umd.id.security.SecurityDashboardController;

import java.time.Instant;
import java.util.Map;

/**
 * Scoped Phase 5 exception handler mapping MFA escalation &amp; risk block errors
 * to structured 403 Forbidden responses without modifying frozen {@code GlobalExceptionHandler}.
 */
@RestControllerAdvice(assignableTypes = {
        AuthController.class,
        SecurityDashboardController.class,
        FaceController.class,
        PasskeyController.class
})
@Order(Ordered.HIGHEST_PRECEDENCE)
public class Phase5SecurityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(Phase5SecurityExceptionHandler.class);

    @ExceptionHandler(StepUpAuthenticationRequiredException.class)
    public ResponseEntity<ErrorResponse> handleStepUpRequired(StepUpAuthenticationRequiredException ex) {
        log.warn("Phase 5 MFA escalation triggered ({}, risk={} [{}]): {}",
                ex.getErrorCode(), ex.getRiskScore(), ex.getRiskLevel(), ex.getMessage());

        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(new ErrorResponse(
                        403,
                        ex.getErrorCode(),
                        ex.getMessage(),
                        Instant.now(),
                        Map.of(
                                "riskScore", String.valueOf(ex.getRiskScore()),
                                "riskLevel", ex.getRiskLevel() != null ? ex.getRiskLevel() : "HIGH",
                                "requiredFactor", "PASSKEY"
                        )
                ));
    }
}
