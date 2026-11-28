package uz.umd.id.biometric.policy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import uz.umd.id.core.controller.OrganizationController;
import uz.umd.id.core.controller.ProjectController;
import uz.umd.id.exception.GlobalExceptionHandler.ErrorResponse;

/**
 * Scoped exception handler mapping Stage 4.5 policy activation gate violations
 * without modifying frozen {@code GlobalExceptionHandler}.
 */
@RestControllerAdvice(assignableTypes = {ProjectController.class, OrganizationController.class})
@Order(Ordered.HIGHEST_PRECEDENCE)
public class Stage45PolicyActivationExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(Stage45PolicyActivationExceptionHandler.class);

    @ExceptionHandler(StandaloneActivationGateException.class)
    public ResponseEntity<ErrorResponse> handleGateBlocked(StandaloneActivationGateException ex) {
        log.warn("Stage 4.5 standalone activation blocked ({}): {}", ex.getErrorCode(), ex.getMessage());
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(new ErrorResponse(409, ex.getErrorCode(), ex.getMessage()));
    }

    @ExceptionHandler(EvaluationGateSignatureException.class)
    public ResponseEntity<ErrorResponse> handleSignatureRejected(EvaluationGateSignatureException ex) {
        log.warn("Stage 4.5 evaluation gate attestation rejected ({}): {}", ex.getErrorCode(), ex.getMessage());
        HttpStatus status = "EVALUATION_GATE_REPLAY_DETECTED".equals(ex.getErrorCode())
                ? HttpStatus.CONFLICT
                : HttpStatus.FORBIDDEN;
        return ResponseEntity.status(status)
                .body(new ErrorResponse(status.value(), ex.getErrorCode(), ex.getMessage()));
    }
}
