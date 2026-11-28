package uz.umd.id.auth;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import uz.umd.id.exception.GlobalExceptionHandler.ErrorResponse;

/**
 * Modular security exception advice for authentication and missing-route boundaries without
 * altering frozen {@code GlobalExceptionHandler}.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AuthBoundaryExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(AuthBoundaryExceptionHandler.class);

    @ExceptionHandler(PasswordResetDeliveryUnavailableException.class)
    public ResponseEntity<ErrorResponse> handleDeliveryUnavailable(PasswordResetDeliveryUnavailableException ex) {
        log.warn("Password reset blocked (fail-closed): {}", ex.getErrorCode());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(new ErrorResponse(503, ex.getErrorCode(), ex.getMessage()));
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<ErrorResponse> handleNoResourceFound(NoResourceFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(new ErrorResponse(404, "Not Found", "Requested resource does not exist"));
    }
}
