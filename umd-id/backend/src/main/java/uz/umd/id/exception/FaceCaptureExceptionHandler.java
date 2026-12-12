package uz.umd.id.exception;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Face capture errors use the same envelope as every other error
 * ({@code status, error, message, timestamp}) plus {@code details} with the reason and the
 * pose step to repeat, so API clients can guide the person without parsing the message.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class FaceCaptureExceptionHandler {

    public record FaceErrorResponse(
            int status,
            String error,
            String message,
            Instant timestamp,
            Map<String, Object> details
    ) {}

    @ExceptionHandler(FaceCaptureException.class)
    public ResponseEntity<FaceErrorResponse> handle(FaceCaptureException ex) {
        HttpStatus status = switch (ex.getCode()) {
            case FaceCaptureException.REENROLL_REQUIRED -> HttpStatus.CONFLICT;
            case FaceCaptureException.UNAVAILABLE -> HttpStatus.SERVICE_UNAVAILABLE;
            case FaceCaptureException.NOT_RECOGNIZED -> HttpStatus.UNAUTHORIZED;
            case FaceCaptureException.SIGNIN_DISABLED -> HttpStatus.FORBIDDEN;
            case FaceCaptureException.TOO_MANY_ATTEMPTS -> HttpStatus.TOO_MANY_REQUESTS;
            default -> HttpStatus.UNPROCESSABLE_ENTITY;
        };
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("reason", ex.getReason());
        if (ex.getStep() != null) {
            details.put("step", ex.getStep());
        }
        return ResponseEntity.status(status)
                .body(new FaceErrorResponse(status.value(), ex.getCode(), ex.getMessage(), Instant.now(), details));
    }
}
