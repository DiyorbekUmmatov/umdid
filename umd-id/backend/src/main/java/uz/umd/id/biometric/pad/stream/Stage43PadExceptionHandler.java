package uz.umd.id.biometric.pad.stream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import uz.umd.id.biometric.pad.ml.ModelGovernanceException;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.GlobalExceptionHandler.ErrorResponse;
import uz.umd.id.exception.ModuleNotActivatedException;
import uz.umd.id.exception.TenantAccessDeniedException;
import uz.umd.id.exception.UnauthorizedException;

/**
 * Exception advice scoped strictly to {@link PadStreamController} so existing Stage 4.2 / Phase 0-3
 * handlers inside frozen {@code GlobalExceptionHandler} remain completely unchanged.
 * <p>
 * Security invariant: NONE of these handlers ever trigger user lockout counters or mutate FIDO2 passkeys.
 */
@RestControllerAdvice(assignableTypes = PadStreamController.class)
@Order(Ordered.HIGHEST_PRECEDENCE)
public class Stage43PadExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(Stage43PadExceptionHandler.class);

    @ExceptionHandler(StreamDecodingException.class)
    public ResponseEntity<ErrorResponse> handleStreamDecoding(StreamDecodingException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(new ErrorResponse(400, ex.getErrorCode(), ex.getMessage()));
    }

    @ExceptionHandler({BadRequestException.class, MultipartException.class})
    public ResponseEntity<ErrorResponse> handleBadRequest(Exception ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(new ErrorResponse(400, "BAD_REQUEST", ex.getMessage()));
    }

    @ExceptionHandler(UnauthorizedException.class)
    public ResponseEntity<ErrorResponse> handleUnauthorized(UnauthorizedException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new ErrorResponse(401, "UNAUTHORIZED", ex.getMessage()));
    }

    @ExceptionHandler(ModuleNotActivatedException.class)
    public ResponseEntity<ErrorResponse> handleModuleInactive(ModuleNotActivatedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(new ErrorResponse(403, "MODULE_NOT_ACTIVATED", ex.getMessage()));
    }

    @ExceptionHandler(TenantAccessDeniedException.class)
    public ResponseEntity<ErrorResponse> handleForbidden(TenantAccessDeniedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(new ErrorResponse(403, "FORBIDDEN", ex.getMessage()));
    }

    @ExceptionHandler({PayloadTooLargeException.class, MaxUploadSizeExceededException.class})
    public ResponseEntity<ErrorResponse> handlePayloadTooLarge(Exception ex) {
        return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
                .body(new ErrorResponse(413, "PAYLOAD_TOO_LARGE", ex.getMessage()));
    }

    @ExceptionHandler(TenantConcurrencyLimitException.class)
    public ResponseEntity<ErrorResponse> handleConcurrencyLimit(TenantConcurrencyLimitException ex) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .body(new ErrorResponse(429, "TENANT_CONCURRENCY_LIMIT_EXCEEDED", ex.getMessage()));
    }

    @ExceptionHandler({ProviderUnavailableException.class, StaleLeaseFencingException.class, ModelGovernanceException.class})
    public ResponseEntity<ErrorResponse> handleProviderUnavailable(Exception ex) {
        String code = (ex instanceof ModelGovernanceException mge) ? mge.getReasonCode() : "PROVIDER_UNAVAILABLE";
        log.warn("Stage 4.3 stream evaluation unavailable/fenced ({}): {}", code, ex.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(new ErrorResponse(503, code, ex.getMessage()));
    }

    @ExceptionHandler({ProviderTimeoutException.class, StreamInterruptedException.class})
    public ResponseEntity<ErrorResponse> handleProviderTimeout(Exception ex) {
        log.warn("Stage 4.3 stream evaluation timed out cleanly: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.GATEWAY_TIMEOUT)
                .body(new ErrorResponse(504, "PROVIDER_TIMEOUT", ex.getMessage()));
    }
}
