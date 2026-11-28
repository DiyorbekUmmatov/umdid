package uz.umd.id.biometric.fusion;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import uz.umd.id.biometric.FaceController;
import uz.umd.id.biometric.broker.AuthoritativeRevocationStateUnavailableException;
import uz.umd.id.biometric.broker.RevocationHistoryIncompleteException;
import uz.umd.id.biometric.broker.RevokedBiometricGenerationException;
import uz.umd.id.biometric.pad.stream.StreamReplayOrStaleException;
import uz.umd.id.exception.GlobalExceptionHandler.ErrorResponse;

/**
 * Exception mapping scoped cleanly to {@link FaceController} for Stage 4.4
 * Key Broker &amp; Stream Provenance errors without altering frozen {@code GlobalExceptionHandler}.
 */
@RestControllerAdvice(assignableTypes = FaceController.class)
@Order(Ordered.HIGHEST_PRECEDENCE)
public class Stage44FaceRiskExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(Stage44FaceRiskExceptionHandler.class);

    @ExceptionHandler(RevokedBiometricGenerationException.class)
    public ResponseEntity<ErrorResponse> handleRevokedGeneration(RevokedBiometricGenerationException ex) {
        log.warn("Stage 4.4 key broker rejected request: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(new ErrorResponse(403, "BIOMETRIC_GENERATION_REVOKED", ex.getMessage()));
    }

    @ExceptionHandler(StreamReplayOrStaleException.class)
    public ResponseEntity<ErrorResponse> handleStreamReplay(StreamReplayOrStaleException ex) {
        log.warn("Stage 4.4 stream provenance verification rejected: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(new ErrorResponse(409, "STREAM_REPLAY_OR_STALE", ex.getMessage()));
    }

    @ExceptionHandler({AuthoritativeRevocationStateUnavailableException.class, RevocationHistoryIncompleteException.class})
    public ResponseEntity<ErrorResponse> handleRevocationLedgerUnavailable(RuntimeException ex) {
        log.error("Stage 4.4 authoritative revocation ledger fail-closed: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(new ErrorResponse(503, "AUTHORITATIVE_REVOCATION_UNAVAILABLE", ex.getMessage()));
    }
}
