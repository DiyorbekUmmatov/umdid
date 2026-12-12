package uz.umd.id;

import org.junit.jupiter.api.Test;
import uz.umd.id.exception.FaceCaptureException;
import uz.umd.id.exception.FaceCaptureExceptionHandler;

import static org.assertj.core.api.Assertions.assertThat;

/** The face error envelope is a public API contract: codes, statuses and details must not drift. */
class FaceCaptureErrorContractTest {

    private final FaceCaptureExceptionHandler handler = new FaceCaptureExceptionHandler();

    @Test
    void retryCarriesReasonAndStep() {
        var response = handler.handle(FaceCaptureException.retry("POSE_NOT_REACHED", 2));
        assertThat(response.getStatusCode().value()).isEqualTo(422);
        var body = response.getBody();
        assertThat(body).isNotNull();
        assertThat(body.error()).isEqualTo("FACE_RETRY");
        assertThat(body.details()).containsEntry("reason", "POSE_NOT_REACHED").containsEntry("step", 2);
        assertThat(body.timestamp()).isNotNull();
    }

    @Test
    void retryWithoutStepOmitsIt() {
        var body = handler.handle(FaceCaptureException.retry(null, null)).getBody();
        assertThat(body).isNotNull();
        assertThat(body.details()).containsEntry("reason", "UNKNOWN").doesNotContainKey("step");
    }

    @Test
    void statusesMatchTheDocumentedCodes() {
        assertThat(handler.handle(FaceCaptureException.livenessFailed()).getStatusCode().value()).isEqualTo(422);
        assertThat(handler.handle(FaceCaptureException.reenrollRequired()).getStatusCode().value()).isEqualTo(409);
        assertThat(handler.handle(FaceCaptureException.unavailable()).getStatusCode().value()).isEqualTo(503);
        assertThat(handler.handle(FaceCaptureException.livenessFailed()).getBody().error()).isEqualTo("FACE_LIVENESS_FAILED");
    }
}
