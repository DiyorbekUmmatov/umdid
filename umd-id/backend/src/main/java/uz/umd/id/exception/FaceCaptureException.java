package uz.umd.id.exception;

/**
 * A face capture that cannot be accepted. The {@code code} is stable and documented for API
 * clients; {@code reason} and {@code step} say what to fix on the next attempt.
 *
 * <ul>
 *   <li>{@code FACE_RETRY}: the capture was unusable (no face, too dark, a movement not made...).
 *       Ask the person to try again; {@code step} is the index of the pose step to repeat.</li>
 *   <li>{@code FACE_LIVENESS_FAILED}: the capture looks like a photo, a screen or a mask.</li>
 *   <li>{@code FACE_REENROLL_REQUIRED}: the stored profile was made by an older engine.</li>
 *   <li>{@code FACE_SERVICE_UNAVAILABLE}: the face engine cannot be reached; retry later.</li>
 * </ul>
 */
public class FaceCaptureException extends ApiException {

    public static final String RETRY = "FACE_RETRY";
    public static final String LIVENESS_FAILED = "FACE_LIVENESS_FAILED";
    public static final String REENROLL_REQUIRED = "FACE_REENROLL_REQUIRED";
    public static final String UNAVAILABLE = "FACE_SERVICE_UNAVAILABLE";

    private final String code;
    private final String reason;
    private final Integer step;

    public FaceCaptureException(String code, String reason, Integer step, String message) {
        super(message);
        this.code = code;
        this.reason = reason;
        this.step = step;
    }

    public static FaceCaptureException retry(String reason, Integer step) {
        String r = reason != null ? reason : "UNKNOWN";
        return new FaceCaptureException(RETRY, r, step,
                "The face capture could not be used (" + r + "). Ask the person to try again.");
    }

    public static FaceCaptureException livenessFailed() {
        return new FaceCaptureException(LIVENESS_FAILED, "LIVENESS", null,
                "Liveness check failed: the capture looks like a photo, a screen or a mask.");
    }

    public static FaceCaptureException reenrollRequired() {
        return new FaceCaptureException(REENROLL_REQUIRED, "REENROLL", null,
                "The stored face profile predates the 3D liveness engine. Enroll the face again.");
    }

    public static FaceCaptureException unavailable() {
        return new FaceCaptureException(UNAVAILABLE, "UNAVAILABLE", null,
                "Face verification is temporarily unavailable. Try again in a moment.");
    }

    public String getCode() {
        return code;
    }

    public String getReason() {
        return reason;
    }

    public Integer getStep() {
        return step;
    }
}
