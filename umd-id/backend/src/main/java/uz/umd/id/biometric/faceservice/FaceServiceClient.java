package uz.umd.id.biometric.faceservice;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import uz.umd.id.dto.FaceDtos.FaceFrame;
import uz.umd.id.exception.BiometricException;
import uz.umd.id.exception.FaceCaptureException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Client for the internal face service (umd-id/face-service).
 *
 * <p>The face service receives raw camera frames, runs detection, a multi-pose 3D liveness
 * check, an anti-spoofing texture model and SFace recognition. The backend never computes
 * or accepts face vectors from the browser when this client is enabled.
 */
@Component
public class FaceServiceClient {

    private static final Logger log = LoggerFactory.getLogger(FaceServiceClient.class);
    public static final String EMBEDDING_MODEL = "sface-2021dec";
    public static final int EMBEDDING_DIM = 128;

    private final String baseUrl;
    private final String token;
    private final ObjectMapper mapper;
    private final HttpClient http;

    public FaceServiceClient(
            @Value("${app.face-service.url:}") String baseUrl,
            @Value("${app.face-service.token:}") String token,
            ObjectMapper mapper) {
        this.baseUrl = baseUrl == null ? "" : baseUrl.replaceAll("/+$", "");
        this.token = token == null ? "" : token;
        this.mapper = mapper;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
        if (isEnabled()) {
            log.info("Face service enabled at {}: browser-computed face templates are refused", this.baseUrl);
        } else {
            log.warn("Face service not configured (app.face-service.url). Face sign-in uses the legacy "
                    + "client-template path, which cannot detect photos. Do not run production like this.");
        }
    }

    public boolean isEnabled() {
        return !baseUrl.isEmpty() && token.length() >= 32;
    }

    /** A head-pose sequence the person must follow. */
    public record PoseChallenge(String id, List<String> steps, int expiresIn) {}

    /** Outcome of a capture: OK/MATCH/NO_MATCH/LIVENESS_FAILED/RETRY plus details. */
    public record CaptureResult(String outcome, String reason, Integer step, Double score,
                                Double threshold, List<double[]> templates, JsonNode checks) {
        public boolean live() {
            return !"LIVENESS_FAILED".equals(outcome) && !"RETRY".equals(outcome);
        }
    }

    public PoseChallenge challenge(String profile) {
        JsonNode body = post("/v1/challenges", Map.of("profile", profile));
        List<String> steps = new ArrayList<>();
        body.path("steps").forEach(s -> steps.add(s.asText()));
        return new PoseChallenge(body.path("challenge_id").asText(), steps, body.path("expires_in").asInt());
    }

    public CaptureResult enroll(String challengeId, List<FaceFrame> frames) {
        return toResult(post("/v1/enroll", sequence(challengeId, frames)));
    }

    public CaptureResult verify(String challengeId, List<FaceFrame> frames, List<double[]> templates) {
        Map<String, Object> body = sequence(challengeId, frames);
        body.put("embedding_model", EMBEDDING_MODEL);
        body.put("templates", templates);
        return toResult(post("/v1/verify", body));
    }

    /** Outcome of a 1:N search: MATCH (with personId), NO_MATCH, AMBIGUOUS, LIVENESS_FAILED or RETRY. */
    public record IdentifyResult(String outcome, String personId, Double score, String reason, Integer step) {
        public boolean matched() {
            return "MATCH".equals(outcome) && personId != null;
        }
    }

    /** Loads (or replaces) a gallery of people, each with up to five templates. */
    public void replaceGallery(String galleryId, String revision, Map<String, List<double[]>> people) {
        List<Map<String, Object>> list = new ArrayList<>();
        people.forEach((id, templates) -> list.add(Map.of("person_id", id, "embeddings", templates)));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("embedding_model", EMBEDDING_MODEL);
        body.put("people", list);
        body.put("revision", revision);
        post("PUT", "/v1/galleries/" + galleryId, body);
    }

    /**
     * Searches a gallery. Returns empty when the gallery is missing or holds another revision:
     * the challenge is not spent then, so the caller reloads the gallery and asks again.
     */
    public java.util.Optional<IdentifyResult> identify(String galleryId, String revision,
                                                       String challengeId, List<FaceFrame> frames) {
        Map<String, Object> body = sequence(challengeId, frames);
        body.put("revision", revision);
        JsonNode result = send("POST", "/v1/galleries/" + galleryId + "/identify", body, 404, 409);
        if (result == null) {
            return java.util.Optional.empty();
        }
        return java.util.Optional.of(new IdentifyResult(
                result.path("outcome").asText("RETRY"),
                result.hasNonNull("person_id") ? result.get("person_id").asText() : null,
                result.hasNonNull("score") ? result.get("score").asDouble() : null,
                result.hasNonNull("reason") ? result.get("reason").asText() : null,
                result.hasNonNull("step") ? result.get("step").asInt() : null));
    }

    /** Flattens templates into one array for encrypted storage. */
    public static double[] pack(List<double[]> templates) {
        double[] packed = new double[templates.size() * EMBEDDING_DIM];
        for (int i = 0; i < templates.size(); i++) {
            System.arraycopy(templates.get(i), 0, packed, i * EMBEDDING_DIM, EMBEDDING_DIM);
        }
        return packed;
    }

    public static List<double[]> unpack(double[] packed) {
        if (packed.length == 0 || packed.length % EMBEDDING_DIM != 0) {
            throw new BiometricException("Stored face template has an unexpected size");
        }
        List<double[]> templates = new ArrayList<>();
        for (int i = 0; i < packed.length; i += EMBEDDING_DIM) {
            double[] one = new double[EMBEDDING_DIM];
            System.arraycopy(packed, i, one, 0, EMBEDDING_DIM);
            templates.add(one);
        }
        return templates;
    }

    private static Map<String, Object> sequence(String challengeId, List<FaceFrame> frames) {
        List<Map<String, Object>> list = new ArrayList<>();
        for (FaceFrame frame : frames) {
            list.add(Map.of("step", frame.step(), "image", frame.image()));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("challenge_id", challengeId);
        body.put("frames", list);
        return body;
    }

    private CaptureResult toResult(JsonNode body) {
        List<double[]> templates = new ArrayList<>();
        body.path("templates").forEach(t -> {
            double[] v = new double[t.size()];
            for (int i = 0; i < v.length; i++) v[i] = t.get(i).asDouble();
            templates.add(v);
        });
        return new CaptureResult(
                body.path("outcome").asText("RETRY"),
                body.hasNonNull("reason") ? body.get("reason").asText() : null,
                body.hasNonNull("step") ? body.get("step").asInt() : null,
                body.hasNonNull("score") ? body.get("score").asDouble() : null,
                body.hasNonNull("threshold") ? body.get("threshold").asDouble() : null,
                templates,
                body.path("checks"));
    }

    private JsonNode post(String path, Object payload) {
        return post("POST", path, payload);
    }

    private JsonNode post(String method, String path, Object payload) {
        return send(method, path, payload);
    }

    /** Sends a request; answers with a status listed in {@code soft} come back as null. */
    private JsonNode send(String method, String path, Object payload, int... soft) {
        if (!isEnabled()) {
            throw FaceCaptureException.unavailable();
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Bearer " + token)
                    .header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofByteArray(mapper.writeValueAsBytes(payload)))
                    .build();
            HttpResponse<byte[]> response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
            int status = response.statusCode();
            for (int code : soft) {
                if (status == code) {
                    return null;
                }
            }
            if (status == 413 || status == 422) {
                // Oversized or unreadable frames: the person can simply try again.
                throw FaceCaptureException.retry("INVALID_IMAGE", null);
            }
            if (status != 200) {
                log.error("Face service {} answered HTTP {}", path, status);
                throw FaceCaptureException.unavailable();
            }
            return mapper.readTree(response.body());
        } catch (IOException e) {
            log.error("Face service {} unreachable: {}", path, e.getMessage());
            throw FaceCaptureException.unavailable();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BiometricException("Face service call interrupted", e);
        }
    }
}
