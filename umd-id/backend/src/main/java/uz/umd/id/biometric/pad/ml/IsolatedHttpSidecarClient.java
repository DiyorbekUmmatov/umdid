package uz.umd.id.biometric.pad.ml;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarHealthResponse;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceRequest;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceResponse;
import uz.umd.id.biometric.pad.stream.ProviderTimeoutException;
import uz.umd.id.biometric.pad.stream.ProviderUnavailableException;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;

/**
 * Pure Java 21 {@link HttpClient} client communicating strictly over loopback or air-gapped
 * VPC-local networks to the isolated ONNX inference container without embedding native JNI in JVM.
 */
@Component
public class IsolatedHttpSidecarClient implements PassivePadSidecarClient {

    private final TrackBPadProperties properties;
    private final ObjectMapper objectMapper;
    private volatile HttpClient httpClient;
    private volatile long configuredConnectTimeoutMs = -1L;

    public IsolatedHttpSidecarClient(TrackBPadProperties properties, ObjectMapper objectMapper) {
        this.properties = Objects.requireNonNull(properties);
        this.objectMapper = Objects.requireNonNull(objectMapper);
    }

    @Override
    public SidecarHealthResponse checkHealth(long timeoutMs) {
        URI base = parseAndValidateBaseUri();
        URI target = base.resolve("/health");
        long boundedMs = Math.max(50L, Math.min(timeoutMs, properties.getHardMaxDeadlineMs()));

        HttpRequest req = HttpRequest.newBuilder(target)
                .GET()
                .timeout(Duration.ofMillis(boundedMs))
                .header("Accept", "application/json")
                .build();

        try {
            HttpResponse<byte[]> resp = client().send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() != 200) {
                throw new ProviderUnavailableException("Track B inference sidecar health HTTP " + resp.statusCode());
            }
            return objectMapper.readValue(resp.body(), SidecarHealthResponse.class);
        } catch (HttpTimeoutException hte) {
            throw new ProviderTimeoutException("Track B inference sidecar health check exceeded " + boundedMs + " ms", hte);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new ProviderTimeoutException("Track B inference sidecar health check interrupted", ie);
        } catch (IOException ioe) {
            throw new ProviderUnavailableException("Track B inference sidecar unreachable", ioe);
        }
    }

    @Override
    public SidecarInferenceResponse infer(SidecarInferenceRequest request, long deadlineMs) {
        Objects.requireNonNull(request, "request must not be null");
        if (deadlineMs < properties.getRequestDeadlineFloorMs()) {
            throw new ProviderTimeoutException(
                    "Insufficient remaining budget (" + deadlineMs + " ms) for Track B sidecar inference");
        }

        URI base = parseAndValidateBaseUri();
        URI target = base.resolve("/v1/pad/infer");
        long boundedMs = Math.min(deadlineMs, properties.getHardMaxDeadlineMs());

        final byte[] bodyBytes;
        try {
            bodyBytes = objectMapper.writeValueAsBytes(request);
        } catch (IOException ioe) {
            throw new ProviderUnavailableException("Failed to serialize Track B sidecar request", ioe);
        }

        HttpRequest httpReq = HttpRequest.newBuilder(target)
                .POST(HttpRequest.BodyPublishers.ofByteArray(bodyBytes))
                .timeout(Duration.ofMillis(boundedMs))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("X-UMD-Tenant-Id", request.tenantId().toString())
                .header("X-UMD-Ceremony-Id", request.ceremonyId().toString())
                .build();

        try {
            HttpResponse<byte[]> resp = client().send(httpReq, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() == 504 || resp.statusCode() == 408) {
                throw new ProviderTimeoutException("Track B inference sidecar returned HTTP " + resp.statusCode());
            }
            if (resp.statusCode() != 200) {
                throw new ProviderUnavailableException(
                        "Track B inference sidecar rejected inference with HTTP " + resp.statusCode());
            }
            return objectMapper.readValue(resp.body(), SidecarInferenceResponse.class);
        } catch (HttpTimeoutException hte) {
            throw new ProviderTimeoutException("Track B inference sidecar exceeded " + boundedMs + " ms deadline", hte);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new ProviderTimeoutException("Track B sidecar inference interrupted", ie);
        } catch (IOException ioe) {
            throw new ProviderUnavailableException("Track B inference sidecar I/O failure: " + ioe.getClass().getSimpleName(), ioe);
        } finally {
            java.util.Arrays.fill(bodyBytes, (byte) 0);
        }
    }

    private URI parseAndValidateBaseUri() {
        String raw = properties.getSidecarBaseUrl();
        if (raw == null || raw.isBlank()) {
            throw new ProviderUnavailableException("Track B sidecarBaseUrl is not configured");
        }
        URI uri;
        try {
            uri = URI.create(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new ProviderUnavailableException("Malformed Track B sidecarBaseUrl");
        }
        String scheme = uri.getScheme();
        if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
            throw new ProviderUnavailableException("Unsupported Track B sidecar scheme: " + scheme);
        }
        if (uri.getUserInfo() != null) {
            throw new ProviderUnavailableException("Track B sidecar URI must not embed userInfo");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new ProviderUnavailableException("Track B sidecar URI missing host");
        }
        if (properties.isAirGappedOnly()) {
            assertAirGappedHost(host);
        }
        String normalizedPath = uri.getPath();
        if (normalizedPath != null && !normalizedPath.isEmpty() && !"/".equals(normalizedPath)) {
            throw new ProviderUnavailableException("Track B sidecarBaseUrl must point to root host:port");
        }
        return URI.create(scheme.toLowerCase(java.util.Locale.ROOT) + "://" + host + (uri.getPort() > 0 ? ":" + uri.getPort() : "") + "/");
    }

    private static void assertAirGappedHost(String host) {
        if ("localhost".equalsIgnoreCase(host)) {
            return;
        }
        try {
            InetAddress[] resolved = InetAddress.getAllByName(host);
            if (resolved.length == 0) {
                throw new ProviderUnavailableException("Track B air-gapped host unresolvable: " + host);
            }
            for (InetAddress addr : resolved) {
                if (!addr.isLoopbackAddress() && !addr.isSiteLocalAddress() && !addr.isLinkLocalAddress()) {
                    throw new ProviderUnavailableException(
                            "AC-24 Air-Gap Violation: external non-private Track B sidecar host rejected (" + host + ")");
                }
            }
        } catch (UnknownHostException uhe) {
            throw new ProviderUnavailableException("Track B air-gapped host resolution failed: " + host, uhe);
        }
    }

    private HttpClient client() {
        long connectMs = Math.max(50L, Math.min(properties.getConnectTimeoutMs(), properties.getHardMaxDeadlineMs()));
        HttpClient current = this.httpClient;
        if (current != null && this.configuredConnectTimeoutMs == connectMs) {
            return current;
        }
        synchronized (this) {
            if (this.httpClient == null || this.configuredConnectTimeoutMs != connectMs) {
                this.httpClient = HttpClient.newBuilder()
                        .version(HttpClient.Version.HTTP_1_1)
                        .connectTimeout(Duration.ofMillis(connectMs))
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build();
                this.configuredConnectTimeoutMs = connectMs;
            }
            return this.httpClient;
        }
    }
}
