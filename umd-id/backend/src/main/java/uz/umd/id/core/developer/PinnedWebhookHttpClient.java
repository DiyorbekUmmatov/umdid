package uz.umd.id.core.developer;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * DNS-pinned HTTP/1.1 &amp; HTTPS webhook transport connecting exclusively to a pre-validated
 * {@link InetAddress}, preventing TOCTOU DNS rebinding, disabling redirects, and bounding payloads.
 */
final class PinnedWebhookHttpClient {

    private static final int MAX_RESPONSE_BYTES = 16 * 1024;
    private static final int MAX_HEADER_BYTES = 16 * 1024;

    record Result(int statusCode, String body, String redirectLocation) {}

    Result post(
            URI uri,
            InetAddress pinnedAddress,
            byte[] bodyBytes,
            Map<String, String> headers,
            int connectTimeoutMs,
            int readTimeoutMs) throws IOException {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost();
        boolean https = "https".equals(scheme);
        int port = uri.getPort() != -1 ? uri.getPort() : (https ? 443 : 80);

        String path = uri.getRawPath();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        String query = uri.getRawQuery();
        String target = query != null ? path + "?" + query : path;

        String hostHeader = (uri.getPort() != -1) ? host + ":" + port : host;

        Socket baseSocket = new Socket();
        Socket activeSocket = null;
        try {
            baseSocket.connect(new InetSocketAddress(pinnedAddress, port), connectTimeoutMs);
            baseSocket.setSoTimeout(readTimeoutMs);

            if (https) {
                SSLSocketFactory sslFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket sslSocket = (SSLSocket) sslFactory.createSocket(baseSocket, host, port, true);
                SSLParameters sslParams = sslSocket.getSSLParameters();
                sslParams.setEndpointIdentificationAlgorithm("HTTPS");
                if (!host.contains(":") && !isIpv4Literal(host)) {
                    sslParams.setServerNames(List.of(new SNIHostName(host)));
                }
                sslSocket.setSSLParameters(sslParams);
                sslSocket.setSoTimeout(readTimeoutMs);
                sslSocket.startHandshake();
                activeSocket = sslSocket;
            } else {
                activeSocket = baseSocket;
            }

            OutputStream out = activeSocket.getOutputStream();
            StringBuilder reqHead = new StringBuilder(512);
            reqHead.append("POST ").append(target).append(" HTTP/1.1\r\n");
            reqHead.append("Host: ").append(hostHeader).append("\r\n");
            reqHead.append("Connection: close\r\n");
            reqHead.append("Content-Length: ").append(bodyBytes.length).append("\r\n");
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                reqHead.append(sanitizeHeader(entry.getKey()))
                        .append(": ")
                        .append(sanitizeHeader(entry.getValue()))
                        .append("\r\n");
            }
            reqHead.append("\r\n");
            out.write(reqHead.toString().getBytes(StandardCharsets.US_ASCII));
            out.write(bodyBytes);
            out.flush();

            return readHttpResponse(activeSocket.getInputStream());
        } finally {
            if (activeSocket != null) {
                try { activeSocket.close(); } catch (IOException ignored) {}
            } else {
                try { baseSocket.close(); } catch (IOException ignored) {}
            }
        }
    }

    private static Result readHttpResponse(InputStream in) throws IOException {
        ByteArrayOutputStream headerBuf = new ByteArrayOutputStream(512);
        int b;
        int state = 0;
        while ((b = in.read()) != -1) {
            headerBuf.write(b);
            if (headerBuf.size() > MAX_HEADER_BYTES) {
                throw new IOException("Webhook response headers exceeded limit");
            }
            if ((state == 0 || state == 2) && b == '\r') {
                state++;
            } else if ((state == 1 || state == 3) && b == '\n') {
                state++;
                if (state == 4) {
                    break;
                }
            } else {
                state = 0;
            }
        }

        String headerText = headerBuf.toString(StandardCharsets.ISO_8859_1);
        String[] lines = headerText.split("\r\n");
        if (lines.length == 0 || !lines[0].startsWith("HTTP/")) {
            throw new IOException("Malformed HTTP status line from webhook endpoint");
        }
        String[] statusParts = lines[0].split(" ", 3);
        if (statusParts.length < 2) {
            throw new IOException("Invalid HTTP status line: " + lines[0]);
        }
        int statusCode = Integer.parseInt(statusParts[1].trim());

        String location = null;
        boolean chunked = false;
        int contentLength = -1;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) continue;
            String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String val = lines[i].substring(colon + 1).trim();
            if ("location".equals(name)) {
                location = val;
            } else if ("transfer-encoding".equals(name) && val.toLowerCase(Locale.ROOT).contains("chunked")) {
                chunked = true;
            } else if ("content-length".equals(name)) {
                try { contentLength = Integer.parseInt(val); } catch (NumberFormatException ignored) {}
            }
        }

        String body;
        if (chunked) {
            body = readChunkedBounded(in);
        } else {
            int toRead = contentLength >= 0 ? Math.min(contentLength, MAX_RESPONSE_BYTES) : MAX_RESPONSE_BYTES;
            byte[] buf = new byte[Math.min(4096, Math.max(256, toRead))];
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            int remaining = toRead;
            while (remaining > 0) {
                int r = in.read(buf, 0, Math.min(buf.length, remaining));
                if (r == -1) break;
                out.write(buf, 0, r);
                remaining -= r;
            }
            body = out.toString(StandardCharsets.UTF_8);
        }
        return new Result(statusCode, body, location);
    }

    private static String readChunkedBounded(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        while (out.size() < MAX_RESPONSE_BYTES) {
            String sizeLine = readLine(in);
            if (sizeLine == null) break;
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            if (hex.isEmpty()) break;
            int chunkSize = Integer.parseInt(hex, 16);
            if (chunkSize == 0) break;
            int remaining = chunkSize;
            byte[] buf = new byte[Math.min(4096, chunkSize)];
            while (remaining > 0) {
                int r = in.read(buf, 0, Math.min(buf.length, remaining));
                if (r == -1) break;
                int allowed = Math.min(r, MAX_RESPONSE_BYTES - out.size());
                if (allowed > 0) out.write(buf, 0, allowed);
                remaining -= r;
            }
            readLine(in); // trailing CRLF
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream(64);
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\r') {
                in.read(); // consume '\n' if present
                break;
            }
            if (b == '\n') break;
            line.write(b);
            if (line.size() > 1024) throw new IOException("Chunk header too long");
        }
        if (b == -1 && line.size() == 0) return null;
        return line.toString(StandardCharsets.US_ASCII);
    }

    private static String sanitizeHeader(String val) {
        return val == null ? "" : val.replace("\r", "").replace("\n", "");
    }

    private static boolean isIpv4Literal(String host) {
        return host.matches("^\\d{1,3}(\\.\\d{1,3}){3}$");
    }
}
