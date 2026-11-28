package uz.umd.id.core.developer;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Service;
import uz.umd.id.dto.DeveloperDtos.VerifySignatureResponse;
import uz.umd.id.entity.WebhookEndpoint;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.util.CryptoUtils;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Cryptographic HMAC-SHA256 webhook signing, replay-window signature verification,
 * AES-256-GCM at-rest secret envelope protection, and fail-closed SSRF defense.
 */
@Service
public class WebhookSigningService {

    public static final String SECRET_PREFIX = "whsec_";
    private static final String HMAC_ALGO = "HmacSHA256";
    private static final long DEFAULT_TOLERANCE_SECONDS = 300;
    private static final Pattern IPV4_SIMPLE = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern PURE_NUMERIC = Pattern.compile("^[0-9]+$");
    private static final Pattern HEX_NUMERIC = Pattern.compile("^0x[0-9a-f]+$");
    private static final Pattern OBFUSCATED_DOTTED_IP = Pattern.compile("^(0x[0-9a-f]+|[0-9]+)(\\.(0x[0-9a-f]+|[0-9]+)){1,3}$");
    private static final Set<String> METADATA_AND_INTERNAL_HOSTS = Set.of(
            "169.254.169.254",
            "metadata.google.internal",
            "metadata",
            "instance-data",
            "postgres",
            "backend",
            "frontend",
            "nginx",
            "biometric-sidecar",
            "redis"
    );

    public record ResolvedWebhookTarget(URI uri, InetAddress pinnedAddress) {}

    private final byte[] masterAesKey;
    private final boolean allowTestLoopback;
    private final boolean requireHttps;
    private final boolean prodProfileActive;
    private WebhookDnsResolver dnsResolver = InetAddress::getAllByName;

    public WebhookSigningService(
            @Value("${WEBHOOK_SIGNING_MASTER_KEY:${app.biometric.encryption-key:UMD_ID_AES_GCM_256_SECRET_KEY_!}}") String masterSecret) {
        this(masterSecret, false, true, null);
    }

    @Autowired
    public WebhookSigningService(
            @Value("${WEBHOOK_SIGNING_MASTER_KEY:${app.biometric.encryption-key:UMD_ID_AES_GCM_256_SECRET_KEY_!}}") String masterSecret,
            @Value("${app.webhooks.allow-test-loopback:false}") boolean allowTestLoopback,
            @Value("${app.webhooks.require-https:true}") boolean requireHttps,
            Environment environment) {
        this.masterAesKey = derive32ByteKey(masterSecret);
        this.prodProfileActive = environment != null && environment.acceptsProfiles(Profiles.of("prod", "production"));
        if (this.prodProfileActive && (allowTestLoopback || !requireHttps)) {
            throw new IllegalStateException(
                    "CRITICAL: Production profile forbids disabling HTTPS webhooks or permitting loopback webhook SSRF exceptions");
        }
        this.allowTestLoopback = !this.prodProfileActive && allowTestLoopback;
        this.requireHttps = requireHttps;
    }

    public void setDnsResolver(WebhookDnsResolver dnsResolver) {
        this.dnsResolver = dnsResolver != null ? dnsResolver : InetAddress::getAllByName;
    }

    private static byte[] derive32ByteKey(String secret) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(("umd-id-webhook-secret-wrap:" + (secret == null ? "" : secret))
                    .getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("Unable to initialize webhook master wrapping key", e);
        }
    }

    public String generateSigningSecret() {
        return SECRET_PREFIX + CryptoUtils.generateSecureToken(24);
    }

    public String extractPrefix(String rawSecret) {
        int len = Math.min(14, rawSecret.length());
        return rawSecret.substring(0, len);
    }

    public CryptoUtils.EncryptedPayload encryptSecret(String rawSecret) {
        return CryptoUtils.encryptAesGcm(rawSecret.getBytes(StandardCharsets.UTF_8), masterAesKey);
    }

    public String decryptSecret(WebhookEndpoint endpoint) {
        byte[] plain = CryptoUtils.decryptAesGcm(
                endpoint.getSecretCiphertext(),
                endpoint.getSecretIv(),
                endpoint.getSecretAuthTag(),
                masterAesKey
        );
        return new String(plain, StandardCharsets.UTF_8);
    }

    public String computeHmacSha256Hex(String rawSecret, String signedPayload) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(new SecretKeySpec(rawSecret.getBytes(StandardCharsets.UTF_8), HMAC_ALGO));
            byte[] digest = mac.doFinal(signedPayload.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute HMAC-SHA256 webhook signature", e);
        }
    }

    public String buildSignatureHeader(String rawSecret, String payloadJson, long epochSeconds) {
        String signedContent = epochSeconds + "." + (payloadJson == null ? "" : payloadJson);
        String v1 = computeHmacSha256Hex(rawSecret, signedContent);
        return "t=" + epochSeconds + ",v1=" + v1;
    }

    public VerifySignatureResponse verifySignature(
            String rawSecret,
            String payloadJson,
            String signatureHeader,
            Integer toleranceSeconds) {
        if (rawSecret == null || rawSecret.isBlank() || signatureHeader == null || signatureHeader.isBlank()) {
            return new VerifySignatureResponse(false, null, null, "Missing signing secret or signature header");
        }

        Long timestamp = null;
        String providedV1 = null;
        for (String part : signatureHeader.split(",")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("t=")) {
                try {
                    timestamp = Long.parseLong(trimmed.substring(2));
                } catch (NumberFormatException e) {
                    return new VerifySignatureResponse(false, null, null, "Malformed timestamp token in signature header");
                }
            } else if (trimmed.startsWith("v1=")) {
                providedV1 = trimmed.substring(3).toLowerCase(Locale.ROOT);
            }
        }

        if (timestamp == null || providedV1 == null || providedV1.isBlank()) {
            return new VerifySignatureResponse(false, timestamp, null, "Signature header must contain t=<epoch>,v1=<hex>");
        }

        long maxSkew = toleranceSeconds != null && toleranceSeconds >= 0 ? toleranceSeconds : DEFAULT_TOLERANCE_SECONDS;
        if (maxSkew > 0) {
            long ageSeconds = Math.abs(Instant.now().getEpochSecond() - timestamp);
            if (ageSeconds > maxSkew) {
                return new VerifySignatureResponse(false, timestamp, null,
                        "Signature timestamp outside tolerance window (" + ageSeconds + "s > " + maxSkew + "s)");
            }
        }

        String signedContent = timestamp + "." + (payloadJson == null ? "" : payloadJson);
        String expectedV1 = computeHmacSha256Hex(rawSecret, signedContent);
        boolean matched = CryptoUtils.constantTimeEquals(expectedV1, providedV1);
        return new VerifySignatureResponse(
                matched,
                timestamp,
                expectedV1,
                matched ? "Signature verified (HMAC-SHA256 constant-time match)" : "HMAC-SHA256 digest mismatch"
        );
    }

    public String validateAndNormalizeWebhookUrl(String rawUrl) {
        URI uri = parseAndValidateUrlStructure(rawUrl);
        String unbracketedHost = unbracketHost(uri.getHost().toLowerCase(Locale.ROOT));

        // If host resolves synchronously, fail immediately if any resolved IP is private/internal/metadata/loopback
        try {
            InetAddress[] resolved = dnsResolver.resolveAll(unbracketedHost);
            validateResolvedAddresses(resolved, unbracketedHost);
        } catch (UnknownHostException ignored) {
            // Public HTTPS FQDNs that cannot be resolved in an offline test environment remain eligible at registration,
            // while dispatch strictly enforces live DNS resolution and fails closed if unresolvable.
        }
        return uri.toString();
    }

    /**
     * Strict pre-connect DNS resolution &amp; SSRF check invoked immediately prior to each delivery socket connect.
     */
    public ResolvedWebhookTarget resolveAndValidateTargetForDispatch(String rawUrl) {
        URI uri = parseAndValidateUrlStructure(rawUrl);
        String unbracketedHost = unbracketHost(uri.getHost().toLowerCase(Locale.ROOT));

        InetAddress[] resolved;
        try {
            resolved = dnsResolver.resolveAll(unbracketedHost);
        } catch (UnknownHostException e) {
            throw new BadRequestException("Webhook dispatch failed SSRF validation: DNS resolution failed for host " + unbracketedHost);
        }
        validateResolvedAddresses(resolved, unbracketedHost);
        return new ResolvedWebhookTarget(uri, resolved[0]);
    }

    private URI parseAndValidateUrlStructure(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new BadRequestException("Webhook URL is required");
        }
        String trimmed = rawUrl.trim();
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Invalid webhook URL syntax");
        }
        if (uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
            throw new BadRequestException("Webhook URL must not contain userinfo or fragments");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw new BadRequestException("Webhook URL must use https://");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new BadRequestException("Webhook URL must include a valid host");
        }
        int port = uri.getPort();
        if (port == 0 || port > 65535) {
            throw new BadRequestException("Invalid webhook port");
        }

        String lowerHost = host.toLowerCase(Locale.ROOT);
        String unbracketed = unbracketHost(lowerHost);
        if (unbracketed.contains("%")) {
            throw new BadRequestException("Webhook host zone identifier disallowed by SSRF policy");
        }

        boolean explicitTestLoopback = allowTestLoopback && !prodProfileActive && isLiteralTestLoopback(unbracketed);
        if (requireHttps && !"https".equals(scheme) && !explicitTestLoopback) {
            throw new BadRequestException("HTTPS is strictly required for webhook URLs");
        }
        if (!explicitTestLoopback && "http".equals(scheme)) {
            throw new BadRequestException("Plain HTTP webhook URLs are disallowed by security policy");
        }

        if (METADATA_AND_INTERNAL_HOSTS.contains(unbracketed)
                || unbracketed.endsWith(".internal")
                || unbracketed.endsWith(".local")
                || unbracketed.endsWith(".localhost")
                || unbracketed.endsWith(".arpa")) {
            throw new BadRequestException("Target webhook host is disallowed by SSRF policy");
        }

        if (!explicitTestLoopback) {
            if ("localhost".equals(unbracketed)) {
                throw new BadRequestException("Loopback webhook host is disallowed by SSRF policy");
            }
            if (PURE_NUMERIC.matcher(unbracketed).matches() || HEX_NUMERIC.matcher(unbracketed).matches()
                    || isObfuscatedNumericHost(unbracketed)) {
                throw new BadRequestException("Obfuscated IP webhook host is disallowed by SSRF policy");
            }
            boolean isIpLit = IPV4_SIMPLE.matcher(unbracketed).matches() || unbracketed.contains(":");
            if (!isIpLit && !unbracketed.contains(".")) {
                throw new BadRequestException("Single-label internal webhook hostnames are disallowed by SSRF policy");
            }
        }
        return uri;
    }

    private void validateResolvedAddresses(InetAddress[] resolved, String hostLabel) {
        if (resolved == null || resolved.length == 0) {
            throw new BadRequestException("Target webhook host resolved to empty address list");
        }
        boolean allowLoopbackHere = allowTestLoopback && !prodProfileActive && isLiteralTestLoopback(hostLabel);
        for (InetAddress addr : resolved) {
            if (isDisallowedAddress(addr, allowLoopbackHere)) {
                throw new BadRequestException("Target webhook address range is disallowed by SSRF policy");
            }
        }
    }

    static boolean isDisallowedAddress(InetAddress rawAddr, boolean allowExplicitLoopback) {
        if (rawAddr == null) {
            return true;
        }
        InetAddress addr = unwrapMappedIpv4(rawAddr);

        if (addr.isLoopbackAddress()) {
            return !allowExplicitLoopback;
        }
        if (addr.isAnyLocalAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isMulticastAddress()) {
            return true;
        }

        byte[] bytes = addr.getAddress();
        if (addr instanceof Inet4Address && bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            int b2 = bytes[2] & 0xFF;
            if (b0 == 0) return true;                                   // 0.0.0.0/8 "this network"
            if (b0 == 10) return true;                                  // 10.0.0.0/8 RFC1918
            if (b0 == 100 && (b1 >= 64 && b1 <= 127)) return true;      // 100.64.0.0/10 CGNAT
            if (b0 == 127) return !allowExplicitLoopback;               // 127.0.0.0/8 Loopback
            if (b0 == 169 && b1 == 254) return true;                    // 169.254.0.0/16 Link-local & Metadata
            if (b0 == 172 && (b1 >= 16 && b1 <= 31)) return true;       // 172.16.0.0/12 RFC1918
            if (b0 == 192 && b1 == 0 && b2 == 0) return true;           // 192.0.0.0/24 IETF protocol
            if (b0 == 192 && b1 == 168) return true;                    // 192.168.0.0/16 RFC1918
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return true;       // 198.18.0.0/15 benchmarking
            if (b0 >= 224) return true;                                 // 224.0.0.0/4+ multicast / reserved
            return false;
        }

        if (addr instanceof Inet6Address && bytes.length == 16) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            if ((b0 & 0xFE) == 0xFC) return true;                       // fc00::/7 ULA (fc00::/8 & fd00::/8)
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80) return true;         // fe80::/10 Link-local
            if (b0 == 0xFF) return true;                                // ff00::/8 Multicast
            // NAT64 well-known prefix 64:ff9b::/96 or 64:ff9b:1::/48
            if (b0 == 0x00 && b1 == 0x64 && (bytes[2] & 0xFF) == 0xFF && (bytes[3] & 0xFF) == 0x9B) {
                return true;
            }
            return false;
        }
        return true;
    }

    private static InetAddress unwrapMappedIpv4(InetAddress addr) {
        byte[] bytes = addr.getAddress();
        if (bytes.length == 16) {
            boolean mappedPrefix = true;
            for (int i = 0; i < 10; i++) {
                if (bytes[i] != 0) {
                    mappedPrefix = false;
                    break;
                }
            }
            if (mappedPrefix && (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF) {
                try {
                    return InetAddress.getByAddress(Arrays.copyOfRange(bytes, 12, 16));
                } catch (UnknownHostException ignored) {}
            }
        }
        return addr;
    }

    private static boolean isLiteralTestLoopback(String unbracketedHost) {
        return "127.0.0.1".equals(unbracketedHost) || "localhost".equals(unbracketedHost) || "::1".equals(unbracketedHost);
    }

    private static String unbracketHost(String host) {
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private static boolean isObfuscatedNumericHost(String host) {
        if (!OBFUSCATED_DOTTED_IP.matcher(host).matches()) {
            return false;
        }
        String[] parts = host.split("\\.");
        if (parts.length != 4) {
            return true; // Shorthand IPv4 (e.g. 127.1, 10.0.1) is always obfuscated
        }
        for (String octet : parts) {
            if (octet.startsWith("0x") || (octet.length() > 1 && octet.startsWith("0"))) {
                return true;
            }
            try {
                int val = Integer.parseInt(octet);
                if (val < 0 || val > 255) {
                    return true;
                }
            } catch (NumberFormatException e) {
                return true;
            }
        }
        return false;
    }
}
