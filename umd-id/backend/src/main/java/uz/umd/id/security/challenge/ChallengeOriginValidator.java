package uz.umd.id.security.challenge;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * ChallengeOriginValidator
 * Implements SEC-02 §4 Origin Canonicalization, RFC 6454 parsing,
 * label-boundary-safe RP ID matching, and Public Suffix List rules.
 */
@Component
public class ChallengeOriginValidator {

    private static final Logger log = LoggerFactory.getLogger(ChallengeOriginValidator.class);

    private static final Pattern PORT_PATTERN = Pattern.compile("^[1-9][0-9]{0,4}$");
    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
    private static final Set<String> FORBIDDEN_PUBLIC_SUFFIXES = Set.of(
            "com", "org", "net", "gov", "edu", "io", "uz", "co.uk", "github.io", "herokuapp.com", "vercel.app"
    );

    public String canonicalizeOrigin(String origin) {
        if (origin == null || origin.isBlank()) return null;
        try {
            URI uri = URI.create(origin);
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost().toLowerCase(Locale.ROOT);
            int port = uri.getPort();
            if (("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80) || port == -1) {
                return scheme + "://" + host;
            }
            return scheme + "://" + host + ":" + port;
        } catch (Exception e) {
            return origin;
        }
    }

    public boolean isValidOrigin(String origin, boolean allowLocalhost) {
        if (origin == null || origin.isBlank() || "null".equalsIgnoreCase(origin)) {
            return false;
        }

        // Must not contain trailing dots, path slashes (after authority), query, fragment, userinfo
        if (origin.endsWith(".") || origin.contains("?") || origin.contains("#") || origin.contains("@")) {
            return false;
        }

        try {
            URI uri = URI.create(origin);
            String scheme = uri.getScheme();
            if (scheme == null) return false;

            scheme = scheme.toLowerCase(Locale.ROOT);
            String host = uri.getHost();
            if (host == null || host.isBlank()) return false;

            host = host.toLowerCase(Locale.ROOT);
            int port = uri.getPort();

            // Scheme validation
            if ("http".equals(scheme)) {
                if (!allowLocalhost || !LOCAL_HOSTS.contains(host)) {
                    log.warn("Origin scheme http:// rejected for non-local host: {}", host);
                    return false;
                }
            } else if (!"https".equals(scheme)) {
                log.warn("Invalid origin scheme: {}", scheme);
                return false;
            }

            // Path must be empty or strictly absent
            String rawPath = uri.getRawPath();
            if (rawPath != null && !rawPath.isEmpty() && !"/".equals(rawPath)) {
                log.warn("Non-canonical origin contains path: {}", rawPath);
                return false;
            }

            // Port normalization checks
            if (port != -1) {
                if (port < 1 || port > 65535) return false;

                // Validate port string format in authority (no leading zeros)
                String authority = uri.getRawAuthority();
                int colonIdx = authority.lastIndexOf(':');
                if (colonIdx >= 0) {
                    String portStr = authority.substring(colonIdx + 1);
                    if (!PORT_PATTERN.matcher(portStr).matches()) return false;
                }
            }

            // In production (when not local), IP addresses are rejected as origins
            if (!allowLocalhost && isIpAddress(host)) {
                log.warn("IP address origin rejected in production: {}", host);
                return false;
            }

            return true;
        } catch (Exception e) {
            log.warn("Failed to parse origin URI '{}': {}", origin, e.getMessage());
            return false;
        }
    }

    public boolean isLabelBoundaryMatch(String origin, String rpId, boolean allowLocalhost) {
        if (!isValidOrigin(origin, allowLocalhost)) {
            return false;
        }
        if (rpId == null || rpId.isBlank() || rpId.endsWith(".")) {
            return false;
        }

        String normalizedRpId = rpId.toLowerCase(Locale.ROOT);

        // Reject public suffixes as RP ID
        if (FORBIDDEN_PUBLIC_SUFFIXES.contains(normalizedRpId)) {
            log.warn("RP ID rejection: '{}' is a public suffix", rpId);
            return false;
        }

        try {
            URI uri = URI.create(origin);
            String host = uri.getHost().toLowerCase(Locale.ROOT);

            // In production, reject IP addresses as RP ID
            if (!allowLocalhost && isIpAddress(normalizedRpId)) {
                log.warn("IP address rejected as RP ID: {}", rpId);
                return false;
            }

            // SEC-02 §4.4 Label-Boundary-Safe check: host == rpId || host.endsWith("." + rpId)
            boolean matched = host.equals(normalizedRpId) || host.endsWith("." + normalizedRpId);
            if (!matched) {
                log.warn("RP ID mismatch: host '{}' does not match label boundary of RP ID '{}'", host, rpId);
            }
            return matched;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isIpAddress(String host) {
        if (host == null) return false;
        if (LOCAL_HOSTS.contains(host)) return true;
        // Simple IPv4 check
        if (host.matches("^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$")) {
            return true;
        }
        // IPv6 check
        return host.contains(":") || host.startsWith("[");
    }
}
