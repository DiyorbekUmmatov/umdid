package uz.umd.id.core.tenant;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import uz.umd.id.entity.ProjectOrigin;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.repository.ProjectOriginRepository;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/**
 * Unified validation and evaluation service for tenant {@code project_origins} records.
 * Aligns registration-time canonicalization with runtime client-SDK &amp; WebAuthn origin matching:
 * - Requires HTTPS for non-local origins (allows http://localhost and http://127.0.0.1 in local dev).
 * - Enforces exact port matching.
 * - Enforces subdomain label boundaries for wildcards while rejecting public-suffix/TLD wildcards.
 */
@Service
public class ProjectOriginPolicyService {

    private static final Logger log = LoggerFactory.getLogger(ProjectOriginPolicyService.class);

    private static final Set<String> FORBIDDEN_PUBLIC_SUFFIXES = Set.of(
            "com", "org", "net", "gov", "edu", "io", "uz", "dev", "app",
            "co.uk", "github.io", "herokuapp.com", "vercel.app", "netlify.app", "appspot.com"
    );

    private final ProjectOriginRepository originRepository;
    private final String defaultConfiguredOrigin;

    public ProjectOriginPolicyService(
            ProjectOriginRepository originRepository,
            @Value("${app.webauthn.origin:http://localhost:3000}") String defaultConfiguredOrigin) {
        this.originRepository = originRepository;
        this.defaultConfiguredOrigin = defaultConfiguredOrigin;
    }

    /**
     * Validates and canonicalizes a candidate origin before persisting to {@code project_origins}.
     */
    public String validateAndNormalizeForRegistration(String rawOriginUrl, boolean wildcardAllowed) {
        if (rawOriginUrl == null || rawOriginUrl.isBlank()) {
            throw new BadRequestException("Origin URL is required");
        }
        String trimmed = rawOriginUrl.trim();
        if (trimmed.contains("?") || trimmed.contains("#") || trimmed.contains("@")) {
            throw new BadRequestException("Origin must not contain userinfo, query parameters, or fragments");
        }

        // Wildcard entries like https://*.umd.uz require explicit regex/manual inspection because URI rejects '*'
        boolean containsWildcardPrefix = trimmed.contains("://*.");
        if (trimmed.contains("*") && !containsWildcardPrefix) {
            throw new BadRequestException("Wildcard '*' is only permitted as a single leftmost subdomain prefix (https://*.domain.tld)");
        }
        if (containsWildcardPrefix) {
            if (!wildcardAllowed) {
                throw new BadRequestException("isWildcardAllowed must be true when registering a wildcard origin pattern");
            }
            int schemeSep = trimmed.indexOf("://*.");
            String scheme = trimmed.substring(0, schemeSep).toLowerCase(Locale.ROOT);
            String remainder = trimmed.substring(schemeSep + 5).toLowerCase(Locale.ROOT);
            if (!"https".equals(scheme)) {
                throw new BadRequestException("Wildcard origins must strictly use https://");
            }
            if (remainder.endsWith("/")) {
                remainder = remainder.substring(0, remainder.length() - 1);
            }
            if (remainder.contains("/") || remainder.contains("*")) {
                throw new BadRequestException("Wildcard origin must contain only scheme, '*.' subdomain prefix, base domain, and optional port");
            }
            String hostOnly = remainder;
            String portSuffix = "";
            int colon = remainder.indexOf(':');
            if (colon != -1) {
                hostOnly = remainder.substring(0, colon);
                String portStr = remainder.substring(colon + 1);
                int port = parseValidPort(portStr);
                if (port != 443) {
                    portSuffix = ":" + port;
                }
            }
            if (hostOnly.isBlank() || !hostOnly.contains(".") || FORBIDDEN_PUBLIC_SUFFIXES.contains(hostOnly)) {
                throw new BadRequestException("Wildcard origin must specify a private multi-label domain (public suffixes like *.com or *.uz are forbidden)");
            }
            return "https://*." + hostOnly + portSuffix;
        }

        URI uri = parseCanonicalOriginUri(trimmed);
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        boolean isLocal = isLocalhost(host);
        if (!isLocal && !"https".equals(scheme)) {
            throw new BadRequestException("Non-local project origins must strictly use https://");
        }
        return formatCanonical(scheme, host, port);
    }

    /**
     * Checks whether a request HTTP {@code Origin} header is authorized for {@code projectId}.
     */
    public boolean isHttpOriginAuthorized(UUID projectId, String candidateOrigin) {
        if (candidateOrigin == null || candidateOrigin.isBlank() || "null".equalsIgnoreCase(candidateOrigin.trim())) {
            return false;
        }
        URI clientUri;
        try {
            clientUri = parseCanonicalOriginUri(candidateOrigin.trim());
        } catch (BadRequestException ex) {
            return false;
        }
        String scheme = clientUri.getScheme().toLowerCase(Locale.ROOT);
        String host = clientUri.getHost().toLowerCase(Locale.ROOT);
        int effectivePort = effectivePort(scheme, clientUri.getPort());
        boolean isLocal = isLocalhost(host);

        if (!isLocal && !"https".equals(scheme)) {
            return false;
        }

        List<ProjectOrigin> configured = originRepository.findAllByProjectId(projectId);
        if (configured.isEmpty()) {
            // Unconfigured development projects fall back strictly to localhost dev / configured server origin
            if (isLocal && ("http://localhost:3000".equalsIgnoreCase(candidateOrigin.trim())
                    || "http://127.0.0.1:3000".equalsIgnoreCase(candidateOrigin.trim()))) {
                return true;
            }
            return defaultConfiguredOrigin != null && defaultConfiguredOrigin.equalsIgnoreCase(candidateOrigin.trim());
        }

        for (ProjectOrigin po : configured) {
            if (matchesAllowedRecord(scheme, host, effectivePort, po)) {
                return true;
            }
        }
        return false;
    }

    private boolean matchesAllowedRecord(String scheme, String host, int effectivePort, ProjectOrigin po) {
        if (po.getOriginUrl() == null || po.getOriginUrl().isBlank()) {
            return false;
        }
        String allowed = po.getOriginUrl().trim().toLowerCase(Locale.ROOT);

        String allowedScheme = "https";
        String hostAndPort = allowed;
        int schemeSep = allowed.indexOf("://");
        if (schemeSep != -1) {
            allowedScheme = allowed.substring(0, schemeSep);
            hostAndPort = allowed.substring(schemeSep + 3);
        }
        int slash = hostAndPort.indexOf('/');
        if (slash != -1) {
            hostAndPort = hostAndPort.substring(0, slash);
        }
        String allowedHost = hostAndPort;
        int allowedPort = -1;
        int colon = hostAndPort.indexOf(':');
        if (colon != -1) {
            allowedHost = hostAndPort.substring(0, colon);
            try {
                allowedPort = Integer.parseInt(hostAndPort.substring(colon + 1));
            } catch (NumberFormatException ignored) {
                return false;
            }
        }
        int effectiveAllowedPort = effectivePort(allowedScheme, allowedPort);

        if (!allowedScheme.equalsIgnoreCase(scheme)) {
            return false;
        }
        if (effectiveAllowedPort != effectivePort) {
            return false;
        }
        if (allowedHost.equalsIgnoreCase(host)) {
            return true;
        }
        if (po.isWildcardAllowed() && allowedHost.startsWith("*.")) {
            String baseDomain = allowedHost.substring(2).toLowerCase(Locale.ROOT);
            if (!baseDomain.contains(".") || FORBIDDEN_PUBLIC_SUFFIXES.contains(baseDomain)) {
                log.warn("Ignored unsafe PSL/TLD wildcard origin record: {}", po.getOriginUrl());
                return false;
            }
            return host.equals(baseDomain) || host.endsWith("." + baseDomain);
        }
        return false;
    }

    private static URI parseCanonicalOriginUri(String trimmed) {
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Invalid origin URI syntax");
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null || host.isBlank()) {
            throw new BadRequestException("Origin must specify a valid scheme and host");
        }
        String lowerScheme = scheme.toLowerCase(Locale.ROOT);
        if (!"https".equals(lowerScheme) && !"http".equals(lowerScheme)) {
            throw new BadRequestException("Origin scheme must be https or http (localhost only)");
        }
        String rawPath = uri.getRawPath();
        if (rawPath != null && !rawPath.isEmpty() && !"/".equals(rawPath)) {
            throw new BadRequestException("Origin must not include a URL path");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new BadRequestException("Origin must not include userinfo, query, or fragment");
        }
        if (uri.getPort() != -1 && (uri.getPort() < 1 || uri.getPort() > 65535)) {
            throw new BadRequestException("Origin port must be between 1 and 65535");
        }
        return uri;
    }

    private static int parseValidPort(String portStr) {
        try {
            int p = Integer.parseInt(portStr);
            if (p < 1 || p > 65535) {
                throw new BadRequestException("Origin port must be between 1 and 65535");
            }
            return p;
        } catch (NumberFormatException e) {
            throw new BadRequestException("Invalid origin port: " + portStr);
        }
    }

    private static boolean isLocalhost(String lowerHost) {
        return "localhost".equals(lowerHost) || "127.0.0.1".equals(lowerHost);
    }

    private static int effectivePort(String scheme, int explicitPort) {
        if (explicitPort != -1) {
            return explicitPort;
        }
        return "https".equalsIgnoreCase(scheme) ? 443 : 80;
    }

    private static String formatCanonical(String scheme, String host, int port) {
        if (port == -1 || ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80)) {
            return scheme + "://" + host;
        }
        return scheme + "://" + host + ":" + port;
    }
}
