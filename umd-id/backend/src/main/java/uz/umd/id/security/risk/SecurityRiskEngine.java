package uz.umd.id.security.risk;

import org.springframework.stereotype.Service;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.LoginHistory;
import uz.umd.id.entity.TrustedDevice;
import uz.umd.id.entity.User;

import java.net.InetAddress;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * Explainable Security Risk Engine (Phase 5).
 * Evaluates device novelty, device revocation/trust status, IP/network &amp; location shifts,
 * environment drift, and recent failure velocity, applying tenant MFA escalation rules
 * for STANDARD, ADVANCED, and HIGH_SECURITY policy modes.
 */
@Service
public class SecurityRiskEngine {

    public record RiskFactor(
            String code,
            int weight,
            String severity,
            String description
    ) {}

    public record RiskAssessment(
            int riskScore,
            String riskLevel,
            String decision,
            boolean escalateMfa,
            boolean trustNewDevice,
            String normalizedIp,
            String resolvedLocation,
            String operatingSystem,
            String browser,
            List<RiskFactor> factors,
            String factorsSummary,
            String policyMode,
            boolean allowPasswordFallback
    ) {}

    public record RiskEvaluationContext(
            User user,
            String authMethod,
            String ipAddress,
            String userAgent,
            String deviceFingerprint,
            TrustedDevice matchedDevice,
            boolean hasKnownDevices,
            boolean hasPriorSuccessfulLogins,
            LoginHistory lastSuccessfulLogin,
            long recentUserFailures,
            long recentIpFailures,
            boolean userHasPasskey,
            boolean userHasFace,
            AuthenticationPolicy policy
    ) {}

    public RiskAssessment evaluate(RiskEvaluationContext ctx) {
        List<RiskFactor> factors = new ArrayList<>();

        String normalizedIp = normalizeIp(ctx.ipAddress());
        String operatingSystem = parseOperatingSystem(ctx.userAgent());
        String browser = parseBrowser(ctx.userAgent());
        String location = resolveApproximateLocation(normalizedIp);
        String method = ctx.authMethod() != null ? ctx.authMethod().trim().toUpperCase(Locale.ROOT) : "PASSWORD";

        String policyMode = (ctx.policy() != null && ctx.policy().getPolicyMode() != null && !ctx.policy().getPolicyMode().isBlank())
                ? ctx.policy().getPolicyMode().trim().toUpperCase(Locale.ROOT)
                : "STANDARD";
        boolean allowPasswordFallback = ctx.policy() == null || ctx.policy().isAllowPasswordFallback();

        // 1. Device novelty & trust verification
        TrustedDevice matched = ctx.matchedDevice();
        boolean hasFingerprint = ctx.deviceFingerprint() != null && !ctx.deviceFingerprint().isBlank();
        boolean deviceRevokedOrUntrusted = matched != null && (
                !matched.isTrusted()
                        || matched.getRevokedAt() != null
                        || "REVOKED".equalsIgnoreCase(matched.getTrustLevel())
                        || "UNTRUSTED".equalsIgnoreCase(matched.getTrustLevel())
        );

        if (deviceRevokedOrUntrusted) {
            factors.add(new RiskFactor(
                    "REVOKED_OR_UNTRUSTED_DEVICE",
                    40,
                    "HIGH",
                    "Authentication attempted from a device previously marked untrusted or revoked."
            ));
        } else if (!hasFingerprint) {
            if (ctx.hasKnownDevices() || ctx.hasPriorSuccessfulLogins()) {
                factors.add(new RiskFactor(
                        "MISSING_DEVICE_FINGERPRINT",
                        15,
                        "MEDIUM",
                        "No recognizable client device fingerprint accompanied this request."
                ));
            }
        } else if (matched == null) {
            if (ctx.hasKnownDevices() || ctx.hasPriorSuccessfulLogins()) {
                factors.add(new RiskFactor(
                        "NEW_UNRECOGNIZED_DEVICE",
                        30,
                        "MEDIUM",
                        "Sign-in from a new unrecognized device fingerprint not previously bound to this account."
                ));
            } else {
                factors.add(new RiskFactor(
                        "FIRST_TIME_DEVICE",
                        10,
                        "LOW",
                        "Initial device registration for account with no prior trusted device baseline."
                ));
            }
        }

        // 2. IP network / location shift & rapid travel check
        String baselineIp = null;
        if (matched != null && matched.getLastIp() != null && !matched.getLastIp().isBlank()) {
            baselineIp = normalizeIp(matched.getLastIp());
        } else if (ctx.lastSuccessfulLogin() != null && ctx.lastSuccessfulLogin().getIpAddress() != null) {
            baselineIp = normalizeIp(ctx.lastSuccessfulLogin().getIpAddress());
        }

        if (normalizedIp != null && baselineIp != null && !normalizedIp.equals(baselineIp) && !sameSubnetPrefix(normalizedIp, baselineIp)) {
            boolean rapidShift = ctx.lastSuccessfulLogin() != null
                    && ctx.lastSuccessfulLogin().getCreatedAt() != null
                    && Duration.between(ctx.lastSuccessfulLogin().getCreatedAt(), Instant.now()).toMinutes() <= 30
                    && !sameBroadPrefix(normalizedIp, baselineIp);
            if (rapidShift) {
                factors.add(new RiskFactor(
                        "RAPID_LOCATION_SHIFT",
                        35,
                        "HIGH",
                        "Unfamiliar network (" + maskIpForAudit(normalizedIp) + ") detected shortly after sign-in from "
                                + maskIpForAudit(baselineIp) + "."
                ));
            } else {
                factors.add(new RiskFactor(
                        "LOCATION_OR_IP_SHIFT",
                        25,
                        "MEDIUM",
                        "Source IP network shifted from previously observed baseline (" + maskIpForAudit(baselineIp)
                                + " -> " + maskIpForAudit(normalizedIp) + ")."
                ));
            }
        }

        // 3. Client OS/browser environment drift on known device fingerprint
        if (matched != null && matched.getOperatingSystem() != null && !matched.getOperatingSystem().isBlank()
                && !"Desktop / Mobile".equals(matched.getOperatingSystem())
                && !"Unknown".equals(operatingSystem)
                && !matched.getOperatingSystem().equalsIgnoreCase(operatingSystem)) {
            factors.add(new RiskFactor(
                    "DEVICE_ENVIRONMENT_DRIFT",
                    15,
                    "MEDIUM",
                    "Operating system changed for device fingerprint (" + matched.getOperatingSystem() + " -> " + operatingSystem + ")."
            ));
        }

        // 4. Repeated authentication failure velocity
        long effectiveUserFailures = Math.max(
                ctx.recentUserFailures(),
                ctx.user() != null ? ctx.user().getFailedLoginAttempts() : 0
        );
        if (effectiveUserFailures >= 3) {
            factors.add(new RiskFactor(
                    "REPEATED_FAILED_ATTEMPTS",
                    30,
                    "HIGH",
                    effectiveUserFailures + " failed login attempts observed before this sign-in."
            ));
        } else if (effectiveUserFailures >= 1) {
            factors.add(new RiskFactor(
                    "RECENT_FAILED_ATTEMPT",
                    15,
                    "MEDIUM",
                    effectiveUserFailures + " recent failed authentication attempt preceded this request."
            ));
        }

        if (ctx.recentIpFailures() >= 5) {
            factors.add(new RiskFactor(
                    "IP_BRUTE_FORCE_VELOCITY",
                    25,
                    "HIGH",
                    "Elevated failed login velocity detected from the current network IP (" + ctx.recentIpFailures() + " failures)."
            ));
        }

        int score = Math.min(100, factors.stream().mapToInt(RiskFactor::weight).sum());
        String riskLevel = toRiskLevel(score);

        // 5. Policy-based MFA Escalation & Device Trust Decision
        boolean escalateMfa = false;
        String decision = "ALLOW";

        boolean isPasswordMethod = "PASSWORD".equals(method);
        boolean isStrongMfaMethod = "PASSKEY".equals(method) || "FACE_STANDALONE_FUSED".equals(method);

        if (isPasswordMethod && !allowPasswordFallback) {
            escalateMfa = true;
            decision = "PASSWORD_LOGIN_DISABLED";
        } else if ("HIGH_SECURITY".equals(policyMode)) {
            if (isPasswordMethod && (ctx.userHasPasskey() || score >= 25)) {
                escalateMfa = true;
                decision = "STEP_UP_MFA_REQUIRED";
            } else if (deviceRevokedOrUntrusted && score >= 40) {
                escalateMfa = true;
                decision = "DEVICE_REVOKED_OR_BLOCKED";
            }
        } else if ("ADVANCED".equals(policyMode)) {
            if (isPasswordMethod && score >= 45) {
                escalateMfa = true;
                decision = "STEP_UP_MFA_REQUIRED";
            } else if (!isStrongMfaMethod && deviceRevokedOrUntrusted && score >= 50) {
                escalateMfa = true;
                decision = "DEVICE_REVOKED_OR_BLOCKED";
            }
        } else {
            // STANDARD mode: audit & flag suspicious logins without blocking legitimate fallback recovery
            if (score >= 50) {
                decision = "ALLOW_WITH_ALERT";
            }
        }

        boolean trustNewDevice = !deviceRevokedOrUntrusted && (score < 25 || isStrongMfaMethod);

        String factorsSummary = factors.isEmpty()
                ? "NONE: Baseline verified"
                : factors.stream()
                .map(f -> f.code() + "(+" + f.weight() + "): " + f.description())
                .collect(Collectors.joining(" | "));

        return new RiskAssessment(
                score,
                riskLevel,
                decision,
                escalateMfa,
                trustNewDevice,
                normalizedIp,
                location,
                operatingSystem,
                browser,
                List.copyOf(factors),
                factorsSummary,
                policyMode,
                allowPasswordFallback
        );
    }

    public static String toRiskLevel(int score) {
        if (score >= 75) return "CRITICAL";
        if (score >= 50) return "HIGH";
        if (score >= 25) return "MEDIUM";
        return "LOW";
    }

    public static String normalizeIp(String rawIp) {
        if (rawIp == null || rawIp.isBlank()) {
            return null;
        }
        String candidate = rawIp.split(",")[0].trim();
        if ("0:0:0:0:0:0:0:1".equals(candidate) || "::1".equals(candidate)) {
            return "127.0.0.1";
        }
        if (candidate.startsWith("::ffff:")) {
            return candidate.substring(7);
        }
        return candidate;
    }

    public static String resolveApproximateLocation(String normalizedIp) {
        if (normalizedIp == null || normalizedIp.isBlank()) {
            return "Unknown Network";
        }
        if ("127.0.0.1".equals(normalizedIp) || "localhost".equalsIgnoreCase(normalizedIp)) {
            return "Local Loopback (Dev/Trusted Host)";
        }
        try {
            InetAddress addr = InetAddress.getByName(normalizedIp);
            if (addr.isLoopbackAddress()) {
                return "Local Loopback (Dev/Trusted Host)";
            }
            if (addr.isSiteLocalAddress() || addr.isLinkLocalAddress()) {
                return "Private Corporate LAN";
            }
        } catch (Exception ignored) {
            // fall through to formatted network label
        }
        return "External Network (" + maskIpForAudit(normalizedIp) + ")";
    }

    public static String parseOperatingSystem(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return "Unknown";
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        if (ua.contains("windows")) return "Windows";
        if (ua.contains("iphone") || ua.contains("ipad") || ua.contains("ios")) return "iOS";
        if (ua.contains("android")) return "Android";
        if (ua.contains("mac os") || ua.contains("macintosh")) return "macOS";
        if (ua.contains("linux")) return "Linux";
        if (ua.contains("junit") || ua.contains("okhttp") || ua.contains("curl")) return "API Client";
        return "Unknown";
    }

    public static String parseBrowser(String userAgent) {
        if (userAgent == null || userAgent.isBlank()) {
            return "Unknown Client";
        }
        String ua = userAgent.toLowerCase(Locale.ROOT);
        if (ua.contains("edg/")) return "Microsoft Edge";
        if (ua.contains("opr/") || ua.contains("opera")) return "Opera";
        if (ua.contains("chrome/") || ua.contains("chromium")) return "Chrome";
        if (ua.contains("firefox/")) return "Firefox";
        if (ua.contains("safari/") && !ua.contains("chrome/")) return "Safari";
        if (ua.contains("junit") || ua.contains("mockmvc")) return "Automated Client";
        if (ua.contains("curl")) return "cURL";
        return "Web Client";
    }

    private static boolean sameSubnetPrefix(String ipA, String ipB) {
        if (Objects.equals(ipA, ipB)) return true;
        if (ipA == null || ipB == null) return false;
        String[] partsA = ipA.split("\\.");
        String[] partsB = ipB.split("\\.");
        if (partsA.length == 4 && partsB.length == 4) {
            return partsA[0].equals(partsB[0]) && partsA[1].equals(partsB[1]) && partsA[2].equals(partsB[2]);
        }
        return false;
    }

    private static boolean sameBroadPrefix(String ipA, String ipB) {
        if (Objects.equals(ipA, ipB)) return true;
        if (ipA == null || ipB == null) return false;
        String[] partsA = ipA.split("\\.");
        String[] partsB = ipB.split("\\.");
        if (partsA.length == 4 && partsB.length == 4) {
            return partsA[0].equals(partsB[0]) && partsA[1].equals(partsB[1]);
        }
        return false;
    }

    private static String maskIpForAudit(String ip) {
        if (ip == null) return "unknown";
        String[] parts = ip.split("\\.");
        if (parts.length == 4) {
            return parts[0] + "." + parts[1] + "." + parts[2] + ".x";
        }
        return ip;
    }
}
