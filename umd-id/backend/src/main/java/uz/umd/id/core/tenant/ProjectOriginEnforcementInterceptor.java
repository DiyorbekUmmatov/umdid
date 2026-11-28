package uz.umd.id.core.tenant;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.List;
import java.util.UUID;

/**
 * Enforces registered {@code project_origins} for HTTP {@code Origin} headers on tenant-scoped
 * client authentication, Passkey, Face, and Stream PAD API endpoints.
 * <p>
 * Complements WebAuthn {@code clientDataJSON.origin} verification inside {@code PasskeyService}
 * without interfering with portal management endpoints or modifying frozen {@code WebSecurityConfig}.
 */
@Component
public class ProjectOriginEnforcementInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(ProjectOriginEnforcementInterceptor.class);

    private static final List<String> CLIENT_ORIGIN_SCOPED_PREFIXES = List.of(
            "/api/v1/auth/",
            "/api/v1/passkeys/",
            "/api/v1/face/",
            "/api/v1/pad/stream/"
    );

    private final ProjectOriginPolicyService originPolicyService;

    public ProjectOriginEnforcementInterceptor(ProjectOriginPolicyService originPolicyService) {
        this.originPolicyService = originPolicyService;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        String path = request.getRequestURI();
        if (path == null || !isClientScopedPath(path)) {
            return true;
        }
        String originHeader = request.getHeader("Origin");
        if (originHeader == null || originHeader.isBlank()) {
            return true;
        }
        UUID projectId = TenantContext.getProjectId();
        if (projectId == null) {
            return true;
        }

        if (!originPolicyService.isHttpOriginAuthorized(projectId, originHeader)) {
            log.warn("Blocked unauthorized Origin={} for project={} path={}",
                    sanitizeForLog(originHeader), projectId, path);
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/json");
            response.getWriter().write(
                    "{\"status\":403,\"error\":\"ORIGIN_NOT_ALLOWED\","
                            + "\"message\":\"Request Origin is not registered in project_origins for this project.\"}");
            return false;
        }
        return true;
    }

    private static boolean isClientScopedPath(String path) {
        for (String prefix : CLIENT_ORIGIN_SCOPED_PREFIXES) {
            if (path.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static String sanitizeForLog(String value) {
        return value.replace('\r', '_').replace('\n', '_');
    }
}
