package uz.umd.id.core.tenant;

import jakarta.persistence.PersistenceException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;
import org.springframework.web.filter.OncePerRequestFilter;
import uz.umd.id.entity.OrganizationMember;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.ProjectCredential;
import uz.umd.id.repository.OrganizationMemberRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.security.SecurityUser;
import uz.umd.id.security.SecurityUtils;

import java.io.IOException;
import java.util.Collections;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Component
public class TenantSecurityFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(TenantSecurityFilter.class);

    public static final String HEADER_PROJECT_ID = "X-Project-ID";
    public static final String HEADER_API_KEY = "X-API-Key";
    public static final UUID DEFAULT_PROJECT_ID = UUID.fromString("00000000-0000-0000-0000-000000000002");
    public static final UUID DEFAULT_ORG_ID = UUID.fromString("00000000-0000-0000-0000-000000000001");

    private final ProjectRepository projectRepository;
    private final ApiKeyService apiKeyService;
    private final OrganizationMemberRepository memberRepository;

    public TenantSecurityFilter(
            ProjectRepository projectRepository,
            ApiKeyService apiKeyService,
            OrganizationMemberRepository memberRepository) {
        this.projectRepository = projectRepository;
        this.apiKeyService = apiKeyService;
        this.memberRepository = memberRepository;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        try {
            try {
                resolveTenant(request);
            } catch (DataAccessException | TransactionException | PersistenceException ex) {
                log.warn("TenantSecurityFilter fail-closed on persistence failure ({})", ex.getClass().getSimpleName());
                response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
                response.setContentType("application/json");
                response.getWriter().write(
                        "{\"status\":503,\"error\":\"PROVIDER_UNAVAILABLE\",\"message\":\"Authoritative tenant verification unavailable; failed closed\"}");
                return;
            }
            filterChain.doFilter(request, response);
        } finally {
            TenantContext.clear();
        }
    }

    private void resolveTenant(HttpServletRequest request) {
        String apiKeyHeader = request.getHeader(HEADER_API_KEY);
        String projectIdHeader = request.getHeader(HEADER_PROJECT_ID);

        UUID resolvedProjectId = null;
        UUID resolvedOrgId = null;
        String clientId = null;
        Set<String> roles = Collections.emptySet();
        UUID userId = null;

        // Try to get authenticated user from SecurityContext
        try {
            SecurityUser currentUser = SecurityUtils.getCurrentUser();
            if (currentUser != null) {
                userId = currentUser.getId();
            }
        } catch (Exception ignored) {}

        // Priority 1: X-API-Key header
        if (apiKeyHeader != null && !apiKeyHeader.isBlank()) {
            Optional<ProjectCredential> credOpt = apiKeyService.verifyApiKey(apiKeyHeader);
            if (credOpt.isPresent()) {
                ProjectCredential cred = credOpt.get();
                resolvedProjectId = cred.getProject().getId();
                resolvedOrgId = cred.getProject().getOrganization().getId();
                clientId = cred.getClientId();
                roles = Set.of("API_CLIENT");
            }
        }

        // Priority 2: X-Project-ID header
        if (resolvedProjectId == null && projectIdHeader != null && !projectIdHeader.isBlank()) {
            try {
                UUID pid = UUID.fromString(projectIdHeader.trim());
                Optional<Project> proj = projectRepository.findById(pid);
                if (proj.isPresent()) {
                    resolvedProjectId = proj.get().getId();
                    resolvedOrgId = proj.get().getOrganization().getId();
                }
            } catch (IllegalArgumentException e) {
                // Try finding by identifier slug
                Optional<Project> proj = projectRepository.findByIdentifier(projectIdHeader.trim());
                if (proj.isPresent()) {
                    resolvedProjectId = proj.get().getId();
                    resolvedOrgId = proj.get().getOrganization().getId();
                }
            }
        }

        // Priority 3: Default bootstrap tenant for backward-compatibility
        if (resolvedProjectId == null) {
            resolvedProjectId = DEFAULT_PROJECT_ID;
            resolvedOrgId = DEFAULT_ORG_ID;
        }

        // If user is authenticated, resolve their specific role in this organization
        if (userId != null && resolvedOrgId != null) {
            Optional<OrganizationMember> memberOpt = memberRepository.findByOrganizationIdAndUserId(resolvedOrgId, userId);
            if (memberOpt.isPresent()) {
                roles = Set.of(memberOpt.get().getRole());
            }
        }

        TenantContext.TenantInfo tenantInfo = TenantContext.TenantInfo.of(
                resolvedOrgId,
                resolvedProjectId,
                userId,
                roles,
                clientId
        );
        TenantContext.set(tenantInfo);
    }
}
