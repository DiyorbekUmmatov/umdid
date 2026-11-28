package uz.umd.id.core.tenant;

import java.util.Collections;
import java.util.Set;
import java.util.UUID;

public final class TenantContext {

    private static final ThreadLocal<TenantInfo> CURRENT_TENANT = new ThreadLocal<>();

    private TenantContext() {}

    public record TenantInfo(
            UUID organizationId,
            UUID projectId,
            UUID userId,
            Set<String> roles,
            String clientId
    ) {
        public static TenantInfo of(UUID organizationId, UUID projectId, UUID userId, Set<String> roles, String clientId) {
            return new TenantInfo(organizationId, projectId, userId, roles != null ? roles : Collections.emptySet(), clientId);
        }
    }

    public static void set(TenantInfo info) {
        CURRENT_TENANT.set(info);
    }

    public static void setOrganizationId(UUID organizationId) {
        TenantInfo current = CURRENT_TENANT.get();
        CURRENT_TENANT.set(new TenantInfo(organizationId, current != null ? current.projectId() : null, current != null ? current.userId() : null, current != null ? current.roles() : Collections.emptySet(), current != null ? current.clientId() : null));
    }

    public static void setProjectId(UUID projectId) {
        TenantInfo current = CURRENT_TENANT.get();
        CURRENT_TENANT.set(new TenantInfo(current != null ? current.organizationId() : null, projectId, current != null ? current.userId() : null, current != null ? current.roles() : Collections.emptySet(), current != null ? current.clientId() : null));
    }

    public static TenantInfo get() {
        return CURRENT_TENANT.get();
    }

    public static UUID getProjectId() {
        TenantInfo info = CURRENT_TENANT.get();
        return info != null ? info.projectId() : null;
    }

    public static UUID getOrganizationId() {
        TenantInfo info = CURRENT_TENANT.get();
        return info != null ? info.organizationId() : null;
    }

    public static void clear() {
        CURRENT_TENANT.remove();
    }
}
