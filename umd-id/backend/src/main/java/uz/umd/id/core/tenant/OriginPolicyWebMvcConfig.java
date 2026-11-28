package uz.umd.id.core.tenant;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Registers tenant {@code project_origins} enforcement on client authentication and biometric routes.
 */
@Configuration
public class OriginPolicyWebMvcConfig implements WebMvcConfigurer {

    private final ProjectOriginEnforcementInterceptor originInterceptor;

    public OriginPolicyWebMvcConfig(ProjectOriginEnforcementInterceptor originInterceptor) {
        this.originInterceptor = originInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(originInterceptor)
                .addPathPatterns("/api/v1/auth/**", "/api/v1/passkeys/**", "/api/v1/face/**", "/api/v1/pad/stream/**");
    }
}
