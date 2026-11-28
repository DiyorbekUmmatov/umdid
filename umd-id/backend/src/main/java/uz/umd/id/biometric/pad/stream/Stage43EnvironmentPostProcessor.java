package uz.umd.id.biometric.pad.stream;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;

import java.io.IOException;
import java.util.List;

/**
 * Loads {@code classpath:application-stage43.yml} with lowest default precedence so Gate 0
 * Stage 4.3 HTTP, Tomcat, JDBC, Hikari, and lease bounds apply automatically without editing
 * frozen {@code application.yml}, while preserving test/environment overrides cleanly.
 */
public class Stage43EnvironmentPostProcessor implements EnvironmentPostProcessor {

    private static final String RESOURCE_PATH = "application-stage43.yml";
    private final YamlPropertySourceLoader loader = new YamlPropertySourceLoader();

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        Resource resource = new ClassPathResource(RESOURCE_PATH);
        if (!resource.exists()) {
            return;
        }
        try {
            List<PropertySource<?>> loaded = loader.load("stage43Defaults", resource);
            for (PropertySource<?> ps : loaded) {
                environment.getPropertySources().addLast(ps);
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to load Stage 4.3 configuration: " + RESOURCE_PATH, ex);
        }
    }
}
