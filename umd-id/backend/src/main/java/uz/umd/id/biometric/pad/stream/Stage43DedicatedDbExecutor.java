package uz.umd.id.biometric.pad.stream;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Objects;
import java.util.function.Consumer;

/**
 * Isolated Stage 4.3 database execution pool &amp; {@code REQUIRES_NEW} transaction helper.
 * <p>
 * Encapsulates a dedicated {@link HikariDataSource} ({@code Stage43HikariPool}) without registering
 * an extra top-level {@link javax.sql.DataSource} or {@link org.springframework.transaction.PlatformTransactionManager}
 * bean, ensuring zero contention or interference with frozen primary Auth/Passkey pools.
 */
@Component
public class Stage43DedicatedDbExecutor {

    private final HikariDataSource dataSource;
    private final NamedParameterJdbcTemplate jdbcTemplate;
    private final TransactionTemplate requiresNewTx;

    public Stage43DedicatedDbExecutor(
            @Value("${spring.datasource.url}") String jdbcUrl,
            @Value("${spring.datasource.username}") String username,
            @Value("${spring.datasource.password:}") String password,
            @Value("${spring.datasource.driver-class-name:org.postgresql.Driver}") String driverClassName,
            @Value("${stage43.pad.datasource.maximum-pool-size:10}") int maxPoolSize,
            @Value("${stage43.pad.datasource.minimum-idle:2}") int minIdle,
            @Value("${stage43.pad.datasource.connection-timeout-ms:500}") long connectionTimeoutMs,
            @Value("${stage43.pad.datasource.validation-timeout-ms:400}") long validationTimeoutMs,
            @Value("${stage43.pad.datasource.idle-timeout-ms:60000}") long idleTimeoutMs,
            @Value("${stage43.pad.datasource.max-lifetime-ms:300000}") long maxLifetimeMs,
            @Value("${stage43.pad.datasource.leak-detection-threshold-ms:15000}") long leakDetectionThresholdMs,
            @Value("${stage43.pad.datasource.socket-timeout-seconds:1}") int socketTimeoutSeconds,
            @Value("${stage43.pad.datasource.connect-timeout-seconds:1}") int connectTimeoutSeconds,
            @Value("${stage43.pad.datasource.statement-timeout-ms:500}") long statementTimeoutMs) {
        HikariConfig config = new HikariConfig();
        config.setPoolName("Stage43HikariPool");
        config.setJdbcUrl(Objects.requireNonNull(jdbcUrl));
        config.setUsername(username);
        config.setPassword(password != null ? password : "");
        config.setDriverClassName(driverClassName);
        config.setMaximumPoolSize(Math.max(1, maxPoolSize));
        config.setMinimumIdle(Math.min(config.getMaximumPoolSize(), Math.max(0, minIdle)));
        config.setConnectionTimeout(Math.max(50L, connectionTimeoutMs));
        config.setValidationTimeout(Math.max(50L, Math.min(config.getConnectionTimeout(), validationTimeoutMs)));
        config.setIdleTimeout(idleTimeoutMs);
        config.setMaxLifetime(maxLifetimeMs);
        if (leakDetectionThresholdMs > 0L) {
            config.setLeakDetectionThreshold(leakDetectionThresholdMs);
        }
        config.addDataSourceProperty("socketTimeout", String.valueOf(Math.max(1, socketTimeoutSeconds)));
        config.addDataSourceProperty("connectTimeout", String.valueOf(Math.max(1, connectTimeoutSeconds)));
        config.setConnectionInitSql("SET statement_timeout = " + Math.max(50L, statementTimeoutMs));

        this.dataSource = new HikariDataSource(config);
        this.jdbcTemplate = new NamedParameterJdbcTemplate(this.dataSource);
        DataSourceTransactionManager txManager = new DataSourceTransactionManager(this.dataSource);
        TransactionTemplate tt = new TransactionTemplate(txManager);
        tt.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.requiresNewTx = tt;
    }

    public NamedParameterJdbcTemplate jdbcTemplate() {
        return jdbcTemplate;
    }

    public <T> T executeRequiresNew(TransactionCallback<T> action) {
        return requiresNewTx.execute(action);
    }

    public void executeRequiresNewWithoutResult(Consumer<org.springframework.transaction.TransactionStatus> action) {
        requiresNewTx.executeWithoutResult(action::accept);
    }

    public HikariDataSource getDataSourceForDiagnostics() {
        return dataSource;
    }

    @PreDestroy
    public void shutdown() {
        if (!dataSource.isClosed()) {
            dataSource.close();
        }
    }
}
