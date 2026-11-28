package uz.umd.id.biometric.pad.stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.SpyBean;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.ApiKeyService;
import uz.umd.id.dto.TenantDtos.ApiKeyCreatedResponse;
import uz.umd.id.entity.EnabledModule;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies that database outages anywhere in the real HTTP authentication/authorization pipeline
 * ({@code TenantSecurityFilter} and {@code PadStreamController}) fail closed with HTTP 503
 * without falling back to default tenants or allocating leases/challenges.
 */
@SpringBootTest
@AutoConfigureMockMvc
class Stage43HttpFilterDbOutageIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private EnabledModuleRepository enabledModuleRepository;
    @Autowired private JwtUtils jwtUtils;
    @Autowired private JdbcTemplate jdbcTemplate;

    @SpyBean private ApiKeyService apiKeyService;
    @SpyBean private UserRepository userRepository;

    private Organization org;
    private Project project;
    private User user;
    private String jwt;
    private ApiKeyCreatedResponse apiKey;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        org = organizationRepository.save(new Organization("DbOutage Org " + tag, "dbo-org-" + tag, "PRO"));
        project = projectRepository.save(new Project(org, "DbOutage Proj", "dbo-proj-" + tag, "DEVELOPMENT"));
        enabledModuleRepository.save(new EnabledModule(project, ModuleRegistryService.MODULE_PAD, "1.0.0", true));
        user = userRepository.save(new User(project, "dbo-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        jwt = jwtUtils.generateAccessToken(user.getId(), user.getEmail());
        apiKey = apiKeyService.createApiKey(project.getId(), "DbOutage Key " + tag);
    }

    @AfterEach
    void tearDown() {
        reset(apiKeyService, userRepository);
        jdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM auth_challenges WHERE tenant_id = ?", org.getId());
        jdbcTemplate.update("DELETE FROM project_credentials WHERE project_id = ?", project.getId());
        userRepository.deleteById(user.getId());
        jdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id = ?", project.getId());
        projectRepository.deleteById(project.getId());
        organizationRepository.deleteById(org.getId());
    }

    @Test
    void apiKeyDbFailureInHttpSecurityFilterFailsClosedWith503WithoutFallback() throws Exception {
        doThrow(new DataAccessResourceFailureException("Simulated PG outage in TenantSecurityFilter"))
                .when(apiKeyService).verifyApiKey(apiKey.rawSecretKey());

        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-API-Key", apiKey.rawSecretKey())
                        .header("X-Project-ID", project.getId().toString())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("PROVIDER_UNAVAILABLE"));

        assertZeroLeasesAndCeremonies();
    }

    @Test
    void userMembershipDbFailureInControllerOverRealHttpFailsClosedWith503() throws Exception {
        doThrow(new DataAccessResourceFailureException("Simulated PG outage in PadStreamController"))
                .when(userRepository).findByIdAndProjectId(user.getId(), project.getId());

        mockMvc.perform(post("/api/v1/pad/stream/challenge/start")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-API-Key", apiKey.rawSecretKey())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consentGranted\":true}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("PROVIDER_UNAVAILABLE"));

        assertZeroLeasesAndCeremonies();
    }

    private void assertZeroLeasesAndCeremonies() {
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT count(*) FROM pad_stream_concurrency_leases WHERE tenant_id = ?", Integer.class, org.getId()));
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT count(*) FROM pad_stream_ceremonies WHERE tenant_id = ?", Integer.class, org.getId()));
        assertEquals(0, jdbcTemplate.queryForObject(
                "SELECT count(*) FROM auth_challenges WHERE tenant_id = ?", Integer.class, org.getId()));
    }
}
