package uz.umd.id.biometric.pad.stream;

import jakarta.persistence.PersistenceException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;
import uz.umd.id.biometric.pad.PadProviderRegistry;
import uz.umd.id.biometric.pad.stream.Stage43PadDtos.StartStreamChallengeRequest;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.core.tenant.ApiKeyService;
import uz.umd.id.core.tenant.TenantAuthorizationService;
import uz.umd.id.core.tenant.TenantContext;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.Project;
import uz.umd.id.exception.GlobalExceptionHandler.ErrorResponse;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.security.SecurityUser;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Targeted fail-closed verification for Stage 4.3 Finding 1:
 * ensures DB, transaction, membership, or API-key lookup failures reject requests
 * fail-closed (HTTP 503 PROVIDER_UNAVAILABLE) before acquiring any lease or consuming challenges.
 */
class PadStreamControllerFailClosedTest {

    private Stage43PadChallengeAdapter challengeAdapter;
    private DistributedTenantLeaseService leaseService;
    private PassivePadOrchestrator orchestrator;
    private PadProviderRegistry providerRegistry;
    private ModuleRegistryService moduleRegistryService;
    private TenantAuthorizationService tenantAuthorizationService;
    private ApiKeyService apiKeyService;
    private UserRepository userRepository;
    private ProjectRepository projectRepository;
    private PlatformTransactionManager transactionManager;
    private PadStreamController controller;

    private UUID orgId;
    private UUID projectId;
    private UUID userId;
    private Project project;

    @BeforeEach
    void setUp() {
        challengeAdapter = mock(Stage43PadChallengeAdapter.class);
        leaseService = mock(DistributedTenantLeaseService.class);
        orchestrator = mock(PassivePadOrchestrator.class);
        providerRegistry = mock(PadProviderRegistry.class);
        moduleRegistryService = mock(ModuleRegistryService.class);
        tenantAuthorizationService = mock(TenantAuthorizationService.class);
        apiKeyService = mock(ApiKeyService.class);
        userRepository = mock(UserRepository.class);
        projectRepository = mock(ProjectRepository.class);
        transactionManager = mock(PlatformTransactionManager.class);
        when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());

        controller = new PadStreamController(
                challengeAdapter,
                leaseService,
                orchestrator,
                providerRegistry,
                moduleRegistryService,
                tenantAuthorizationService,
                apiKeyService,
                userRepository,
                projectRepository,
                transactionManager,
                8_388_608L,
                8_000L,
                1_500L,
                1_000L);

        orgId = UUID.randomUUID();
        projectId = UUID.randomUUID();
        userId = UUID.randomUUID();

        Organization org = new Organization("FailClosed Org", "fc-org", "PRO");
        org.setId(orgId);
        project = new Project(org, "FailClosed Project", "fc-proj", "PRODUCTION");
        project.setId(projectId);

        SecurityUser principal = mock(SecurityUser.class);
        when(principal.getId()).thenReturn(userId);
        when(principal.getEmail()).thenReturn("fc@umd.uz");
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        controller.shutdown();
    }

    @Test
    void apiKeyLookupFailureFailsClosedWith503BeforeAnyLeaseOrChallenge() {
        when(apiKeyService.verifyApiKey("umdid_live_testkey"))
                .thenThrow(new DataAccessResourceFailureException("Simulated PostgreSQL outage during API-key verification"));

        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("X-API-Key", "umdid_live_testkey");

        ProviderUnavailableException thrown = assertThrows(
                ProviderUnavailableException.class,
                () -> controller.startChallenge(new StartStreamChallengeRequest("s1", true, "v1.0", "IMAGE_JPEG"), req));

        ResponseEntity<ErrorResponse> handled =
                new Stage43PadExceptionHandler().handleProviderUnavailable(thrown);
        assertEquals(503, handled.getStatusCode().value());
        assertEquals("PROVIDER_UNAVAILABLE", handled.getBody().error());

        verifyNoInteractions(leaseService, challengeAdapter, moduleRegistryService, orchestrator);
    }

    @Test
    void principalProjectMembershipLookupFailureFailsClosedWith503OnEvaluate() {
        when(projectRepository.findById(projectId)).thenReturn(Optional.of(project));
        when(userRepository.findByIdAndProjectId(userId, projectId))
                .thenThrow(new PersistenceException("Simulated JPA membership verification timeout"));

        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setContentType(PadStreamController.CONTENT_TYPE_STREAM_BURST_V1);
        req.setContent("stream".getBytes(StandardCharsets.UTF_8));
        req.addHeader("X-Project-ID", projectId.toString());

        ProviderUnavailableException thrown = assertThrows(
                ProviderUnavailableException.class,
                () -> controller.evaluateStream(req));

        ResponseEntity<ErrorResponse> handled =
                new Stage43PadExceptionHandler().handleProviderUnavailable(thrown);
        assertEquals(503, handled.getStatusCode().value());
        assertEquals("PROVIDER_UNAVAILABLE", handled.getBody().error());

        verifyNoInteractions(leaseService, challengeAdapter, moduleRegistryService, orchestrator);
    }

    @Test
    void transactionManagerOutageFailsClosedWith503WithoutBypass() {
        when(transactionManager.getTransaction(any()))
                .thenThrow(new CannotCreateTransactionException("HikariPool connection acquisition timed out"));

        MockHttpServletRequest req = new MockHttpServletRequest();
        req.addHeader("X-Project-ID", projectId.toString());

        assertThrows(
                ProviderUnavailableException.class,
                () -> controller.getHealth(req));

        verifyNoInteractions(leaseService, challengeAdapter, moduleRegistryService, orchestrator);
    }
}
