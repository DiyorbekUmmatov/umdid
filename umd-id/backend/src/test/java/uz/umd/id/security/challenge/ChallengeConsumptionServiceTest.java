package uz.umd.id.security.challenge;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.repository.AuthChallengeRepository;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class ChallengeConsumptionServiceTest {

    private AuthChallengeRepository challengeRepository;
    private ChallengeConsumptionService consumptionService;

    private final UUID challengeId = UUID.randomUUID();
    private final UUID tenantId = UUID.randomUUID();
    private final UUID projectId = UUID.randomUUID();
    private final UUID userId = UUID.randomUUID();
    private final String ceremonyType = "FACE_AUTH";
    private final String sessionId = "sess-iso-test-123";
    private final String origin = "http://localhost:3000";
    private final String rpId = "localhost";
    private final String context = "SEC02_ACTIVE_LIVENESS_PAD_CONSUMPTION";

    @BeforeEach
    void setUp() {
        challengeRepository = mock(AuthChallengeRepository.class);
        consumptionService = new ChallengeConsumptionService(challengeRepository);
    }

    @Test
    @DisplayName("Transactional Isolation: Method MUST declare Propagation.REQUIRES_NEW for independent transaction")
    void testMethodDeclaresRequiresNewPropagation() throws NoSuchMethodException {
        Method method9 = ChallengeConsumptionService.class.getMethod(
                "consumeInIndependentTransaction",
                UUID.class, UUID.class, UUID.class, UUID.class, String.class, String.class, String.class, String.class, String.class
        );

        Transactional transactional9 = method9.getAnnotation(Transactional.class);
        assertNotNull(transactional9, "consumeInIndependentTransaction (9 args) must be annotated with @Transactional");
        assertEquals(Propagation.REQUIRES_NEW, transactional9.propagation(),
                "Propagation MUST be REQUIRES_NEW to isolate challenge consumption from caller rollbacks");

        Method method7 = ChallengeConsumptionService.class.getMethod(
                "consumeInIndependentTransaction",
                UUID.class, UUID.class, UUID.class, UUID.class, String.class, String.class, String.class
        );

        Transactional transactional7 = method7.getAnnotation(Transactional.class);
        assertNotNull(transactional7, "consumeInIndependentTransaction (7 args) must be annotated with @Transactional");
        assertEquals(Propagation.REQUIRES_NEW, transactional7.propagation(),
                "Propagation MUST be REQUIRES_NEW to isolate challenge consumption from caller rollbacks");

        Method legacyMethod = ChallengeConsumptionService.class.getMethod(
                "consumeLegacyInIndependentTransaction",
                UUID.class, UUID.class, String.class
        );
        Transactional legacyTransactional = legacyMethod.getAnnotation(Transactional.class);
        assertNotNull(legacyTransactional, "consumeLegacyInIndependentTransaction must be annotated with @Transactional");
        assertEquals(Propagation.REQUIRES_NEW, legacyTransactional.propagation(),
                "Legacy consumption propagation MUST also be REQUIRES_NEW");
    }

    @Test
    @DisplayName("Autonomous Consumption: Successfully updates challenge in independent transaction")
    void testAutonomousConsumptionSuccess() {
        when(challengeRepository.consumeChallengeAutonomous(
                eq(challengeId), eq(tenantId), eq(projectId), eq(userId), eq(ceremonyType), eq(sessionId), eq(origin), eq(rpId), eq(context)
        )).thenReturn(1);

        Instant consumedAt = consumptionService.consumeInIndependentTransaction(
                challengeId, tenantId, projectId, userId, ceremonyType, sessionId, origin, rpId, context
        );

        assertNotNull(consumedAt, "Must return non-null consumption timestamp");
        verify(challengeRepository, times(1)).consumeChallengeAutonomous(
                challengeId, tenantId, projectId, userId, ceremonyType, sessionId, origin, rpId, context
        );
    }

    @Test
    @DisplayName("Replay/Concurrency Defense: 0 rows updated throws BadRequestException")
    void testZeroRowsUpdatedThrowsBadRequestException() {
        // Simulates concurrent request or already expired challenge (0 rows affected in PostgreSQL)
        when(challengeRepository.consumeChallengeAutonomous(any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(0);

        BadRequestException ex = assertThrows(BadRequestException.class, () ->
                consumptionService.consumeInIndependentTransaction(
                        challengeId, tenantId, projectId, userId, ceremonyType, sessionId, origin, rpId, context
                )
        );

        assertTrue(ex.getMessage().contains("already consumed"), "Exception message should indicate challenge already consumed or expired");
    }

    @Test
    @DisplayName("Context Predicates: Atomic validation passes all context bindings to SQL query")
    void testContextPredicatesPassedToRepository() {
        when(challengeRepository.consumeChallengeAutonomous(any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(1);

        consumptionService.consumeInIndependentTransaction(
                challengeId, tenantId, projectId, userId, ceremonyType, sessionId, origin, rpId, context
        );

        ArgumentCaptor<UUID> idCaptor = ArgumentCaptor.forClass(UUID.class);
        ArgumentCaptor<UUID> tenantCaptor = ArgumentCaptor.forClass(UUID.class);
        ArgumentCaptor<UUID> projectCaptor = ArgumentCaptor.forClass(UUID.class);
        ArgumentCaptor<UUID> userCaptor = ArgumentCaptor.forClass(UUID.class);
        ArgumentCaptor<String> ceremonyCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> sessionCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> originCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> rpIdCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> contextCaptor = ArgumentCaptor.forClass(String.class);

        verify(challengeRepository).consumeChallengeAutonomous(
                idCaptor.capture(),
                tenantCaptor.capture(),
                projectCaptor.capture(),
                userCaptor.capture(),
                ceremonyCaptor.capture(),
                sessionCaptor.capture(),
                originCaptor.capture(),
                rpIdCaptor.capture(),
                contextCaptor.capture()
        );

        assertEquals(challengeId, idCaptor.getValue());
        assertEquals(tenantId, tenantCaptor.getValue());
        assertEquals(projectId, projectCaptor.getValue());
        assertEquals(userId, userCaptor.getValue());
        assertEquals(ceremonyType, ceremonyCaptor.getValue());
        assertEquals(sessionId, sessionCaptor.getValue());
        assertEquals(origin, originCaptor.getValue());
        assertEquals(rpId, rpIdCaptor.getValue());
        assertEquals(context, contextCaptor.getValue());
    }

    @Test
    @DisplayName("Null Parameters: Null mandatory parameters throw NullPointerException")
    void testNullParametersThrowNpe() {
        assertThrows(NullPointerException.class, () ->
                consumptionService.consumeInIndependentTransaction(
                        null, tenantId, projectId, userId, ceremonyType, sessionId, origin, rpId, context
                )
        );

        assertThrows(NullPointerException.class, () ->
                consumptionService.consumeInIndependentTransaction(
                        challengeId, tenantId, null, userId, ceremonyType, sessionId, origin, rpId, context
                )
        );

        assertThrows(NullPointerException.class, () ->
                consumptionService.consumeInIndependentTransaction(
                        challengeId, tenantId, projectId, null, ceremonyType, sessionId, origin, rpId, context
                )
        );
    }

    @Test
    @DisplayName("Review A: Deprecated 7-parameter overload MUST fail closed with BadRequestException")
    void testDeprecated7ParamOverloadFailsClosed() {
        BadRequestException ex = assertThrows(BadRequestException.class, () ->
                consumptionService.consumeInIndependentTransaction(
                        challengeId, tenantId, projectId, userId, ceremonyType, sessionId, context
                )
        );
        assertTrue(ex.getMessage().contains("prohibited for authentication ceremonies"),
                "7-parameter overload must fail closed");
    }

    @Test
    @DisplayName("Legacy Consumption: Successfully consumes legacy token with REQUIRES_NEW")
    void testLegacyConsumptionSuccess() {
        when(challengeRepository.consumeChallengeAtomically(eq(challengeId), eq(projectId), any(), any(), eq(context)))
                .thenReturn(1);

        Instant consumed = consumptionService.consumeLegacyInIndependentTransaction(challengeId, projectId, context);
        assertNotNull(consumed);
        verify(challengeRepository, times(1)).consumeChallengeAtomically(eq(challengeId), eq(projectId), any(), any(), eq(context));
    }

    @Test
    @DisplayName("Legacy Consumption Replay: 0 rows updated throws BadRequestException")
    void testLegacyConsumptionFailure() {
        when(challengeRepository.consumeChallengeAtomically(eq(challengeId), eq(projectId), any(), any(), eq(context)))
                .thenReturn(0);

        assertThrows(BadRequestException.class, () ->
                consumptionService.consumeLegacyInIndependentTransaction(challengeId, projectId, context)
        );
    }
}
