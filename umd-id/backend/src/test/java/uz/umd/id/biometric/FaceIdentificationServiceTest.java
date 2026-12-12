package uz.umd.id.biometric;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.faceservice.FaceServiceClient;
import uz.umd.id.biometric.faceservice.FaceServiceClient.IdentifyResult;
import uz.umd.id.biometric.faceservice.FaceServiceClient.PoseChallenge;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.dto.FaceDtos.FaceFrame;
import uz.umd.id.dto.FaceDtos.FaceIdentifyCompleteRequest;
import uz.umd.id.entity.AuthenticationPolicy;
import uz.umd.id.entity.FaceProfile;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.FaceCaptureException;
import uz.umd.id.repository.AuthenticationPolicyRepository;
import uz.umd.id.repository.FaceProfileRepository;
import uz.umd.id.repository.SecurityEventRepository;
import uz.umd.id.repository.UserRepository;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Sign-in without an email: who gets in, and what happens when the gallery is not loaded. */
class FaceIdentificationServiceTest {

    private final FaceBiometricService faceService = mock(FaceBiometricService.class);
    private final FaceServiceClient client = mock(FaceServiceClient.class);
    private final FaceProfileRepository profiles = mock(FaceProfileRepository.class);
    private final UserRepository users = mock(UserRepository.class);
    private final AuthenticationPolicyRepository policies = mock(AuthenticationPolicyRepository.class);
    private final SecurityEventRepository events = mock(SecurityEventRepository.class);
    private final Project project = new Project();
    private final AuthenticationPolicy policy = new AuthenticationPolicy();
    private final User owner = new User();
    private final FaceProfile profile = new FaceProfile();
    private FaceIdentificationService service;

    private static final FaceIdentifyCompleteRequest REQUEST = new FaceIdentifyCompleteRequest(
            "challenge-0123456789", List.of(new FaceFrame(0, "abc")), "device");

    @BeforeEach
    void setUp() {
        project.setId(UUID.randomUUID());
        owner.setId(UUID.randomUUID());
        profile.setId(UUID.randomUUID());
        profile.setUser(owner);
        profile.setUpdatedAt(Instant.parse("2026-12-06T09:00:00Z"));
        policy.setAllowFaceStandalone(true);
        when(faceService.currentProject()).thenReturn(project);
        when(client.isEnabled()).thenReturn(true);
        when(policies.findByProjectId(project.getId())).thenReturn(Optional.of(policy));
        when(profiles.findByProjectIdAndRevokedAtIsNullAndModelVersion(project.getId(), FaceServiceClient.EMBEDDING_MODEL))
                .thenReturn(List.of(profile));
        when(users.findById(owner.getId())).thenReturn(Optional.of(owner));
        when(faceService.decryptServiceTemplates(project, profile)).thenReturn(List.of(new double[128]));
        service = new FaceIdentificationService(faceService, client, profiles, users, policies,
                mock(ModuleRegistryService.class), events,
                Clock.fixed(Instant.parse("2026-12-06T10:00:00Z"), ZoneOffset.UTC));
    }

    private void answer(IdentifyResult result) {
        when(client.identify(anyString(), anyString(), anyString(), any())).thenReturn(Optional.of(result));
    }

    private static void assertCode(Runnable call, String code) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(FaceCaptureException.class,
                e -> assertThat(e.getCode()).isEqualTo(code));
    }

    @Test
    void aRecognisedFaceSignsInItsOwner() {
        answer(new IdentifyResult("MATCH", owner.getId().toString(), 0.71, null, null));
        assertThat(service.identify(REQUEST, "1.2.3.4", "ua")).isSameAs(owner);
        verify(client, never()).replaceGallery(anyString(), anyString(), anyMap());
    }

    @Test
    void aMissingGalleryIsLoadedAndTheSameCaptureIsSearchedAgain() {
        when(client.identify(anyString(), anyString(), anyString(), any()))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(new IdentifyResult("MATCH", owner.getId().toString(), 0.7, null, null)));
        assertThat(service.identify(REQUEST, "1.2.3.4", "ua")).isSameAs(owner);
        verify(client).replaceGallery(eq("project-" + project.getId()), anyString(), anyMap());
        verify(client, times(2)).identify(anyString(), anyString(), eq(REQUEST.poseChallengeId()), any());
    }

    @Test
    void unknownAndAmbiguousFacesAreNotLetIn() {
        answer(new IdentifyResult("NO_MATCH", null, 0.31, null, null));
        assertCode(() -> service.identify(REQUEST, "1.2.3.4", "ua"), FaceCaptureException.NOT_RECOGNIZED);
        answer(new IdentifyResult("AMBIGUOUS", null, 0.6, null, null));
        assertCode(() -> service.identify(REQUEST, "1.2.3.4", "ua"), FaceCaptureException.NOT_RECOGNIZED);
    }

    @Test
    void aPhotoIsReportedAsLivenessFailure() {
        answer(new IdentifyResult("LIVENESS_FAILED", null, null, null, null));
        assertCode(() -> service.identify(REQUEST, "1.2.3.4", "ua"), FaceCaptureException.LIVENESS_FAILED);
    }

    @Test
    void aMissedMovementAsksForAnotherTry() {
        answer(new IdentifyResult("RETRY", null, null, "POSE_NOT_REACHED", 1));
        assertCode(() -> service.identify(REQUEST, "1.2.3.4", "ua"), FaceCaptureException.RETRY);
    }

    @Test
    void itIsOffUnlessTheProjectAllowsFaceOnlySignIn() {
        policy.setAllowFaceStandalone(false);
        assertCode(() -> service.start("1.2.3.4"), FaceCaptureException.SIGNIN_DISABLED);
        verify(client, never()).challenge(anyString());
    }

    @Test
    void repeatedFailuresFromOneAddressAreThrottled() {
        answer(new IdentifyResult("NO_MATCH", null, 0.2, null, null));
        for (int i = 0; i < FaceIdentificationService.MAX_FAILURES; i++) {
            assertCode(() -> service.identify(REQUEST, "6.6.6.6", "ua"), FaceCaptureException.NOT_RECOGNIZED);
        }
        assertCode(() -> service.start("6.6.6.6"), FaceCaptureException.TOO_MANY_ATTEMPTS);
        // Someone else is not affected.
        when(client.challenge("quick")).thenReturn(new PoseChallenge("c", List.of("CENTER"), 60));
        assertThat(service.start("7.7.7.7").poseChallengeId()).isEqualTo("c");
    }

    @Test
    void theGalleryRevisionChangesWithTheEnrolledProfiles() {
        String before = FaceIdentificationService.revision(List.of(profile));
        profile.setUpdatedAt(Instant.parse("2026-12-06T09:30:00Z"));
        assertThat(FaceIdentificationService.revision(List.of(profile))).isNotEqualTo(before);
    }
}
