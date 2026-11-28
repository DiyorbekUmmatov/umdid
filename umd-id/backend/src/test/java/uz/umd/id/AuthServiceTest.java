package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import uz.umd.id.audit.AuditService;
import uz.umd.id.auth.AuthService;
import uz.umd.id.dto.AuthRequests.RegisterRequest;
import uz.umd.id.dto.AuthResponses.RegistrationResponse;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.repository.*;
import uz.umd.id.util.JwtUtils;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

class AuthServiceTest {

    private AuthService authService;
    private UserRepository userRepository;
    private UserProfileRepository profileRepository;
    private AuthSessionRepository sessionRepository;
    private RefreshTokenRepository refreshTokenRepository;
    private TrustedDeviceRepository trustedDeviceRepository;
    private ConsentRecordRepository consentRepository;
    private EmailVerificationTokenRepository emailVerificationTokenRepository;
    private PasswordResetTokenRepository passwordResetTokenRepository;
    private PasskeyCredentialRepository passkeyRepository;
    private FaceProfileRepository faceProfileRepository;
    private ProjectRepository projectRepository;
    private AuditService auditService;
    private JwtUtils jwtUtils;

    @BeforeEach
    void setUp() {
        userRepository = Mockito.mock(UserRepository.class);
        profileRepository = Mockito.mock(UserProfileRepository.class);
        sessionRepository = Mockito.mock(AuthSessionRepository.class);
        refreshTokenRepository = Mockito.mock(RefreshTokenRepository.class);
        trustedDeviceRepository = Mockito.mock(TrustedDeviceRepository.class);
        consentRepository = Mockito.mock(ConsentRecordRepository.class);
        emailVerificationTokenRepository = Mockito.mock(EmailVerificationTokenRepository.class);
        passwordResetTokenRepository = Mockito.mock(PasswordResetTokenRepository.class);
        passkeyRepository = Mockito.mock(PasskeyCredentialRepository.class);
        faceProfileRepository = Mockito.mock(FaceProfileRepository.class);
        projectRepository = Mockito.mock(ProjectRepository.class);
        auditService = Mockito.mock(AuditService.class);
        jwtUtils = new JwtUtils("404E635266556A586E3272357538782F413F4428472B4B6250645367566B5970", 900000);

        Project defaultProj = new Project();
        defaultProj.setId(UUID.fromString("00000000-0000-0000-0000-000000000002"));
        when(projectRepository.findById(any())).thenReturn(Optional.of(defaultProj));

        authService = new AuthService(
                userRepository,
                profileRepository,
                sessionRepository,
                refreshTokenRepository,
                trustedDeviceRepository,
                consentRepository,
                emailVerificationTokenRepository,
                passwordResetTokenRepository,
                passkeyRepository,
                faceProfileRepository,
                projectRepository,
                new BCryptPasswordEncoder(10),
                jwtUtils,
                auditService,
                true,
                604800000L
        );
    }

    @Test
    @DisplayName("Registration succeeds when valid payload and consent provided")
    void testSuccessfulRegistration() {
        RegisterRequest req = new RegisterRequest(
                "Aziz",
                "Karimov",
                "aziz@example.uz",
                "+998901234567",
                "Password123!@",
                "Password123!@",
                true,
                "uz"
        );

        when(userRepository.existsByEmail("aziz@example.uz")).thenReturn(false);
        when(userRepository.existsByPhoneNumber("+998901234567")).thenReturn(false);
        when(userRepository.save(any(User.class))).thenAnswer(i -> {
            User u = i.getArgument(0);
            u.setId(UUID.randomUUID());
            return u;
        });

        RegistrationResponse resp = authService.register(req, "127.0.0.1", "JUnit-Agent");
        assertNotNull(resp);
        assertEquals("aziz@example.uz", resp.email());
        assertNotNull(resp.userId());
    }

    @Test
    @DisplayName("Registration fails when terms consent is omitted")
    void testRegistrationFailsWithoutConsent() {
        RegisterRequest req = new RegisterRequest(
                "Aziz",
                "Karimov",
                "aziz@example.uz",
                "+998901234567",
                "Password123!@",
                "Password123!@",
                false, // No consent
                "uz"
        );

        assertThrows(BadRequestException.class, () -> authService.register(req, "127.0.0.1", "JUnit-Agent"));
    }

    @Test
    @DisplayName("Registration fails when passwords do not match")
    void testRegistrationFailsMismatchedPasswords() {
        RegisterRequest req = new RegisterRequest(
                "Aziz",
                "Karimov",
                "aziz@example.uz",
                "+998901234567",
                "Password123!@",
                "DifferentPassword123!@",
                true,
                "uz"
        );

        assertThrows(BadRequestException.class, () -> authService.register(req, "127.0.0.1", "JUnit-Agent"));
    }
}
