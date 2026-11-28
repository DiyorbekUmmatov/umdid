package uz.umd.id.user;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import uz.umd.id.auth.AuthService;
import uz.umd.id.dto.AuthRequests.UpdateProfileRequest;
import uz.umd.id.dto.AuthResponses.UserDto;
import uz.umd.id.entity.User;
import uz.umd.id.entity.UserProfile;
import uz.umd.id.exception.ResourceNotFoundException;
import uz.umd.id.repository.UserProfileRepository;
import uz.umd.id.repository.UserRepository;

import java.util.UUID;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final UserProfileRepository profileRepository;
    private final AuthService authService;

    public UserService(
            UserRepository userRepository,
            UserProfileRepository profileRepository,
            AuthService authService) {
        this.userRepository = userRepository;
        this.profileRepository = profileRepository;
        this.authService = authService;
    }

    @Transactional(readOnly = true)
    public UserDto getCurrentUser(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        return authService.buildUserDto(user);
    }

    @Transactional
    public UserDto updateProfile(UUID userId, UpdateProfileRequest request) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        UserProfile profile = profileRepository.findByUserId(userId)
                .orElseGet(() -> new UserProfile(user, "", "", "uz"));

        if (request.firstName() != null && !request.firstName().isBlank()) {
            profile.setFirstName(request.firstName().trim());
        }
        if (request.lastName() != null && !request.lastName().isBlank()) {
            profile.setLastName(request.lastName().trim());
        }
        if (request.preferredLanguage() != null && !request.preferredLanguage().isBlank()) {
            profile.setPreferredLanguage(request.preferredLanguage().trim());
        }
        if (request.timezone() != null && !request.timezone().isBlank()) {
            profile.setTimezone(request.timezone().trim());
        }

        profileRepository.save(profile);
        return authService.buildUserDto(user);
    }

    @Transactional
    public void deleteAccount(UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        user.setStatus("DELETED");
        user.setEmail("deleted_" + user.getId() + "@umd.deleted");
        user.setPhoneNumber(null);
        userRepository.save(user);
    }
}
