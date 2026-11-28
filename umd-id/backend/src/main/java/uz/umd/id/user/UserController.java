package uz.umd.id.user;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import uz.umd.id.dto.AuthRequests.UpdateProfileRequest;
import uz.umd.id.dto.AuthResponses.ApiResponse;
import uz.umd.id.dto.AuthResponses.UserDto;
import uz.umd.id.security.SecurityUser;

@RestController
@RequestMapping("/api/v1/users")
@Tag(name = "User Management", description = "Current user profile retrieval, update, and deletion")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @GetMapping("/me")
    @Operation(summary = "Get current authenticated user profile and security flags")
    public ResponseEntity<ApiResponse<UserDto>> getMe(@AuthenticationPrincipal SecurityUser principal) {
        UserDto user = userService.getCurrentUser(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok("User profile retrieved", user));
    }

    @PatchMapping("/me")
    @Operation(summary = "Update current user profile details")
    public ResponseEntity<ApiResponse<UserDto>> updateMe(
            @AuthenticationPrincipal SecurityUser principal,
            @RequestBody UpdateProfileRequest request) {
        UserDto updated = userService.updateProfile(principal.getId(), request);
        return ResponseEntity.ok(ApiResponse.ok("Profile updated successfully", updated));
    }

    @DeleteMapping("/me")
    @Operation(summary = "Permanently delete account and all biometric associations")
    public ResponseEntity<ApiResponse<String>> deleteMe(@AuthenticationPrincipal SecurityUser principal) {
        userService.deleteAccount(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok("Account deleted successfully", "Account removed"));
    }
}
