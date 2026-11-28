package uz.umd.id.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public final class AuthRequests {

    private AuthRequests() {}

    public record RegisterRequest(
            @NotBlank(message = "First name is required")
            @Size(min = 2, max = 50, message = "First name must be between 2 and 50 characters")
            String firstName,

            @NotBlank(message = "Last name is required")
            @Size(min = 2, max = 50, message = "Last name must be between 2 and 50 characters")
            String lastName,

            @NotBlank(message = "Email is required")
            @Email(message = "Please provide a valid email address")
            String email,

            @Pattern(regexp = "^\\+?[1-9]\\d{6,14}$", message = "Phone number must be valid international format (e.g. +998901234567)")
            String phoneNumber,

            @NotBlank(message = "Password is required")
            @Size(min = 8, max = 100, message = "Password must be at least 8 characters long")
            String password,

            @NotBlank(message = "Confirm password is required")
            String confirmPassword,

            boolean consentTerms,

            String preferredLanguage
    ) {}

    public record LoginRequest(
            @NotBlank(message = "Identifier (email or phone) is required")
            String identifier,

            @NotBlank(message = "Password is required")
            String password,

            String deviceFingerprint,
            String deviceName
    ) {}

    public record ForgotPasswordRequest(
            @NotBlank(message = "Email is required")
            @Email(message = "Invalid email format")
            String email
    ) {}

    public record ResetPasswordRequest(
            @NotBlank(message = "Reset token is required")
            String token,

            @NotBlank(message = "New password is required")
            @Size(min = 8, max = 100, message = "Password must be at least 8 characters long")
            String newPassword
    ) {}

    public record VerifyEmailRequest(
            @NotBlank(message = "Email is required")
            @Email(message = "Invalid email")
            String email,

            @NotBlank(message = "Verification code is required")
            String code
    ) {}

    public record RefreshTokenRequest(
            String refreshToken
    ) {}

    public record UpdateProfileRequest(
            String firstName,
            String lastName,
            String preferredLanguage,
            String timezone
    ) {}

    public record ChangePasswordRequest(
            @NotBlank(message = "Current password is required")
            String currentPassword,

            @NotBlank(message = "New password is required")
            @Size(min = 8, max = 100, message = "Password must be at least 8 characters")
            String newPassword
    ) {}
}
