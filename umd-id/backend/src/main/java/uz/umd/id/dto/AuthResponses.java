package uz.umd.id.dto;

import java.time.Instant;
import java.util.UUID;

public final class AuthResponses {

    private AuthResponses() {}

    public record ApiResponse<T>(
            boolean success,
            String message,
            T data,
            Instant timestamp
    ) {
        public static <T> ApiResponse<T> ok(String message, T data) {
            return new ApiResponse<>(true, message, data, Instant.now());
        }

        public static <T> ApiResponse<T> ok(T data) {
            return new ApiResponse<>(true, "Operation successful", data, Instant.now());
        }

        public static <T> ApiResponse<T> error(String message) {
            return new ApiResponse<>(false, message, null, Instant.now());
        }
    }

    public record UserDto(
            UUID id,
            String email,
            String phoneNumber,
            String firstName,
            String lastName,
            String preferredLanguage,
            String timezone,
            boolean emailVerified,
            boolean phoneVerified,
            boolean hasPasskeys,
            boolean hasFaceEnrolled,
            Instant createdAt
    ) {}

    public record AuthResponse(
            String accessToken,
            String refreshToken,
            long expiresInMs,
            UserDto user
    ) {}

    public record RegistrationResponse(
            UUID userId,
            String email,
            boolean verificationRequired,
            String devVerificationCode, // local dev mode only
            String message
    ) {}

    public record SessionDto(
            UUID id,
            String deviceName,
            String ipAddress,
            String userAgent,
            boolean currentSession,
            Instant lastActiveAt,
            Instant expiresAt,
            int riskScore,
            String riskLevel,
            UUID tokenFamilyId
    ) {
        public SessionDto(UUID id, String deviceName, String ipAddress, String userAgent,
                          boolean currentSession, Instant lastActiveAt, Instant expiresAt) {
            this(id, deviceName, ipAddress, userAgent, currentSession, lastActiveAt, expiresAt, 0, "LOW", null);
        }
    }
}
