package uz.umd.id.util;

import uz.umd.id.exception.BiometricException;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

public final class CryptoUtils {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int GCM_TAG_LENGTH_BYTES = 16;

    private CryptoUtils() {}

    public record EncryptedPayload(byte[] ciphertext, byte[] iv, byte[] authTag) {}

    public static String sha256Hex(String input) {
        if (input == null) return null;
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 algorithm unavailable", e);
        }
    }

    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a, b);
    }

    public static String generateSecureToken(int byteLength) {
        byte[] bytes = new byte[byteLength];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String generateNumericCode(int digits) {
        int max = (int) Math.pow(10, digits);
        int num = SECURE_RANDOM.nextInt(max);
        return String.format("%0" + digits + "d", num);
    }

    /**
     * Authenticated AES-GCM 256 encryption.
     * The resulting ciphertext includes the GCM auth tag appended or separated.
     */
    public static EncryptedPayload encryptAesGcm(byte[] plaintext, byte[] rawKey) {
        try {
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            SECURE_RANDOM.nextBytes(iv);

            byte[] key32 = normalizeKey(rawKey);
            SecretKey secretKey = new SecretKeySpec(key32, "AES");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);

            byte[] encryptedWithTag = cipher.doFinal(plaintext);

            // Separate tag (last 16 bytes) from ciphertext
            int tagLength = GCM_TAG_LENGTH_BYTES;
            int cipherLength = encryptedWithTag.length - tagLength;
            byte[] ciphertext = Arrays.copyOfRange(encryptedWithTag, 0, cipherLength);
            byte[] authTag = Arrays.copyOfRange(encryptedWithTag, cipherLength, encryptedWithTag.length);

            return new EncryptedPayload(ciphertext, iv, authTag);
        } catch (Exception e) {
            throw new BiometricException("Failed to encrypt biometric template: " + e.getMessage(), e);
        }
    }

    /**
     * Authenticated AES-GCM 256 decryption.
     */
    public static byte[] decryptAesGcm(byte[] ciphertext, byte[] iv, byte[] authTag, byte[] rawKey) {
        try {
            byte[] key32 = normalizeKey(rawKey);
            SecretKey secretKey = new SecretKeySpec(key32, "AES");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, parameterSpec);

            // Reconstruct encryptedWithTag = ciphertext + authTag
            byte[] combined;
            if (authTag != null && authTag.length > 0) {
                combined = new byte[ciphertext.length + authTag.length];
                System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
                System.arraycopy(authTag, 0, combined, ciphertext.length, authTag.length);
            } else {
                combined = ciphertext;
            }

            return cipher.doFinal(combined);
        } catch (Exception e) {
            throw new BiometricException("Failed to decrypt biometric template: " + e.getMessage(), e);
        }
    }

    private static byte[] normalizeKey(byte[] rawKey) {
        if (rawKey.length == 32) {
            return rawKey;
        }
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            return sha.digest(rawKey);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }
}
