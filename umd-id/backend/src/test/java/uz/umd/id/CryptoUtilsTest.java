package uz.umd.id;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.exception.BiometricException;
import uz.umd.id.util.CryptoUtils;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class CryptoUtilsTest {

    private static final byte[] TEST_KEY = "UMD_ID_AES_GCM_256_SECRET_KEY_!".getBytes(StandardCharsets.UTF_8);

    @Test
    @DisplayName("AES-256-GCM encryption and decryption round-trip succeeds")
    void testAesGcmEncryptionDecryption() {
        byte[] original = "BiometricEmbeddingVectorDataPayload_128D".getBytes(StandardCharsets.UTF_8);

        CryptoUtils.EncryptedPayload payload = CryptoUtils.encryptAesGcm(original, TEST_KEY);
        assertNotNull(payload.ciphertext());
        assertNotNull(payload.iv());
        assertEquals(12, payload.iv().length);
        assertNotNull(payload.authTag());
        assertEquals(16, payload.authTag().length);

        byte[] decrypted = CryptoUtils.decryptAesGcm(payload.ciphertext(), payload.iv(), payload.authTag(), TEST_KEY);
        assertArrayEquals(original, decrypted);
    }

    @Test
    @DisplayName("AES-256-GCM detects tampering in ciphertext or tag")
    void testAesGcmTamperDetection() {
        byte[] original = "SensitiveFaceFeatures".getBytes(StandardCharsets.UTF_8);
        CryptoUtils.EncryptedPayload payload = CryptoUtils.encryptAesGcm(original, TEST_KEY);

        // Tamper with one byte of ciphertext
        byte[] tamperedCipher = payload.ciphertext().clone();
        tamperedCipher[0] ^= 0x01;

        assertThrows(BiometricException.class, () ->
                CryptoUtils.decryptAesGcm(tamperedCipher, payload.iv(), payload.authTag(), TEST_KEY));
    }

    @Test
    @DisplayName("SHA-256 hex hashing produces stable 64-char hex string")
    void testSha256Hex() {
        String hash1 = CryptoUtils.sha256Hex("test_token_secret");
        String hash2 = CryptoUtils.sha256Hex("test_token_secret");
        assertEquals(hash1, hash2);
        assertEquals(64, hash1.length());
    }
}
