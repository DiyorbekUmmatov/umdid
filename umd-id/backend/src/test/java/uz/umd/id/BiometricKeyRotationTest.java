package uz.umd.id;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.BiometricEngineAdapter;
import uz.umd.id.biometric.DefaultBiometricKeyProvider;
import uz.umd.id.biometric.LocalBiometricEngineAdapter;
import uz.umd.id.util.CryptoUtils;

import java.nio.ByteBuffer;
import java.nio.DoubleBuffer;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class BiometricKeyRotationTest {

    @Test
    @DisplayName("Biometric templates encrypted with Key v1 can still be decrypted after key rotation to v2")
    void testBiometricKeyVersionCompatibilityAfterRotation() {
        // Initialize key provider with v1
        String v1InitialKey = "UMD_ID_AES_GCM_256_V1_SECRET_KEY_PROD";
        DefaultBiometricKeyProvider keyProvider = new DefaultBiometricKeyProvider(v1InitialKey);
        assertEquals(1, keyProvider.getActiveKeyVersion());

        // Create sample facial template
        double[] templateA = new double[128];
        for (int i = 0; i < 128; i++) {
            templateA[i] = Math.cos(i * 0.15);
        }
        byte[] rawBytesA = vectorToBytes(templateA);

        // Encrypt with active version 1
        int v1 = keyProvider.getActiveKeyVersion();
        byte[] keyV1 = keyProvider.getKeyBytes(v1);
        CryptoUtils.EncryptedPayload payloadA = CryptoUtils.encryptAesGcm(rawBytesA, keyV1);

        // Simulate key rotation to Version 2 (e.g. Annual key rotation or security re-keying)
        byte[] v2KeyBytes = "UMD_ID_AES_GCM_256_V2_ROTATED_KEY_12345".getBytes(StandardCharsets.UTF_8);
        keyProvider.rotateKey(2, v2KeyBytes);
        assertEquals(2, keyProvider.getActiveKeyVersion());

        // Encrypt second template with active version 2
        double[] templateB = new double[128];
        for (int i = 0; i < 128; i++) {
            templateB[i] = Math.sin(i * 0.25);
        }
        byte[] rawBytesB = vectorToBytes(templateB);
        int v2 = keyProvider.getActiveKeyVersion();
        byte[] keyV2 = keyProvider.getKeyBytes(v2);
        CryptoUtils.EncryptedPayload payloadB = CryptoUtils.encryptAesGcm(rawBytesB, keyV2);

        // VERIFICATION:
        // 1. Template A (enrolled under v1) must decrypt successfully using version 1 key
        byte[] decryptedBytesA = CryptoUtils.decryptAesGcm(payloadA.ciphertext(), payloadA.iv(), payloadA.authTag(), keyProvider.getKeyBytes(1));
        double[] recoveredA = bytesToVector(decryptedBytesA);
        assertArrayEquals(templateA, recoveredA, 0.00001, "Template A failed to decrypt using Key Version 1 after rotation");

        // 2. Template B (enrolled under v2) must decrypt successfully using version 2 key
        byte[] decryptedBytesB = CryptoUtils.decryptAesGcm(payloadB.ciphertext(), payloadB.iv(), payloadB.authTag(), keyProvider.getKeyBytes(2));
        double[] recoveredB = bytesToVector(decryptedBytesB);
        assertArrayEquals(templateB, recoveredB, 0.00001, "Template B failed to decrypt using Key Version 2");

        // 3. Attempting to decrypt Template A with Version 2 key must fail authenticated AES-GCM
        assertThrows(Exception.class, () -> {
            CryptoUtils.decryptAesGcm(payloadA.ciphertext(), payloadA.iv(), payloadA.authTag(), keyProvider.getKeyBytes(2));
        }, "Cross-version decryption must be rejected by AES-GCM tag verification");

        // 4. Biometric matching between original and recovered templates yields 1.0 (identical)
        BiometricEngineAdapter adapter = new LocalBiometricEngineAdapter(0.72, "v1.2-facenet-512", true, "LOCAL_ENGINE");
        BiometricEngineAdapter.VerificationResult matchResult = adapter.verify(recoveredA, templateA, true);
        assertTrue(matchResult.matched());
        assertEquals(1.0, matchResult.matchScore(), 0.0001);
    }

    private byte[] vectorToBytes(double[] vector) {
        ByteBuffer bb = ByteBuffer.allocate(vector.length * 8);
        for (double v : vector) {
            bb.putDouble(v);
        }
        return bb.array();
    }

    private double[] bytesToVector(byte[] bytes) {
        DoubleBuffer db = ByteBuffer.wrap(bytes).asDoubleBuffer();
        double[] vector = new double[db.remaining()];
        db.get(vector);
        return vector;
    }
}
