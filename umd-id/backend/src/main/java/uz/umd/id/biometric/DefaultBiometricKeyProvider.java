package uz.umd.id.biometric;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import uz.umd.id.exception.BiometricException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * DefaultBiometricKeyProvider
 * Implements key versioning and KMS abstraction.
 * Key material is derived using SHA-256 to ensure exactly 256 bits for AES-GCM.
 * Version 1 is seeded from the configured secret.
 */
@Service
public class DefaultBiometricKeyProvider implements BiometricKeyProvider {

    private static final Logger log = LoggerFactory.getLogger(DefaultBiometricKeyProvider.class);

    private final Map<Integer, byte[]> keyRing = new ConcurrentHashMap<>();
    private volatile int activeVersion = 1;

    public DefaultBiometricKeyProvider(@Value("${app.biometric.encryption-key}") String initialKey) {
        if (initialKey == null || initialKey.isBlank()) {
            throw new IllegalArgumentException("Biometric encryption key must not be blank.");
        }
        byte[] v1Key = deriveKey(initialKey.getBytes(StandardCharsets.UTF_8));
        keyRing.put(1, v1Key);
        log.info("Initialized BiometricKeyProvider with active version {}", activeVersion);
    }

    @Override
    public int getActiveKeyVersion() {
        return activeVersion;
    }

    @Override
    public byte[] getKeyBytes(int version) {
        byte[] key = keyRing.get(version);
        if (key == null) {
            log.error("Biometric key version {} not found in key ring", version);
            throw new BiometricException("Encryption key version " + version + " not available");
        }
        return key.clone();
    }

    @Override
    public synchronized void rotateKey(int newVersion, byte[] newKeyBytes) {
        if (newVersion <= activeVersion) {
            throw new IllegalArgumentException("New key version (" + newVersion + ") must be greater than active version (" + activeVersion + ")");
        }
        byte[] derived = deriveKey(newKeyBytes);
        keyRing.put(newVersion, derived);
        this.activeVersion = newVersion;
        log.info("Successfully rotated biometric key to version {}", newVersion);
    }

    private byte[] deriveKey(byte[] raw) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return sha256.digest(raw);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }
}
