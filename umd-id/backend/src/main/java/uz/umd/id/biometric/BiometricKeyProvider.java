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
 * BiometricKeyProvider
 * Production-ready KMS abstraction and key versioning provider.
 * Supports multiple key versions for rotation, backward-compatible template decryption,
 * and external KMS (AWS KMS, GCP KMS, Vault) pluggability.
 */
public interface BiometricKeyProvider {
    int getActiveKeyVersion();
    byte[] getKeyBytes(int version);
    void rotateKey(int newVersion, byte[] newKeyBytes);
}
