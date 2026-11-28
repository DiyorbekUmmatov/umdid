package uz.umd.id.security.challenge;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import uz.umd.id.exception.UnauthorizedException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * ChallengeKeyRegistry
 * Implements SEC-02 §5 time-bounded HMAC key lifecycle:
 * - ACTIVE: Sole key eligible for signing fresh challenges.
 * - OVERLAP_VERIFY_ONLY: Previous keys eligible for verification during 15-minute overlap.
 * - RETIRED: Past overlap window, purged from verification.
 * - REVOKED: Immediately terminates eligibility, overriding overlap window.
 */
@Service
public class ChallengeKeyRegistry {

    private static final Logger log = LoggerFactory.getLogger(ChallengeKeyRegistry.class);
    private static final String HMAC_ALGORITHM = "HmacSHA256";

    public enum KeyState {
        ACTIVE,
        OVERLAP_VERIFY_ONLY,
        RETIRED,
        REVOKED
    }

    public record KeyEntry(
            int version,
            byte[] secretBytes,
            KeyState state,
            Instant activatedAt,
            Instant verificationExpiresAt
    ) {}

    private final Map<Integer, KeyEntry> keyStore = new ConcurrentHashMap<>();
    private final Set<Integer> revokedKeys = ConcurrentHashMap.newKeySet();
    private volatile int activeKeyVersion = 1;

    public ChallengeKeyRegistry() {
        this("UMD-ID-CHALLENGE-DEFAULT-HMAC-SECRET-32B");
    }

    public ChallengeKeyRegistry(@Value("${app.security.challenge.hmac-key:UMD-ID-CHALLENGE-DEFAULT-HMAC-SECRET-32B}") String defaultKey) {
        byte[] keyBytes = derive256BitKey(defaultKey.getBytes(StandardCharsets.UTF_8));
        KeyEntry entry = new KeyEntry(1, keyBytes, KeyState.ACTIVE, Instant.now(), Instant.MAX);
        keyStore.put(1, entry);
        log.info("Initialized ChallengeKeyRegistry with active keyVersion 1");
    }

    public int getActiveKeyVersion() {
        return activeKeyVersion;
    }

    public byte[] sign(int keyVersion, byte[] payload) {
        KeyEntry entry = keyStore.get(keyVersion);
        if (entry == null || entry.state() != KeyState.ACTIVE) {
            throw new UnauthorizedException("Key version " + keyVersion + " is not active for challenge signing");
        }
        return computeHmac(entry.secretBytes(), payload);
    }

    public boolean verifyHmac(int keyVersion, byte[] payload, byte[] expectedHmac) {
        if (revokedKeys.contains(keyVersion)) {
            log.warn("HMAC verification rejected: Key version {} is explicitly REVOKED", keyVersion);
            return false;
        }

        KeyEntry entry = keyStore.get(keyVersion);
        if (entry == null) {
            log.warn("HMAC verification rejected: Unknown key version {}", keyVersion);
            return false;
        }

        Instant now = Instant.now();
        if (entry.state() == KeyState.RETIRED || now.isAfter(entry.verificationExpiresAt())) {
            log.warn("HMAC verification rejected: Key version {} is RETIRED (expired at {})", keyVersion, entry.verificationExpiresAt());
            return false;
        }

        if (entry.state() != KeyState.ACTIVE && entry.state() != KeyState.OVERLAP_VERIFY_ONLY) {
            log.warn("HMAC verification rejected: Key version {} state is {}", keyVersion, entry.state());
            return false;
        }

        byte[] calculated = computeHmac(entry.secretBytes(), payload);
        return MessageDigest.isEqual(calculated, expectedHmac);
    }

    public synchronized void rotateKey(int newVersion, byte[] newKeySecret) {
        if (newVersion <= activeKeyVersion) {
            throw new IllegalArgumentException("New key version (" + newVersion + ") must be > active (" + activeKeyVersion + ")");
        }
        byte[] derived = derive256BitKey(newKeySecret);
        Instant now = Instant.now();

        // Demote old active key to OVERLAP_VERIFY_ONLY for 15 minutes (900 seconds)
        KeyEntry oldActive = keyStore.get(activeKeyVersion);
        if (oldActive != null) {
            KeyEntry overlap = new KeyEntry(
                    oldActive.version(),
                    oldActive.secretBytes(),
                    KeyState.OVERLAP_VERIFY_ONLY,
                    oldActive.activatedAt(),
                    now.plusSeconds(900)
            );
            keyStore.put(activeKeyVersion, overlap);
            log.info("Key version {} transitioned to OVERLAP_VERIFY_ONLY until {}", activeKeyVersion, overlap.verificationExpiresAt());
        }

        // Promote new active key
        KeyEntry newActive = new KeyEntry(newVersion, derived, KeyState.ACTIVE, now, Instant.MAX);
        keyStore.put(newVersion, newActive);
        this.activeKeyVersion = newVersion;
        log.info("Successfully promoted key version {} to ACTIVE", newVersion);
    }

    public synchronized void revokeKey(int version) {
        revokedKeys.add(version);
        KeyEntry entry = keyStore.get(version);
        if (entry != null) {
            KeyEntry revoked = new KeyEntry(version, entry.secretBytes(), KeyState.REVOKED, entry.activatedAt(), Instant.now());
            keyStore.put(version, revoked);
        }
        log.warn("CRITICAL: Key version {} has been immediately REVOKED", version);
    }

    private byte[] computeHmac(byte[] key, byte[] payload) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
            return mac.doFinal(payload);
        } catch (Exception e) {
            throw new RuntimeException("Failed to compute HMAC-SHA256", e);
        }
    }

    private byte[] derive256BitKey(byte[] raw) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return sha256.digest(raw);
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }
}
