package uz.umd.id.security.challenge;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ChallengeWireCodecTest {

    private ChallengeKeyRegistry keyRegistry;
    private ChallengeWireCodec codec;
    private final SecureRandom random = new SecureRandom();

    @BeforeEach
    void setUp() {
        keyRegistry = new ChallengeKeyRegistry();
        codec = new ChallengeWireCodec(keyRegistry);
    }

    private SignedChallengeToken createValidToken() {
        byte[] nonce = new byte[32];
        random.nextBytes(nonce);
        long expiry = Instant.now().getEpochSecond() + 60;
        UUID challengeId = UUID.randomUUID();

        return new SignedChallengeToken(
                1,
                2,
                SignedChallengeToken.CEREMONY_FACE_AUTH,
                expiry,
                challengeId,
                nonce,
                "tenant-alpha",
                "project-beta",
                UUID.randomUUID().toString(),
                "sess-12345",
                "https://auth.example.com",
                "example.com",
                new byte[32],
                ""
        );
    }

    @Test
    @DisplayName("Encode/Decode: Canonical SEC-02 token roundtrips perfectly with valid HMAC")
    void testCanonicalRoundtrip() {
        SignedChallengeToken original = createValidToken();
        String encoded = codec.encode(original);

        assertNotNull(encoded);
        assertFalse(encoded.contains("="), "Base64URL token must never contain padding");

        SignedChallengeToken decoded = codec.decodeAndVerify(encoded);
        assertEquals(original.keyVersion(), decoded.keyVersion());
        assertEquals(original.challengeVersion(), decoded.challengeVersion());
        assertEquals(original.ceremonyType(), decoded.ceremonyType());
        assertEquals(original.expiryEpochSeconds(), decoded.expiryEpochSeconds());
        assertEquals(original.challengeId(), decoded.challengeId());
        assertArrayEquals(original.nonce(), decoded.nonce());
        assertEquals(original.tenantId(), decoded.tenantId());
        assertEquals(original.projectId(), decoded.projectId());
        assertEquals(original.userId(), decoded.userId());
        assertEquals(original.sessionId(), decoded.sessionId());
        assertEquals(original.origin(), decoded.origin());
        assertEquals(original.rpId(), decoded.rpId());
        assertNotNull(decoded.hmacSignature());
        assertEquals(32, decoded.hmacSignature().length);
    }

    @Test
    @DisplayName("Wire bounds: Binary token size 103..863 bytes and outer Base64URL 182..1195 chars")
    void testWireSizeBounds() {
        SignedChallengeToken token = createValidToken();
        String encoded = codec.encode(token);

        String[] parts = encoded.split("\\.");
        assertEquals(2, parts.length);

        byte[] payloadBytes = Base64.getUrlDecoder().decode(parts[0]);
        byte[] sigBytes = Base64.getUrlDecoder().decode(parts[1]);

        assertEquals(32, sigBytes.length);
        assertTrue(payloadBytes.length >= 103 && payloadBytes.length <= 863,
                "Binary payload must be in [103, 863] bytes, but was " + payloadBytes.length);
        assertTrue(encoded.length() >= 182 && encoded.length() <= 1195,
                "Outer token length must be in [182, 1195] chars, but was " + encoded.length());
    }

    @Test
    @DisplayName("Integrity: Tampered HMAC signature fails closed with UnauthorizedException")
    void testTamperedSignatureRejected() {
        SignedChallengeToken token = createValidToken();
        String encoded = codec.encode(token);

        String[] parts = encoded.split("\\.");
        byte[] sig = Base64.getUrlDecoder().decode(parts[1]);
        sig[0] ^= 0xFF; // Flip bits
        String tamperedToken = parts[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(sig);

        assertThrows(UnauthorizedException.class, () -> codec.decodeAndVerify(tamperedToken));
    }

    @Test
    @DisplayName("Integrity: Tampered payload claims fail HMAC signature verification")
    void testTamperedPayloadClaimsRejected() {
        SignedChallengeToken token = createValidToken();
        String encoded = codec.encode(token);

        String[] parts = encoded.split("\\.");
        byte[] payload = Base64.getUrlDecoder().decode(parts[0]);
        payload[20] ^= 0xFF; // Tamper expiry or nonce
        String tamperedToken = Base64.getUrlEncoder().withoutPadding().encodeToString(payload) + "." + parts[1];

        assertThrows(Exception.class, () -> codec.decodeAndVerify(tamperedToken));
    }

    @Test
    @DisplayName("Framing: Base64URL padding '=' is strictly rejected")
    void testPaddingRejected() {
        SignedChallengeToken token = createValidToken();
        String encoded = codec.encode(token);
        String paddedToken = encoded + "=";

        assertThrows(BadRequestException.class, () -> codec.decodeAndVerify(paddedToken));
    }

    @Test
    @DisplayName("Framing: Trailing bytes after variable fields fail closed")
    void testTrailingBytesRejected() {
        SignedChallengeToken token = createValidToken();
        String encoded = codec.encode(token);

        String[] parts = encoded.split("\\.");
        byte[] payload = Base64.getUrlDecoder().decode(parts[0]);

        byte[] bloated = new byte[payload.length + 10];
        System.arraycopy(payload, 0, bloated, 0, payload.length);
        // trailing 10 bytes added with valid HMAC for the bloated byte array
        byte[] validHmacForBloated = keyRegistry.sign(token.keyVersion(), bloated);

        String tamperedToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bloated) + "." +
                Base64.getUrlEncoder().withoutPadding().encodeToString(validHmacForBloated);
        assertThrows(BadRequestException.class, () -> codec.decodeAndVerify(tamperedToken));
    }

    @Test
    @DisplayName("Magic bytes: Corrupt header magic rejected")
    void testCorruptMagicBytesRejected() {
        SignedChallengeToken token = createValidToken();
        String encoded = codec.encode(token);

        String[] parts = encoded.split("\\.");
        byte[] payload = Base64.getUrlDecoder().decode(parts[0]);
        payload[0] = 0x00; // Break 'U'

        String tamperedToken = Base64.getUrlEncoder().withoutPadding().encodeToString(payload) + "." + parts[1];
        assertThrows(BadRequestException.class, () -> codec.decodeAndVerify(tamperedToken));
    }

    @Test
    @DisplayName("Key rotation: Key version mismatch or retired key rejected")
    void testUnknownKeyVersionRejected() {
        byte[] nonce = new byte[32];
        random.nextBytes(nonce);
        SignedChallengeToken token = new SignedChallengeToken(
                999, // unknown key version
                2,
                SignedChallengeToken.CEREMONY_FACE_AUTH,
                Instant.now().getEpochSecond() + 60,
                UUID.randomUUID(),
                nonce,
                "tenant", "project", "user", "sess", "https://origin.com", "origin.com",
                new byte[32], ""
        );

        assertThrows(UnauthorizedException.class, () -> codec.encode(token));
    }
}
