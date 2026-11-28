package uz.umd.id.security.challenge;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import uz.umd.id.exception.BadRequestException;
import uz.umd.id.exception.UnauthorizedException;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * ChallengeWireCodec
 * Implements SEC-02 §3 Canonical Binary Wire Format, Base64URL serialization,
 * 85-byte universal fixed framing, 6 interleaved variable fields, recurrence formula,
 * strict size bounds (182..1195 chars), and constant-time HMAC-SHA256 verification.
 */
@Component
public class ChallengeWireCodec {

    private static final Logger log = LoggerFactory.getLogger(ChallengeWireCodec.class);

    public static final String DOMAIN_TAG = "UMD-ID-CHALLENGE-V2";
    public static final byte DOMAIN_DELIMITER = 0x00;
    public static final int FIXED_HEADER_SIZE = 85;
    public static final int MIN_BINARY_PAYLOAD_SIZE = 103;
    public static final int MAX_BINARY_PAYLOAD_SIZE = 863;
    public static final int MIN_OUTER_TOKEN_LENGTH = 182;
    public static final int MAX_OUTER_TOKEN_LENGTH = 1195;
    public static final int HMAC_BYTE_LENGTH = 32;

    private static final Pattern TOKEN_PATTERN = Pattern.compile("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$");
    private static final Base64.Encoder B64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_URL_DECODER = Base64.getUrlDecoder();

    private final ChallengeKeyRegistry keyRegistry;

    public ChallengeWireCodec(ChallengeKeyRegistry keyRegistry) {
        this.keyRegistry = Objects.requireNonNull(keyRegistry);
    }

    /**
     * Serializes a challenge into canonical SEC-02 Base64URL signed token.
     */
    public String encode(SignedChallengeToken token) {
        Objects.requireNonNull(token, "token must not be null");

        byte[] payloadBytes = serializePayload(token);
        if (payloadBytes.length < MIN_BINARY_PAYLOAD_SIZE || payloadBytes.length > MAX_BINARY_PAYLOAD_SIZE) {
            throw new IllegalArgumentException("Binary payload size (" + payloadBytes.length + ") violates SEC-02 bounds [103, 863]");
        }

        byte[] hmacSignature = keyRegistry.sign(token.keyVersion(), payloadBytes);
        if (hmacSignature.length != HMAC_BYTE_LENGTH) {
            throw new IllegalStateException("Invalid HMAC length: " + hmacSignature.length);
        }

        String payloadB64 = B64_URL_ENCODER.encodeToString(payloadBytes);
        String hmacB64 = B64_URL_ENCODER.encodeToString(hmacSignature);
        String outerToken = payloadB64 + "." + hmacB64;

        if (outerToken.length() < MIN_OUTER_TOKEN_LENGTH || outerToken.length() > MAX_OUTER_TOKEN_LENGTH) {
            throw new IllegalArgumentException("Outer token length (" + outerToken.length() + ") violates SEC-02 bounds [182, 1195]");
        }

        return outerToken;
    }

    /**
     * Parses and cryptographically validates a signed challenge token according to SEC-02 §7 Steps 1-6.
     */
    public SignedChallengeToken decodeAndVerify(String rawToken) {
        // Step 1: Enforce outer token size and alphabet
        if (rawToken == null || rawToken.length() < MIN_OUTER_TOKEN_LENGTH || rawToken.length() > MAX_OUTER_TOKEN_LENGTH) {
            throw new BadRequestException("Malformed challenge token: length (" + (rawToken != null ? rawToken.length() : 0) + ") violates SEC-02 bounds [182, 1195]");
        }
        if (!TOKEN_PATTERN.matcher(rawToken).matches() || rawToken.contains("=")) {
            throw new BadRequestException("Malformed challenge token: invalid alphabet or forbidden padding");
        }

        // Step 2: Strictly decode Base64URL
        String[] parts = rawToken.split("\\.", 2);
        if (parts.length != 2) {
            throw new BadRequestException("Malformed challenge token: missing delimiter");
        }

        byte[] payloadBytes;
        byte[] hmacBytes;
        try {
            payloadBytes = B64_URL_DECODER.decode(parts[0]);
            hmacBytes = B64_URL_DECODER.decode(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException("Malformed challenge token: Base64URL decoding failed");
        }

        if (payloadBytes.length < MIN_BINARY_PAYLOAD_SIZE || payloadBytes.length > MAX_BINARY_PAYLOAD_SIZE) {
            throw new BadRequestException("Malformed challenge token: binary payload size (" + payloadBytes.length + ") outside bounds [103, 863]");
        }
        if (hmacBytes.length != HMAC_BYTE_LENGTH) {
            throw new BadRequestException("Malformed challenge token: HMAC length (" + hmacBytes.length + ") must be exactly 32 bytes");
        }

        // Step 3: Read only the bounded fixed header and keyVersion
        if (payloadBytes.length < FIXED_HEADER_SIZE) {
            throw new BadRequestException("Malformed challenge token: truncated fixed header");
        }
        ByteBuffer headerBuf = ByteBuffer.wrap(payloadBytes, 0, FIXED_HEADER_SIZE).order(ByteOrder.BIG_ENDIAN);
        byte[] tagBytes = new byte[19];
        headerBuf.get(tagBytes);
        String tag = new String(tagBytes, StandardCharsets.US_ASCII);
        if (!DOMAIN_TAG.equals(tag) || headerBuf.get() != DOMAIN_DELIMITER) {
            throw new BadRequestException("Malformed challenge token: invalid domain tag or delimiter");
        }

        int keyVersion = headerBuf.getInt();

        // Step 4 & 5: Resolve key & verify HMAC using constant-time comparison
        boolean verified = keyRegistry.verifyHmac(keyVersion, payloadBytes, hmacBytes);
        if (!verified) {
            throw new UnauthorizedException("Challenge token signature verification failed (tampered payload or invalid/revoked key)");
        }

        // Step 6: Parse authenticated claims via recurrence formula
        int challengeVersion = headerBuf.getInt();
        if (challengeVersion != 2) {
            throw new BadRequestException("Unsupported challenge version: " + challengeVersion + " (expected 2)");
        }

        byte ceremonyType = headerBuf.get();
        long expiryEpochSeconds = headerBuf.getLong();

        long uuidMsb = headerBuf.getLong();
        long uuidLsb = headerBuf.getLong();
        UUID challengeId = new UUID(uuidMsb, uuidLsb);

        byte[] nonce = new byte[32];
        headerBuf.get(nonce);

        // Recurrence cursor starting at offset 85
        int cursor = FIXED_HEADER_SIZE;
        String tenantId = readVariableField(payloadBytes, cursor, 64);
        cursor += 2 + tenantId.getBytes(StandardCharsets.US_ASCII).length;

        String projectId = readVariableField(payloadBytes, cursor, 64);
        cursor += 2 + projectId.getBytes(StandardCharsets.US_ASCII).length;

        String userId = readVariableField(payloadBytes, cursor, 64);
        cursor += 2 + userId.getBytes(StandardCharsets.US_ASCII).length;

        String sessionId = readVariableField(payloadBytes, cursor, 64);
        cursor += 2 + sessionId.getBytes(StandardCharsets.US_ASCII).length;

        String origin = readVariableField(payloadBytes, cursor, 255);
        cursor += 2 + origin.getBytes(StandardCharsets.US_ASCII).length;

        String rpId = readVariableField(payloadBytes, cursor, 255);
        cursor += 2 + rpId.getBytes(StandardCharsets.US_ASCII).length;

        // Trailing bytes invariant: cursor MUST strictly equal totalBytes
        if (cursor != payloadBytes.length) {
            throw new BadRequestException("Malformed challenge token: trailing unparsed bytes detected (cursor=" + cursor + ", total=" + payloadBytes.length + ")");
        }

        return new SignedChallengeToken(
                keyVersion,
                challengeVersion,
                ceremonyType,
                expiryEpochSeconds,
                challengeId,
                nonce,
                tenantId,
                projectId,
                userId,
                sessionId,
                origin,
                rpId,
                hmacBytes,
                rawToken
        );
    }

    private byte[] serializePayload(SignedChallengeToken token) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(512);

        // 85-byte fixed header
        ByteBuffer header = ByteBuffer.allocate(FIXED_HEADER_SIZE).order(ByteOrder.BIG_ENDIAN);
        header.put(DOMAIN_TAG.getBytes(StandardCharsets.US_ASCII));
        header.put(DOMAIN_DELIMITER);
        header.putInt(token.keyVersion());
        header.putInt(token.challengeVersion());
        header.put(token.ceremonyType());
        header.putLong(token.expiryEpochSeconds());
        header.putLong(token.challengeId().getMostSignificantBits());
        header.putLong(token.challengeId().getLeastSignificantBits());
        header.put(token.nonce());

        baos.writeBytes(header.array());

        // 6 interleaved variable fields
        writeVariableField(baos, token.tenantId(), 64);
        writeVariableField(baos, token.projectId(), 64);
        writeVariableField(baos, token.userId(), 64);
        writeVariableField(baos, token.sessionId(), 64);
        writeVariableField(baos, token.origin(), 255);
        writeVariableField(baos, token.rpId(), 255);

        return baos.toByteArray();
    }

    private void writeVariableField(ByteArrayOutputStream baos, String value, int maxLen) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        if (bytes.length < 1 || bytes.length > maxLen) {
            throw new IllegalArgumentException("Variable field length (" + bytes.length + ") outside allowed bounds [1, " + maxLen + "]");
        }
        baos.write((bytes.length >> 8) & 0xFF);
        baos.write(bytes.length & 0xFF);
        baos.writeBytes(bytes);
    }

    private String readVariableField(byte[] payload, int offset, int maxLen) {
        if (offset + 2 > payload.length) {
            throw new BadRequestException("Malformed challenge payload: truncated length prefix at offset " + offset);
        }
        int len = ((payload[offset] & 0xFF) << 8) | (payload[offset + 1] & 0xFF);
        if (len < 1 || len > maxLen) {
            throw new BadRequestException("Malformed challenge payload: invalid field length " + len + " at offset " + offset + " (max " + maxLen + ")");
        }
        if (offset + 2 + len > payload.length) {
            throw new BadRequestException("Malformed challenge payload: truncated field value at offset " + (offset + 2));
        }
        return new String(payload, offset + 2, len, StandardCharsets.US_ASCII);
    }
}
