package uz.umd.id.biometric.pad.stream;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Incremental reader for the Stage 4.3 {@code UMD-STREAM-BURST-V1} streaming frame envelope.
 * <p>
 * Never writes temporary files and never buffers the entire request stream into memory; reuses
 * one bounded 2 MiB compressed scratch buffer and acquires/populates ref-counted
 * {@link BufferLease.SlotHandle} frames sequentially up to strict Stage 4.3 limits.
 */
public final class StreamBurstContainerReader {

    public static final byte[] MAGIC_BYTES = "UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII);
    public static final int FORMAT_VERSION = 1;
    public static final int MIN_FRAMES = 5;
    public static final int MAX_FRAMES = 30;
    public static final int MAX_FRAME_COMPRESSED_BYTES = 2_097_152;
    public static final int HEADER_PREFIX_BYTES = 19 + 4 + 4; // magic + version + frameCount
    public static final int FRAME_RECORD_HEADER_BYTES = 4 + 8 + 4 + 4 + 4; // 24 bytes

    private static final HexFormat LOWER_HEX = HexFormat.of();

    private final PureJavaSof0JpegDecoder jpegDecoder;

    public StreamBurstContainerReader(PureJavaSof0JpegDecoder jpegDecoder) {
        if (jpegDecoder == null) {
            throw new IllegalArgumentException("jpegDecoder must not be null");
        }
        this.jpegDecoder = jpegDecoder;
    }

    /**
     * Reads and decodes frames incrementally from {@code inputStream} into {@code bufferLease} slots,
     * invoking {@code frameConsumer} for each decoded frame. Ownership of the {@link BufferLease.SlotHandle}
     * passes to {@code frameConsumer} only if no exception occurs before delivery; on any exception before
     * handoff, the slot handle is guaranteed closed.
     *
     * @return total number of decoded frames (always between {@code 5} and {@code 30})
     */
    public int readAndDecodeStream(
            BoundedCountingInputStream inputStream,
            BufferLease bufferLease,
            long timeoutMs,
            Consumer<BufferLease.SlotHandle> frameConsumer) throws IOException {
        if (inputStream == null || bufferLease == null || frameConsumer == null) {
            throw new IllegalArgumentException("Stream reader arguments must not be null");
        }

        long deadlineNanos = timeoutMs > 0L
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
                : 0L;

        byte[] headerPrefix = new byte[HEADER_PREFIX_BYTES];
        inputStream.readFully(headerPrefix, 0, HEADER_PREFIX_BYTES);

        if (!Arrays.equals(headerPrefix, 0, MAGIC_BYTES.length, MAGIC_BYTES, 0, MAGIC_BYTES.length)) {
            throw new StreamDecodingException("Invalid UMD stream magic header; expected UMD-STREAM-BURST-V1");
        }

        int formatVersion = readIntBE(headerPrefix, MAGIC_BYTES.length);
        if (formatVersion != FORMAT_VERSION) {
            throw new StreamDecodingException("Unsupported stream container formatVersion: " + formatVersion);
        }

        int frameCount = readIntBE(headerPrefix, MAGIC_BYTES.length + 4);
        if (frameCount < MIN_FRAMES || frameCount > MAX_FRAMES) {
            throw new StreamDecodingException(
                    "FRAME_LIMIT_EXCEEDED",
                    "Frame count " + frameCount + " outside allowed bounds [" + MIN_FRAMES + ".." + MAX_FRAMES + "]");
        }

        byte[] frameHeader = new byte[FRAME_RECORD_HEADER_BYTES];
        byte[] compressedScratch = new byte[MAX_FRAME_COMPRESSED_BYTES];
        MessageDigest sha256 = newSha256();

        try {
            for (int i = 0; i < frameCount; i++) {
                checkDeadline(deadlineNanos);

                inputStream.readFully(frameHeader, 0, FRAME_RECORD_HEADER_BYTES);
                int sequenceIndex = readIntBE(frameHeader, 0);
                long clientTimestampMs = readLongBE(frameHeader, 4);
                int reportedWidth = readIntBE(frameHeader, 12);
                int reportedHeight = readIntBE(frameHeader, 16);
                int frameByteLength = readIntBE(frameHeader, 20);

                validateReportedDimensions(reportedWidth, reportedHeight);
                if (frameByteLength <= 0) {
                    throw new StreamDecodingException("Frame compressed byte length must be positive: " + frameByteLength);
                }
                if (frameByteLength > MAX_FRAME_COMPRESSED_BYTES) {
                    throw new PayloadTooLargeException(
                            "Single frame byte length " + frameByteLength
                                    + " exceeds limit of " + MAX_FRAME_COMPRESSED_BYTES + " bytes");
                }

                inputStream.readFully(compressedScratch, 0, frameByteLength);
                sha256.reset();
                sha256.update(compressedScratch, 0, frameByteLength);
                String sha256Hex = LOWER_HEX.formatHex(sha256.digest());

                long remainingMs = deadlineNanos > 0L
                        ? Math.max(1L, TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime()))
                        : Math.max(1L, timeoutMs);

                BufferLease.SlotHandle slot = bufferLease.acquireSlot(remainingMs);
                boolean handedOff = false;
                try {
                    PureJavaSof0JpegDecoder.JpegHeader jpegHeader = jpegDecoder.decodeIntoSlot(
                            compressedScratch, 0, frameByteLength, reportedWidth, reportedHeight, slot);
                    slot.populateFrameMetadata(
                            sequenceIndex,
                            clientTimestampMs,
                            reportedWidth,
                            reportedHeight,
                            jpegHeader.width(),
                            jpegHeader.height(),
                            frameByteLength,
                            sha256Hex);
                    handedOff = true;
                    frameConsumer.accept(slot);
                } finally {
                    if (!handedOff) {
                        slot.close();
                    }
                }
            }

            if (inputStream.readOptionalByte() != -1) {
                throw new StreamDecodingException("Unexpected trailing bytes after declared frameCount");
            }
            return frameCount;
        } finally {
            Arrays.fill(compressedScratch, (byte) 0);
        }
    }

    private static void validateReportedDimensions(int width, int height) {
        if (width < PureJavaSof0JpegDecoder.MIN_WIDTH || width > PureJavaSof0JpegDecoder.MAX_WIDTH
                || height < PureJavaSof0JpegDecoder.MIN_HEIGHT || height > PureJavaSof0JpegDecoder.MAX_HEIGHT) {
            throw new StreamDecodingException(
                    "Reported frame dimensions " + width + "x" + height + " outside allowed bounds");
        }
        if ((long) width * height > PureJavaSof0JpegDecoder.MAX_PIXELS) {
            throw new StreamDecodingException("Reported frame pixels exceed 921,600 ceiling");
        }
    }

    private static void checkDeadline(long deadlineNanos) {
        if (Thread.currentThread().isInterrupted()) {
            throw new StreamInterruptedException("Stream burst reader interrupted");
        }
        if (deadlineNanos > 0L && System.nanoTime() > deadlineNanos) {
            throw new StreamInterruptedException("Stream burst reader exceeded deadline");
        }
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", ex);
        }
    }

    private static int readIntBE(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static long readLongBE(byte[] b, int off) {
        return ((long) (b[off] & 0xFF) << 56)
                | ((long) (b[off + 1] & 0xFF) << 48)
                | ((long) (b[off + 2] & 0xFF) << 40)
                | ((long) (b[off + 3] & 0xFF) << 32)
                | ((long) (b[off + 4] & 0xFF) << 24)
                | ((long) (b[off + 5] & 0xFF) << 16)
                | ((long) (b[off + 6] & 0xFF) << 8)
                | ((long) (b[off + 7] & 0xFF));
    }
}
