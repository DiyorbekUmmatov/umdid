package uz.umd.id.biometric.pad;

import java.util.Arrays;
import java.util.Objects;

/**
 * PresentationPayload
 * Encapsulates sensory biometric data (images, frames, gesture action sequence).
 * Caller retains exclusive buffer ownership.
 * Implements best-effort memory zeroization upon close.
 */
public final class PresentationPayload implements AutoCloseable {

    private final MediaFormat format;
    private final int width;
    private final int height;
    private final long captureTimestampMs;
    private byte[] sensoryBuffer;
    private boolean closed = false;

    public PresentationPayload(MediaFormat format, byte[] buffer) {
        this(format, 0, 0, System.currentTimeMillis(), buffer);
    }

    public PresentationPayload(MediaFormat format, int width, int height, long timestamp, byte[] buffer) {
        this.format = Objects.requireNonNull(format, "format must not be null");
        this.width = width;
        this.height = height;
        this.captureTimestampMs = timestamp;
        this.sensoryBuffer = Objects.requireNonNull(buffer, "buffer must not be null");
    }

    public synchronized byte[] getBufferReadOnly() {
        if (closed) {
            throw new IllegalStateException("Payload buffer already closed and zeroized");
        }
        return sensoryBuffer;
    }

    public MediaFormat getFormat() { return format; }
    public int getWidth() { return width; }
    public int getHeight() { return height; }
    public long getCaptureTimestampMs() { return captureTimestampMs; }
    public synchronized boolean isClosed() { return closed; }

    /**
     * Best-effort memory wipe to overwrite sensory bytes in JVM heap.
     * Note: Does not claim physical hardware erasure.
     */
    @Override
    public synchronized void close() {
        if (!closed && sensoryBuffer != null) {
            Arrays.fill(sensoryBuffer, (byte) 0);
            sensoryBuffer = null;
            closed = true;
        }
    }

    @Override
    public String toString() {
        return "PresentationPayload[format=" + format + ", size=" + (sensoryBuffer != null ? sensoryBuffer.length : 0) + " bytes (BUFFER_MASKED)]";
    }
}
