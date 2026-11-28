package uz.umd.id.biometric.pad.stream;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.TimeUnit;

/**
 * Streaming byte counter that enforces the single Track A compressed payload limit
 * (8,388,608 bytes = 8 MiB exact) and cooperative deadline/interrupt checks without
 * buffering the entire request body into memory or writing temporary files.
 */
public final class BoundedCountingInputStream extends FilterInputStream {

    public static final long DEFAULT_MAX_COMPRESSED_BYTES = 8_388_608L;

    private final long maxBytes;
    private final long deadlineNanos;
    private long bytesRead;

    public BoundedCountingInputStream(InputStream in) {
        this(in, DEFAULT_MAX_COMPRESSED_BYTES, 0L);
    }

    public BoundedCountingInputStream(InputStream in, long maxBytes, long timeoutMs) {
        super(in);
        if (in == null) {
            throw new IllegalArgumentException("InputStream must not be null");
        }
        if (maxBytes <= 0L) {
            throw new IllegalArgumentException("maxBytes must be positive");
        }
        this.maxBytes = maxBytes;
        this.deadlineNanos = timeoutMs > 0L
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
                : 0L;
    }

    private void checkCancellationAndDeadline() {
        if (Thread.currentThread().isInterrupted()) {
            throw new StreamInterruptedException("Stream read interrupted");
        }
        if (deadlineNanos > 0L && System.nanoTime() > deadlineNanos) {
            throw new StreamInterruptedException("Stream read deadline exceeded");
        }
    }

    private void recordBytes(long count) {
        if (count <= 0L) {
            return;
        }
        long next = bytesRead + count;
        if (next < 0L || next > maxBytes) {
            throw new PayloadTooLargeException(
                    "Compressed stream payload exceeds maximum limit of " + maxBytes + " bytes");
        }
        bytesRead = next;
    }

    @Override
    public int read() throws IOException {
        checkCancellationAndDeadline();
        int b = super.read();
        if (b != -1) {
            recordBytes(1L);
        }
        return b;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        checkCancellationAndDeadline();
        if (len == 0) {
            return 0;
        }
        long remaining = maxBytes - bytesRead;
        // Read up to remaining + 1 bytes so any single overflow byte immediately triggers 413.
        int boundedLen = remaining < Integer.MAX_VALUE
                ? (int) Math.min(len, remaining + 1L)
                : len;
        int n = super.read(b, off, boundedLen);
        if (n > 0) {
            recordBytes(n);
        }
        return n;
    }

    @Override
    public long skip(long n) throws IOException {
        checkCancellationAndDeadline();
        if (n <= 0L) {
            return 0L;
        }
        long remaining = maxBytes - bytesRead;
        long boundedSkip = Math.min(n, remaining + 1L);
        long skipped = super.skip(boundedSkip);
        if (skipped > 0L) {
            recordBytes(skipped);
        }
        return skipped;
    }

    /**
     * Reads exactly {@code length} bytes into {@code dst}, failing closed on truncated streams,
     * payload size overflow, deadline expiration, or thread interruption.
     */
    public void readFully(byte[] dst, int off, int length) throws IOException {
        if (length < 0 || off < 0 || off + length > dst.length) {
            throw new IllegalArgumentException("Invalid destination buffer slice");
        }
        int totalRead = 0;
        while (totalRead < length) {
            int n = read(dst, off + totalRead, length - totalRead);
            if (n == -1) {
                throw new StreamDecodingException("Unexpected EOF while reading frame payload");
            }
            totalRead += n;
        }
    }

    /**
     * Peeks one byte to detect unexpected trailing payload without throwing on clean EOF.
     */
    public int readOptionalByte() throws IOException {
        return read();
    }

    public long getBytesRead() {
        return bytesRead;
    }

    public long getMaxBytes() {
        return maxBytes;
    }
}
