package uz.umd.id.biometric.pad.stream;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Increment 3 verification for {@link StreamBurstContainerReader}, {@link BoundedCountingInputStream},
 * and reference-counted {@link BufferLease} concurrency & timeout safety.
 */
class BufferLeaseAndBurstReaderTest {

    private final StreamBurstContainerReader reader =
            new StreamBurstContainerReader(new PureJavaSof0JpegDecoder());

    @Test
    void decodesValidBurstStreamAndTracksSha256AndZeroizesOnClose() throws Exception {
        byte[] jpeg = PureJavaSof0JpegDecoderTest.TestBaselineJpegEncoder.encodeColorSof0(
                PureJavaSof0JpegDecoderTest.generateColorGradientRgb(320, 240),
                320, 240, true, 0, 1);

        byte[] burst = buildBurstPayload("UMD-STREAM-BURST-V1", 1, 5, 320, 240, jpeg);
        try (BufferLease lease = new BufferLease(3)) {
            AtomicInteger seen = new AtomicInteger(0);
            try (BoundedCountingInputStream bounded = new BoundedCountingInputStream(
                    new ByteArrayInputStream(burst), 8_388_608L, 2_000L)) {
                int count = reader.readAndDecodeStream(bounded, lease, 2_000L, handle -> {
                    try (handle) {
                        int idx = seen.getAndIncrement();
                        assertEquals(idx, handle.sequenceIndex());
                        assertEquals(320, handle.width());
                        assertEquals(240, handle.height());
                        assertEquals(64, handle.sha256Hex().length());
                        assertTrue(handle.activeRgbLength() == 320 * 240 * 3);
                    }
                });
                assertEquals(5, count);
                assertEquals(5, seen.get());
                assertEquals(burst.length, bounded.getBytesRead());
            }
            assertEquals(0, lease.getActiveSlotCount());
            assertTrue(lease.getWipeCount() >= 5);
        }
    }

    @Test
    void enforcesSingle8MiBCompressedCeilingAndRejectsInvalidHeadersAndTrailingBytes() throws Exception {
        byte[] jpeg = PureJavaSof0JpegDecoderTest.TestBaselineJpegEncoder.encodeColorSof0(
                PureJavaSof0JpegDecoderTest.generateColorGradientRgb(240, 240),
                240, 240, true, 0, 1);

        // Wrong magic -> 400 StreamDecodingException
        byte[] badMagic = buildBurstPayload("BAD-STREAM-BURST-V1", 1, 5, 240, 240, jpeg);
        try (BufferLease lease = new BufferLease(3);
             BoundedCountingInputStream bis = new BoundedCountingInputStream(new ByteArrayInputStream(badMagic))) {
            assertThrows(StreamDecodingException.class,
                    () -> reader.readAndDecodeStream(bis, lease, 2_000L, BufferLease.SlotHandle::close));
        }

        // frameCount out of [5, 30] rejected before allocating buffers
        for (int badCount : new int[]{4, 31}) {
            byte[] badFrames = buildBurstPayload("UMD-STREAM-BURST-V1", 1, badCount, 240, 240, jpeg);
            try (BufferLease lease = new BufferLease(3);
                 BoundedCountingInputStream bis = new BoundedCountingInputStream(new ByteArrayInputStream(badFrames))) {
                StreamDecodingException ex = assertThrows(StreamDecodingException.class,
                        () -> reader.readAndDecodeStream(bis, lease, 2_000L, BufferLease.SlotHandle::close));
                assertEquals("FRAME_LIMIT_EXCEEDED", ex.getErrorCode());
                assertEquals(0, lease.getActiveSlotCount());
            }
        }

        // Single frameByteLength > 2,097,152 -> 413 PayloadTooLargeException
        byte[] oversizedFrameHeader = buildSingleGiantFrameHeader(2_097_153);
        try (BufferLease lease = new BufferLease(3);
             BoundedCountingInputStream bis = new BoundedCountingInputStream(new ByteArrayInputStream(oversizedFrameHeader))) {
            assertThrows(PayloadTooLargeException.class,
                    () -> reader.readAndDecodeStream(bis, lease, 2_000L, BufferLease.SlotHandle::close));
        }

        // Streaming > 8,388,608 cumulative bytes across valid frames without Content-Length -> immediate 413
        byte[] paddedValidJpeg = padJpegWithValidComSegments(jpeg, 25, 60_000); // ~1.51 MB valid SOF0 frame
        assertTrue(paddedValidJpeg.length > 1_500_000 && paddedValidJpeg.length <= 2_097_152);
        byte[] frameHdr = buildFrameHeaderBytes(0, 1000L, 240, 240, paddedValidJpeg.length);
        byte[] containerHdr = buildContainerHeaderBytes(1, 6);
        InputStream chunkedOverflowStream = new InputStream() {
            private int idx = 0;

            @Override
            public int read() {
                if (idx < containerHdr.length) {
                    return containerHdr[idx++] & 0xFF;
                }
                int inFrameOffset = idx - containerHdr.length;
                int recordLen = frameHdr.length + paddedValidJpeg.length;
                int posInRecord = inFrameOffset % recordLen;
                idx++;
                if (posInRecord < frameHdr.length) {
                    return frameHdr[posInRecord] & 0xFF;
                }
                return paddedValidJpeg[posInRecord - frameHdr.length] & 0xFF;
            }

            @Override
            public int read(byte[] b, int off, int len) {
                int step = Math.min(len, 4096);
                for (int i = 0; i < step; i++) {
                    b[off + i] = (byte) read();
                }
                return step;
            }
        };
        try (BufferLease lease = new BufferLease(3);
             BoundedCountingInputStream bis = new BoundedCountingInputStream(chunkedOverflowStream, 8_388_608L, 5_000L)) {
            assertThrows(PayloadTooLargeException.class,
                    () -> reader.readAndDecodeStream(bis, lease, 5_000L, BufferLease.SlotHandle::close));
            assertTrue(bis.getBytesRead() <= 8_388_608L);
        }

        // Trailing bytes after frameCount frames -> rejected
        byte[] valid = buildBurstPayload("UMD-STREAM-BURST-V1", 1, 5, 240, 240, jpeg);
        byte[] withTrailing = new byte[valid.length + 1];
        System.arraycopy(valid, 0, withTrailing, 0, valid.length);
        withTrailing[valid.length] = 0x7F;
        try (BufferLease lease = new BufferLease(3);
             BoundedCountingInputStream bis = new BoundedCountingInputStream(new ByteArrayInputStream(withTrailing))) {
            assertThrows(StreamDecodingException.class,
                    () -> reader.readAndDecodeStream(bis, lease, 2_000L, BufferLease.SlotHandle::close));
        }
    }

    @Test
    void bufferLeaseDelayedTimeoutPreventsUseAfterWipeWhileConsumerHoldsRetainedHandle() throws Exception {
        try (BufferLease lease = new BufferLease(3)) {
            BufferLease.SlotHandle producerHandle = lease.acquireSlot(500);
            producerHandle.populateFrameMetadata(0, 100L, 240, 240, 240, 240, 1024,
                    "a".repeat(64));
            producerHandle.rgbData()[0] = (byte) 0x7A;
            producerHandle.rgbData()[123] = (byte) 0x5E;
            producerHandle.roiScratch()[42] = 99.5d;

            BufferLease.SlotHandle consumerHandle = producerHandle.tryRetain();
            assertNotNull(consumerHandle);
            assertEquals(2, consumerHandle.currentRefCount());

            // Producer finishes and releases + lease is cancelled due to outer timeout
            producerHandle.close();
            // Idempotent double close is safe
            producerHandle.close();
            lease.cancel();

            // Consumer still holds refCount == 1; backing buffer MUST NOT be zeroized yet!
            assertEquals(1, consumerHandle.currentRefCount());
            assertEquals(0L, lease.getWipeCount());
            assertEquals((byte) 0x7A, consumerHandle.rgbData()[0]);
            assertEquals((byte) 0x5E, consumerHandle.rgbData()[123]);
            assertEquals(99.5d, consumerHandle.roiScratch()[42]);
            // New retains must fail cleanly after cancel
            assertNull(consumerHandle.tryRetain());

            // Delayed consumer finishes and releases last reference -> wipe executes now
            CountDownLatch consumerDone = new CountDownLatch(1);
            Thread worker = new Thread(() -> {
                try {
                    Thread.sleep(60);
                    assertEquals((byte) 0x7A, consumerHandle.rgbData()[0]);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                } finally {
                    consumerHandle.close();
                    consumerDone.countDown();
                }
            });
            worker.start();
            assertTrue(consumerDone.await(2, TimeUnit.SECONDS));

            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(1L, lease.getWipeCount());
            assertThrows(IllegalStateException.class, consumerHandle::rgbData);
        }
    }

    @Test
    void bufferLeaseBarrierContention32ThreadsMaintainsSlotCapAndZeroWipes() throws Exception {
        int threads = 32;
        int roundsPerThread = 25;
        try (BufferLease lease = new BufferLease(3);
             ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            CyclicBarrier barrier = new CyclicBarrier(threads);
            AtomicInteger maxObservedActive = new AtomicInteger(0);
            AtomicReference<Throwable> failure = new AtomicReference<>();

            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final int threadIdx = t;
                futures.add(pool.submit(() -> {
                    try {
                        barrier.await(5, TimeUnit.SECONDS);
                        for (int r = 0; r < roundsPerThread; r++) {
                            try (BufferLease.SlotHandle handle = lease.acquireSlot(2_000)) {
                                int active = lease.getActiveSlotCount();
                                maxObservedActive.accumulateAndGet(active, Math::max);
                                assertTrue(active <= 3, "Active slots exceeded capacity 3: " + active);

                                // Prior zeroization guarantee: fresh acquisition always starts zeroed
                                assertEquals(0, handle.rgbData()[0]);
                                assertEquals(0.0d, handle.roiScratch()[0]);
                                handle.rgbData()[0] = (byte) ((threadIdx % 100) + 1);
                                handle.roiScratch()[0] = threadIdx + 1.0d;

                                BufferLease.SlotHandle retained = handle.tryRetain();
                                assertNotNull(retained);
                                try {
                                    assertEquals(2, handle.currentRefCount());
                                    handle.close(); // close first handle; retained still owns slot
                                    assertEquals((byte) ((threadIdx % 100) + 1), retained.rgbData()[0]);
                                } finally {
                                    retained.close();
                                }
                            }
                        }
                    } catch (Throwable ex) {
                        failure.compareAndSet(null, ex);
                    }
                }));
            }

            for (Future<?> f : futures) {
                f.get(10, TimeUnit.SECONDS);
            }
            assertNull(failure.get());
            assertEquals(0, lease.getActiveSlotCount());
            assertEquals(threads * roundsPerThread, lease.getWipeCount());
            assertTrue(maxObservedActive.get() >= 1 && maxObservedActive.get() <= 3);
        }
    }

    private static byte[] buildBurstPayload(
            String magic, int version, int frameCount, int width, int height, byte[] jpegFrame)
            throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write(magic.getBytes(StandardCharsets.US_ASCII));
        dos.writeInt(version);
        dos.writeInt(frameCount);
        for (int i = 0; i < frameCount; i++) {
            dos.writeInt(i);
            dos.writeLong(1000L + i * 66L);
            dos.writeInt(width);
            dos.writeInt(height);
            dos.writeInt(jpegFrame.length);
            dos.write(jpegFrame);
        }
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] buildSingleGiantFrameHeader(int declaredFrameBytes) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
        dos.writeInt(1);
        dos.writeInt(5);
        dos.writeInt(0);
        dos.writeLong(1000L);
        dos.writeInt(320);
        dos.writeInt(240);
        dos.writeInt(declaredFrameBytes);
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] padJpegWithValidComSegments(byte[] jpeg, int comCount, int payloadPerCom)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(jpeg.length + comCount * (payloadPerCom + 4));
        // Write SOI (FF D8)
        out.write(jpeg, 0, 2);
        // Inject valid COM (FF FE) metadata segments within <= 32 non-image limit
        int segLen = payloadPerCom + 2;
        byte[] padding = new byte[payloadPerCom];
        for (int i = 0; i < comCount; i++) {
            out.write(0xFF);
            out.write(0xFE);
            out.write((segLen >>> 8) & 0xFF);
            out.write(segLen & 0xFF);
            out.write(padding);
        }
        out.write(jpeg, 2, jpeg.length - 2);
        return out.toByteArray();
    }

    private static byte[] buildContainerHeaderBytes(int version, int frameCount) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(27);
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
        dos.writeInt(version);
        dos.writeInt(frameCount);
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] buildFrameHeaderBytes(int seqIdx, long tsMs, int width, int height, int frameBytes)
            throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(24);
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(seqIdx);
        dos.writeLong(tsMs);
        dos.writeInt(width);
        dos.writeInt(height);
        dos.writeInt(frameBytes);
        dos.flush();
        return baos.toByteArray();
    }
}
