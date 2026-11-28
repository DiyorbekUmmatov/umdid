package uz.umd.id.biometric.pad.stream;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Reference-counted bounded reusable frame buffer manager for Stage 4.3 stream processing.
 * <p>
 * Memory buffers ({@code byte[2_764_800]} for 1280x720 RGB24 and {@code double[65_536]} ROI scratch)
 * are strictly capped by slot count (typically 3 slots per stream: 1 active + 2 lookahead).
 * A slot's backing arrays are wiped with zeros ONLY when the atomic {@code refCount} reaches {@code 0},
 * eliminating use-after-wipe races when timeouts cancel producers while consumers still hold handles.
 */
public final class BufferLease implements AutoCloseable {

    public static final int DEFAULT_STREAM_SLOTS = 3;
    public static final int MAX_RGB_BYTES = 1280 * 720 * 3;
    public static final int ROI_SCRATCH_DOUBLES = 256 * 256;
    public static final int MAX_REF_COUNT = 65_535;
    public static final long MAX_GENERATION = (1L << 45) - 1L;

    /**
     * Explicit lifecycle phases stored alongside generation and refCount in a single
     * 64-bit atomic CAS word to prevent split-atomic cross-generation races.
     */
    public enum SlotLifecycleState {
        AVAILABLE(0),
        ACQUIRED(1),
        RETAINED(2),
        RECYCLED(3);

        private final int code;

        SlotLifecycleState(int code) {
            this.code = code;
        }

        int code() {
            return code;
        }

        static SlotLifecycleState fromCode(int code) {
            return switch (code) {
                case 0 -> AVAILABLE;
                case 1 -> ACQUIRED;
                case 2 -> RETAINED;
                case 3 -> RECYCLED;
                default -> throw new IllegalStateException("Unknown SlotLifecycleState code: " + code);
            };
        }
    }

    private final int maxSlots;
    private final ReentrantLock lock = new ReentrantLock();
    private final Condition slotAvailable = lock.newCondition();
    private final Deque<ReusableSlot> freeSlots = new ArrayDeque<>();
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private final AtomicInteger createdSlots = new AtomicInteger(0);
    private final AtomicInteger activeSlotCount = new AtomicInteger(0);
    private final AtomicLong wipeCount = new AtomicLong(0L);

    public BufferLease() {
        this(DEFAULT_STREAM_SLOTS);
    }

    public BufferLease(int maxSlots) {
        if (maxSlots < 1 || maxSlots > 16) {
            throw new IllegalArgumentException("maxSlots must be between 1 and 16");
        }
        this.maxSlots = maxSlots;
    }

    /**
     * Acquires a reusable slot lease within the specified timeout.
     *
     * @throws StreamInterruptedException if interrupted, cancelled, or timeout elapses
     */
    public SlotHandle acquireSlot(long timeoutMs) {
        long deadlineNanos = timeoutMs > 0L
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
                : System.nanoTime();
        lock.lock();
        try {
            while (true) {
                if (cancelled.get()) {
                    throw new StreamInterruptedException("BufferLease has been cancelled");
                }
                if (Thread.currentThread().isInterrupted()) {
                    throw new StreamInterruptedException("Interrupted while acquiring BufferLease slot");
                }
                ReusableSlot recycled = freeSlots.pollFirst();
                if (recycled != null) {
                    SlotHandle handle;
                    try {
                        handle = recycled.activate();
                    } catch (RuntimeException ex) {
                        freeSlots.addFirst(recycled);
                        throw ex;
                    }
                    activeSlotCount.incrementAndGet();
                    return handle;
                }
                if (createdSlots.get() < maxSlots) {
                    ReusableSlot allocated = new ReusableSlot();
                    SlotHandle handle = allocated.activate();
                    createdSlots.incrementAndGet();
                    activeSlotCount.incrementAndGet();
                    return handle;
                }
                long remainingNanos = deadlineNanos - System.nanoTime();
                if (remainingNanos <= 0L) {
                    throw new StreamInterruptedException("Timed out waiting for BufferLease slot");
                }
                try {
                    slotAvailable.awaitNanos(remainingNanos);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    throw new StreamInterruptedException("Interrupted while awaiting BufferLease slot", ex);
                }
            }
        } finally {
            lock.unlock();
        }
    }

    /**
     * Prevents new slot acquisitions and new retainers while allowing any already-retained
     * active consumer handles to finish and wipe slots safely when their refCount hits 0.
     */
    public void cancel() {
        if (cancelled.compareAndSet(false, true)) {
            lock.lock();
            try {
                while (!freeSlots.isEmpty()) {
                    ReusableSlot idle = freeSlots.pollFirst();
                    if (idle != null) {
                        idle.zeroize();
                        idle.retireFromAvailable();
                    }
                }
                slotAvailable.signalAll();
            } finally {
                lock.unlock();
            }
        }
    }

    @Override
    public void close() {
        cancel();
    }

    public boolean isCancelled() {
        return cancelled.get();
    }

    public int getMaxSlots() {
        return maxSlots;
    }

    public int getActiveSlotCount() {
        return activeSlotCount.get();
    }

    public long getWipeCount() {
        return wipeCount.get();
    }

    void forceIdleSlotGenerationForTest(long targetGeneration) {
        lock.lock();
        try {
            ReusableSlot idle = freeSlots.peekFirst();
            if (idle == null) {
                throw new IllegalStateException("No idle slot available in freeSlots for test");
            }
            idle.forceGenerationForTest(targetGeneration);
        } finally {
            lock.unlock();
        }
    }

    private void recycleSlot(ReusableSlot slot, long expectedGen) {
        slot.zeroize();
        activeSlotCount.decrementAndGet();
        lock.lock();
        try {
            if (!cancelled.get()) {
                slot.markAvailable(expectedGen);
                freeSlots.addLast(slot);
            }
            slotAvailable.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Mutable metadata + pre-allocated reusable buffers for a single leased frame generation.
     * Lifecycle transitions use a single bit-packed 64-bit CAS word encoding:
     * bits [62..18] = strictly monotonic 45-bit generation;
     * bits [17..16] = 2-bit {@link SlotLifecycleState};
     * bits [15..0]  = 16-bit unsigned reference count (0..65,535).
     */
    private final class ReusableSlot {

        private static final int REF_BITS = 16;
        private static final long REF_MASK = (1L << REF_BITS) - 1L;
        private static final int LIFECYCLE_SHIFT = 16;
        private static final int GENERATION_SHIFT = 18;

        private final byte[] rgbData = new byte[MAX_RGB_BYTES];
        private final double[] roiScratch = new double[ROI_SCRATCH_DOUBLES];
        private final AtomicLong state = new AtomicLong(packState(0L, SlotLifecycleState.AVAILABLE, 0));

        private int sequenceIndex;
        private long clientTimestampMs;
        private int reportedWidth;
        private int reportedHeight;
        private int width;
        private int height;
        private int frameByteLength;
        private String sha256Hex;

        static long packState(long generation, SlotLifecycleState lifecycle, int refCount) {
            if (generation < 0L || generation > MAX_GENERATION) {
                throw new IllegalStateException("BufferLease slot generation overflow: " + generation);
            }
            if (refCount < 0 || refCount > MAX_REF_COUNT) {
                throw new IllegalStateException("BufferLease slot reference count out of bounds: " + refCount);
            }
            return (generation << GENERATION_SHIFT)
                    | ((long) lifecycle.code() << LIFECYCLE_SHIFT)
                    | (refCount & REF_MASK);
        }

        static long unpackGeneration(long packed) {
            return packed >>> GENERATION_SHIFT;
        }

        static SlotLifecycleState unpackLifecycle(long packed) {
            return SlotLifecycleState.fromCode((int) ((packed >>> LIFECYCLE_SHIFT) & 0x3L));
        }

        static int unpackRefCount(long packed) {
            return (int) (packed & REF_MASK);
        }

        SlotHandle activate() {
            while (true) {
                long cur = state.get();
                SlotLifecycleState lifecycle = unpackLifecycle(cur);
                int refs = unpackRefCount(cur);
                long curGen = unpackGeneration(cur);
                if (lifecycle != SlotLifecycleState.AVAILABLE || refs != 0) {
                    throw new IllegalStateException(
                            "Cannot activate slot in lifecycle=" + lifecycle + ", refCount=" + refs);
                }
                if (curGen >= MAX_GENERATION) {
                    throw new IllegalStateException("BufferLease slot generation limit exhausted");
                }
                resetMetadata();
                long nextGen = curGen + 1L;
                long next = packState(nextGen, SlotLifecycleState.ACQUIRED, 1);
                if (state.compareAndSet(cur, next)) {
                    return new SlotHandle(this, nextGen);
                }
            }
        }

        void resetMetadata() {
            this.sequenceIndex = 0;
            this.clientTimestampMs = 0L;
            this.reportedWidth = 0;
            this.reportedHeight = 0;
            this.width = 0;
            this.height = 0;
            this.frameByteLength = 0;
            this.sha256Hex = null;
        }

        boolean tryIncrementRef(long expectedGen) {
            while (true) {
                if (cancelled.get()) {
                    return false;
                }
                long cur = state.get();
                long gen = unpackGeneration(cur);
                SlotLifecycleState lifecycle = unpackLifecycle(cur);
                int refs = unpackRefCount(cur);
                if (gen != expectedGen) {
                    return false;
                }
                if (lifecycle != SlotLifecycleState.ACQUIRED && lifecycle != SlotLifecycleState.RETAINED) {
                    return false;
                }
                if (refs <= 0) {
                    return false;
                }
                if (refs >= MAX_REF_COUNT) {
                    throw new IllegalStateException(
                            "BufferLease slot reference count overflow (max=" + MAX_REF_COUNT + ")");
                }
                long next = packState(gen, SlotLifecycleState.RETAINED, refs + 1);
                if (state.compareAndSet(cur, next)) {
                    if (cancelled.get()) {
                        decrementRef(expectedGen);
                        return false;
                    }
                    return true;
                }
            }
        }

        void decrementRef(long expectedGen) {
            while (true) {
                long cur = state.get();
                long gen = unpackGeneration(cur);
                SlotLifecycleState lifecycle = unpackLifecycle(cur);
                int refs = unpackRefCount(cur);
                if (gen != expectedGen) {
                    throw new IllegalStateException(
                            "Stale BufferLease.SlotHandle release rejected: expectedGen=" + expectedGen
                                    + ", actualGen=" + gen);
                }
                if (refs <= 0 || (lifecycle != SlotLifecycleState.ACQUIRED && lifecycle != SlotLifecycleState.RETAINED)) {
                    throw new IllegalStateException(
                            "Slot reference count underflow: lifecycle=" + lifecycle + ", refCount=" + refs);
                }
                if (refs == 1) {
                    long next = packState(gen, SlotLifecycleState.RECYCLED, 0);
                    if (state.compareAndSet(cur, next)) {
                        recycleSlot(this, expectedGen);
                        return;
                    }
                } else {
                    SlotLifecycleState nextLifecycle = (refs - 1 == 1)
                            ? SlotLifecycleState.ACQUIRED
                            : SlotLifecycleState.RETAINED;
                    long next = packState(gen, nextLifecycle, refs - 1);
                    if (state.compareAndSet(cur, next)) {
                        return;
                    }
                }
            }
        }

        void markAvailable(long expectedGen) {
            while (true) {
                long cur = state.get();
                long gen = unpackGeneration(cur);
                SlotLifecycleState lifecycle = unpackLifecycle(cur);
                int refs = unpackRefCount(cur);
                if (gen != expectedGen || lifecycle != SlotLifecycleState.RECYCLED || refs != 0) {
                    throw new IllegalStateException(
                            "Cannot mark slot AVAILABLE: expectedGen=" + expectedGen
                                    + ", actualGen=" + gen + ", lifecycle=" + lifecycle + ", refs=" + refs);
                }
                if (state.compareAndSet(cur, packState(gen, SlotLifecycleState.AVAILABLE, 0))) {
                    return;
                }
            }
        }

        void retireFromAvailable() {
            while (true) {
                long cur = state.get();
                SlotLifecycleState lifecycle = unpackLifecycle(cur);
                int refs = unpackRefCount(cur);
                long gen = unpackGeneration(cur);
                if (lifecycle == SlotLifecycleState.RECYCLED && refs == 0) {
                    return;
                }
                if (lifecycle != SlotLifecycleState.AVAILABLE || refs != 0) {
                    throw new IllegalStateException(
                            "Cannot retire non-idle slot: lifecycle=" + lifecycle + ", refs=" + refs);
                }
                if (state.compareAndSet(cur, packState(gen, SlotLifecycleState.RECYCLED, 0))) {
                    return;
                }
            }
        }

        void forceGenerationForTest(long targetGeneration) {
            while (true) {
                long cur = state.get();
                if (unpackLifecycle(cur) != SlotLifecycleState.AVAILABLE || unpackRefCount(cur) != 0) {
                    throw new IllegalStateException("Slot must be AVAILABLE to set test generation");
                }
                if (state.compareAndSet(cur, packState(targetGeneration, SlotLifecycleState.AVAILABLE, 0))) {
                    return;
                }
            }
        }

        void zeroize() {
            Arrays.fill(rgbData, (byte) 0);
            Arrays.fill(roiScratch, 0.0d);
            resetMetadata();
            wipeCount.incrementAndGet();
        }
    }

    /**
     * Idempotent handle to a reference-counted {@link ReusableSlot}. Closing this handle more
     * than once has no additional effect.
     */
    public static final class SlotHandle implements AutoCloseable {

        private final ReusableSlot slot;
        private final long expectedGeneration;
        private final AtomicBoolean released = new AtomicBoolean(false);

        private SlotHandle(ReusableSlot slot, long expectedGeneration) {
            this.slot = slot;
            this.expectedGeneration = expectedGeneration;
        }

        private void assertOpen() {
            if (released.get()) {
                throw new IllegalStateException("BufferLease.SlotHandle has already been released");
            }
            long cur = slot.state.get();
            SlotLifecycleState lifecycle = ReusableSlot.unpackLifecycle(cur);
            if (ReusableSlot.unpackGeneration(cur) != expectedGeneration
                    || ReusableSlot.unpackRefCount(cur) <= 0
                    || (lifecycle != SlotLifecycleState.ACQUIRED && lifecycle != SlotLifecycleState.RETAINED)) {
                throw new IllegalStateException(
                        "BufferLease.SlotHandle is stale for slot generation " + expectedGeneration);
            }
        }

        /**
         * Retains an independent handle referencing the same active frame buffers.
         *
         * @return a new {@link SlotHandle}, or {@code null} if the lease is released, stale, or cancelled
         */
        public SlotHandle tryRetain() {
            if (released.get()) {
                return null;
            }
            if (!slot.tryIncrementRef(expectedGeneration)) {
                return null;
            }
            if (released.get()) {
                slot.decrementRef(expectedGeneration);
                return null;
            }
            return new SlotHandle(slot, expectedGeneration);
        }

        public int currentRefCount() {
            long cur = slot.state.get();
            return ReusableSlot.unpackGeneration(cur) == expectedGeneration
                    ? ReusableSlot.unpackRefCount(cur)
                    : 0;
        }

        public SlotLifecycleState lifecycleState() {
            long cur = slot.state.get();
            if (ReusableSlot.unpackGeneration(cur) != expectedGeneration) {
                return SlotLifecycleState.RECYCLED;
            }
            return ReusableSlot.unpackLifecycle(cur);
        }

        public long generation() {
            return expectedGeneration;
        }

        SlotHandle duplicateHandleForStaleTest() {
            return new SlotHandle(slot, expectedGeneration);
        }

        public boolean isReleased() {
            return released.get();
        }

        public byte[] rgbData() {
            assertOpen();
            return slot.rgbData;
        }

        public double[] roiScratch() {
            assertOpen();
            return slot.roiScratch;
        }

        public void populateFrameMetadata(
                int sequenceIndex,
                long clientTimestampMs,
                int reportedWidth,
                int reportedHeight,
                int width,
                int height,
                int frameByteLength,
                String sha256Hex) {
            assertOpen();
            if (width <= 0 || height <= 0 || (long) width * height * 3L > MAX_RGB_BYTES) {
                throw new IllegalArgumentException("Frame dimensions exceed BufferLease slot capacity");
            }
            slot.sequenceIndex = sequenceIndex;
            slot.clientTimestampMs = clientTimestampMs;
            slot.reportedWidth = reportedWidth;
            slot.reportedHeight = reportedHeight;
            slot.width = width;
            slot.height = height;
            slot.frameByteLength = frameByteLength;
            slot.sha256Hex = Objects.requireNonNull(sha256Hex, "sha256Hex must not be null");
        }

        public int sequenceIndex() {
            assertOpen();
            return slot.sequenceIndex;
        }

        public long clientTimestampMs() {
            assertOpen();
            return slot.clientTimestampMs;
        }

        public int reportedWidth() {
            assertOpen();
            return slot.reportedWidth;
        }

        public int reportedHeight() {
            assertOpen();
            return slot.reportedHeight;
        }

        public int width() {
            assertOpen();
            return slot.width;
        }

        public int height() {
            assertOpen();
            return slot.height;
        }

        public int frameByteLength() {
            assertOpen();
            return slot.frameByteLength;
        }

        public String sha256Hex() {
            assertOpen();
            return slot.sha256Hex;
        }

        public int activeRgbLength() {
            assertOpen();
            return slot.width * slot.height * 3;
        }

        @Override
        public void close() {
            if (released.compareAndSet(false, true)) {
                slot.decrementRef(expectedGeneration);
            }
        }
    }
}
