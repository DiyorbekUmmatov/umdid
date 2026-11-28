package uz.umd.id.biometric.pad.stream;

import java.util.Arrays;

/**
 * Pure Java ITU-T T.81 Baseline DCT (SOF0, 0xFFC0) JPEG Decoder (Gate 0 DEC-G0-01A Option 2A).
 * <p>
 * Security invariants:
 * <ul>
 *   <li>Zero native/JNI dependencies and zero {@code javax.imageio} / {@code java.awt} usage.</li>
 *   <li>Header and dimension validation ([240..1280] x [240..720], &lt;= 921,600 pixels, reported dimension parity)
 *       executes strictly BEFORE raster output or IDCT decode work.</li>
 *   <li>Explicitly rejects progressive (SOF2), extended (SOF1), lossless (SOF3), arithmetic (SOF9/10),
 *       12/16-bit precision, 4-component CMYK/YCCK, >32 non-image markers, and truncated bitstreams.</li>
 *   <li>Polls {@link Thread#isInterrupted()} at every MCU row and every 64 MCUs for cooperative deadline cancellation.</li>
 * </ul>
 */
public final class PureJavaSof0JpegDecoder {

    public static final int MIN_WIDTH = 240;
    public static final int MAX_WIDTH = 1280;
    public static final int MIN_HEIGHT = 240;
    public static final int MAX_HEIGHT = 720;
    public static final long MAX_PIXELS = 921_600L;
    public static final int MAX_NON_IMAGE_MARKERS = 32;
    public static final int MAX_TOTAL_MARKERS = 96;

    // ITU-T T.81 Figure A.6 zig-zag scan order mapping scan position k -> 8x8 linear index
    private static final int[] ZIGZAG = {
            0,  1,  8, 16,  9,  2,  3, 10,
            17, 24, 32, 25, 18, 11,  4,  5,
            12, 19, 26, 33, 40, 48, 41, 34,
            27, 20, 13,  6,  7, 14, 21, 28,
            35, 42, 49, 56, 57, 50, 43, 36,
            29, 22, 15, 23, 30, 37, 44, 51,
            58, 59, 52, 45, 38, 31, 39, 46,
            53, 60, 61, 54, 47, 55, 62, 63
    };

    // Separable orthonormal 1D Type-II IDCT basis: COS_T[spatialCoord][freqIndex]
    private static final double[][] IDCT_COS_T = buildIdctBasis();

    private static double[][] buildIdctBasis() {
        double[][] basis = new double[8][8];
        double alpha0 = 1.0d / Math.sqrt(8.0d);
        double alphaK = 0.5d;
        for (int x = 0; x < 8; x++) {
            for (int u = 0; u < 8; u++) {
                double alpha = (u == 0) ? alpha0 : alphaK;
                basis[x][u] = alpha * Math.cos(((2.0d * x + 1.0d) * u * Math.PI) / 16.0d);
            }
        }
        return basis;
    }

    public record JpegHeader(int width, int height, int components, int maxH, int maxV) {
    }

    private static final class FrameComponent {
        int id;
        int hSample;
        int vSample;
        int quantTableId;
        int dcTableId;
        int acTableId;
    }

    private static final class HuffmanTable {
        final int[] minCode = new int[17];
        final int[] maxCode = new int[17];
        final int[] valPtr = new int[17];
        final int[] huffVal;
        boolean defined;

        HuffmanTable(int[] bits, int[] huffVal) {
            this.huffVal = huffVal;
            int code = 0;
            int k = 0;
            for (int i = 1; i <= 16; i++) {
                if (bits[i] == 0) {
                    maxCode[i] = -1;
                } else {
                    valPtr[i] = k;
                    minCode[i] = code;
                    k += bits[i];
                    code += bits[i] - 1;
                    maxCode[i] = code;
                    code++;
                }
                code <<= 1;
            }
            this.defined = true;
        }
    }

    private static final class BitstreamReader {
        private final byte[] data;
        private final int end;
        private int pos;
        private int bitBuffer;
        private int bitsLeft;
        private int pendingMarker = -1;

        BitstreamReader(byte[] data, int start, int end) {
            this.data = data;
            this.pos = start;
            this.end = end;
        }

        int readBit() {
            if (bitsLeft == 0) {
                int b = nextEntropyByte();
                bitBuffer = b;
                bitsLeft = 8;
            }
            bitsLeft--;
            return (bitBuffer >>> bitsLeft) & 1;
        }

        int readBits(int count) {
            int val = 0;
            for (int i = 0; i < count; i++) {
                val = (val << 1) | readBit();
            }
            return val;
        }

        int decodeHuffman(HuffmanTable table) {
            int code = 0;
            for (int len = 1; len <= 16; len++) {
                code = (code << 1) | readBit();
                int max = table.maxCode[len];
                if (max >= 0 && code <= max) {
                    int idx = table.valPtr[len] + (code - table.minCode[len]);
                    if (idx < 0 || idx >= table.huffVal.length) {
                        throw new StreamDecodingException("Huffman table index out of bounds in scan");
                    }
                    return table.huffVal[idx];
                }
            }
            throw new StreamDecodingException("Invalid Huffman code encountered in baseline JPEG scan");
        }

        void consumeRestartMarker(int expectedRestartIndex) {
            discardPartialByteBits();
            int marker = readNextMarkerInScan();
            int expected = 0xD0 + (expectedRestartIndex & 7);
            if (marker != expected) {
                throw new StreamDecodingException(
                        "Expected JPEG RST" + (expectedRestartIndex & 7) + " marker, found 0xFF"
                                + String.format("%02X", marker));
            }
        }

        void expectEndOfImage() {
            discardPartialByteBits();
            int marker = (pendingMarker != -1) ? consumePendingMarker() : findNextMarkerSkippingPadding();
            if (marker != 0xD9) {
                throw new StreamDecodingException(
                        "Expected EOI (0xFFD9) after baseline scan completion, found 0xFF"
                                + String.format("%02X", marker));
            }
        }

        private void discardPartialByteBits() {
            bitsLeft = 0;
            bitBuffer = 0;
        }

        private int nextEntropyByte() {
            if (pendingMarker != -1) {
                throw new StreamDecodingException(
                        "Unexpected JPEG marker 0xFF" + String.format("%02X", pendingMarker)
                                + " inside entropy-coded MCU");
            }
            if (pos >= end) {
                throw new StreamDecodingException("Truncated baseline JPEG entropy bitstream");
            }
            int b = data[pos++] & 0xFF;
            if (b != 0xFF) {
                return b;
            }
            // Skip any fill 0xFF bytes, then inspect byte stuffing or marker
            int b2;
            do {
                if (pos >= end) {
                    throw new StreamDecodingException("Truncated JPEG marker escape in entropy bitstream");
                }
                b2 = data[pos++] & 0xFF;
            } while (b2 == 0xFF);
            if (b2 == 0x00) {
                return 0xFF;
            }
            pendingMarker = b2;
            throw new StreamDecodingException(
                    "Premature JPEG marker 0xFF" + String.format("%02X", b2)
                            + " encountered before all MCUs completed");
        }

        private int readNextMarkerInScan() {
            if (pendingMarker != -1) {
                return consumePendingMarker();
            }
            return findNextMarkerSkippingPadding();
        }

        private int consumePendingMarker() {
            int m = pendingMarker;
            pendingMarker = -1;
            return m;
        }

        private int findNextMarkerSkippingPadding() {
            if (pos >= end) {
                throw new StreamDecodingException("Truncated baseline JPEG stream before marker");
            }
            int b = data[pos++] & 0xFF;
            if (b != 0xFF) {
                throw new StreamDecodingException(
                        "Expected JPEG marker prefix 0xFF at scan boundary, found 0x"
                                + String.format("%02X", b));
            }
            int code;
            do {
                if (pos >= end) {
                    throw new StreamDecodingException("Truncated JPEG marker at end of stream");
                }
                code = data[pos++] & 0xFF;
            } while (code == 0xFF);
            if (code == 0x00) {
                throw new StreamDecodingException("Unexpected byte-stuffed 0xFF00 where marker was expected");
            }
            return code;
        }
    }

    /**
     * Parses markers up to and validating {@code SOF0} without allocating pixel raster arrays,
     * rejecting malformed modes and dimension bombs early.
     */
    public JpegHeader inspectHeader(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 4 || offset + length > data.length) {
            throw new StreamDecodingException("Invalid JPEG byte buffer bounds");
        }
        int end = offset + length;
        int pos = offset;
        if ((data[pos] & 0xFF) != 0xFF || (data[pos + 1] & 0xFF) != 0xD8) {
            throw new StreamDecodingException("JPEG frame missing SOI (0xFFD8) header");
        }
        pos += 2;

        int nonImageMarkers = 0;
        int totalMarkers = 0;
        while (pos < end) {
            while (pos < end && (data[pos] & 0xFF) != 0xFF) {
                throw new StreamDecodingException("Malformed JPEG marker framing");
            }
            while (pos < end && (data[pos] & 0xFF) == 0xFF) {
                pos++;
            }
            if (pos >= end) {
                throw new StreamDecodingException("Truncated JPEG marker header");
            }
            int marker = data[pos++] & 0xFF;
            if (marker == 0x00 || marker == 0xD9) {
                throw new StreamDecodingException("JPEG missing baseline SOF0 frame header");
            }
            totalMarkers++;
            if (totalMarkers > MAX_TOTAL_MARKERS) {
                throw new StreamDecodingException("JPEG marker count exceeds security limit");
            }
            if ((marker >= 0xE0 && marker <= 0xEF) || marker == 0xFE) {
                nonImageMarkers++;
                if (nonImageMarkers > MAX_NON_IMAGE_MARKERS) {
                    throw new StreamDecodingException(
                            "JPEG non-image marker count exceeds limit of " + MAX_NON_IMAGE_MARKERS);
                }
            }
            validateSupportedMarker(marker);
            if (marker == 0xDA) {
                throw new StreamDecodingException("JPEG SOS encountered before SOF0 header");
            }
            if (marker >= 0xD0 && marker <= 0xD7) {
                continue;
            }
            int segEnd = readSegmentEnd(data, pos, end, marker);
            if (marker == 0xC0) {
                FrameComponent[] components = parseSof0Components(data, pos + 2, segEnd);
                int precision = data[pos + 2] & 0xFF;
                int height = readU16(data, pos + 3);
                int width = readU16(data, pos + 5);
                if (precision != 8) {
                    throw new StreamDecodingException("Unsupported JPEG precision: " + precision + "-bit (only 8-bit SOF0 allowed)");
                }
                validateDimensions(width, height);
                int maxH = 1;
                int maxV = 1;
                for (FrameComponent c : components) {
                    maxH = Math.max(maxH, c.hSample);
                    maxV = Math.max(maxV, c.vSample);
                }
                return new JpegHeader(width, height, components.length, maxH, maxV);
            }
            pos = segEnd;
        }
        throw new StreamDecodingException("Truncated JPEG header before SOF0");
    }

    /**
     * Decodes a complete baseline SOF0 JPEG frame directly into the leased slot's pre-allocated
     * RGB buffer, enforcing reported dimension parity before allocating work arrays or IDCT writes.
     */
    public JpegHeader decodeIntoSlot(
            byte[] jpegBytes,
            int offset,
            int length,
            int expectedWidth,
            int expectedHeight,
            BufferLease.SlotHandle slot) {
        if (slot == null) {
            throw new IllegalArgumentException("BufferLease.SlotHandle must not be null");
        }
        if (jpegBytes == null || offset < 0 || length < 4 || offset + length > jpegBytes.length) {
            throw new StreamDecodingException("Invalid JPEG byte slice");
        }
        int end = offset + length;
        int pos = offset;
        if ((jpegBytes[pos] & 0xFF) != 0xFF || (jpegBytes[pos + 1] & 0xFF) != 0xD8) {
            throw new StreamDecodingException("JPEG frame missing SOI (0xFFD8) header");
        }
        pos += 2;

        int[][] quantTables = new int[4][64];
        boolean[] quantDefined = new boolean[4];
        HuffmanTable[] dcTables = new HuffmanTable[4];
        HuffmanTable[] acTables = new HuffmanTable[4];
        int restartInterval = 0;

        FrameComponent[] components = null;
        int width = -1;
        int height = -1;
        int maxH = 1;
        int maxV = 1;
        int nonImageMarkers = 0;
        int totalMarkers = 0;
        int sosStart = -1;

        while (pos < end) {
            if ((jpegBytes[pos] & 0xFF) != 0xFF) {
                throw new StreamDecodingException("Expected JPEG marker 0xFF at offset " + pos);
            }
            while (pos < end && (jpegBytes[pos] & 0xFF) == 0xFF) {
                pos++;
            }
            if (pos >= end) {
                throw new StreamDecodingException("Truncated JPEG marker");
            }
            int marker = jpegBytes[pos++] & 0xFF;
            totalMarkers++;
            if (totalMarkers > MAX_TOTAL_MARKERS) {
                throw new StreamDecodingException("JPEG total marker count exceeds limit");
            }
            if ((marker >= 0xE0 && marker <= 0xEF) || marker == 0xFE) {
                nonImageMarkers++;
                if (nonImageMarkers > MAX_NON_IMAGE_MARKERS) {
                    throw new StreamDecodingException(
                            "JPEG non-image marker count exceeds limit of " + MAX_NON_IMAGE_MARKERS);
                }
            }

            validateSupportedMarker(marker);
            if (marker == 0xD8) {
                throw new StreamDecodingException("Unexpected nested SOI marker in JPEG");
            }
            if (marker == 0xD9) {
                throw new StreamDecodingException("Unexpected EOI before SOS scan");
            }
            if (marker >= 0xD0 && marker <= 0xD7) {
                continue;
            }

            int segEnd = readSegmentEnd(jpegBytes, pos, end, marker);
            int payloadStart = pos + 2;

            switch (marker) {
                case 0xDB -> parseDqt(jpegBytes, payloadStart, segEnd, quantTables, quantDefined);
                case 0xC4 -> parseDht(jpegBytes, payloadStart, segEnd, dcTables, acTables);
                case 0xDD -> restartInterval = parseDri(jpegBytes, payloadStart, segEnd);
                case 0xC0 -> {
                    if (components != null) {
                        throw new StreamDecodingException("Duplicate SOF0 header in JPEG frame");
                    }
                    int precision = jpegBytes[payloadStart] & 0xFF;
                    if (precision != 8) {
                        throw new StreamDecodingException(
                                "Unsupported JPEG sample precision " + precision + "-bit (only 8-bit SOF0 allowed)");
                    }
                    height = readU16(jpegBytes, payloadStart + 1);
                    width = readU16(jpegBytes, payloadStart + 3);
                    validateDimensions(width, height);
                    if (expectedWidth > 0 && width != expectedWidth) {
                        throw new StreamDecodingException(
                                "JPEG SOF0 width " + width + " does not match burst header reportedWidth " + expectedWidth);
                    }
                    if (expectedHeight > 0 && height != expectedHeight) {
                        throw new StreamDecodingException(
                                "JPEG SOF0 height " + height + " does not match burst header reportedHeight " + expectedHeight);
                    }
                    components = parseSof0Components(jpegBytes, payloadStart, segEnd);
                    for (FrameComponent c : components) {
                        maxH = Math.max(maxH, c.hSample);
                        maxV = Math.max(maxV, c.vSample);
                    }
                }
                case 0xDA -> {
                    if (components == null) {
                        throw new StreamDecodingException("JPEG SOS encountered before SOF0 frame header");
                    }
                    parseSos(jpegBytes, payloadStart, segEnd, components, dcTables, acTables, quantDefined);
                    sosStart = segEnd;
                }
                default -> {
                    // Validated APP0..APP15 or COM segment skipped safely
                }
            }
            pos = segEnd;
            if (sosStart != -1) {
                break;
            }
        }

        if (components == null || sosStart == -1) {
            throw new StreamDecodingException("Incomplete JPEG frame: missing SOF0 or SOS scan");
        }

        decodeEntropyScan(
                jpegBytes,
                sosStart,
                end,
                width,
                height,
                maxH,
                maxV,
                restartInterval,
                components,
                quantTables,
                dcTables,
                acTables,
                slot.rgbData());

        return new JpegHeader(width, height, components.length, maxH, maxV);
    }

    private void decodeEntropyScan(
            byte[] data,
            int scanStart,
            int end,
            int width,
            int height,
            int maxH,
            int maxV,
            int restartInterval,
            FrameComponent[] components,
            int[][] quantTables,
            HuffmanTable[] dcTables,
            HuffmanTable[] acTables,
            byte[] outRgb) {
        int mcuWidth = maxH * 8;
        int mcuHeight = maxV * 8;
        int mcuCols = (width + mcuWidth - 1) / mcuWidth;
        int mcuRows = (height + mcuHeight - 1) / mcuHeight;

        BitstreamReader bits = new BitstreamReader(data, scanStart, end);
        int[] dcPred = new int[components.length];
        int[] zzBlock = new int[64];
        double[] rowWork = new double[64];
        // Up to max 4 blocks per component per MCU (maxH, maxV <= 2)
        int[][][] componentPixels = new int[components.length][4][64];

        int mcuIndex = 0;
        int rstIndex = 0;

        for (int my = 0; my < mcuRows; my++) {
            checkInterrupted();
            for (int mx = 0; mx < mcuCols; mx++) {
                if ((mcuIndex & 63) == 0) {
                    checkInterrupted();
                }
                if (restartInterval > 0 && mcuIndex > 0 && (mcuIndex % restartInterval) == 0) {
                    bits.consumeRestartMarker(rstIndex);
                    rstIndex = (rstIndex + 1) & 7;
                    Arrays.fill(dcPred, 0);
                }

                for (int cIdx = 0; cIdx < components.length; cIdx++) {
                    FrameComponent comp = components[cIdx];
                    int[] qTable = quantTables[comp.quantTableId];
                    HuffmanTable dcTable = dcTables[comp.dcTableId];
                    HuffmanTable acTable = acTables[comp.acTableId];
                    int blocksInComp = comp.hSample * comp.vSample;

                    for (int b = 0; b < blocksInComp; b++) {
                        Arrays.fill(zzBlock, 0);
                        int dcSize = bits.decodeHuffman(dcTable);
                        if (dcSize > 11) {
                            throw new StreamDecodingException("Invalid baseline JPEG DC Huffman category: " + dcSize);
                        }
                        int dcDiff = (dcSize == 0) ? 0 : extend(bits.readBits(dcSize), dcSize);
                        dcPred[cIdx] += dcDiff;
                        zzBlock[0] = dcPred[cIdx] * qTable[0];

                        int k = 1;
                        while (k < 64) {
                            int rs = bits.decodeHuffman(acTable);
                            int r = (rs >>> 4) & 0x0F;
                            int s = rs & 0x0F;
                            if (s == 0) {
                                if (r == 15) {
                                    k += 16;
                                } else {
                                    break; // EOB
                                }
                            } else {
                                k += r;
                                if (k >= 64) {
                                    throw new StreamDecodingException("AC run-length exceeds 8x8 DCT block");
                                }
                                if (s > 10) {
                                    throw new StreamDecodingException("Invalid baseline JPEG AC category: " + s);
                                }
                                int acVal = extend(bits.readBits(s), s);
                                zzBlock[ZIGZAG[k]] = acVal * qTable[k];
                                k++;
                            }
                        }

                        idct8x8(zzBlock, rowWork, componentPixels[cIdx][b]);
                    }
                }

                writeMcuRgb(
                        mx, my, mcuWidth, mcuHeight, maxH, maxV,
                        width, height, components, componentPixels, outRgb);
                mcuIndex++;
            }
        }

        bits.expectEndOfImage();
    }

    private static void writeMcuRgb(
            int mx,
            int my,
            int mcuWidth,
            int mcuHeight,
            int maxH,
            int maxV,
            int imgWidth,
            int imgHeight,
            FrameComponent[] components,
            int[][][] compPixels,
            byte[] outRgb) {
        int originX = mx * mcuWidth;
        int originY = my * mcuHeight;
        int limitX = Math.min(mcuWidth, imgWidth - originX);
        int limitY = Math.min(mcuHeight, imgHeight - originY);

        if (components.length == 1) {
            FrameComponent c0 = components[0];
            for (int dy = 0; dy < limitY; dy++) {
                int outRow = (originY + dy) * imgWidth * 3;
                int sy = (dy * c0.vSample) / maxV;
                int bRow = (sy >>> 3) * c0.hSample;
                int py = (sy & 7) << 3;
                for (int dx = 0; dx < limitX; dx++) {
                    int sx = (dx * c0.hSample) / maxH;
                    int yVal = compPixels[0][bRow + (sx >>> 3)][py + (sx & 7)];
                    int off = outRow + (originX + dx) * 3;
                    byte yb = (byte) yVal;
                    outRgb[off] = yb;
                    outRgb[off + 1] = yb;
                    outRgb[off + 2] = yb;
                }
            }
            return;
        }

        FrameComponent cY = components[0];
        FrameComponent cCb = components[1];
        FrameComponent cCr = components[2];

        for (int dy = 0; dy < limitY; dy++) {
            int outRow = (originY + dy) * imgWidth * 3;
            int yy = (dy * cY.vSample) / maxV;
            int byRow = (yy >>> 3) * cY.hSample;
            int py = (yy & 7) << 3;

            int cby = (dy * cCb.vSample) / maxV;
            int bcbRow = (cby >>> 3) * cCb.hSample;
            int pcb = (cby & 7) << 3;

            int cry = (dy * cCr.vSample) / maxV;
            int bcrRow = (cry >>> 3) * cCr.hSample;
            int pcr = (cry & 7) << 3;

            for (int dx = 0; dx < limitX; dx++) {
                int yx = (dx * cY.hSample) / maxH;
                int y = compPixels[0][byRow + (yx >>> 3)][py + (yx & 7)];

                int cbx = (dx * cCb.hSample) / maxH;
                double cb = compPixels[1][bcbRow + (cbx >>> 3)][pcb + (cbx & 7)] - 128.0d;

                int crx = (dx * cCr.hSample) / maxH;
                double cr = compPixels[2][bcrRow + (crx >>> 3)][pcr + (crx & 7)] - 128.0d;

                int r = clampByte((int) Math.round(y + 1.402d * cr));
                int g = clampByte((int) Math.round(y - 0.344136d * cb - 0.714136d * cr));
                int b = clampByte((int) Math.round(y + 1.772d * cb));

                int off = outRow + (originX + dx) * 3;
                outRgb[off] = (byte) r;
                outRgb[off + 1] = (byte) g;
                outRgb[off + 2] = (byte) b;
            }
        }
    }

    private static void idct8x8(int[] dequantBlock, double[] rowWork, int[] outPixels) {
        // Horizontal 1D IDCT across all 8 frequency rows
        for (int v = 0; v < 8; v++) {
            int rowOff = v << 3;
            for (int x = 0; x < 8; x++) {
                double[] cosX = IDCT_COS_T[x];
                double sum = 0.0d;
                for (int u = 0; u < 8; u++) {
                    int coeff = dequantBlock[rowOff + u];
                    if (coeff != 0) {
                        sum += coeff * cosX[u];
                    }
                }
                rowWork[rowOff + x] = sum;
            }
        }
        // Vertical 1D IDCT + level shift (+128) & clamp [0, 255]
        for (int y = 0; y < 8; y++) {
            double[] cosY = IDCT_COS_T[y];
            int outOff = y << 3;
            for (int x = 0; x < 8; x++) {
                double sum = 0.0d;
                for (int v = 0; v < 8; v++) {
                    sum += rowWork[(v << 3) + x] * cosY[v];
                }
                outPixels[outOff + x] = clampByte((int) Math.round(sum + 128.0d));
            }
        }
    }

    private static int clampByte(int value) {
        if (value <= 0) {
            return 0;
        }
        return Math.min(value, 255);
    }

    private static int extend(int v, int t) {
        int vt = 1 << (t - 1);
        if (v < vt) {
            return v + (-1 << t) + 1;
        }
        return v;
    }

    private static void checkInterrupted() {
        if (Thread.currentThread().isInterrupted()) {
            throw new StreamInterruptedException("Baseline JPEG decoder interrupted at MCU checkpoint");
        }
    }

    private static void validateSupportedMarker(int marker) {
        if (marker == 0xC1 || marker == 0xC2 || marker == 0xC3
                || (marker >= 0xC5 && marker <= 0xC7)
                || (marker >= 0xC9 && marker <= 0xCB)
                || (marker >= 0xCD && marker <= 0xCF)) {
            throw new StreamDecodingException(
                    "Unsupported JPEG SOF mode 0xFF" + String.format("%02X", marker)
                            + ": only baseline sequential DCT (SOF0 / 0xFFC0) is permitted");
        }
        if (marker == 0xDC) {
            throw new StreamDecodingException("Unsupported JPEG DNL segment (0xFFDC)");
        }
    }

    private static int readSegmentEnd(byte[] data, int lengthOffset, int end, int marker) {
        if (lengthOffset + 2 > end) {
            throw new StreamDecodingException("Truncated JPEG marker length for 0xFF" + String.format("%02X", marker));
        }
        int segLen = readU16(data, lengthOffset);
        if (segLen < 2 || lengthOffset + segLen > end) {
            throw new StreamDecodingException(
                    "Invalid JPEG segment length " + segLen + " for marker 0xFF" + String.format("%02X", marker));
        }
        return lengthOffset + segLen;
    }

    private static void validateDimensions(int width, int height) {
        if (width < MIN_WIDTH || width > MAX_WIDTH || height < MIN_HEIGHT || height > MAX_HEIGHT) {
            throw new StreamDecodingException(
                    "JPEG dimensions " + width + "x" + height + " outside permitted bounds ["
                            + MIN_WIDTH + ".." + MAX_WIDTH + "]x[" + MIN_HEIGHT + ".." + MAX_HEIGHT + "]");
        }
        if ((long) width * height > MAX_PIXELS) {
            throw new StreamDecodingException(
                    "JPEG total pixels exceed ceiling of " + MAX_PIXELS);
        }
    }

    private static FrameComponent[] parseSof0Components(byte[] data, int payloadStart, int segEnd) {
        if (payloadStart + 6 > segEnd) {
            throw new StreamDecodingException("Truncated SOF0 frame header");
        }
        int numComponents = data[payloadStart + 5] & 0xFF;
        if (numComponents != 1 && numComponents != 3) {
            throw new StreamDecodingException(
                    "Unsupported JPEG component count " + numComponents + " (only 1 grayscale or 3 YCbCr allowed; CMYK rejected)");
        }
        if (payloadStart + 6 + numComponents * 3 != segEnd) {
            throw new StreamDecodingException("Malformed SOF0 component table length");
        }

        FrameComponent[] comps = new FrameComponent[numComponents];
        int maxH = 1;
        int maxV = 1;
        int totalBlocksPerMcu = 0;

        for (int i = 0; i < numComponents; i++) {
            int off = payloadStart + 6 + i * 3;
            FrameComponent c = new FrameComponent();
            c.id = data[off] & 0xFF;
            int hv = data[off + 1] & 0xFF;
            c.hSample = (hv >>> 4) & 0x0F;
            c.vSample = hv & 0x0F;
            c.quantTableId = data[off + 2] & 0xFF;
            if (c.hSample < 1 || c.hSample > 2 || c.vSample < 1 || c.vSample > 2) {
                throw new StreamDecodingException(
                        "Unsupported baseline JPEG sampling factors " + c.hSample + "x" + c.vSample);
            }
            if (c.quantTableId > 3) {
                throw new StreamDecodingException("Invalid JPEG quantization table selector: " + c.quantTableId);
            }
            for (int j = 0; j < i; j++) {
                if (comps[j].id == c.id) {
                    throw new StreamDecodingException("Duplicate SOF0 component ID: " + c.id);
                }
            }
            maxH = Math.max(maxH, c.hSample);
            maxV = Math.max(maxV, c.vSample);
            totalBlocksPerMcu += c.hSample * c.vSample;
            comps[i] = c;
        }
        if (totalBlocksPerMcu > 10) {
            throw new StreamDecodingException("Baseline JPEG MCU blocks exceed ITU-T T.81 limit (10)");
        }
        for (FrameComponent c : comps) {
            if ((maxH % c.hSample) != 0 || (maxV % c.vSample) != 0) {
                throw new StreamDecodingException("Non-integral subsampling ratio in SOF0 component");
            }
        }
        return comps;
    }

    private static void parseDqt(
            byte[] data,
            int start,
            int segEnd,
            int[][] quantTables,
            boolean[] quantDefined) {
        int pos = start;
        if (pos >= segEnd) {
            throw new StreamDecodingException("Empty JPEG DQT segment");
        }
        while (pos < segEnd) {
            int pqTq = data[pos++] & 0xFF;
            int pq = (pqTq >>> 4) & 0x0F;
            int tq = pqTq & 0x0F;
            if (pq != 0) {
                throw new StreamDecodingException("Unsupported 16-bit DQT precision in baseline SOF0 decoder");
            }
            if (tq > 3) {
                throw new StreamDecodingException("Invalid JPEG DQT table selector: " + tq);
            }
            if (pos + 64 > segEnd) {
                throw new StreamDecodingException("Truncated JPEG DQT quantization table");
            }
            for (int i = 0; i < 64; i++) {
                quantTables[tq][i] = data[pos + i] & 0xFF;
            }
            quantDefined[tq] = true;
            pos += 64;
        }
    }

    private static void parseDht(
            byte[] data,
            int start,
            int segEnd,
            HuffmanTable[] dcTables,
            HuffmanTable[] acTables) {
        int pos = start;
        if (pos >= segEnd) {
            throw new StreamDecodingException("Empty JPEG DHT segment");
        }
        while (pos < segEnd) {
            int tcTh = data[pos++] & 0xFF;
            int tc = (tcTh >>> 4) & 0x0F;
            int th = tcTh & 0x0F;
            if (tc > 1 || th > 3) {
                throw new StreamDecodingException("Invalid JPEG DHT table class/id: tc=" + tc + ", th=" + th);
            }
            if (pos + 16 > segEnd) {
                throw new StreamDecodingException("Truncated JPEG DHT code-length table");
            }
            int[] bits = new int[17];
            int totalSymbols = 0;
            int kraftRemaining = 1;
            for (int i = 1; i <= 16; i++) {
                int count = data[pos++] & 0xFF;
                bits[i] = count;
                totalSymbols += count;
                kraftRemaining = (kraftRemaining << 1) - count;
                if (kraftRemaining < 0) {
                    throw new StreamDecodingException("Over-allocated JPEG Huffman code tree (Kraft inequality violated)");
                }
            }
            if (totalSymbols > 256 || pos + totalSymbols > segEnd) {
                throw new StreamDecodingException("Invalid JPEG DHT symbol count: " + totalSymbols);
            }
            int[] values = new int[totalSymbols];
            for (int i = 0; i < totalSymbols; i++) {
                values[i] = data[pos++] & 0xFF;
            }
            HuffmanTable table = new HuffmanTable(bits, values);
            if (tc == 0) {
                dcTables[th] = table;
            } else {
                acTables[th] = table;
            }
        }
    }

    private static int parseDri(byte[] data, int start, int segEnd) {
        if (segEnd - start != 2) {
            throw new StreamDecodingException("Malformed JPEG DRI segment length");
        }
        return readU16(data, start);
    }

    private static void parseSos(
            byte[] data,
            int start,
            int segEnd,
            FrameComponent[] components,
            HuffmanTable[] dcTables,
            HuffmanTable[] acTables,
            boolean[] quantDefined) {
        if (start + 1 > segEnd) {
            throw new StreamDecodingException("Truncated JPEG SOS header");
        }
        int ns = data[start] & 0xFF;
        if (ns != components.length) {
            throw new StreamDecodingException(
                    "Non-interleaved or partial SOS component count " + ns + " unsupported; expected " + components.length);
        }
        if (start + 1 + ns * 2 + 3 != segEnd) {
            throw new StreamDecodingException("Malformed JPEG SOS header length");
        }

        boolean[] matched = new boolean[components.length];
        for (int j = 0; j < ns; j++) {
            int off = start + 1 + j * 2;
            int cs = data[off] & 0xFF;
            int tdTa = data[off + 1] & 0xFF;
            int td = (tdTa >>> 4) & 0x0F;
            int ta = tdTa & 0x0F;
            if (td > 3 || ta > 3 || dcTables[td] == null || acTables[ta] == null) {
                throw new StreamDecodingException("Missing JPEG Huffman table referenced by SOS (td=" + td + ", ta=" + ta + ")");
            }
            int found = -1;
            for (int cIdx = 0; cIdx < components.length; cIdx++) {
                if (components[cIdx].id == cs) {
                    found = cIdx;
                    break;
                }
            }
            if (found == -1 || matched[found]) {
                throw new StreamDecodingException("Invalid or duplicate SOS component selector: " + cs);
            }
            if (!quantDefined[components[found].quantTableId]) {
                throw new StreamDecodingException("Missing DQT table for component " + cs);
            }
            matched[found] = true;
            components[found].dcTableId = td;
            components[found].acTableId = ta;
        }

        int ss = data[start + 1 + ns * 2] & 0xFF;
        int se = data[start + 1 + ns * 2 + 1] & 0xFF;
        int ahAl = data[start + 1 + ns * 2 + 2] & 0xFF;
        if (ss != 0 || se != 63 || ahAl != 0) {
            throw new StreamDecodingException(
                    "Unsupported JPEG scan spectral/approximation parameters Ss=" + ss + ", Se=" + se + ", AhAl=" + ahAl);
        }
    }

    private static int readU16(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}
