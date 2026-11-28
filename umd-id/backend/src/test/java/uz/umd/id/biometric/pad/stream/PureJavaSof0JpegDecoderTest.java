package uz.umd.id.biometric.pad.stream;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Increment 3 verification for {@link PureJavaSof0JpegDecoder} (Gate 0 DEC-G0-01A Option 2A):
 * validates Pure Java ITU-T T.81 SOF0 decoding across subsampling modes, restart intervals,
 * non-multiple-of-16 dimensions, bomb guards, unsupported SOF/precision/CMYK rejection,
 * >32 marker rejection, MCU interrupt checkpoints, and absence of ImageIO/JNI.
 */
class PureJavaSof0JpegDecoderTest {

    private final PureJavaSof0JpegDecoder decoder = new PureJavaSof0JpegDecoder();

    @Test
    void decodesValidBaseline420AndNonAlignedDimensionsAccurately() {
        int width = 426; // not a multiple of 16 -> exercises partial edge MCU clipping
        int height = 240;
        byte[] sourceRgb = generateColorGradientRgb(width, height);
        byte[] jpeg = TestBaselineJpegEncoder.encodeColorSof0(sourceRgb, width, height, true, 0, 1);

        try (BufferLease lease = new BufferLease(1);
             BufferLease.SlotHandle slot = lease.acquireSlot(1_000)) {
            PureJavaSof0JpegDecoder.JpegHeader header =
                    decoder.decodeIntoSlot(jpeg, 0, jpeg.length, width, height, slot);
            assertEquals(width, header.width());
            assertEquals(height, header.height());
            assertEquals(3, header.components());

            double rmse = computeRmse(sourceRgb, slot.rgbData(), width * height * 3);
            assertTrue(rmse < 6.0d, "Expected accurate baseline SOF0 decode RMSE < 6.0, got " + rmse);
        }
    }

    @Test
    void decodes444And422AndGrayscaleAndRestartIntervals() {
        // 4:4:4 with DRI restart markers
        int w = 320;
        int h = 256;
        byte[] rgb = generateColorGradientRgb(w, h);
        byte[] jpeg444Dri = TestBaselineJpegEncoder.encodeColorSof0(rgb, w, h, false, 7, 2);

        try (BufferLease lease = new BufferLease(1)) {
            try (BufferLease.SlotHandle slot = lease.acquireSlot(1_000)) {
                PureJavaSof0JpegDecoder.JpegHeader header = decoder.decodeIntoSlot(jpeg444Dri, 0, jpeg444Dri.length, w, h, slot);
                assertEquals(w, header.width());
                assertEquals(h, header.height());
                assertEquals(1, header.maxH());
                assertTrue(computeRmse(rgb, slot.rgbData(), w * h * 3) < 5.0d);
            }
            // Grayscale 1-component SOF0
            byte[] grayRgb = new byte[240 * 240 * 3];
            for (int y = 0; y < 240; y++) {
                for (int x = 0; x < 240; x++) {
                    byte v = (byte) ((x + y) & 0xFF);
                    int off = (y * 240 + x) * 3;
                    grayRgb[off] = v;
                    grayRgb[off + 1] = v;
                    grayRgb[off + 2] = v;
                }
            }
            byte[] jpegGray = TestBaselineJpegEncoder.encodeGrayscaleSof0(grayRgb, 240, 240);
            try (BufferLease.SlotHandle slot = lease.acquireSlot(1_000)) {
                PureJavaSof0JpegDecoder.JpegHeader header = decoder.decodeIntoSlot(jpegGray, 0, jpegGray.length, 240, 240, slot);
                assertEquals(1, header.components());
                assertTrue(computeRmse(grayRgb, slot.rgbData(), 240 * 240 * 3) < 5.0d);
            }
        }
    }

    @Test
    void rejectsHeaderDimensionBombsAndReportedMismatchBeforeDecoding() {
        byte[] valid = TestBaselineJpegEncoder.encodeColorSof0(
                generateColorGradientRgb(320, 240), 320, 240, true, 0, 1);

        // Mutate SOF0 width/height to 65535 x 65535 in header (tiny compressed file claiming giant raster)
        byte[] giantBomb = mutateSof0Dimensions(valid, 65535, 65535);
        assertThrows(StreamDecodingException.class, () -> decoder.inspectHeader(giantBomb, 0, giantBomb.length));

        byte[] over720p = mutateSof0Dimensions(valid, 1280, 721);
        assertThrows(StreamDecodingException.class, () -> decoder.inspectHeader(over720p, 0, over720p.length));

        byte[] belowMin = mutateSof0Dimensions(valid, 239, 240);
        assertThrows(StreamDecodingException.class, () -> decoder.inspectHeader(belowMin, 0, belowMin.length));

        // Reported dimension parity check
        try (BufferLease lease = new BufferLease(1);
             BufferLease.SlotHandle slot = lease.acquireSlot(1_000)) {
            StreamDecodingException mismatch = assertThrows(StreamDecodingException.class,
                    () -> decoder.decodeIntoSlot(valid, 0, valid.length, 640, 480, slot));
            assertTrue(mismatch.getMessage().contains("does not match"));
        }
    }

    @Test
    void rejectsUnsupportedModesPrecisionCmykTruncatedAndExcessiveMarkers() {
        byte[] valid = TestBaselineJpegEncoder.encodeColorSof0(
                generateColorGradientRgb(256, 256), 256, 256, true, 0, 1);

        // SOF2 progressive (0xFFC2), SOF1 (0xFFC1), SOF3 lossless (0xFFC3), SOF9 arithmetic (0xFFC9)
        for (byte sofMarker : new byte[]{(byte) 0xC1, (byte) 0xC2, (byte) 0xC3, (byte) 0xC9}) {
            byte[] mutated = valid.clone();
            int sofIdx = findMarkerIndex(mutated, (byte) 0xC0);
            mutated[sofIdx + 1] = sofMarker;
            assertThrows(StreamDecodingException.class, () -> decoder.inspectHeader(mutated, 0, mutated.length));
        }

        // 12-bit precision
        byte[] twelveBit = valid.clone();
        int sofIdx = findMarkerIndex(twelveBit, (byte) 0xC0);
        twelveBit[sofIdx + 4] = 12;
        assertThrows(StreamDecodingException.class, () -> decoder.inspectHeader(twelveBit, 0, twelveBit.length));

        // 4-component CMYK
        byte[] cmyk = valid.clone();
        cmyk[sofIdx + 9] = 4;
        assertThrows(StreamDecodingException.class, () -> decoder.inspectHeader(cmyk, 0, cmyk.length));

        // <= 32 non-image markers allowed; 33 non-image markers rejected
        byte[] at32 = TestBaselineJpegEncoder.encodeColorSof0(
                generateColorGradientRgb(240, 240), 240, 240, true, 0, 32);
        assertEquals(240, decoder.inspectHeader(at32, 0, at32.length).width());

        byte[] at33 = TestBaselineJpegEncoder.encodeColorSof0(
                generateColorGradientRgb(240, 240), 240, 240, true, 0, 33);
        assertThrows(StreamDecodingException.class, () -> decoder.inspectHeader(at33, 0, at33.length));

        // Truncated scan bitstream
        byte[] truncated = new byte[valid.length - 10];
        System.arraycopy(valid, 0, truncated, 0, truncated.length);
        try (BufferLease lease = new BufferLease(1);
             BufferLease.SlotHandle slot = lease.acquireSlot(1_000)) {
            assertThrows(StreamDecodingException.class,
                    () -> decoder.decodeIntoSlot(truncated, 0, truncated.length, 256, 256, slot));
        }
    }

    @Test
    void abortsPromptlyAtMcuCheckpointWhenThreadInterrupted() {
        byte[] hdJpeg = TestBaselineJpegEncoder.encodeColorSof0(
                generateColorGradientRgb(1280, 720), 1280, 720, true, 0, 1);

        try (BufferLease lease = new BufferLease(1);
             BufferLease.SlotHandle slot = lease.acquireSlot(1_000)) {
            Thread.currentThread().interrupt();
            try {
                assertThrows(StreamInterruptedException.class,
                        () -> decoder.decodeIntoSlot(hdJpeg, 0, hdJpeg.length, 1280, 720, slot));
            } finally {
                Thread.interrupted(); // clear interrupt status for test runner
            }
        }
    }

    @Test
    void confirmsZeroImageIoOrJniReferencesInCompiledStreamPackage() throws IOException {
        for (Class<?> clazz : new Class<?>[]{
                PureJavaSof0JpegDecoder.class,
                StreamBurstContainerReader.class,
                BoundedCountingInputStream.class,
                BufferLease.class
        }) {
            String resource = "/" + clazz.getName().replace('.', '/') + ".class";
            try (InputStream is = clazz.getResourceAsStream(resource)) {
                assertNotNull(is, "Missing class bytecode for " + clazz.getName());
                String constantPoolText = new String(is.readAllBytes(), StandardCharsets.ISO_8859_1);
                assertFalse(constantPoolText.contains("javax/imageio"),
                        clazz.getSimpleName() + " must not reference javax.imageio");
                assertFalse(constantPoolText.contains("java/awt"),
                        clazz.getSimpleName() + " must not reference java.awt");
                assertFalse(constantPoolText.contains("loadLibrary"),
                        clazz.getSimpleName() + " must not call System.loadLibrary");
            }
        }
    }

    private static int findMarkerIndex(byte[] jpeg, byte markerLow) {
        for (int i = 2; i < jpeg.length - 1; i++) {
            if (jpeg[i] == (byte) 0xFF && jpeg[i + 1] == markerLow) {
                return i;
            }
        }
        throw new AssertionError("Marker 0xFF" + String.format("%02X", markerLow) + " not found");
    }

    private static byte[] mutateSof0Dimensions(byte[] jpeg, int newWidth, int newHeight) {
        byte[] copy = jpeg.clone();
        int idx = findMarkerIndex(copy, (byte) 0xC0);
        copy[idx + 5] = (byte) ((newHeight >>> 8) & 0xFF);
        copy[idx + 6] = (byte) (newHeight & 0xFF);
        copy[idx + 7] = (byte) ((newWidth >>> 8) & 0xFF);
        copy[idx + 8] = (byte) (newWidth & 0xFF);
        return copy;
    }

    private static double computeRmse(byte[] expected, byte[] actual, int len) {
        double sumSq = 0.0d;
        for (int i = 0; i < len; i++) {
            int diff = (expected[i] & 0xFF) - (actual[i] & 0xFF);
            sumSq += diff * diff;
        }
        return Math.sqrt(sumSq / len);
    }

    static byte[] generateColorGradientRgb(int width, int height) {
        byte[] rgb = new byte[width * height * 3];
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int off = (y * width + x) * 3;
                rgb[off] = (byte) ((x * 220) / width + 16);
                rgb[off + 1] = (byte) ((y * 220) / height + 16);
                rgb[off + 2] = (byte) (((x ^ y) * 180) / Math.max(width, height) + 32);
            }
        }
        return rgb;
    }

    /**
     * Pure Java minimal baseline SOF0 JPEG encoder used exclusively to synthesize real compliant
     * ITU-T T.81 JPEGs across subsampling/marker permutations inside unit & integration tests.
     */
    static final class TestBaselineJpegEncoder {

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

        // High-quality near-lossless test quantization tables (scaled low so gradient tests remain tight)
        private static final int[] LUMA_QT = buildFlatQuantTable(2);
        private static final int[] CHROMA_QT = buildFlatQuantTable(3);

        // Standard ITU-T T.81 Annex K.3/K.5 Huffman specs
        private static final int[] BITS_DC_LUM = {0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0};
        private static final int[] VAL_DC_LUM = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
        private static final int[] BITS_DC_CHR = {0, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0};
        private static final int[] VAL_DC_CHR = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};

        private static final int[] BITS_AC_LUM = {0, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7D};
        private static final int[] VAL_AC_LUM = {
                0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
                0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
                0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
                0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
                0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
                0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
                0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
                0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
                0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
                0xF9, 0xFA
        };

        private static final int[] BITS_AC_CHR = {0, 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77};
        private static final int[] VAL_AC_CHR = {
                0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
                0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0,
                0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34, 0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
                0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
                0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
                0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
                0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
                0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA,
                0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
                0xF9, 0xFA
        };

        private static final int[][] DC_LUM_ENC = buildEncodeTable(BITS_DC_LUM, VAL_DC_LUM);
        private static final int[][] DC_CHR_ENC = buildEncodeTable(BITS_DC_CHR, VAL_DC_CHR);
        private static final int[][] AC_LUM_ENC = buildEncodeTable(BITS_AC_LUM, VAL_AC_LUM);
        private static final int[][] AC_CHR_ENC = buildEncodeTable(BITS_AC_CHR, VAL_AC_CHR);
        private static final double[][] DCT_COS = buildFftBasis();

        private static int[] buildFlatQuantTable(int q) {
            int[] t = new int[64];
            for (int i = 0; i < 64; i++) {
                t[i] = q + (i / 16);
            }
            return t;
        }

        private static double[][] buildFftBasis() {
            double[][] c = new double[8][8];
            double a0 = 1.0d / Math.sqrt(8.0d);
            for (int u = 0; u < 8; u++) {
                double au = (u == 0) ? a0 : 0.5d;
                for (int x = 0; x < 8; x++) {
                    c[u][x] = au * Math.cos(((2.0d * x + 1.0d) * u * Math.PI) / 16.0d);
                }
            }
            return c;
        }

        private static int[][] buildEncodeTable(int[] bits, int[] vals) {
            int[][] map = new int[256][2]; // [sym][0=code, 1=len]
            int code = 0;
            int k = 0;
            for (int len = 1; len <= 16; len++) {
                for (int i = 0; i < bits[len]; i++) {
                    int sym = vals[k++];
                    map[sym][0] = code;
                    map[sym][1] = len;
                    code++;
                }
                code <<= 1;
            }
            return map;
        }

        static byte[] encodeColorSof0(
                byte[] rgb,
                int width,
                int height,
                boolean subsampling420,
                int restartInterval,
                int appMarkerCount) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(width * height / 2);
            // SOI
            out.write(0xFF);
            out.write(0xD8);

            // APP0/COM markers
            for (int m = 0; m < appMarkerCount; m++) {
                out.write(0xFF);
                out.write(m == 0 ? 0xE0 : 0xFE);
                out.write(0x00);
                out.write(0x04);
                out.write('U');
                out.write('M');
            }

            // Packed DQT (table 0 = luma, table 1 = chroma)
            writeDqt(out, 0, LUMA_QT);
            writeDqt(out, 1, CHROMA_QT);

            // SOF0
            int hY = subsampling420 ? 2 : 1;
            int vY = subsampling420 ? 2 : 1;
            out.write(0xFF);
            out.write(0xC0);
            out.write(0x00);
            out.write(17); // 8 + 3*3
            out.write(8);
            out.write((height >>> 8) & 0xFF);
            out.write(height & 0xFF);
            out.write((width >>> 8) & 0xFF);
            out.write(width & 0xFF);
            out.write(3);
            out.write(1);
            out.write((hY << 4) | vY);
            out.write(0);
            out.write(2);
            out.write(0x11);
            out.write(1);
            out.write(3);
            out.write(0x11);
            out.write(1);

            // DHT tables
            writeDht(out, 0, 0, BITS_DC_LUM, VAL_DC_LUM);
            writeDht(out, 1, 0, BITS_AC_LUM, VAL_AC_LUM);
            writeDht(out, 0, 1, BITS_DC_CHR, VAL_DC_CHR);
            writeDht(out, 1, 1, BITS_AC_CHR, VAL_AC_CHR);

            if (restartInterval > 0) {
                out.write(0xFF);
                out.write(0xDD);
                out.write(0x00);
                out.write(0x04);
                out.write((restartInterval >>> 8) & 0xFF);
                out.write(restartInterval & 0xFF);
            }

            // SOS
            out.write(0xFF);
            out.write(0xDA);
            out.write(0x00);
            out.write(12);
            out.write(3);
            out.write(1);
            out.write(0x00);
            out.write(2);
            out.write(0x11);
            out.write(3);
            out.write(0x11);
            out.write(0);
            out.write(63);
            out.write(0);

            int mcuW = hY * 8;
            int mcuH = vY * 8;
            int mcuCols = (width + mcuW - 1) / mcuW;
            int mcuRows = (height + mcuH - 1) / mcuH;
            BitWriter bw = new BitWriter(out);
            int[] dcPred = new int[3];
            double[] block = new double[64];
            int mcuIdx = 0;
            int rstIdx = 0;

            for (int my = 0; my < mcuRows; my++) {
                for (int mx = 0; mx < mcuCols; mx++) {
                    if (restartInterval > 0 && mcuIdx > 0 && (mcuIdx % restartInterval) == 0) {
                        bw.flushWithOnes();
                        out.write(0xFF);
                        out.write(0xD0 + (rstIdx & 7));
                        rstIdx++;
                        dcPred[0] = dcPred[1] = dcPred[2] = 0;
                    }
                    // Luma blocks
                    for (int by = 0; by < vY; by++) {
                        for (int bx = 0; bx < hY; bx++) {
                            fillLumaBlock(rgb, width, height, mx * mcuW + bx * 8, my * mcuH + by * 8, block);
                            dcPred[0] = encodeBlock(block, LUMA_QT, DC_LUM_ENC, AC_LUM_ENC, dcPred[0], bw);
                        }
                    }
                    // Cb block
                    fillChromaBlock(rgb, width, height, mx * mcuW, my * mcuH, hY, vY, true, block);
                    dcPred[1] = encodeBlock(block, CHROMA_QT, DC_CHR_ENC, AC_CHR_ENC, dcPred[1], bw);
                    // Cr block
                    fillChromaBlock(rgb, width, height, mx * mcuW, my * mcuH, hY, vY, false, block);
                    dcPred[2] = encodeBlock(block, CHROMA_QT, DC_CHR_ENC, AC_CHR_ENC, dcPred[2], bw);
                    mcuIdx++;
                }
            }

            bw.flushWithOnes();
            out.write(0xFF);
            out.write(0xD9);
            return out.toByteArray();
        }

        static byte[] encodeGrayscaleSof0(byte[] rgb, int width, int height) {
            ByteArrayOutputStream out = new ByteArrayOutputStream(width * height / 2);
            out.write(0xFF);
            out.write(0xD8);
            writeDqt(out, 0, LUMA_QT);
            out.write(0xFF);
            out.write(0xC0);
            out.write(0x00);
            out.write(11);
            out.write(8);
            out.write((height >>> 8) & 0xFF);
            out.write(height & 0xFF);
            out.write((width >>> 8) & 0xFF);
            out.write(width & 0xFF);
            out.write(1);
            out.write(1);
            out.write(0x11);
            out.write(0);
            writeDht(out, 0, 0, BITS_DC_LUM, VAL_DC_LUM);
            writeDht(out, 1, 0, BITS_AC_LUM, VAL_AC_LUM);

            out.write(0xFF);
            out.write(0xDA);
            out.write(0x00);
            out.write(8);
            out.write(1);
            out.write(1);
            out.write(0x00);
            out.write(0);
            out.write(63);
            out.write(0);

            int mcuCols = (width + 7) / 8;
            int mcuRows = (height + 7) / 8;
            BitWriter bw = new BitWriter(out);
            int dcPred = 0;
            double[] block = new double[64];
            for (int my = 0; my < mcuRows; my++) {
                for (int mx = 0; mx < mcuCols; mx++) {
                    fillLumaBlock(rgb, width, height, mx * 8, my * 8, block);
                    dcPred = encodeBlock(block, LUMA_QT, DC_LUM_ENC, AC_LUM_ENC, dcPred, bw);
                }
            }
            bw.flushWithOnes();
            out.write(0xFF);
            out.write(0xD9);
            return out.toByteArray();
        }

        private static void fillLumaBlock(byte[] rgb, int w, int h, int x0, int y0, double[] out) {
            for (int y = 0; y < 8; y++) {
                int sy = Math.min(y0 + y, h - 1);
                for (int x = 0; x < 8; x++) {
                    int sx = Math.min(x0 + x, w - 1);
                    int off = (sy * w + sx) * 3;
                    int r = rgb[off] & 0xFF;
                    int g = rgb[off + 1] & 0xFF;
                    int b = rgb[off + 2] & 0xFF;
                    out[y * 8 + x] = (0.299d * r + 0.587d * g + 0.114d * b) - 128.0d;
                }
            }
        }

        private static void fillChromaBlock(
                byte[] rgb, int w, int h, int x0, int y0, int hStep, int vStep, boolean isCb, double[] out) {
            for (int y = 0; y < 8; y++) {
                int sy = Math.min(y0 + y * vStep, h - 1);
                for (int x = 0; x < 8; x++) {
                    int sx = Math.min(x0 + x * hStep, w - 1);
                    int off = (sy * w + sx) * 3;
                    int r = rgb[off] & 0xFF;
                    int g = rgb[off + 1] & 0xFF;
                    int b = rgb[off + 2] & 0xFF;
                    double c = isCb
                            ? (-0.168736d * r - 0.331264d * g + 0.5d * b)
                            : (0.5d * r - 0.418688d * g - 0.081312d * b);
                    out[y * 8 + x] = c;
                }
            }
        }

        private static int encodeBlock(
                double[] block, int[] qt, int[][] dcEnc, int[][] acEnc, int lastDc, BitWriter bw) {
            double[] tmp = new double[64];
            for (int y = 0; y < 8; y++) {
                for (int u = 0; u < 8; u++) {
                    double s = 0.0d;
                    for (int x = 0; x < 8; x++) {
                        s += block[y * 8 + x] * DCT_COS[u][x];
                    }
                    tmp[y * 8 + u] = s;
                }
            }
            int[] qCoeff = new int[64];
            for (int v = 0; v < 8; v++) {
                for (int u = 0; u < 8; u++) {
                    double s = 0.0d;
                    for (int y = 0; y < 8; y++) {
                        s += tmp[y * 8 + u] * DCT_COS[v][y];
                    }
                    qCoeff[v * 8 + u] = (int) Math.round(s);
                }
            }
            int[] zz = new int[64];
            for (int k = 0; k < 64; k++) {
                zz[k] = (int) Math.round(qCoeff[ZIGZAG[k]] / (double) qt[k]);
            }

            int dc = zz[0];
            int diff = dc - lastDc;
            int cat = category(diff);
            bw.writeBits(dcEnc[cat][0], dcEnc[cat][1]);
            if (cat > 0) {
                bw.writeBits(diff >= 0 ? diff : diff + (1 << cat) - 1, cat);
            }

            int endOfNonZero = 63;
            while (endOfNonZero > 0 && zz[endOfNonZero] == 0) {
                endOfNonZero--;
            }
            int zeroRun = 0;
            for (int k = 1; k <= endOfNonZero; k++) {
                int v = zz[k];
                if (v == 0) {
                    zeroRun++;
                } else {
                    while (zeroRun >= 16) {
                        bw.writeBits(acEnc[0xF0][0], acEnc[0xF0][1]);
                        zeroRun -= 16;
                    }
                    int acCat = category(v);
                    int sym = (zeroRun << 4) | acCat;
                    bw.writeBits(acEnc[sym][0], acEnc[sym][1]);
                    bw.writeBits(v >= 0 ? v : v + (1 << acCat) - 1, acCat);
                    zeroRun = 0;
                }
            }
            if (endOfNonZero < 63) {
                bw.writeBits(acEnc[0x00][0], acEnc[0x00][1]); // EOB
            }
            return dc;
        }

        private static int category(int val) {
            int abs = Math.abs(val);
            int cat = 0;
            while (abs > 0) {
                abs >>>= 1;
                cat++;
            }
            return cat;
        }

        private static void writeDqt(ByteArrayOutputStream out, int id, int[] table) {
            out.write(0xFF);
            out.write(0xDB);
            out.write(0x00);
            out.write(67);
            out.write(id & 0x0F);
            for (int v : table) {
                out.write(v & 0xFF);
            }
        }

        private static void writeDht(ByteArrayOutputStream out, int tc, int th, int[] bits, int[] vals) {
            int len = 2 + 1 + 16 + vals.length;
            out.write(0xFF);
            out.write(0xC4);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
            out.write((tc << 4) | th);
            for (int i = 1; i <= 16; i++) {
                out.write(bits[i] & 0xFF);
            }
            for (int v : vals) {
                out.write(v & 0xFF);
            }
        }

        private static final class BitWriter {
            private final ByteArrayOutputStream out;
            private int buf;
            private int bits;

            BitWriter(ByteArrayOutputStream out) {
                this.out = out;
            }

            void writeBits(int code, int count) {
                for (int i = count - 1; i >= 0; i--) {
                    buf = (buf << 1) | ((code >>> i) & 1);
                    bits++;
                    if (bits == 8) {
                        emitByte(buf & 0xFF);
                        buf = 0;
                        bits = 0;
                    }
                }
            }

            void flushWithOnes() {
                if (bits > 0) {
                    int fill = 8 - bits;
                    int padded = (buf << fill) | ((1 << fill) - 1);
                    emitByte(padded & 0xFF);
                    buf = 0;
                    bits = 0;
                }
            }

            private void emitByte(int b) {
                out.write(b);
                if (b == 0xFF) {
                    out.write(0x00);
                }
            }
        }
    }
}
