package uz.umd.id.biometric.pad.passive.dsp;

import uz.umd.id.biometric.pad.stream.PureJavaSof0JpegDecoder;
import uz.umd.id.biometric.pad.stream.StreamInterruptedException;

import java.util.Arrays;

/**
 * Pure Java Cooley-Tukey Radix-2 2D FFT Analyzer (Gate 0 DEC-G0-01B-FFT).
 * <p>
 * Zero external JAR dependencies and deterministic floating-point behavior.
 * Detects periodic high-frequency screen-pixel / moire peaks in the central ROI
 * while validating power-of-two bounds, arithmetic overflow, finite values, and
 * thread interruption checkpoints.
 */
public final class Fft2DAnalyzer {

    public static final int DEFAULT_FFT_SIZE = 256;
    public static final int MIN_FFT_SIZE = 16;
    public static final int MAX_FFT_SIZE = 512;

    public record FftAnalysisResult(
            double totalSpectralEnergy,
            double highFrequencyRatio,
            double peakToMeanHighFreqRatio,
            double livenessScoreContribution,
            boolean periodicMoirePeakDetected
    ) {
    }

    /**
     * Extracts centered luma ROI from RGB24 bytes into a Hanning-windowed zero-mean square grid
     * of {@value #DEFAULT_FFT_SIZE}x{@value #DEFAULT_FFT_SIZE} (zero-padding frames whose min dimension
     * is between 240 and 255), runs 2D radix-2 FFT, and computes spectral heuristic metrics.
     */
    public FftAnalysisResult analyzeFrame(byte[] rgbData, int width, int height, double[] scratchReal) {
        validateFrameAndScratch(rgbData, width, height, DEFAULT_FFT_SIZE, scratchReal);

        int n = DEFAULT_FFT_SIZE;
        int cropW = Math.min(n, width);
        int cropH = Math.min(n, height);
        int srcX0 = (width - cropW) / 2;
        int srcY0 = (height - cropH) / 2;
        int dstX0 = (n - cropW) / 2;
        int dstY0 = (n - cropH) / 2;

        Arrays.fill(scratchReal, 0, n * n, 0.0d);

        // Compute ROI mean luma first so DC offset is cleanly removed before windowing
        double sumLuma = 0.0d;
        for (int y = 0; y < cropH; y++) {
            int rowOff = (srcY0 + y) * width * 3;
            for (int x = 0; x < cropW; x++) {
                int off = rowOff + (srcX0 + x) * 3;
                double luma = 0.299d * (rgbData[off] & 0xFF)
                        + 0.587d * (rgbData[off + 1] & 0xFF)
                        + 0.114d * (rgbData[off + 2] & 0xFF);
                sumLuma += luma;
            }
        }
        double meanLuma = sumLuma / ((double) cropW * cropH);

        for (int y = 0; y < cropH; y++) {
            double wy = 0.5d * (1.0d - Math.cos((2.0d * Math.PI * y) / (cropH - 1)));
            int srcRow = (srcY0 + y) * width * 3;
            int dstRow = (dstY0 + y) * n;
            for (int x = 0; x < cropW; x++) {
                double wx = 0.5d * (1.0d - Math.cos((2.0d * Math.PI * x) / (cropW - 1)));
                int off = srcRow + (srcX0 + x) * 3;
                double luma = 0.299d * (rgbData[off] & 0xFF)
                        + 0.587d * (rgbData[off + 1] & 0xFF)
                        + 0.114d * (rgbData[off + 2] & 0xFF);
                scratchReal[dstRow + dstX0 + x] = (luma - meanLuma) * wx * wy;
            }
        }

        double[] imag = new double[n * n];
        fft2d(scratchReal, imag, n, false);

        double totalEnergy = 0.0d;
        double highFreqEnergy = 0.0d;
        double highFreqMax = 0.0d;
        int highFreqCount = 0;
        double nyquist = n * 0.5d;
        double highCutoffSq = Math.pow(0.35d * nyquist, 2.0d);

        for (int fy = 0; fy < n; fy++) {
            int sy = (fy <= n / 2) ? fy : fy - n;
            int rowOff = fy * n;
            for (int fx = 0; fx < n; fx++) {
                int sx = (fx <= n / 2) ? fx : fx - n;
                if (sx == 0 && sy == 0) {
                    continue;
                }
                double re = scratchReal[rowOff + fx];
                double im = imag[rowOff + fx];
                double power = re * re + im * im;
                if (!Double.isFinite(power)) {
                    throw new IllegalStateException("Non-finite spectral power encountered during 2D FFT");
                }
                totalEnergy += power;
                double distSq = (double) sx * sx + (double) sy * sy;
                if (distSq >= highCutoffSq) {
                    highFreqEnergy += power;
                    if (power > highFreqMax) {
                        highFreqMax = power;
                    }
                    highFreqCount++;
                }
            }
        }

        if (totalEnergy <= 1e-9d) {
            return new FftAnalysisResult(0.0d, 0.0d, 0.0d, 0.25d, false);
        }

        double highFreqRatio = clamp01(highFreqEnergy / totalEnergy);
        double meanHighFreq = highFreqCount > 0 ? (highFreqEnergy / highFreqCount) : 0.0d;
        double peakToMean = meanHighFreq > 1e-9d ? (highFreqMax / meanHighFreq) : 0.0d;

        // Sharp periodic harmonics (display pixel grid / halftone moire) produce localized spikes in HF band
        boolean periodicPeak = peakToMean > 180.0d && highFreqRatio > 0.08d;
        double penalty = periodicPeak
                ? Math.min(0.65d, (peakToMean - 120.0d) / 400.0d + highFreqRatio * 0.6d)
                : Math.min(0.35d, highFreqRatio * 0.5d);
        double score = clamp01(1.0d - penalty);

        return new FftAnalysisResult(totalEnergy, highFreqRatio, peakToMean, score, periodicPeak);
    }

    /**
     * Separable N x N complex radix-2 Cooley-Tukey 2D FFT operating in place on row-major flattened
     * {@code real} and {@code imag} arrays.
     */
    public void fft2d(double[] real, double[] imag, int n, boolean inverse) {
        validateGridParameters(real, imag, n);

        double[] colRe = new double[n];
        double[] colIm = new double[n];
        double[] rowRe = new double[n];
        double[] rowIm = new double[n];

        // 1. 1D FFT along every row
        for (int y = 0; y < n; y++) {
            if ((y & 15) == 0 && Thread.currentThread().isInterrupted()) {
                throw new StreamInterruptedException("2D FFT interrupted at row " + y);
            }
            int rowOff = y * n;
            System.arraycopy(real, rowOff, rowRe, 0, n);
            System.arraycopy(imag, rowOff, rowIm, 0, n);
            fft1d(rowRe, rowIm, n, inverse);
            System.arraycopy(rowRe, 0, real, rowOff, n);
            System.arraycopy(rowIm, 0, imag, rowOff, n);
        }

        // 2. 1D FFT along every column
        for (int x = 0; x < n; x++) {
            if ((x & 15) == 0 && Thread.currentThread().isInterrupted()) {
                throw new StreamInterruptedException("2D FFT interrupted at column " + x);
            }
            for (int y = 0; y < n; y++) {
                colRe[y] = real[y * n + x];
                colIm[y] = imag[y * n + x];
            }
            fft1d(colRe, colIm, n, inverse);
            for (int y = 0; y < n; y++) {
                real[y * n + x] = colRe[y];
                imag[y * n + x] = colIm[y];
            }
        }
    }

    /**
     * In-place iterative Cooley-Tukey radix-2 1D complex FFT with finite-value validation.
     */
    public static void fft1d(double[] real, double[] imag, int n, boolean inverse) {
        if (real == null || imag == null || real.length < n || imag.length < n) {
            throw new IllegalArgumentException("FFT arrays null or smaller than N");
        }
        if (n < 2 || (n & (n - 1)) != 0 || n > MAX_FFT_SIZE) {
            throw new IllegalArgumentException("FFT length N must be power of two in [2.." + MAX_FFT_SIZE + "]: " + n);
        }
        for (int i = 0; i < n; i++) {
            if (!Double.isFinite(real[i]) || !Double.isFinite(imag[i])) {
                throw new IllegalArgumentException("FFT input contains NaN or Inf at index " + i);
            }
        }

        // Bit-reversal permutation
        for (int i = 1, j = 0; i < n; i++) {
            int bit = n >>> 1;
            while ((j & bit) != 0) {
                j ^= bit;
                bit >>>= 1;
            }
            j ^= bit;
            if (i < j) {
                double tr = real[i];
                double ti = imag[i];
                real[i] = real[j];
                imag[i] = imag[j];
                real[j] = tr;
                imag[j] = ti;
            }
        }

        double sign = inverse ? 1.0d : -1.0d;
        for (int len = 2; len <= n; len <<= 1) {
            double ang = sign * (2.0d * Math.PI / len);
            double wlenRe = Math.cos(ang);
            double wlenIm = Math.sin(ang);
            int half = len >>> 1;
            for (int i = 0; i < n; i += len) {
                double wRe = 1.0d;
                double wIm = 0.0d;
                for (int j = 0; j < half; j++) {
                    int idxEven = i + j;
                    int idxOdd = idxEven + half;
                    double oddRe = real[idxOdd] * wRe - imag[idxOdd] * wIm;
                    double oddIm = real[idxOdd] * wIm + imag[idxOdd] * wRe;

                    double evenRe = real[idxEven];
                    double evenIm = imag[idxEven];

                    real[idxEven] = evenRe + oddRe;
                    imag[idxEven] = evenIm + oddIm;
                    real[idxOdd] = evenRe - oddRe;
                    imag[idxOdd] = evenIm - oddIm;

                    double nextWRe = wRe * wlenRe - wIm * wlenIm;
                    wIm = wRe * wlenIm + wIm * wlenRe;
                    wRe = nextWRe;
                }
            }
        }

        if (inverse) {
            double invN = 1.0d / n;
            for (int i = 0; i < n; i++) {
                real[i] *= invN;
                imag[i] *= invN;
            }
        }
    }

    private static void validateFrameAndScratch(
            byte[] rgbData, int width, int height, int fftSize, double[] scratchReal) {
        if (rgbData == null) {
            throw new IllegalArgumentException("rgbData must not be null");
        }
        if (width < PureJavaSof0JpegDecoder.MIN_WIDTH || width > PureJavaSof0JpegDecoder.MAX_WIDTH
                || height < PureJavaSof0JpegDecoder.MIN_HEIGHT || height > PureJavaSof0JpegDecoder.MAX_HEIGHT) {
            throw new IllegalArgumentException("Frame dimensions outside Stage 4.3 bounds: " + width + "x" + height);
        }
        long requiredRgbBytes = (long) width * height * 3L;
        if (rgbData.length < requiredRgbBytes) {
            throw new IllegalArgumentException("rgbData buffer smaller than width*height*3");
        }
        int requiredGrid = fftSize * fftSize;
        if (scratchReal == null || scratchReal.length < requiredGrid) {
            throw new IllegalArgumentException("scratchReal length must be >= " + requiredGrid);
        }
    }

    private static void validateGridParameters(double[] real, double[] imag, int n) {
        if (n < MIN_FFT_SIZE || n > MAX_FFT_SIZE || (n & (n - 1)) != 0) {
            throw new IllegalArgumentException("FFT grid N must be power of two in [" + MIN_FFT_SIZE + ".." + MAX_FFT_SIZE + "]");
        }
        long nn = (long) n * n;
        if (nn > Integer.MAX_VALUE || real == null || imag == null || real.length < nn || imag.length < nn) {
            throw new IllegalArgumentException("FFT 2D grid buffers missing or smaller than N*N");
        }
    }

    private static double clamp01(double v) {
        if (!Double.isFinite(v) || v <= 0.0d) {
            return 0.0d;
        }
        return Math.min(v, 1.0d);
    }
}
