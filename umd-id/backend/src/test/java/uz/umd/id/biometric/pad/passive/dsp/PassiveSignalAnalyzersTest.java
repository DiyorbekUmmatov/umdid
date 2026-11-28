package uz.umd.id.biometric.pad.passive.dsp;

import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.pad.QualityLimitation;
import uz.umd.id.biometric.pad.stream.StreamInterruptedException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Increment 4 verification for Gate 0 DEC-G0-01B-FFT custom Pure Java DSP analyzers:
 * independently validates radix-2 2D FFT against direct O(N^4) DFT reference vectors,
 * Parseval energy conservation, moire spike discrimination, Lucas-Kanade optical flow +
 * affine residual discrimination, and BT.601 photometric glare/exposure checks.
 */
class PassiveSignalAnalyzersTest {

    private final Fft2DAnalyzer fftAnalyzer = new Fft2DAnalyzer();
    private final OpticalFlowAnalyzer flowAnalyzer = new OpticalFlowAnalyzer();
    private final PhotometricReflectanceAnalyzer photometricAnalyzer = new PhotometricReflectanceAnalyzer();

    @Test
    void fft2dMatchesIndependentDirectDftReferenceVectorsAndParsevalTheorem() {
        int n = 16;
        double[] real = new double[n * n];
        double[] imag = new double[n * n];
        double spatialEnergy = 0.0d;
        for (int y = 0; y < n; y++) {
            for (int x = 0; x < n; x++) {
                double val = Math.sin(0.5d * x + 0.3d * y) + 0.4d * Math.cos(1.1d * y - 0.2d * x);
                real[y * n + x] = val;
                imag[y * n + x] = (x == y) ? 0.25d : 0.0d;
                spatialEnergy += val * val + imag[y * n + x] * imag[y * n + x];
            }
        }

        // Compute independent direct brute-force 2D DFT reference
        double[] refRe = new double[n * n];
        double[] refIm = new double[n * n];
        for (int ky = 0; ky < n; ky++) {
            for (int kx = 0; kx < n; kx++) {
                double sumRe = 0.0d;
                double sumIm = 0.0d;
                for (int y = 0; y < n; y++) {
                    for (int x = 0; x < n; x++) {
                        double angle = -2.0d * Math.PI * (((double) kx * x) / n + ((double) ky * y) / n);
                        double c = Math.cos(angle);
                        double s = Math.sin(angle);
                        double inRe = real[y * n + x];
                        double inIm = imag[y * n + x];
                        sumRe += inRe * c - inIm * s;
                        sumIm += inRe * s + inIm * c;
                    }
                }
                refRe[ky * n + kx] = sumRe;
                refIm[ky * n + kx] = sumIm;
            }
        }

        double[] origRe = real.clone();
        double[] origIm = imag.clone();
        fftAnalyzer.fft2d(real, imag, n, false);

        double spectralEnergy = 0.0d;
        for (int i = 0; i < n * n; i++) {
            assertEquals(refRe[i], real[i], 1e-9d, "Real DFT mismatch at idx " + i);
            assertEquals(refIm[i], imag[i], 1e-9d, "Imag DFT mismatch at idx " + i);
            spectralEnergy += real[i] * real[i] + imag[i] * imag[i];
        }
        // Parseval's Theorem: sum |x|^2 == (1 / N^2) * sum |X|^2
        assertEquals(spatialEnergy, spectralEnergy / (n * n), 1e-9d);

        // Inverse round-trip must recover exact input
        fftAnalyzer.fft2d(real, imag, n, true);
        for (int i = 0; i < n * n; i++) {
            assertEquals(origRe[i], real[i], 1e-10d);
            assertEquals(origIm[i], imag[i], 1e-10d);
        }
    }

    @Test
    void fftDetectsPeriodicMoireSpikesAndHandlesMinimum240x240AndValidationGuards() {
        double[] scratch = new double[256 * 256];

        // Natural low-frequency smooth face-like gradient (240x240 minimum boundary)
        byte[] smoothFrame = new byte[240 * 240 * 3];
        for (int y = 0; y < 240; y++) {
            for (int x = 0; x < 240; x++) {
                double dx = (x - 120.0d) / 80.0d;
                double dy = (y - 120.0d) / 90.0d;
                int v = (int) Math.max(0, Math.min(255, Math.round(180.0d * Math.exp(-(dx * dx + dy * dy)) + 30.0d)));
                int off = (y * 240 + x) * 3;
                smoothFrame[off] = (byte) v;
                smoothFrame[off + 1] = (byte) v;
                smoothFrame[off + 2] = (byte) v;
            }
        }
        Fft2DAnalyzer.FftAnalysisResult natural = fftAnalyzer.analyzeFrame(smoothFrame, 240, 240, scratch);
        assertFalse(natural.periodicMoirePeakDetected());

        // Strong periodic high-frequency sinusoidal grid simulating display moire (fx = 96, fy = 96 cycles/256px)
        byte[] moireFrame = new byte[320 * 256 * 3];
        for (int y = 0; y < 256; y++) {
            for (int x = 0; x < 320; x++) {
                double grid = 80.0d * Math.sin(2.0d * Math.PI * 96.0d * x / 256.0d)
                        * Math.cos(2.0d * Math.PI * 96.0d * y / 256.0d);
                int v = (int) Math.max(0, Math.min(255, Math.round(128.0d + grid)));
                int off = (y * 320 + x) * 3;
                moireFrame[off] = (byte) v;
                moireFrame[off + 1] = (byte) v;
                moireFrame[off + 2] = (byte) v;
            }
        }
        Fft2DAnalyzer.FftAnalysisResult moire = fftAnalyzer.analyzeFrame(moireFrame, 320, 256, scratch);
        assertTrue(moire.periodicMoirePeakDetected());
        assertTrue(moire.highFrequencyRatio() > natural.highFrequencyRatio());
        assertTrue(moire.livenessScoreContribution() < natural.livenessScoreContribution());

        // Guard validation: invalid dimension, non-power-of-two, NaN, interrupt
        assertThrows(IllegalArgumentException.class,
                () -> fftAnalyzer.analyzeFrame(smoothFrame, 239, 240, scratch));
        assertThrows(IllegalArgumentException.class,
                () -> fftAnalyzer.fft2d(new double[100], new double[100], 10, false));
        double[] nanArr = new double[256];
        nanArr[5] = Double.NaN;
        assertThrows(IllegalArgumentException.class,
                () -> Fft2DAnalyzer.fft1d(nanArr, new double[256], 256, false));

        Thread.currentThread().interrupt();
        try {
            assertThrows(StreamInterruptedException.class,
                    () -> fftAnalyzer.fft2d(new double[64 * 64], new double[64 * 64], 64, false));
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void opticalFlowDistinguishesStaticRigidPlanarAndNonPlanarMotion() {
        int w = 320;
        int h = 240;
        byte[] base = generateRichTexturedFaceFrame(w, h, 0.0d, 0.0d, 0.0d);
        byte[] same = base.clone();
        byte[] planarShifted = generateRichTexturedFaceFrame(w, h, 2.0d, 1.0d, 2.0d);
        byte[] nonPlanarMoved = generateRichTexturedFaceFrame(w, h, 0.5d, 0.2d, 3.0d); // inner ROI moves relative to outer

        OpticalFlowAnalyzer.PairFlowMetrics staticMetrics = flowAnalyzer.analyzeFramePair(base, same, w, h);
        assertTrue(staticMetrics.trackedPoints() > 10);
        assertTrue(staticMetrics.meanDisplacementPx() < 0.05d);

        OpticalFlowAnalyzer.PairFlowMetrics rigidPlanar = flowAnalyzer.analyzeFramePair(base, planarShifted, w, h);
        assertTrue(rigidPlanar.meanDisplacementPx() > 1.2d,
                "Expected rigid shift magnitude > 1.2px, got " + rigidPlanar.meanDisplacementPx());
        assertTrue(rigidPlanar.nonPlanarResidualPx() < 0.35d,
                "Expected rigid affine residual < 0.35px, got " + rigidPlanar.nonPlanarResidualPx());

        OpticalFlowAnalyzer.PairFlowMetrics nonPlanar = flowAnalyzer.analyzeFramePair(base, nonPlanarMoved, w, h);
        assertTrue(nonPlanar.nonPlanarResidualPx() > rigidPlanar.nonPlanarResidualPx() * 2.0d,
                "Expected non-planar inner parallax residual well above rigid planar");

        double staticScore = OpticalFlowAnalyzer.scoreBurstFlow(staticMetrics.meanDisplacementPx(),
                staticMetrics.nonPlanarResidualPx(), 1.0d);
        double liveScore = OpticalFlowAnalyzer.scoreBurstFlow(nonPlanar.meanDisplacementPx(),
                nonPlanar.nonPlanarResidualPx(), 0.0d);
        assertTrue(liveScore > staticScore);
    }

    @Test
    void photometricAnalyzerEvaluatesSkinChromaGlareAndExposureLimitations() {
        int w = 240;
        int h = 240;

        // Warm textured skin-range pattern with natural 3D diffuse shading dynamic range
        byte[] naturalSkin = new byte[w * h * 3];
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                int mod = (int) (32 * Math.sin(x * 0.09) + 18 * Math.cos(y * 0.08));
                int off = (y * w + x) * 3;
                naturalSkin[off] = (byte) Math.min(255, Math.max(0, 195 + mod));
                naturalSkin[off + 1] = (byte) Math.min(255, Math.max(0, 145 + mod));
                naturalSkin[off + 2] = (byte) Math.min(255, Math.max(0, 118 + mod));
            }
        }
        PhotometricReflectanceAnalyzer.PhotometricResult skinRes = photometricAnalyzer.analyzeFrame(naturalSkin, w, h);
        assertTrue(skinRes.skinChromaRatio() > 0.70d);
        assertTrue(skinRes.specularGlareRatio() < 0.01d);
        assertTrue(skinRes.limitations().isEmpty());

        // Dark underexposed frame
        byte[] dark = new byte[w * h * 3];
        for (int i = 0; i < dark.length; i++) {
            dark[i] = 6;
        }
        PhotometricReflectanceAnalyzer.PhotometricResult darkRes = photometricAnalyzer.analyzeFrame(dark, w, h);
        List<String> darkCodes = darkRes.limitations().stream().map(QualityLimitation::code).toList();
        assertTrue(darkCodes.contains("UNDEREXPOSED"));
        assertTrue(darkCodes.contains("LOW_TEXTURE_CONTRAST"));

        // Glare-dominated frame (bright neutral reflection patch over 25% of central ROI)
        byte[] glare = naturalSkin.clone();
        for (int y = 60; y < 160; y++) {
            for (int x = 60; x < 160; x++) {
                int off = (y * w + x) * 3;
                glare[off] = (byte) 244;
                glare[off + 1] = (byte) 244;
                glare[off + 2] = (byte) 244;
            }
        }
        PhotometricReflectanceAnalyzer.PhotometricResult glareRes = photometricAnalyzer.analyzeFrame(glare, w, h);
        List<String> glareCodes = glareRes.limitations().stream().map(QualityLimitation::code).toList();
        assertTrue(glareCodes.contains("SPECULAR_GLARE_DETECTED"));
        assertTrue(glareRes.photometricScore() < skinRes.photometricScore());
    }

    @Test
    void confirmsZeroThirdPartyFftOrNativeDependenciesInDspPackage() throws IOException {
        for (Class<?> clazz : new Class<?>[]{
                Fft2DAnalyzer.class,
                OpticalFlowAnalyzer.class,
                PhotometricReflectanceAnalyzer.class
        }) {
            String resource = "/" + clazz.getName().replace('.', '/') + ".class";
            try (InputStream is = clazz.getResourceAsStream(resource)) {
                assertNotNull(is);
                String cp = new String(is.readAllBytes(), StandardCharsets.ISO_8859_1);
                assertFalse(cp.contains("jtransforms"), clazz.getSimpleName() + " must not use JTransforms");
                assertFalse(cp.contains("opencv"), clazz.getSimpleName() + " must not use OpenCV");
                assertFalse(cp.contains("loadLibrary"), clazz.getSimpleName() + " must not use JNI");
            }
        }
    }

    private static byte[] generateRichTexturedFaceFrame(
            int width, int height, double outerShiftX, double outerShiftY, double innerShiftX) {
        byte[] rgb = new byte[width * height * 3];
        double cx = width * 0.5d;
        double cy = height * 0.5d;
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                double distCenter = Math.hypot((x - cx) / (width * 0.16d), (y - cy) / (height * 0.22d));
                boolean isInnerFace = distCenter <= 1.0d;
                double sx = isInnerFace ? x - innerShiftX : x - outerShiftX;
                double sy = isInnerFace ? y - outerShiftY * 0.2d : y - outerShiftY;
                double pattern = 128.0d
                        + 35.0d * Math.sin(sx * 0.19d) * Math.cos(sy * 0.17d)
                        + 25.0d * Math.cos((sx + sy) * 0.29d)
                        + 15.0d * Math.sin((sx - sy) * 0.37d);
                int val = (int) Math.max(0, Math.min(255, Math.round(pattern)));
                int off = (y * width + x) * 3;
                rgb[off] = (byte) val;
                rgb[off + 1] = (byte) val;
                rgb[off + 2] = (byte) val;
            }
        }
        return rgb;
    }
}
