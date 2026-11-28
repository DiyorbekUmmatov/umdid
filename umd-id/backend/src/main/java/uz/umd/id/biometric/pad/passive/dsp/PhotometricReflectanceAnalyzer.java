package uz.umd.id.biometric.pad.passive.dsp;

import uz.umd.id.biometric.pad.QualityLimitation;
import uz.umd.id.biometric.pad.stream.StreamInterruptedException;

import java.util.ArrayList;
import java.util.List;

/**
 * Pure Java photometric reflectance and lighting quality analyzer (BT.601 YCbCr heuristic).
 * <p>
 * Evaluates central face ROI skin-tone chromaticity consistency, specular screen-glare spikes,
 * dynamic-range contrast, and clipping saturation, emitting explicit {@link QualityLimitation}
 * advisories whenever lighting conditions degrade passive feature reliability.
 */
public final class PhotometricReflectanceAnalyzer {

    public record PhotometricResult(
            double skinChromaRatio,
            double specularGlareRatio,
            double dynamicContrastStdDev,
            double darkClippedRatio,
            double brightClippedRatio,
            double photometricScore,
            List<QualityLimitation> limitations
    ) {
    }

    public PhotometricResult analyzeFrame(byte[] rgbData, int width, int height) {
        if (rgbData == null || width < 64 || height < 64 || rgbData.length < width * height * 3) {
            throw new IllegalArgumentException("Invalid RGB frame input for photometric analysis");
        }

        int x0 = width / 5;
        int x1 = (width * 4) / 5;
        int y0 = height / 6;
        int y1 = (height * 5) / 6;
        int step = 2; // deterministic sub-grid sampling for bounded CPU cost

        long sampleCount = 0;
        long unclippedCount = 0;
        long skinMatch = 0;
        long specularGlare = 0;
        long darkClipped = 0;
        long brightClipped = 0;
        double sumUnclippedY = 0.0d;
        double sumUnclippedYSq = 0.0d;

        for (int y = y0; y < y1; y += step) {
            if (((y - y0) & 31) == 0 && Thread.currentThread().isInterrupted()) {
                throw new StreamInterruptedException("Photometric analyzer interrupted");
            }
            int rowOff = y * width * 3;
            for (int x = x0; x < x1; x += step) {
                int off = rowOff + x * 3;
                int r = rgbData[off] & 0xFF;
                int g = rgbData[off + 1] & 0xFF;
                int b = rgbData[off + 2] & 0xFF;

                double yVal = 0.299d * r + 0.587d * g + 0.114d * b;
                double cb = 128.0d - 0.168736d * r - 0.331264d * g + 0.5d * b;
                double cr = 128.0d + 0.5d * r - 0.418688d * g - 0.081312d * b;

                sampleCount++;

                // Specular display glass reflection: near-clipped high brightness with near-zero chroma
                double chromaNorm = Math.hypot(cb - 128.0d, cr - 128.0d);
                boolean isGlare = yVal > 232.0d && chromaNorm < 11.0d;
                if (isGlare) {
                    specularGlare++;
                }

                if (yVal < 18.0d) {
                    darkClipped++;
                } else if (yVal > 245.0d) {
                    brightClipped++;
                } else if (!isGlare) {
                    unclippedCount++;
                    sumUnclippedY += yVal;
                    sumUnclippedYSq += yVal * yVal;
                }

                if (cb >= 77.0d && cb <= 127.0d && cr >= 133.0d && cr <= 173.0d) {
                    skinMatch++;
                }
            }
        }

        if (sampleCount == 0) {
            return new PhotometricResult(0.0d, 0.0d, 0.0d, 0.0d, 0.0d, 0.5d,
                    List.of(new QualityLimitation("EMPTY_ROI", "Insufficient ROI samples")));
        }

        double skinRatio = (double) skinMatch / sampleCount;
        double glareRatio = (double) specularGlare / sampleCount;
        double darkRatio = (double) darkClipped / sampleCount;
        double brightRatio = (double) brightClipped / sampleCount;

        double stdDevY = 0.0d;
        if (unclippedCount > 1) {
            double meanY = sumUnclippedY / unclippedCount;
            double variance = Math.max(0.0d, (sumUnclippedYSq / unclippedCount) - (meanY * meanY));
            stdDevY = Math.sqrt(variance);
        }

        List<QualityLimitation> limitations = new ArrayList<>();
        if (darkRatio > 0.45d) {
            limitations.add(new QualityLimitation("UNDEREXPOSED", "Significant underexposed frame region (>45%)"));
        }
        if (brightRatio > 0.35d) {
            limitations.add(new QualityLimitation("OVEREXPOSED", "Significant overexposed/clipped region (>35%)"));
        }
        if (glareRatio > 0.12d) {
            limitations.add(new QualityLimitation("SPECULAR_GLARE_DETECTED", "Strong neutral specular reflection detected"));
        }
        if (stdDevY < 10.0d) {
            limitations.add(new QualityLimitation("LOW_TEXTURE_CONTRAST", "Low dynamic luminance contrast across ROI"));
        }

        // Heuristic bounded score in [0, 1] reflecting reflectance & dynamic contrast quality
        double contrastFactor = Math.min(1.0d, stdDevY / 36.0d);
        double chromaFactor = skinRatio > 0.12d ? Math.min(1.0d, skinRatio / 0.45d) : 0.35d;
        double glarePenalty = Math.min(0.45d, glareRatio * 2.2d);
        double clipPenalty = Math.min(0.30d, (darkRatio + brightRatio) * 0.45d);
        double score = Math.max(0.0d, Math.min(1.0d,
                (0.55d * contrastFactor + 0.45d * chromaFactor) - glarePenalty - clipPenalty));

        return new PhotometricResult(
                skinRatio,
                glareRatio,
                stdDevY,
                darkRatio,
                brightRatio,
                score,
                limitations
        );
    }
}
