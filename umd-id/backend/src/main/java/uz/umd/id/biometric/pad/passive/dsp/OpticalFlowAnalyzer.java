package uz.umd.id.biometric.pad.passive.dsp;

import uz.umd.id.biometric.pad.stream.StreamInterruptedException;

/**
 * Pure Java sparse Lucas-Kanade optical flow and 2D affine/planar residual analyzer.
 * <p>
 * Evaluates consecutive decoded frames in bounded CPU time to estimate:
 * (a) whether genuine inter-frame micro-motion is present vs static replay/freeze, and
 * (b) whether motion conforms to a rigid 2D planar motion field (characteristic of a flat printed photo
 * or handheld tablet replay) vs non-planar parallax / local micro-motion.
 */
public final class OpticalFlowAnalyzer {

    private static final int GRID_POINTS = 6;
    private static final int PATCH_RADIUS = 4; // 9x9 window
    private static final double MIN_STRUCTURE_DET = 1e-4d;
    private static final double TIKHONOV_REG = 1e-3d;

    public record PairFlowMetrics(
            int trackedPoints,
            double meanDisplacementPx,
            double nonPlanarResidualPx
    ) {
    }

    /**
     * Tracks sparse grid patches between consecutive grayscale luma buffers of matching dimensions.
     */
    public PairFlowMetrics analyzeLumaPair(
            byte[] prevLuma,
            byte[] currLuma,
            int width,
            int height) {
        if (prevLuma == null || currLuma == null || width < 64 || height < 64) {
            throw new IllegalArgumentException("Invalid luma frame inputs for optical flow analysis");
        }
        int minBytes = width * height;
        if (prevLuma.length < minBytes || currLuma.length < minBytes) {
            throw new IllegalArgumentException("Luma buffers shorter than expected dimensions");
        }
        return computeFlow(prevLuma, currLuma, width, height, true);
    }

    /**
     * Tracks sparse grid patches between consecutive RGB24 frames of matching dimensions.
     */
    public PairFlowMetrics analyzeFramePair(
            byte[] prevRgb,
            byte[] currRgb,
            int width,
            int height) {
        if (prevRgb == null || currRgb == null || width < 64 || height < 64) {
            throw new IllegalArgumentException("Invalid frame inputs for optical flow analysis");
        }
        int minBytes = width * height * 3;
        if (prevRgb.length < minBytes || currRgb.length < minBytes) {
            throw new IllegalArgumentException("RGB buffers shorter than expected dimensions");
        }
        return computeFlow(prevRgb, currRgb, width, height, false);
    }

    private PairFlowMetrics computeFlow(
            byte[] prev,
            byte[] curr,
            int width,
            int height,
            boolean isLuma) {

        double[] xs = new double[GRID_POINTS * GRID_POINTS];
        double[] ys = new double[GRID_POINTS * GRID_POINTS];
        double[] us = new double[GRID_POINTS * GRID_POINTS];
        double[] vs = new double[GRID_POINTS * GRID_POINTS];
        int validCount = 0;

        int marginX = Math.max(PATCH_RADIUS + 2, width / 6);
        int marginY = Math.max(PATCH_RADIUS + 2, height / 6);
        int spanX = Math.max(1, width - 2 * marginX);
        int spanY = Math.max(1, height - 2 * marginY);

        for (int gy = 0; gy < GRID_POINTS; gy++) {
            if (Thread.currentThread().isInterrupted()) {
                throw new StreamInterruptedException("Optical flow analyzer interrupted");
            }
            int cy = marginY + (spanY * gy) / (GRID_POINTS - 1);
            for (int gx = 0; gx < GRID_POINTS; gx++) {
                int cx = marginX + (spanX * gx) / (GRID_POINTS - 1);

                double sumIx2 = TIKHONOV_REG;
                double sumIy2 = TIKHONOV_REG;
                double sumIxIy = 0.0d;
                double sumIxIt = 0.0d;
                double sumIyIt = 0.0d;

                for (int dy = -PATCH_RADIUS; dy <= PATCH_RADIUS; dy++) {
                    int py = cy + dy;
                    for (int dx = -PATCH_RADIUS; dx <= PATCH_RADIUS; dx++) {
                        int px = cx + dx;
                        double pCenter = sample(prev, width, px, py, isLuma);
                        double ix = 0.5d * (sample(prev, width, px + 1, py, isLuma) - sample(prev, width, px - 1, py, isLuma));
                        double iy = 0.5d * (sample(prev, width, px, py + 1, isLuma) - sample(prev, width, px, py - 1, isLuma));
                        double it = sample(curr, width, px, py, isLuma) - pCenter;

                        sumIx2 += ix * ix;
                        sumIy2 += iy * iy;
                        sumIxIy += ix * iy;
                        sumIxIt += ix * it;
                        sumIyIt += iy * it;
                    }
                }

                double trace = sumIx2 + sumIy2;
                double det = sumIx2 * sumIy2 - sumIxIy * sumIxIy;
                // Require measurable corner/edge texture above pure flat sensor noise
                if (trace < 250.0d || det <= MIN_STRUCTURE_DET) {
                    continue;
                }

                // Solve [sumIx2 sumIxIy; sumIxIy sumIy2] * [u; v] = -[sumIxIt; sumIyIt]
                double u = -(sumIy2 * sumIxIt - sumIxIy * sumIyIt) / det;
                double v = -(sumIx2 * sumIyIt - sumIxIy * sumIxIt) / det;
                if (!Double.isFinite(u) || !Double.isFinite(v)) {
                    continue;
                }
                // Clamp single-step LK displacement to plausible linearized basin [-8, +8] px
                if (Math.hypot(u, v) > 8.0d) {
                    double scale = 8.0d / Math.hypot(u, v);
                    u *= scale;
                    v *= scale;
                }

                xs[validCount] = (cx - width * 0.5d) / Math.max(1.0d, width * 0.5d);
                ys[validCount] = (cy - height * 0.5d) / Math.max(1.0d, height * 0.5d);
                us[validCount] = u;
                vs[validCount] = v;
                validCount++;
            }
        }

        if (validCount == 0) {
            return new PairFlowMetrics(0, 0.0d, 0.0d);
        }

        double sumMag = 0.0d;
        for (int i = 0; i < validCount; i++) {
            sumMag += Math.hypot(us[i], vs[i]);
        }
        double meanMag = sumMag / validCount;

        if (validCount < 4) {
            return new PairFlowMetrics(validCount, meanMag, 0.0d);
        }

        // Fit 2D affine model: u(x,y) = a0 + a1*x + a2*y, v(x,y) = b0 + b1*x + b2*y
        double[] coeffU = fit3x3Affine(xs, ys, us, validCount);
        double[] coeffV = fit3x3Affine(xs, ys, vs, validCount);

        double sqResidual = 0.0d;
        for (int i = 0; i < validCount; i++) {
            double predU = coeffU[0] + coeffU[1] * xs[i] + coeffU[2] * ys[i];
            double predV = coeffV[0] + coeffV[1] * xs[i] + coeffV[2] * ys[i];
            double du = us[i] - predU;
            double dv = vs[i] - predV;
            sqResidual += du * du + dv * dv;
        }
        double rmseResidual = Math.sqrt(sqResidual / validCount);
        return new PairFlowMetrics(validCount, meanMag, Double.isFinite(rmseResidual) ? rmseResidual : 0.0d);
    }

    /**
     * Converts aggregated pair metrics across a burst into an advisory flow liveness contribution [0, 1].
     */
    public static double scoreBurstFlow(
            double meanMotionPx,
            double meanPlanarResidualPx,
            double staticPairFraction) {
        if (staticPairFraction >= 0.85d || meanMotionPx < 0.03d) {
            // Nearly completely frozen/static burst
            return 0.15d;
        }
        double motionPresence = Math.min(1.0d, meanMotionPx / 0.8d);
        double parallaxPresence = Math.min(1.0d, meanPlanarResidualPx / 0.35d);
        double score = 0.45d * motionPresence + 0.55d * parallaxPresence;
        return Math.max(0.0d, Math.min(1.0d, score));
    }

    private static double sample(byte[] buf, int width, int x, int y, boolean isLuma) {
        if (isLuma) {
            return buf[y * width + x] & 0xFF;
        }
        int off = (y * width + x) * 3;
        return 0.299d * (buf[off] & 0xFF)
                + 0.587d * (buf[off + 1] & 0xFF)
                + 0.114d * (buf[off + 2] & 0xFF);
    }

    /**
     * Solves regularized 3x3 normal equations for z = c0 + c1*x + c2*y via Gaussian elimination.
     */
    private static double[] fit3x3Affine(double[] xs, double[] ys, double[] target, int count) {
        double[][] m = new double[3][4];
        m[0][0] = 1e-6d;
        m[1][1] = 1e-6d;
        m[2][2] = 1e-6d;
        for (int i = 0; i < count; i++) {
            double x = xs[i];
            double y = ys[i];
            double z = target[i];
            m[0][0] += 1.0d;
            m[0][1] += x;
            m[0][2] += y;
            m[0][3] += z;
            m[1][1] += x * x;
            m[1][2] += x * y;
            m[1][3] += x * z;
            m[2][2] += y * y;
            m[2][3] += y * z;
        }
        m[1][0] = m[0][1];
        m[2][0] = m[0][2];
        m[2][1] = m[1][2];

        for (int p = 0; p < 3; p++) {
            int maxRow = p;
            for (int r = p + 1; r < 3; r++) {
                if (Math.abs(m[r][p]) > Math.abs(m[maxRow][p])) {
                    maxRow = r;
                }
            }
            double[] tmp = m[p];
            m[p] = m[maxRow];
            m[maxRow] = tmp;

            double diag = m[p][p];
            if (Math.abs(diag) < 1e-9d) {
                return new double[]{0.0d, 0.0d, 0.0d};
            }
            for (int c = p; c < 4; c++) {
                m[p][c] /= diag;
            }
            for (int r = 0; r < 3; r++) {
                if (r != p) {
                    double f = m[r][p];
                    for (int c = p; c < 4; c++) {
                        m[r][c] -= f * m[p][c];
                    }
                }
            }
        }
        return new double[]{m[0][3], m[1][3], m[2][3]};
    }
}
