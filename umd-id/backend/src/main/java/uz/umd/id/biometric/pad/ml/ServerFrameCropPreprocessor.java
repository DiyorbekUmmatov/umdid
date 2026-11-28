package uz.umd.id.biometric.pad.ml;

import java.util.Objects;

/**
 * Deterministic Pure Java server-side RGB24 frame resizer converting bounded decoded
 * {@code BufferLease} 720p RGB buffers into compact square frames for sidecar transmission.
 * <p>
 * Security invariant: ignores all client-supplied bounding boxes/landmarks; the isolated
 * sidecar executes server-side pixel face detection over these full-frame downsampled views.
 */
public final class ServerFrameCropPreprocessor {

    private ServerFrameCropPreprocessor() {}

    /**
     * Downsamples an RGB24 frame into a square {@code targetSize x targetSize} RGB24 buffer
     * preserving aspect ratio via symmetric center letterbox padding.
     */
    public static byte[] resizeLetterboxRgb24(byte[] srcRgb, int srcWidth, int srcHeight, int targetSize) {
        Objects.requireNonNull(srcRgb, "srcRgb must not be null");
        if (srcWidth <= 0 || srcHeight <= 0 || targetSize < 64 || targetSize > 512) {
            throw new IllegalArgumentException("Invalid dimensions for sidecar preprocessing");
        }
        int expectedBytes = Math.multiplyExact(Math.multiplyExact(srcWidth, srcHeight), 3);
        if (srcRgb.length < expectedBytes) {
            throw new IllegalArgumentException("RGB24 buffer smaller than declared dimensions");
        }

        byte[] out = new byte[targetSize * targetSize * 3];
        double scale = Math.min((double) targetSize / srcWidth, (double) targetSize / srcHeight);
        int scaledW = Math.max(1, (int) Math.round(srcWidth * scale));
        int scaledH = Math.max(1, (int) Math.round(srcHeight * scale));
        int padX = (targetSize - scaledW) / 2;
        int padY = (targetSize - scaledH) / 2;

        for (int ty = 0; ty < scaledH; ty++) {
            double sy = ((ty + 0.5d) * srcHeight) / scaledH - 0.5d;
            int y0 = Math.max(0, Math.min(srcHeight - 1, (int) Math.floor(sy)));
            int y1 = Math.max(0, Math.min(srcHeight - 1, y0 + 1));
            double wy = Math.max(0.0d, Math.min(1.0d, sy - y0));

            for (int tx = 0; tx < scaledW; tx++) {
                double sx = ((tx + 0.5d) * srcWidth) / scaledW - 0.5d;
                int x0 = Math.max(0, Math.min(srcWidth - 1, (int) Math.floor(sx)));
                int x1 = Math.max(0, Math.min(srcWidth - 1, x0 + 1));
                double wx = Math.max(0.0d, Math.min(1.0d, sx - x0));

                int p00 = (y0 * srcWidth + x0) * 3;
                int p01 = (y0 * srcWidth + x1) * 3;
                int p10 = (y1 * srcWidth + x0) * 3;
                int p11 = (y1 * srcWidth + x1) * 3;

                int dstIdx = ((ty + padY) * targetSize + (tx + padX)) * 3;
                for (int c = 0; c < 3; c++) {
                    double top = (srcRgb[p00 + c] & 0xFF) * (1.0d - wx) + (srcRgb[p01 + c] & 0xFF) * wx;
                    double bot = (srcRgb[p10 + c] & 0xFF) * (1.0d - wx) + (srcRgb[p11 + c] & 0xFF) * wx;
                    int val = (int) Math.round(top * (1.0d - wy) + bot * wy);
                    out[dstIdx + c] = (byte) Math.max(0, Math.min(255, val));
                }
            }
        }
        return out;
    }
}
