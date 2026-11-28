package uz.umd.id.biometric.pad.ml;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * Local test-only JPEG / UMD-STREAM-BURST-V1 generator for Track B unit & integration tests.
 */
final class TrackBTestBurstSupport {

    private TrackBTestBurstSupport() {}

    static byte[] encodeBaselineJpeg(int width, int height, double dx, double dy) throws IOException {
        BufferedImage img = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        double cx = width * 0.5d;
        double cy = height * 0.5d;
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                double d = Math.hypot((x - cx) / (width * 0.18d), (y - cy) / (height * 0.25d));
                double sx = d <= 1.0d ? x - dx : x;
                double sy = d <= 1.0d ? y - dy : y;
                double tex = 26.0d * Math.sin(sx * 0.12d) * Math.cos(sy * 0.11d)
                        + 18.0d * Math.cos(sx * 0.07d + sy * 0.08d);
                int r = Math.max(0, Math.min(255, (int) Math.round(196 + tex)));
                int g = Math.max(0, Math.min(255, (int) Math.round(146 + tex * 0.9d)));
                int b = Math.max(0, Math.min(255, (int) Math.round(118 + tex * 0.8d)));
                img.setRGB(x, y, (r << 16) | (g << 8) | b);
            }
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName("jpeg");
        ImageWriter writer = writers.next();
        try (MemoryCacheImageOutputStream ios = new MemoryCacheImageOutputStream(baos)) {
            writer.setOutput(ios);
            ImageWriteParam param = writer.getDefaultWriteParam();
            param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            param.setCompressionQuality(0.92f);
            writer.write(null, new IIOImage(img, null, null), param);
        } finally {
            writer.dispose();
        }
        return baos.toByteArray();
    }

    static byte[] buildNaturalLiveBurst(int width, int height) throws IOException {
        List<byte[]> frames = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            frames.add(encodeBaselineJpeg(width, height, i * 1.5d, i * 0.5d));
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
        dos.writeInt(1);
        dos.writeInt(frames.size());
        for (int i = 0; i < frames.size(); i++) {
            dos.writeInt(i);
            dos.writeLong(1_000L + i * 66L);
            dos.writeInt(width);
            dos.writeInt(height);
            dos.writeInt(frames.get(i).length);
            dos.write(frames.get(i));
        }
        dos.flush();
        return baos.toByteArray();
    }
}
