package uz.umd.id.biometric.pipeline;

public record BoundingBox(
        int x,
        int y,
        int width,
        int height,
        double confidence
) {
    public int area() {
        return width * height;
    }

    public boolean isValid(int minDimension) {
        return width >= minDimension && height >= minDimension && confidence > 0.0;
    }
}
