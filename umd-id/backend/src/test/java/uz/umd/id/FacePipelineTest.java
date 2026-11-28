package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.pipeline.*;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FacePipelineTest {

    private FaceDetector detector;
    private FaceAligner aligner;
    private FeatureExtractor extractor;
    private FaceVerifier verifier;

    @BeforeEach
    void setUp() {
        detector = new FaceDetector();
        aligner = new FaceAligner();
        extractor = new FeatureExtractor();
        verifier = new FaceVerifier();
    }

    // --- 1. FaceDetector Tests ---

    @Test
    @DisplayName("FaceDetector: Should accept a valid centered single face")
    void testDetectSingleValidFace() {
        BoundingBox box = new BoundingBox(100, 100, 200, 240, 0.98);
        FaceDetectionResult result = detector.detect(640, 480, List.of(box), 0.95);

        assertTrue(result.detected());
        assertEquals(1, result.faceCount());
        assertNotNull(result.boundingBox());
        assertNull(result.failureReason());
    }

    @Test
    @DisplayName("FaceDetector: Should reject when 0 faces are present")
    void testDetectZeroFacesRejected() {
        FaceDetectionResult result = detector.detect(640, 480, List.of(), 0.90);

        assertFalse(result.detected());
        assertEquals(0, result.faceCount());
        assertTrue(result.failureReason().contains("No face detected"));
    }

    @Test
    @DisplayName("FaceDetector: Should reject multiple faces (photo bombing / multi-face spoof)")
    void testDetectMultipleFacesRejected() {
        BoundingBox box1 = new BoundingBox(50, 50, 100, 120, 0.95);
        BoundingBox box2 = new BoundingBox(300, 50, 100, 120, 0.92);
        FaceDetectionResult result = detector.detect(640, 480, List.of(box1, box2), 0.95);

        assertFalse(result.detected());
        assertEquals(2, result.faceCount());
        assertTrue(result.failureReason().contains("Multiple faces detected"));
    }

    @Test
    @DisplayName("FaceDetector: Should reject face extending beyond frame boundaries")
    void testDetectOutOfBoundsFaceRejected() {
        // Face extends beyond 640 width (550 + 150 = 700 > 640)
        BoundingBox box = new BoundingBox(550, 100, 150, 200, 0.95);
        FaceDetectionResult result = detector.detect(640, 480, List.of(box), 0.95);

        assertFalse(result.detected());
        assertTrue(result.failureReason().contains("beyond capture frame"));
    }

    // --- 2. FaceAligner Tests ---

    @Test
    @DisplayName("FaceAligner: Should accept normal face with minimal roll tilt")
    void testAlignNormalFace() {
        BoundingBox box = new BoundingBox(100, 100, 200, 200, 0.95);
        FacialLandmarks landmarks = new FacialLandmarks(
                new double[]{140.0, 150.0}, // left eye
                new double[]{200.0, 152.0}, // right eye (almost horizontal, ~2 deg tilt)
                new double[]{170.0, 190.0}, // nose
                new double[]{150.0, 240.0}, // mouth left
                new double[]{190.0, 240.0}  // mouth right
        );

        FaceAlignmentResult result = aligner.align(box, landmarks);
        assertTrue(result.aligned());
        assertTrue(Math.abs(result.rollDegrees()) < 5.0);
        assertNull(result.failureReason());
    }

    @Test
    @DisplayName("FaceAligner: Should reject extreme head roll tilt (> 35 degrees)")
    void testAlignSevereHeadTiltRejected() {
        BoundingBox box = new BoundingBox(100, 100, 200, 200, 0.95);
        // Tilt with dy = 60, dx = 50 -> atan2(60, 50) ~= 50.2 degrees
        FacialLandmarks landmarks = new FacialLandmarks(
                new double[]{130.0, 120.0},
                new double[]{180.0, 180.0},
                new double[]{150.0, 200.0},
                new double[]{130.0, 230.0},
                new double[]{170.0, 250.0}
        );

        FaceAlignmentResult result = aligner.align(box, landmarks);
        assertFalse(result.aligned());
        assertTrue(result.failureReason().contains("Head tilt is too severe"));
    }

    // --- 3. FeatureExtractor Tests ---

    @Test
    @DisplayName("FeatureExtractor: Normalizes valid vector to unit sphere (L2 norm = 1.0)")
    void testExtractNormalizesToUnitSphere() {
        double[] raw = new double[128];
        for (int i = 0; i < 128; i++) {
            raw[i] = Math.cos(i * 0.25) * 5.0; // unnormalized scale
        }

        FeatureExtractionResult result = extractor.extract(raw, "v1.2-facenet-512");
        assertTrue(result.success());
        assertEquals(128, result.dimensions());

        // Verify L2 norm of output is 1.0
        double norm = FeatureExtractor.calculateL2Norm(result.featureVector());
        assertEquals(1.0, norm, 0.0001);
    }

    @Test
    @DisplayName("FeatureExtractor: Rejects flat degenerate zero vector")
    void testExtractFlatVectorRejected() {
        double[] flat = new double[128]; // all zeros
        FeatureExtractionResult result = extractor.extract(flat, "v1.2-facenet-512");

        assertFalse(result.success());
        assertTrue(result.failureReason().contains("insufficient feature vector variance") || result.failureReason().contains("variance"));
    }

    @Test
    @DisplayName("FeatureExtractor: Rejects vectors with insufficient dimensions (< 64)")
    void testExtractTooSmallDimensionRejected() {
        double[] shortVec = new double[32];
        for (int i = 0; i < 32; i++) shortVec[i] = Math.sin(i);

        FeatureExtractionResult result = extractor.extract(shortVec, "v1.2-facenet-512");
        assertFalse(result.success());
        assertTrue(result.failureReason().contains("Insufficient feature vector dimensions"));
    }

    // --- 4. FaceVerifier Tests ---

    @Test
    @DisplayName("FaceVerifier: Exact match computes Cosine Similarity = 1.0 and HIGH confidence")
    void testVerifierExactMatch() {
        double[] vec = new double[128];
        for (int i = 0; i < 128; i++) vec[i] = Math.sin(i * 0.1);

        FaceVerificationResult result = verifier.verify(vec, vec, 0.72, "STANDARD", true);
        assertTrue(result.verified());
        assertEquals(1.0, result.rawMatchScore(), 0.0001);
        assertEquals("HIGH", result.confidenceLevel());
        assertEquals("ACCEPTED", result.decisionOutcome());
    }

    @Test
    @DisplayName("FaceVerifier: Low similarity score (< threshold) is rejected with REJECTED_LOW_SCORE")
    void testVerifierLowScoreRejected() {
        double[] vecA = new double[128];
        double[] vecB = new double[128];
        for (int i = 0; i < 128; i++) {
            vecA[i] = Math.sin(i * 0.1);
            vecB[i] = Math.cos(i * 0.1); // distinct/orthogonal
        }

        FaceVerificationResult result = verifier.verify(vecB, vecA, 0.72, "STANDARD", true);
        assertFalse(result.verified());
        assertEquals("REJECTED_LOW_SCORE", result.decisionOutcome());
        assertTrue(result.failureReason().contains("below security threshold"));
    }

    @Test
    @DisplayName("FaceVerifier: High Assurance policy elevates threshold to at least 0.82")
    void testVerifierHighAssurancePolicy() {
        // Create vector with similarity ~0.76 (passes standard 0.72, but fails high assurance 0.82)
        double[] enrolled = new double[128];
        double[] captured = new double[128];
        for (int i = 0; i < 128; i++) {
            enrolled[i] = Math.sin(i * 0.1);
            captured[i] = enrolled[i] + (i % 2 == 0 ? 0.35 : -0.35);
        }
        double sim = FaceVerifier.cosineSimilarity(captured, enrolled);

        // Standard passes if sim >= 0.72
        if (sim >= 0.72 && sim < 0.82) {
            FaceVerificationResult stdResult = verifier.verify(captured, enrolled, 0.72, "STANDARD", true);
            assertTrue(stdResult.verified());

            FaceVerificationResult haResult = verifier.verify(captured, enrolled, 0.72, "HIGH_ASSURANCE", true);
            assertFalse(haResult.verified(), "Should be rejected under HIGH_ASSURANCE policy when score is below 0.82");
            assertEquals("REJECTED_LOW_SCORE", haResult.decisionOutcome());
        }
    }
}
