package uz.umd.id;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import uz.umd.id.biometric.BiometricEngineAdapter;
import uz.umd.id.biometric.LocalBiometricEngineAdapter;
import uz.umd.id.biometric.pipeline.FaceAligner;
import uz.umd.id.biometric.pipeline.FaceDetector;
import uz.umd.id.biometric.pipeline.FaceVerifier;
import uz.umd.id.biometric.pipeline.FeatureExtractor;

import static org.junit.jupiter.api.Assertions.*;

class BiometricAdapterTest {

    private LocalBiometricEngineAdapter adapter;

    @BeforeEach
    void setUp() {
        FaceDetector detector = new FaceDetector();
        FaceAligner aligner = new FaceAligner();
        FeatureExtractor extractor = new FeatureExtractor();
        FaceVerifier verifier = new FaceVerifier();
        adapter = new LocalBiometricEngineAdapter(0.72, "v1.2-facenet-512", true, "LOCAL_ENGINE",
                detector, aligner, extractor, verifier);
    }

    @Test
    @DisplayName("Identical facial vectors should match with high confidence")
    void testIdenticalFaceVectorsMatch() {
        double[] vectorA = new double[128];
        double[] vectorB = new double[128];
        for (int i = 0; i < 128; i++) {
            vectorA[i] = Math.sin(i * 0.1);
            vectorB[i] = Math.sin(i * 0.1);
        }

        BiometricEngineAdapter.VerificationResult result = adapter.verify(vectorA, vectorB, true);
        assertTrue(result.matched(), "Identical vectors should match");
        assertEquals(1.0, result.matchScore(), 0.0001);
        assertTrue(result.livenessVerified());
        assertNull(result.failureReason());
        assertEquals("HIGH", result.confidenceLevel());
        assertEquals("ACCEPTED", result.decisionOutcome());
    }

    @Test
    @DisplayName("Slightly noisy facial vectors should still match above threshold")
    void testSimilarFaceVectorsMatch() {
        double[] enrolled = new double[128];
        double[] captured = new double[128];
        for (int i = 0; i < 128; i++) {
            enrolled[i] = Math.sin(i * 0.2);
            captured[i] = enrolled[i] + (Math.random() * 0.05 - 0.025);
        }

        BiometricEngineAdapter.VerificationResult result = adapter.verify(captured, enrolled, true);
        assertTrue(result.matched());
        assertTrue(result.matchScore() >= 0.72);
        assertEquals("ACCEPTED", result.decisionOutcome());
    }

    @Test
    @DisplayName("Distinct facial vectors from different people should be rejected")
    void testDifferentFaceVectorsRejected() {
        double[] user1 = new double[128];
        double[] user2 = new double[128];
        for (int i = 0; i < 128; i++) {
            user1[i] = Math.sin(i * 0.5);
            user2[i] = Math.cos(i * 0.5);
        }

        BiometricEngineAdapter.VerificationResult result = adapter.verify(user2, user1, true);
        assertFalse(result.matched(), "Different face embeddings must not match");
        assertNotNull(result.failureReason());
        assertEquals("REJECTED_LOW_SCORE", result.decisionOutcome());
    }

    @Test
    @DisplayName("Verification fails if liveness check is not passed")
    void testLivenessFailureRejection() {
        double[] vector = new double[128];
        for (int i = 0; i < 128; i++) {
            vector[i] = Math.sin(i * 0.1);
        }

        BiometricEngineAdapter.VerificationResult result = adapter.verify(vector, vector, false);
        assertFalse(result.matched(), "Must reject when liveness fails");
        assertFalse(result.livenessVerified());
        assertTrue(result.failureReason().contains("Liveness"));
        assertEquals("REJECTED_LIVENESS", result.decisionOutcome());
    }

    @Test
    @DisplayName("Degenerate flat or all-zero vector should be rejected")
    void testFlatVectorRejected() {
        double[] flat = new double[128]; // all zeros
        double[] enrolled = new double[128];
        for (int i = 0; i < 128; i++) enrolled[i] = Math.sin(i);

        BiometricEngineAdapter.VerificationResult result = adapter.verify(flat, enrolled, true);
        assertFalse(result.matched());
        assertTrue(result.failureReason().contains("entropy") || result.failureReason().contains("vector"));
    }

    @Test
    @DisplayName("Enrollment evaluation validates vector quality and dimension")
    void testEnrollmentEvaluation() {
        double[] goodVector = new double[128];
        for (int i = 0; i < 128; i++) goodVector[i] = Math.cos(i * 0.3);

        var eval = adapter.evaluateEnrollment(goodVector, true, 0.92);
        assertTrue(eval.accepted());
        assertEquals("v1.2-facenet-512", eval.modelVersion());
        assertEquals(128, eval.dimensions());
    }
}
