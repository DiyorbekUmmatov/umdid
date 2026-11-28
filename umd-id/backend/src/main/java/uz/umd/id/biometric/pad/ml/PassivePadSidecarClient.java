package uz.umd.id.biometric.pad.ml;

import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarHealthResponse;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceRequest;
import uz.umd.id.biometric.pad.ml.SidecarInferenceContract.SidecarInferenceResponse;

/**
 * Isolated transport abstraction to the Stage 4.3 Track B inference sidecar.
 */
public interface PassivePadSidecarClient {

    SidecarHealthResponse checkHealth(long timeoutMs);

    SidecarInferenceResponse infer(SidecarInferenceRequest request, long deadlineMs);
}
