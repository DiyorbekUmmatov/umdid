# Gate 0-B Model Artifacts Directory

This directory intentionally contains **no pre-bundled biometric weights**.

Production Track B ML Passive PAD requires explicit Gate 0-B clearance and SHA-256 pinning of:
1. `pad_spatiotemporal.onnx` — licensed spatio-temporal passive PAD neural model
2. `face_detector.onnx` — server-side pixel face/landmark detector ONNX model
3. `calibration_manifest.json` — held-out Platt calibration (`plattW`, `plattB`, `calibrationVersion`) generated via `biometric-engine/adapter/evaluate_iso30107.py`

## Verification Rule
- Compute SHA-256 hashes before startup:
  `certutil -hashfile pad_spatiotemporal.onnx SHA256` (Windows) or `sha256sum pad_spatiotemporal.onnx` (Linux)
- Export `PAD_MODEL_ONNX_PATH`, `PAD_MODEL_SHA256`, `FACE_DETECTOR_ONNX_PATH`, `FACE_DETECTOR_SHA256`, `PAD_MODEL_ID`, `PAD_MODEL_VERSION`, `FACE_DETECTOR_VERSION`, `PAD_CALIBRATION_MANIFEST`, then start `sidecar_server:app`.
- Enable `stage43.pad.ml.enabled=true` and matching pinned SHA-256 values in Spring configuration only after the sidecar reports `/health` `ready=true`.
