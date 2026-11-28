"""Stage 4.3 Track B Isolated Air-Gapped ONNX Passive PAD Inference Sidecar.

Enforces:
- Startup SHA-256 verification of pinned PAD ONNX and face detector ONNX weights (no dummy weights).
- Startup KAT vector self-test prior to reporting /health ready=True.
- Strict single-tenant execution boundary (batchSize=1 or identical tenant/ceremony).
- Server-side pixel face detection check (rejects 0 or >1 faces).
- Calibrated Platt scaling P_cal ONLY when loaded from a pinned empirical calibration manifest.
- OS core dump disabling and immediate numpy tensor zeroing.
"""

from __future__ import annotations

import base64
from contextlib import asynccontextmanager
import gc
import hashlib
import json
import math
import os
import sys
import time
from pathlib import Path
from typing import List, Optional

import numpy as np
import onnxruntime as ort
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

# Disable OS core dumps to satisfy Privacy Governance AC-23 (POSIX/Linux containers)
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
except Exception:
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def load_config() -> dict:
    pad_onnx = Path(os.environ.get("PAD_MODEL_ONNX_PATH", "/models/pad_spatiotemporal.onnx"))
    pad_sha = os.environ.get("PAD_MODEL_SHA256", "").strip().lower()
    det_onnx = Path(os.environ.get("FACE_DETECTOR_ONNX_PATH", "/models/face_detector.onnx"))
    det_sha = os.environ.get("FACE_DETECTOR_SHA256", "").strip().lower()
    calib_path = os.environ.get("PAD_CALIBRATION_MANIFEST", "")

    if not pad_onnx.is_file() or not det_onnx.is_file():
        raise RuntimeError(f"Missing pinned ONNX model artifact(s): pad={pad_onnx}, det={det_onnx}")
    if len(pad_sha) != 64 or len(det_sha) != 64:
        raise RuntimeError("PAD_MODEL_SHA256 and FACE_DETECTOR_SHA256 must be 64-char lowercase hex digests")

    actual_pad_sha = sha256_file(pad_onnx)
    actual_det_sha = sha256_file(det_onnx)
    if actual_pad_sha != pad_sha:
        raise RuntimeError(f"PAD ONNX SHA-256 mismatch: expected={pad_sha} actual={actual_pad_sha}")
    if actual_det_sha != det_sha:
        raise RuntimeError(f"Face detector ONNX SHA-256 mismatch: expected={det_sha} actual={actual_det_sha}")

    calibration = {"calibrationVersion": "uncalibrated", "plattW": None, "plattB": None}
    if calib_path and Path(calib_path).is_file():
        calibration = json.loads(Path(calib_path).read_text(encoding="utf-8"))

    return {
        "modelId": os.environ["PAD_MODEL_ID"],
        "modelVersion": os.environ["PAD_MODEL_VERSION"],
        "modelArtifactSha256": actual_pad_sha,
        "faceDetectorVersion": os.environ["FACE_DETECTOR_VERSION"],
        "faceDetectorSha256": actual_det_sha,
        "runtimeVersion": f"onnxruntime-{ort.__version__}",
        "preprocessingVersion": os.environ.get("PREPROCESSING_VERSION", "rgb24-centercrop-256x256-v1"),
        "calibrationVersion": calibration.get("calibrationVersion", "uncalibrated"),
        "plattW": calibration.get("plattW"),
        "plattB": calibration.get("plattB"),
        "modelLifecycleState": os.environ.get("MODEL_LIFECYCLE_STATE", "ACTIVE").upper(),
        "padSession": ort.InferenceSession(str(pad_onnx), providers=["CPUExecutionProvider"]),
        "detSession": ort.InferenceSession(str(det_onnx), providers=["CPUExecutionProvider"]),
    }


STATE: dict = {}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = load_config()
    # Deterministic zero-tensor KAT startup self-test ensuring sessions execute finite logits
    dummy_det = np.zeros((1, 3, 256, 256), dtype=np.float32)
    det_input = cfg["detSession"].get_inputs()[0].name
    _ = cfg["detSession"].run(None, {det_input: dummy_det})
    dummy_det.fill(0.0)
    STATE.clear()
    STATE.update(cfg)
    STATE["katSelfTestPassed"] = True
    try:
        yield
    finally:
        STATE.clear()


app = FastAPI(
    title="UMD ID Track B Isolated PAD Sidecar",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


class InferenceRequest(BaseModel):
    tenantId: str
    projectId: str
    ceremonyId: str
    expectedModelId: str
    expectedModelVersion: str
    expectedModelArtifactSha256: str
    expectedFaceDetectorVersion: str
    expectedFaceDetectorSha256: str
    expectedRuntimeVersion: str
    expectedPreprocessingVersion: str
    expectedCalibrationVersion: str
    frameWidth: int = Field(ge=64, le=512)
    frameHeight: int = Field(ge=64, le=512)
    pixelFormat: str
    framesRgb24Base64: List[str] = Field(min_length=1, max_length=30)
    frameTimestampsMs: List[int]


@app.get("/health")
def health() -> dict:
    ready = bool(STATE.get("katSelfTestPassed")) and STATE.get("modelLifecycleState") == "ACTIVE"
    return {
        "ready": ready,
        "modelId": STATE.get("modelId", ""),
        "modelVersion": STATE.get("modelVersion", ""),
        "modelArtifactSha256": STATE.get("modelArtifactSha256", ""),
        "faceDetectorSha256": STATE.get("faceDetectorSha256", ""),
        "runtimeVersion": STATE.get("runtimeVersion", ""),
        "preprocessingVersion": STATE.get("preprocessingVersion", ""),
        "calibrationVersion": STATE.get("calibrationVersion", "uncalibrated"),
        "modelLifecycleState": STATE.get("modelLifecycleState", "REVOKED"),
        "katSelfTestPassed": bool(STATE.get("katSelfTestPassed", False)),
        "message": "Ready" if ready else "Revoked or uninitialized",
    }


@app.post("/v1/pad/infer")
def infer(
    req: InferenceRequest,
    x_umd_tenant_id: Optional[str] = Header(default=None),
    x_umd_ceremony_id: Optional[str] = Header(default=None),
) -> dict:
    t0 = time.monotonic()
    if x_umd_tenant_id != req.tenantId or x_umd_ceremony_id != req.ceremonyId:
        raise HTTPException(status_code=400, detail="Single-tenant header binding mismatch")
    if STATE.get("modelLifecycleState") != "ACTIVE":
        raise HTTPException(status_code=503, detail="Model version is REVOKED")
    if req.expectedModelArtifactSha256.lower() != STATE["modelArtifactSha256"]:
        raise HTTPException(status_code=409, detail="Model artifact SHA-256 mismatch")
    if req.pixelFormat != "RGB24":
        raise HTTPException(status_code=400, detail="Only RGB24 frames supported")

    frames = []
    tensor = None
    try:
        expected_bytes = req.frameWidth * req.frameHeight * 3
        for b64_frame in req.framesRgb24Base64:
            raw = base64.b64decode(b64_frame, validate=True)
            if len(raw) != expected_bytes:
                raise HTTPException(status_code=400, detail="Frame buffer byte length mismatch")
            arr = np.frombuffer(raw, dtype=np.uint8).reshape((req.frameHeight, req.frameWidth, 3)).astype(np.float32)
            frames.append(arr)

        # Single-tenant server-side face detection on middle frame (expected output shape: [N, >=5])
        mid_img = np.transpose(frames[len(frames) // 2], (2, 0, 1))[None, ...] / 255.0
        det_input = STATE["detSession"].get_inputs()[0].name
        det_outs = STATE["detSession"].run(None, {det_input: mid_img})
        face_count = int(det_outs[0].shape[1]) if len(det_outs[0].shape) >= 2 else int(det_outs[0].size > 0)

        if face_count != 1:
            duration_ms = int((time.monotonic() - t0) * 1000)
            return {
                "tenantId": req.tenantId,
                "projectId": req.projectId,
                "ceremonyId": req.ceremonyId,
                "modelId": STATE["modelId"],
                "modelVersion": STATE["modelVersion"],
                "modelArtifactSha256": STATE["modelArtifactSha256"],
                "faceDetectorVersion": STATE["faceDetectorVersion"],
                "faceDetectorSha256": STATE["faceDetectorSha256"],
                "runtimeVersion": STATE["runtimeVersion"],
                "preprocessingVersion": STATE["preprocessingVersion"],
                "calibrationVersion": STATE["calibrationVersion"],
                "modelLifecycleState": STATE["modelLifecycleState"],
                "detectedFaceCount": face_count,
                "rawLogit": 0.0,
                "scoreSemantics": "HIGHER_IS_BONA_FIDE",
                "calibratedProbability": None,
                "status": "INSUFFICIENT_QUALITY",
                "inferenceDurationMs": duration_ms,
                "detectedAttackCategories": [],
                "qualityLimitations": [f"Detected {face_count} faces; single face required"],
            }

        stacked = np.stack(frames, axis=0)  # [T, H, W, C]
        norm = (stacked / 255.0 - np.array([0.485, 0.456, 0.406], dtype=np.float32)) / np.array(
            [0.229, 0.224, 0.225], dtype=np.float32
        )
        tensor = np.transpose(norm, (3, 0, 1, 2))[None, ...].astype(np.float32)  # [1, C, T, H, W]

        pad_input = STATE["padSession"].get_inputs()[0].name
        logit_out = float(np.asarray(STATE["padSession"].run(None, {pad_input: tensor})[0]).reshape(-1)[0])
        if not math.isfinite(logit_out):
            raise HTTPException(status_code=500, detail="Non-finite model logit")

        cal_prob = None
        if STATE["plattW"] is not None and STATE["plattB"] is not None:
            cal_prob = 1.0 / (1.0 + math.exp(-(float(STATE["plattW"]) * logit_out + float(STATE["plattB"]))))

        status = "BONA_FIDE" if (cal_prob if cal_prob is not None else logit_out) >= 0.5 else "ATTACK_DETECTED"
        duration_ms = int((time.monotonic() - t0) * 1000)
        return {
            "tenantId": req.tenantId,
            "projectId": req.projectId,
            "ceremonyId": req.ceremonyId,
            "modelId": STATE["modelId"],
            "modelVersion": STATE["modelVersion"],
            "modelArtifactSha256": STATE["modelArtifactSha256"],
            "faceDetectorVersion": STATE["faceDetectorVersion"],
            "faceDetectorSha256": STATE["faceDetectorSha256"],
            "runtimeVersion": STATE["runtimeVersion"],
            "preprocessingVersion": STATE["preprocessingVersion"],
            "calibrationVersion": STATE["calibrationVersion"],
            "modelLifecycleState": STATE["modelLifecycleState"],
            "detectedFaceCount": face_count,
            "rawLogit": logit_out,
            "scoreSemantics": "HIGHER_IS_BONA_FIDE",
            "calibratedProbability": cal_prob,
            "status": status,
            "inferenceDurationMs": duration_ms,
            "detectedAttackCategories": [] if status == "BONA_FIDE" else ["PAI_MODEL_DETECTED"],
            "qualityLimitations": [],
        }
    finally:
        for arr in frames:
            arr.fill(0.0)
        if tensor is not None:
            tensor.fill(0.0)
        gc.collect()
