"""Deterministic verification suite for Stage 4.3 Track B Python sidecar and ISO-30107-3 harness.

Note: Generates temporary synthetic ONNX computation graphs in pytest tmp_path solely to verify
ONNX Runtime session loading, SHA-256 enforcement, KAT startup checks, tensor preprocessing,
Platt scaling, and statistical evaluation math. These test fixtures are NOT trained biometric models.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import importlib
import json
import uuid
from pathlib import Path

import numpy as np
import onnx
from fastapi.testclient import TestClient
from onnx import TensorProto, helper
import pytest

import evaluate_iso30107
import sidecar_server


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def _build_structural_detector_onnx(out_path: Path) -> str:
    """Builds a valid ONNX graph returning shape [1, 1, 5] for lit images and [1, 0, 5] for zeros."""
    x_info = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, 3, 256, 256])
    y_info = helper.make_tensor_value_info("detections", TensorProto.FLOAT, [1, None, 5])

    thresh = helper.make_tensor("thresh", TensorProto.FLOAT, [], [0.05])
    one_det = helper.make_tensor("one_det", TensorProto.FLOAT, [1, 1, 5], [0.1, 0.1, 0.9, 0.9, 0.99])
    zero_det = helper.make_tensor("zero_det", TensorProto.FLOAT, [1, 0, 5], [])

    then_graph = helper.make_graph(
        [helper.make_node("Constant", inputs=[], outputs=["y_then"], value=one_det)],
        "then_branch",
        [],
        [helper.make_tensor_value_info("y_then", TensorProto.FLOAT, [1, 1, 5])],
    )
    else_graph = helper.make_graph(
        [helper.make_node("Constant", inputs=[], outputs=["y_else"], value=zero_det)],
        "else_branch",
        [],
        [helper.make_tensor_value_info("y_else", TensorProto.FLOAT, [1, 0, 5])],
    )

    n_max = helper.make_node("ReduceMax", inputs=["input"], outputs=["max_val"], keepdims=0)
    n_gt = helper.make_node("Greater", inputs=["max_val", "thresh"], outputs=["has_face"])
    n_if = helper.make_node("If", inputs=["has_face"], outputs=["detections"], then_branch=then_graph, else_branch=else_graph)

    graph = helper.make_graph([n_max, n_gt, n_if], "structural_face_detector", [x_info], [y_info], initializer=[thresh])
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=8)
    onnx.checker.check_model(model)
    onnx.save(model, str(out_path))
    return _sha256(out_path)


def _build_structural_pad_onnx(out_path: Path) -> str:
    """Builds a valid ONNX spatio-temporal [1, 3, T, 256, 256] -> [1, 1] graph."""
    x_info = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, 3, None, 256, 256])
    y_info = helper.make_tensor_value_info("logit", TensorProto.FLOAT, [1, 1])

    scale = helper.make_tensor("scale", TensorProto.FLOAT, [1], [2.0])
    n_mean = helper.make_node("ReduceMean", inputs=["input"], outputs=["mean_all"], keepdims=0)
    n_mul = helper.make_node("Mul", inputs=["mean_all", "scale"], outputs=["scaled"])
    n_reshape = helper.make_node(
        "Reshape",
        inputs=["scaled", "out_shape"],
        outputs=["logit"],
    )
    out_shape = helper.make_tensor("out_shape", TensorProto.INT64, [2], [1, 1])

    graph = helper.make_graph(
        [n_mean, n_mul, n_reshape],
        "structural_pad_spatiotemporal",
        [x_info],
        [y_info],
        initializer=[scale, out_shape],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=8)
    onnx.checker.check_model(model)
    onnx.save(model, str(out_path))
    return _sha256(out_path)


def test_sidecar_sha256_fail_closed_kat_and_onnx_inference(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    det_path = tmp_path / "face_detector.onnx"
    pad_path = tmp_path / "pad_spatiotemporal.onnx"
    det_sha = _build_structural_detector_onnx(det_path)
    pad_sha = _build_structural_pad_onnx(pad_path)

    cal_path = tmp_path / "calibration_manifest.json"
    cal_path.write_text(
        json.dumps({"calibrationVersion": "platt-test-v1", "plattW": 1.5, "plattB": 0.25}),
        encoding="utf-8",
    )

    monkeypatch.setenv("PAD_MODEL_ONNX_PATH", str(pad_path))
    monkeypatch.setenv("FACE_DETECTOR_ONNX_PATH", str(det_path))
    monkeypatch.setenv("PAD_MODEL_SHA256", "0" * 64)  # Deliberately wrong SHA
    monkeypatch.setenv("FACE_DETECTOR_SHA256", det_sha)
    monkeypatch.setenv("PAD_MODEL_ID", "uz.umd.pad.model.test-structural")
    monkeypatch.setenv("PAD_MODEL_VERSION", "1.0.0-test")
    monkeypatch.setenv("FACE_DETECTOR_VERSION", "1.0.0-test")
    monkeypatch.setenv("PAD_CALIBRATION_MANIFEST", str(cal_path))

    # Wrong SHA-256 MUST fail closed at startup
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        sidecar_server.load_config()

    # Correct SHA-256 passes startup KAT self-test and serves real ORT inference
    monkeypatch.setenv("PAD_MODEL_SHA256", pad_sha)
    importlib.reload(sidecar_server)

    with TestClient(sidecar_server.app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        h_json = h.json()
        assert h_json["ready"] is True
        assert h_json["katSelfTestPassed"] is True
        assert h_json["modelArtifactSha256"] == pad_sha
        assert h_json["faceDetectorSha256"] == det_sha
        assert h_json["calibrationVersion"] == "platt-test-v1"

        tenant_id = str(uuid.uuid4())
        project_id = str(uuid.uuid4())
        ceremony_id = str(uuid.uuid4())

        # Lit frame triggers 1-face detection + real ORT inference
        rgb_lit = np.full((256, 256, 3), 210, dtype=np.uint8).tobytes()
        req_payload = {
            "tenantId": tenant_id,
            "projectId": project_id,
            "ceremonyId": ceremony_id,
            "expectedModelId": "uz.umd.pad.model.test-structural",
            "expectedModelVersion": "1.0.0-test",
            "expectedModelArtifactSha256": pad_sha,
            "expectedFaceDetectorVersion": "1.0.0-test",
            "expectedFaceDetectorSha256": det_sha,
            "expectedRuntimeVersion": h_json["runtimeVersion"],
            "expectedPreprocessingVersion": "rgb24-centercrop-256x256-v1",
            "expectedCalibrationVersion": "platt-test-v1",
            "frameWidth": 256,
            "frameHeight": 256,
            "pixelFormat": "RGB24",
            "framesRgb24Base64": [base64.b64encode(rgb_lit).decode("ascii")] * 3,
            "frameTimestampsMs": [1000, 1066, 1132],
        }
        res = client.post(
            "/v1/pad/infer",
            json=req_payload,
            headers={"X-UMD-Tenant-Id": tenant_id, "X-UMD-Ceremony-Id": ceremony_id},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["detectedFaceCount"] == 1
        assert body["status"] in {"BONA_FIDE", "ATTACK_DETECTED"}
        assert 0.0 <= body["calibratedProbability"] <= 1.0

        # All-zero image triggers 0-face guard -> INSUFFICIENT_QUALITY and null calibratedProbability
        rgb_dark = np.zeros((256, 256, 3), dtype=np.uint8).tobytes()
        req_payload["framesRgb24Base64"] = [base64.b64encode(rgb_dark).decode("ascii")] * 3
        dark_res = client.post(
            "/v1/pad/infer",
            json=req_payload,
            headers={"X-UMD-Tenant-Id": tenant_id, "X-UMD-Ceremony-Id": ceremony_id},
        )
        assert dark_res.status_code == 200
        dark_body = dark_res.json()
        assert dark_body["detectedFaceCount"] == 0
        assert dark_body["status"] == "INSUFFICIENT_QUALITY"
        assert dark_body["calibratedProbability"] is None


def test_iso30107_evaluation_disjointness_and_exact_intervals(tmp_path: Path) -> None:
    bad_csv = tmp_path / "overlap.csv"
    with bad_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["subject_id", "split", "ground_truth", "pai_species", "fitzpatrick", "raw_logit"])
        w.writerow(["subj-1", "S_Calib", "BONA_FIDE", "", "II", "2.0"])
        w.writerow(["subj-1", "S_Test", "ATTACK", "PAI_2D_DISPLAY_OLED", "II", "-2.0"])

    with pytest.raises(ValueError, match="Subject-disjoint violation"):
        evaluate_iso30107.evaluate(bad_csv, "cal-v1", tmp_path / "bad_out.json")

    good_csv = tmp_path / "disjoint.csv"
    with good_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["subject_id", "split", "ground_truth", "pai_species", "fitzpatrick", "raw_logit"])
        for i in range(20):
            w.writerow([f"cal-bf-{i}", "S_Calib", "BONA_FIDE", "", "II", str(1.5 + i * 0.05)])
            w.writerow([f"cal-atk-{i}", "S_Calib", "ATTACK", "PAI_2D_DISPLAY_OLED", "III", str(-1.8 - i * 0.05)])
        for i in range(30):
            w.writerow([f"tst-bf-{i}", "S_Test", "BONA_FIDE", "", "I" if i < 15 else "V", str(2.1 + (i % 5) * 0.1)])
        for i in range(30):
            w.writerow([f"tst-atk-{i}", "S_Test", "ATTACK", "PAI_2D_PRINT_MATTE", "IV", str(-2.4 - (i % 4) * 0.1)])

    out_json = tmp_path / "eval_report.json"
    evaluate_iso30107.evaluate(good_csv, "cal-disjoint-v1", out_json)
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["calibration"]["calibrationVersion"] == "cal-disjoint-v1"
    assert report["overallApcerAt05"] == 0.0
    assert report["overallBpcerAt05"] == 0.0
    pai = report["perPaiSpecies"]["PAI_2D_PRINT_MATTE"]
    assert pai["statisticalPrecision"] == "EXPLORATORY_INSUFFICIENT_N"
    assert 0.0 < pai["clopperPearson95OneSidedUpper"] <= 0.15
