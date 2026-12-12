"""Pinned model artifacts. A file whose SHA-256 differs is never loaded."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MODELS_DIR = Path(__file__).resolve().parent.parent / "models"
_ZOO = "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models"
_FAS = "https://github.com/yakhyo/face-anti-spoofing/releases/download/weights"


@dataclass(frozen=True)
class ModelFile:
    name: str
    url: str
    sha256: str
    size: int


DETECTOR = ModelFile(
    "face_detection_yunet_2023mar.onnx",
    f"{_ZOO}/face_detection_yunet/face_detection_yunet_2023mar.onnx",
    "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
    232589,
)
RECOGNIZER = ModelFile(
    "face_recognition_sface_2021dec.onnx",
    f"{_ZOO}/face_recognition_sface/face_recognition_sface_2021dec.onnx",
    "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79",
    38696353,
)
LIVENESS_V2 = ModelFile(
    "MiniFASNetV2.onnx",
    f"{_FAS}/MiniFASNetV2.onnx",
    "b32929adc2d9c34b9486f8c4c7bc97c1b69bc0ea9befefc380e4faae4e463907",
    1743581,
)
LIVENESS_V1SE = ModelFile(
    "MiniFASNetV1SE.onnx",
    f"{_FAS}/MiniFASNetV1SE.onnx",
    "ebab7f90c7833fbccd46d3a555410e78d969db5438e169b6524be444862b3676",
    1742335,
)
ALL_MODELS = (DETECTOR, RECOGNIZER, LIVENESS_V2, LIVENESS_V1SE)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verified_path(model: ModelFile, models_dir: Path) -> Path:
    path = models_dir / model.name
    if not path.is_file():
        raise RuntimeError(f"Missing model {path}. Run: python -m face_service.fetch_models")
    actual = sha256_file(path)
    if actual != model.sha256:
        raise RuntimeError(f"SHA-256 mismatch for {path}: expected {model.sha256}, got {actual}")
    return path
