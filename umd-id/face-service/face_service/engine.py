"""Detection, quality checks, liveness and embeddings, computed from pixels only."""

from __future__ import annotations

import logging
import math
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

# Must be set before cv2 is imported: refuses decompression bombs.
os.environ.setdefault("OPENCV_IO_MAX_IMAGE_PIXELS", str(4096 * 4096))

import cv2
import numpy as np
import onnxruntime as ort

from .config import Settings
from .geometry import CENTER, GeometrySettings, StructureReport, analyze_structure, landmarks
from .model_files import (
    DEFAULT_MODELS_DIR, DETECTOR, LIVENESS_V1SE, LIVENESS_V2, RECOGNIZER, verified_path,
)

log = logging.getLogger("face_service.engine")

EMBEDDING_DIM = 128
EMBEDDING_MODEL = "sface-2021dec"
MIN_FRAMES = 3
MAX_FRAMES = 5
MAX_FRAME_BYTES = 600_000
# A guided capture: 3-5 head poses, 1-3 frames per pose.
MIN_STEPS = 3
MAX_STEPS = 5
MAX_FRAMES_PER_STEP = 3
MAX_SEQUENCE_FRAMES = MAX_STEPS * MAX_FRAMES_PER_STEP
_DETECT_SIDE = 640
_LIVE_CLASS = 1


class CaptureRejected(Exception):
    """The capture cannot be used. `reason` is a stable code for the kiosk UI."""

    def __init__(self, reason: str, step: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.step = step  # index of the challenge step to repeat, when known


@dataclass(frozen=True)
class Capture:
    embedding: np.ndarray
    liveness: float


@dataclass(frozen=True)
class _Frame:
    embedding: np.ndarray
    liveness: float
    points: np.ndarray


@dataclass(frozen=True)
class SequenceCapture:
    """Result of a guided multi-pose capture."""

    embedding: np.ndarray            # mean of the frontal frames: the probe
    templates: list[np.ndarray]      # frontal plus the clearest turned/tilted views
    texture: float                   # mean MiniFASNet "real" probability over all frames
    structure: StructureReport

    def checks(self) -> dict:
        return {"texture": round(self.texture, 4), "structure": self.structure.as_dict()}


def decode_jpeg(data: bytes) -> np.ndarray:
    if not data.startswith(b"\xff\xd8\xff") or len(data) > MAX_FRAME_BYTES:
        raise CaptureRejected("INVALID_IMAGE")
    try:
        image = cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_COLOR)
    except cv2.error:
        image = None
    if image is None:
        raise CaptureRejected("INVALID_IMAGE")
    return image


def normalize(vector: np.ndarray) -> np.ndarray:
    vector = np.asarray(vector, dtype=np.float32).reshape(-1)
    norm = float(np.linalg.norm(vector))
    if vector.size != EMBEDDING_DIM or not math.isfinite(norm) or norm < 1e-6:
        raise ValueError("invalid embedding")
    return vector / norm


def select_face(faces: np.ndarray | None, bystander_ratio: float) -> np.ndarray:
    if faces is None or len(faces) == 0:
        raise CaptureRejected("NO_FACE")
    ordered = sorted(faces, key=lambda f: float(f[2]), reverse=True)
    if len(ordered) > 1 and ordered[1][2] >= ordered[0][2] * bystander_ratio:
        raise CaptureRejected("MULTIPLE_FACES")
    return ordered[0]


def check_pose(face: np.ndarray, settings: Settings, max_yaw: float | None = None) -> None:
    """Reject strong head tilt or turn using YuNet's eye and nose landmarks."""
    eye_a, eye_b, nose = face[4:6], face[6:8], face[8:10]
    axis = eye_b - eye_a
    distance = float(np.linalg.norm(axis))
    if distance < 1.0:
        raise CaptureRejected("BAD_POSE")
    roll = abs(math.degrees(math.atan2(float(axis[1]), float(axis[0]))))
    # Nose offset along the eye line is ~0 for a frontal face.
    yaw = abs(float(np.dot(nose - (eye_a + eye_b) / 2, axis))) / distance**2
    frontal = max_yaw is None
    yaw_limit = settings.max_yaw_ratio if frontal else max_yaw
    # Turning and tilting the head on request often adds some sideways tilt too.
    roll_limit = settings.max_roll_degrees if frontal else settings.max_roll_degrees + 10
    if roll > roll_limit or yaw > yaw_limit:
        log.info("BAD_POSE frame: roll=%.1f deg (limit %.0f), yaw=%.2f (limit %.2f)",
                 roll, roll_limit, yaw, yaw_limit)
        raise CaptureRejected("BAD_POSE")


def liveness_crop(image: np.ndarray, box: Sequence[float], scale: float) -> np.ndarray:
    """Upstream MiniFASNet crop: enlarge the box and shift it to stay in frame."""
    height, width = image.shape[:2]
    x, y, w, h = (float(v) for v in box)
    scale = min((height - 1) / h, (width - 1) / w, scale)
    new_w, new_h = w * scale, h * scale
    left = min(max(x + w / 2 - new_w / 2, 0.0), width - 1 - new_w)
    top = min(max(y + h / 2 - new_h / 2, 0.0), height - 1 - new_h)
    x1, y1 = max(0, int(left)), max(0, int(top))
    x2, y2 = min(width - 1, int(left + new_w)), min(height - 1, int(top + new_h))
    return cv2.resize(image[y1:y2 + 1, x1:x2 + 1], (80, 80))


class FaceEngine:
    def __init__(
        self,
        settings: Settings,
        models_dir: Path = DEFAULT_MODELS_DIR,
        geometry: GeometrySettings = GeometrySettings(),
    ) -> None:
        self.settings = settings
        self.geometry = geometry
        self._detector = cv2.FaceDetectorYN.create(
            str(verified_path(DETECTOR, models_dir)), "", (_DETECT_SIDE, _DETECT_SIDE), 0.8, 0.3, 50)
        self._recognizer = cv2.FaceRecognizerSF.create(
            str(verified_path(RECOGNIZER, models_dir)), "")
        self._liveness = [
            (ort.InferenceSession(str(verified_path(model, models_dir)),
                                  providers=["CPUExecutionProvider"]), scale)
            for model, scale in ((LIVENESS_V2, 2.7), (LIVENESS_V1SE, 4.0))
        ]
        # The OpenCV model objects keep state between calls.
        self._lock = threading.Lock()

    def analyze(self, frames: Sequence[bytes]) -> Capture:
        """Turn a short burst of JPEG frames into one embedding and liveness score."""
        if not MIN_FRAMES <= len(frames) <= MAX_FRAMES:
            raise CaptureRejected("FRAME_COUNT")
        if len(set(frames)) != len(frames):
            raise CaptureRejected("DUPLICATE_FRAMES")
        with self._lock:
            results = [self._analyze_frame(decode_jpeg(frame)) for frame in frames]
        embeddings = np.stack([r.embedding for r in results])
        if float((embeddings @ embeddings.T).min()) < self.settings.frame_consistency:
            raise CaptureRejected("FACE_CHANGED")
        return Capture(
            embedding=normalize(embeddings.mean(axis=0)),
            liveness=float(np.mean([r.liveness for r in results])),
        )

    def analyze_sequence(self, steps: Sequence[tuple[str, Sequence[bytes]]]) -> SequenceCapture:
        """Analyse a guided capture: `steps` lists (pose, frames) in the challenge order.

        Raises CaptureRejected for problems the person can fix by trying again. A capture
        that looks flat or fails the texture model is returned, not raised: the caller
        decides, and only after the identity has been checked to stay the same.
        """
        if not MIN_STEPS <= len(steps) <= MAX_STEPS or steps[0][0] != CENTER:
            raise CaptureRejected("FRAME_COUNT")
        if any(not 1 <= len(frames) <= MAX_FRAMES_PER_STEP for _, frames in steps):
            raise CaptureRejected("FRAME_COUNT")
        every = [frame for _, frames in steps for frame in frames]
        if len(set(every)) != len(every):
            raise CaptureRejected("DUPLICATE_FRAMES")

        with self._lock:
            analysed = [
                (name, self._analyze_step(index, name, frames))
                for index, (name, frames) in enumerate(steps)
            ]

        frontal = np.stack([f.embedding for name, fs in analysed if name == CENTER for f in fs])
        if float((frontal @ frontal.T).min()) < self.settings.frame_consistency:
            raise CaptureRejected("FACE_CHANGED")
        probe = normalize(frontal.mean(axis=0))
        # Turned views of one person score lower than frontal ones, but not this low.
        if any(float(f.embedding @ probe) < self.settings.pose_consistency
               for _, fs in analysed for f in fs):
            raise CaptureRejected("FACE_CHANGED")

        try:
            structure = analyze_structure(
                [(name, [f.points for f in fs]) for name, fs in analysed], self.geometry)
        except ValueError:
            raise CaptureRejected("BAD_POSE") from None

        templates = [probe]
        for name, fs in analysed:
            if name != CENTER:
                # The most turned view of the step: it adds the most to a template set.
                best = max(fs, key=lambda f: float(-(f.embedding @ probe)))
                templates.append(best.embedding)
        return SequenceCapture(
            embedding=probe,
            templates=templates[:5],
            texture=float(np.mean([f.liveness for _, fs in analysed for f in fs])),
            structure=structure,
        )

    def _analyze_step(self, index: int, name: str, frames: Sequence[bytes]) -> list[_Frame]:
        """Analyse a step's frames. A frame caught mid-movement or over-turned is dropped;
        the step fails only when none of its frames can be used."""
        usable: list[_Frame] = []
        first_error: CaptureRejected | None = None
        for frame in frames:
            try:
                usable.append(self._analyze_frame(decode_jpeg(frame), frontal=name == CENTER))
            except CaptureRejected as error:
                if error.reason in ("INVALID_IMAGE", "MULTIPLE_FACES"):
                    raise CaptureRejected(error.reason, index) from None
                first_error = first_error or error
        if not usable:
            assert first_error is not None
            log.info("step %d (%s) rejected: %s", index, name, first_error.reason)
            raise CaptureRejected(first_error.reason, index)
        return usable

    def _analyze_frame(self, image: np.ndarray, frontal: bool = True) -> _Frame:
        s = self.settings
        face = self._detect(image)
        x, y, w, h = (float(v) for v in face[:4])
        if w < s.min_face_px:
            raise CaptureRejected("FACE_TOO_SMALL")
        if x + w / 2 < 0 or y + h / 2 < 0 or x + w / 2 > image.shape[1] or y + h / 2 > image.shape[0]:
            raise CaptureRejected("NO_FACE")
        check_pose(face, s, None if frontal else self.geometry.max_frame_turn)

        aligned = self._recognizer.alignCrop(image, face)
        gray = cv2.cvtColor(aligned, cv2.COLOR_BGR2GRAY)
        brightness = float(gray.mean())
        if brightness < s.min_brightness:
            raise CaptureRejected("TOO_DARK")
        if brightness > s.max_brightness:
            raise CaptureRejected("TOO_BRIGHT")
        if float(cv2.Laplacian(gray, cv2.CV_64F).var()) < s.min_sharpness:
            raise CaptureRejected("BLURRY")

        return _Frame(
            embedding=normalize(self._recognizer.feature(aligned)),
            liveness=self._live_probability(image, face[:4]),
            points=landmarks(face),
        )

    def _detect(self, image: np.ndarray) -> np.ndarray:
        height, width = image.shape[:2]
        ratio = min(1.0, _DETECT_SIDE / max(height, width))
        small = image
        if ratio < 1.0:
            small = cv2.resize(image, (max(1, round(width * ratio)), max(1, round(height * ratio))))
        self._detector.setInputSize((small.shape[1], small.shape[0]))
        _, faces = self._detector.detect(small)
        face = select_face(faces, self.settings.bystander_ratio).copy()
        face[:14] /= ratio
        return face

    def _live_probability(self, image: np.ndarray, box: Sequence[float]) -> float:
        scores = []
        for session, scale in self._liveness:
            # These models expect BGR pixels in 0..255, not 0..1.
            crop = liveness_crop(image, box, scale).astype(np.float32).transpose(2, 0, 1)[None]
            logits = session.run(None, {session.get_inputs()[0].name: crop})[0][0]
            exp = np.exp(logits - logits.max())
            scores.append(float(exp[_LIVE_CLASS] / exp.sum()))
        return float(np.mean(scores))
