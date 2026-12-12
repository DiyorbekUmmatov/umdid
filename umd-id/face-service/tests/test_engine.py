"""Uses the real models but no photos of people. Skipped if models are not fetched."""

import cv2
import numpy as np
import pytest

from face_service.config import Settings
from face_service.engine import (
    MAX_FRAME_BYTES, CaptureRejected, FaceEngine, check_pose, decode_jpeg,
    liveness_crop, select_face,
)
from face_service.model_files import ALL_MODELS, DEFAULT_MODELS_DIR, DETECTOR, verified_path


def jpeg(image):
    return cv2.imencode(".jpg", image)[1].tobytes()


def wall(level):
    return jpeg(np.full((480, 640, 3), level, dtype=np.uint8))


def face(width=200.0, nose_x=100.0, eye_y=100.0):
    return np.array([0, 0, width, 200, 60, 100, 140, eye_y, nose_x, 130,
                     70, 160, 130, 160, 0.9], dtype=np.float32)


def reason(call, *args):
    with pytest.raises(CaptureRejected) as error:
        call(*args)
    return error.value.reason


@pytest.fixture(scope="module")
def engine():
    if not all((DEFAULT_MODELS_DIR / m.name).is_file() for m in ALL_MODELS):
        pytest.skip("run: python -m face_service.fetch_models")
    return FaceEngine(Settings())


def test_empty_wall_is_not_a_face(engine):
    """The browser-side code this replaces matched an empty wall at 0.994."""
    assert reason(engine.analyze, [wall(v) for v in (148, 150, 152)]) == "NO_FACE"


def test_noise_is_not_a_face(engine):
    rng = np.random.default_rng(0)
    frames = [jpeg(rng.integers(0, 256, (240, 320, 3), dtype=np.uint8)) for _ in range(3)]
    assert reason(engine.analyze, frames) == "NO_FACE"


def test_frame_count_and_duplicates(engine):
    assert reason(engine.analyze, [wall(1), wall(2)]) == "FRAME_COUNT"
    assert reason(engine.analyze, [wall(v) for v in range(6)]) == "FRAME_COUNT"
    assert reason(engine.analyze, [wall(1)] * 3) == "DUPLICATE_FRAMES"


def test_decode_rejects_bad_images():
    assert reason(decode_jpeg, b"not an image") == "INVALID_IMAGE"
    assert reason(decode_jpeg, b"\xff\xd8\xff" + b"\x00" * 50) == "INVALID_IMAGE"
    assert reason(decode_jpeg, wall(1) + b"\x00" * MAX_FRAME_BYTES) == "INVALID_IMAGE"
    png = cv2.imencode(".png", np.zeros((8, 8, 3), dtype=np.uint8))[1].tobytes()
    assert reason(decode_jpeg, png) == "INVALID_IMAGE"


def test_decode_refuses_decompression_bombs():
    # A small valid JPEG whose header is patched to claim 65000x65000 pixels.
    data = bytearray(wall(1))
    sof = data.index(b"\xff\xc0")
    data[sof + 5:sof + 9] = (65000).to_bytes(2, "big") * 2
    assert reason(decode_jpeg, bytes(data)) == "INVALID_IMAGE"


def test_face_selection():
    assert reason(select_face, None, 0.5) == "NO_FACE"
    assert reason(select_face, np.stack([face(200), face(150)]), 0.5) == "MULTIPLE_FACES"
    assert select_face(np.stack([face(60), face(200)]), 0.5)[2] == 200


def test_pose():
    check_pose(face(), Settings())
    assert reason(check_pose, face(nose_x=135), Settings()) == "BAD_POSE"
    assert reason(check_pose, face(eye_y=150), Settings()) == "BAD_POSE"


@pytest.mark.parametrize("box", [(0, 0, 100, 100), (540, 380, 100, 100),
                                 (-20, -20, 90, 90), (10, 10, 600, 460)])
def test_liveness_crop_stays_inside_the_frame(box):
    image = np.zeros((480, 640, 3), dtype=np.uint8)
    for scale in (2.7, 4.0):
        assert liveness_crop(image, box, scale).shape == (80, 80, 3)


def test_tampered_model_is_refused(tmp_path):
    (tmp_path / DETECTOR.name).write_bytes(b"tampered")
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        verified_path(DETECTOR, tmp_path)


def test_sequence_shape_is_checked(engine):
    walls = [wall(v) for v in range(100, 110)]
    assert reason(engine.analyze_sequence, [("CENTER", walls[:1]), ("LEFT", walls[1:2])]) == "FRAME_COUNT"
    assert reason(engine.analyze_sequence,
                  [("LEFT", walls[:1]), ("CENTER", walls[1:2]), ("UP", walls[2:3])]) == "FRAME_COUNT"
    assert reason(engine.analyze_sequence,
                  [("CENTER", walls[:4]), ("LEFT", walls[4:5]), ("UP", walls[5:6])]) == "FRAME_COUNT"
    assert reason(engine.analyze_sequence,
                  [("CENTER", [walls[0]]), ("LEFT", [walls[0]]), ("UP", walls[2:3])]) == "DUPLICATE_FRAMES"


def test_sequence_of_walls_has_no_face(engine):
    walls = [wall(v) for v in (140, 150, 160)]
    steps = [("CENTER", walls[:1]), ("RIGHT", walls[1:2]), ("DOWN", walls[2:3])]
    assert reason(engine.analyze_sequence, steps) == "NO_FACE"


def test_rejected_step_reports_its_index(engine):
    walls = [wall(v) for v in (140, 150, 160)]
    steps = [("CENTER", walls[:1]), ("RIGHT", walls[1:2]), ("DOWN", walls[2:3])]
    with pytest.raises(CaptureRejected) as error:
        engine.analyze_sequence(steps)
    assert error.value.step == 0


def test_turned_frames_tolerate_a_strong_turn_and_some_tilt():
    # Frontal limits stay strict...
    assert reason(check_pose, face(nose_x=135), Settings()) == "BAD_POSE"
    # ...but a requested head turn may go well past them.
    check_pose(face(nose_x=170), Settings(), max_yaw=1.6)
    check_pose(face(eye_y=140), Settings(), max_yaw=1.6)  # ~27 degrees of roll


def test_one_unusable_frame_does_not_fail_the_step(engine, monkeypatch):
    calls = []

    def fake(image, frontal=True):
        calls.append(frontal)
        if len(calls) == 2:
            raise CaptureRejected("BAD_POSE")
        return "frame"

    monkeypatch.setattr(engine, "_analyze_frame", fake)
    assert engine._analyze_step(1, "LEFT", [wall(10), wall(20)]) == ["frame"]

    monkeypatch.setattr(engine, "_analyze_frame", lambda image, frontal=True: (_ for _ in ()).throw(CaptureRejected("BAD_POSE")))
    with pytest.raises(CaptureRejected) as error:
        engine._analyze_step(3, "UP", [wall(10), wall(20)])
    assert (error.value.reason, error.value.step) == ("BAD_POSE", 3)
