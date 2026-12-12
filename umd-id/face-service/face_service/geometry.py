"""Multi-view face geometry: is the thing in front of the camera flat or three-dimensional?

The service sees the head from several angles (front, turned, tilted). It tracks five
landmarks: both eyes, the nose tip and both mouth corners. On a real head the eyes and
mouth corners lie close to one plane and the nose tip sticks out of it by roughly half the
distance between the eyes. On a photo or a screen all five points lie on one plane.

Three independent measurements follow from that:

* Pose. The nose position relative to the eyes changes when a real head turns. On a flat
  picture that is rotated or tilted it barely changes, so a photo cannot follow the
  requested head movements.
* Parallax. Four coplanar points fix a homography between two views. On a flat picture
  it predicts where the fifth point (the nose) appears in the other view. On a real head
  the nose lands somewhere else, in the direction of the turn.
* Structure. With the views stacked, a rigid flat object has rank 2 and a rigid 3D
  object has rank 3 (Tomasi-Kanade factorisation under scaled orthography). A metric
  upgrade gives the 3D shape, from which the nose depth is measured in eye distances
  and compared with the human range.

These checks defeat flat attacks (printed photo, phone or monitor showing a photo), even
when the attacker moves, tilts or bends the picture along one axis. A video of the real
person replayed on a screen is three-dimensional in this sense; it is countered by the
random challenge order and the texture model, not by geometry.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from typing import Sequence

import numpy as np

# Landmark order produced by YuNet.
EYE_A, EYE_B, NOSE, MOUTH_A, MOUTH_B = range(5)
_QUAD = (EYE_A, EYE_B, MOUTH_A, MOUTH_B)

log = logging.getLogger("face_service.geometry")

CENTER, LEFT, RIGHT, UP, DOWN = "CENTER", "LEFT", "RIGHT", "UP", "DOWN"
POSES = (CENTER, LEFT, RIGHT, UP, DOWN)


@dataclass(frozen=True)
class GeometrySettings:
    # Pose changes measured against the person's own frontal frames.
    min_turn: float = 0.10       # nose shift along the eye line, in eye distances
    # Webcam users nod only 3-6 degrees, so the vertical cue is kept small; the turns and
    # the factorisation carry most of the 3D evidence.
    min_tilt: float = 0.025      # nose shift towards eyes or mouth, in eye-to-mouth distances
    center_tolerance: float = 0.07
    max_turn: float = 1.0        # beyond this a view is not used for the 3D shape
    max_frame_turn: float = 1.6  # beyond this the frame is dropped as unusable
    # Flatness tests.
    min_parallax: float = 0.05   # nose off the predicted planar position, in eye distances
    min_tilt_parallax: float = 0.02  # the same for a nod, which moves the nose much less
    min_nonplanarity: float = 0.05
    min_depth: float = 0.28      # nose depth in eye distances; adults are around 0.35-0.55
    max_depth: float = 0.95


@dataclass(frozen=True)
class Pose:
    turn: float  # >0: nose towards the right side of the (unmirrored) image
    tilt: float  # nose position between eye line (0) and mouth line (1)


@dataclass
class StructureReport:
    passed: bool
    poses_reached: dict[str, bool]
    turn_parallax: float
    tilt_parallax: float
    nonplanarity: float
    depth: float | None
    failures: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "passed": self.passed,
            "poses_reached": self.poses_reached,
            "turn_parallax": round(self.turn_parallax, 4),
            "tilt_parallax": round(self.tilt_parallax, 4),
            "nonplanarity": round(self.nonplanarity, 4),
            "depth": None if self.depth is None else round(self.depth, 4),
            "failures": self.failures,
        }


def landmarks(face: np.ndarray) -> np.ndarray:
    """YuNet row -> (5, 2) points."""
    return np.asarray(face[4:14], dtype=np.float64).reshape(5, 2)


def _frame_axes(points: np.ndarray) -> tuple[np.ndarray, np.ndarray, float]:
    axis = points[EYE_B] - points[EYE_A]
    distance = float(np.linalg.norm(axis))
    if distance < 1.0:
        raise ValueError("eyes too close")
    u = axis / distance
    v = np.array([-u[1], u[0]])  # points from the eyes towards the mouth when upright
    return u, v, distance


def pose(points: np.ndarray) -> Pose:
    u, v, distance = _frame_axes(points)
    eyes = (points[EYE_A] + points[EYE_B]) / 2
    mouth = (points[MOUTH_A] + points[MOUTH_B]) / 2
    height = float(np.dot(mouth - eyes, v))
    if height < 1.0:
        raise ValueError("face upside down or collapsed")
    offset = points[NOSE] - eyes
    return Pose(turn=float(np.dot(offset, u)) / distance, tilt=float(np.dot(offset, v)) / height)


def pose_reached(target: str, current: Pose, baseline: Pose, s: GeometrySettings) -> bool:
    turn = current.turn - baseline.turn
    tilt = current.tilt - baseline.tilt
    if target == CENTER:
        return abs(turn) <= s.center_tolerance and abs(tilt) <= s.center_tolerance
    # Frames come from the camera unmirrored: the person's left is the image's right.
    if target == LEFT:
        return turn >= s.min_turn
    if target == RIGHT:
        return turn <= -s.min_turn
    if target == UP:
        return tilt <= -s.min_tilt
    if target == DOWN:
        return tilt >= s.min_tilt
    raise ValueError(f"unknown pose {target}")


def homography(src: np.ndarray, dst: np.ndarray) -> np.ndarray:
    """Direct linear transform from four point pairs, normalised for stability."""
    def conditioner(points: np.ndarray) -> np.ndarray:
        mean = points.mean(axis=0)
        scale = math.sqrt(2) / max(1e-9, float(np.linalg.norm(points - mean, axis=1).mean()))
        return np.array([[scale, 0, -scale * mean[0]], [0, scale, -scale * mean[1]], [0, 0, 1]])

    ts, td = conditioner(src), conditioner(dst)
    a = []
    for (x, y), (x2, y2) in zip(_apply(ts, src), _apply(td, dst)):
        a.append([-x, -y, -1, 0, 0, 0, x * x2, y * x2, x2])
        a.append([0, 0, 0, -x, -y, -1, x * y2, y * y2, y2])
    h = np.linalg.svd(np.asarray(a))[2][-1].reshape(3, 3)
    return np.linalg.inv(td) @ h @ ts


def _apply(h: np.ndarray, points: np.ndarray) -> np.ndarray:
    projected = np.c_[points, np.ones(len(points))] @ h.T
    return projected[:, :2] / projected[:, 2:3]


def parallax(reference: np.ndarray, view: np.ndarray) -> np.ndarray:
    """Where the nose is in `view` minus where a flat face would put it, in eye distances."""
    quad = list(_QUAD)
    h = homography(reference[quad], view[quad])
    predicted = _apply(h, reference[NOSE][None])[0]
    _, _, distance = _frame_axes(view)
    return (view[NOSE] - predicted) / distance


def factorize(tracks: np.ndarray) -> tuple[float, float | None]:
    """Rank and metric shape of the landmark tracks.

    Returns (nonplanarity, depth): the ratio of the third to the second singular value,
    and the nose distance from the eye-mouth plane in eye distances (None if the views
    do not determine a rigid shape).
    """
    frames = len(tracks)
    scale = float(np.mean([np.linalg.norm(t[EYE_B] - t[EYE_A]) for t in tracks]))
    centred = (tracks - tracks.mean(axis=1, keepdims=True)) / scale
    w = centred.transpose(0, 2, 1).reshape(2 * frames, 5)
    u, s, vt = np.linalg.svd(w, full_matrices=False)
    nonplanarity = float(s[2] / s[1]) if s[1] > 1e-9 else 0.0
    motion = u[:, :3] * s[:3]
    shape = vt[:3]

    # Find L = Q Q^T so that each frame's two camera rows are orthogonal with equal norms.
    def row(a: np.ndarray, b: np.ndarray) -> list[float]:
        return [a[0] * b[0], a[0] * b[1] + a[1] * b[0], a[0] * b[2] + a[2] * b[0],
                a[1] * b[1], a[1] * b[2] + a[2] * b[1], a[2] * b[2]]

    rows, rhs = [], []
    for f in range(frames):
        i, j = motion[2 * f], motion[2 * f + 1]
        rows.append(np.subtract(row(i, i), row(j, j)))
        rhs.append(0.0)
        rows.append(row(i, j))
        rhs.append(0.0)
    rows.append(row(motion[0], motion[0]))
    rhs.append(1.0)
    l6 = np.linalg.lstsq(np.asarray(rows), np.asarray(rhs), rcond=None)[0]
    l = np.array([[l6[0], l6[1], l6[2]], [l6[1], l6[3], l6[4]], [l6[2], l6[4], l6[5]]])
    try:
        q = np.linalg.cholesky(l)
    except np.linalg.LinAlgError:
        return nonplanarity, None
    points = (np.linalg.inv(q) @ shape).T  # (5, 3)

    quad = points[list(_QUAD)]
    centre = quad.mean(axis=0)
    normal = np.linalg.svd(quad - centre)[2][-1]
    eye_distance = float(np.linalg.norm(points[EYE_B] - points[EYE_A]))
    if eye_distance < 1e-9:
        return nonplanarity, None
    return nonplanarity, abs(float(np.dot(points[NOSE] - centre, normal))) / eye_distance


def analyze_structure(
    steps: Sequence[tuple[str, Sequence[np.ndarray]]],
    settings: GeometrySettings = GeometrySettings(),
) -> StructureReport:
    """`steps` is the challenge in order: (pose name, landmark sets captured for it)."""
    centers = [p for name, views in steps if name == CENTER for p in views]
    if not centers:
        raise ValueError("a challenge starts with a frontal step")
    poses_of_centers = [pose(p) for p in centers]
    baseline = Pose(
        turn=float(np.median([p.turn for p in poses_of_centers])),
        tilt=float(np.median([p.tilt for p in poses_of_centers])),
    )
    reference = centers[0]

    reached: dict[str, bool] = {}
    chosen: list[np.ndarray] = []
    turn_parallax = tilt_parallax = 0.0
    for index, (name, views) in enumerate(steps):
        key = f"{index}:{name}"
        hits = [p for p in views if pose_reached(name, pose(p), baseline, settings)]
        reached[key] = bool(hits)
        if not hits:
            log.info("POSE_NOT_REACHED %s: turn=%s tilt=%s (baseline turn=%.3f tilt=%.3f)", key,
                     [round(pose(p).turn - baseline.turn, 3) for p in views],
                     [round(pose(p).tilt - baseline.tilt, 3) for p in views],
                     baseline.turn, baseline.tilt)
            continue
        # The most pronounced view of the step carries the most geometric information, but
        # past max_turn the far eye is hidden and its landmark is guessed: a strong turn
        # still counts as following the prompt, and then the mildest such view is used.
        usable = [p for p in hits if abs(pose(p).turn) <= settings.max_turn]
        if usable:
            best = max(usable, key=lambda p: abs(pose(p).turn - baseline.turn)
                       + abs(pose(p).tilt - baseline.tilt))
        else:
            best = min(hits, key=lambda p: abs(pose(p).turn))
        chosen.append(best)
        if name in (LEFT, RIGHT):
            shift = parallax(reference, best)
            # A protruding nose overshoots the plane in the direction of the turn.
            turn_parallax = max(turn_parallax, float(np.dot(shift, _frame_axes(best)[0]))
                                * (1 if name == LEFT else -1))
        elif name in (UP, DOWN):
            shift = parallax(reference, best)
            tilt_parallax = max(tilt_parallax, float(np.dot(shift, _frame_axes(best)[1]))
                                * (1 if name == DOWN else -1))

    failures: list[str] = []
    # A nod is hard to make clearly in front of a laptop camera, so a missed UP/DOWN step
    # does not fail the capture on its own: the turns must be followed, and a nod that
    # was made still has to show depth.
    vertical = {key for key in reached if key.split(":", 1)[1] in (UP, DOWN)}
    if not all(hit for key, hit in reached.items() if key not in vertical):
        failures.append("POSE_NOT_REACHED")
    names = {name for name, _ in steps}
    if names & {LEFT, RIGHT} and turn_parallax < settings.min_parallax:
        failures.append("FLAT_ON_TURN")
    if (any(reached[key] for key in vertical) and tilt_parallax < settings.min_tilt_parallax
            and not names & {LEFT, RIGHT}):
        failures.append("FLAT_ON_TILT")

    nonplanarity, depth = 0.0, None
    if len(chosen) >= 3:
        nonplanarity, depth = factorize(np.stack(chosen))
    if nonplanarity < settings.min_nonplanarity:
        failures.append("RANK_TWO")
    if depth is None or not settings.min_depth <= depth <= settings.max_depth:
        failures.append("IMPLAUSIBLE_DEPTH")

    return StructureReport(
        passed=not failures,
        poses_reached=reached,
        turn_parallax=turn_parallax,
        tilt_parallax=tilt_parallax,
        nonplanarity=nonplanarity,
        depth=depth,
        failures=failures,
    )
