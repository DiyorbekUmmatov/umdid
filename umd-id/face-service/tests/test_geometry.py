import numpy as np
import pytest

from face_service.geometry import (
    CENTER, DOWN, LEFT, RIGHT, UP, GeometrySettings, Pose, analyze_structure, factorize,
    homography, parallax, pose, pose_reached,
)
from synthetic import HEAD, capture, curled, flat, project

FULL = [CENTER, LEFT, UP, RIGHT, DOWN]
QUICK = [CENTER, RIGHT, LEFT, DOWN]


def pass_rate(model, steps, trials=200, seed=0, **kwargs):
    rng = np.random.default_rng(seed)
    return np.mean([analyze_structure(capture(model, steps, rng, **kwargs)).passed
                    for _ in range(trials)])


def test_real_head_passes():
    assert pass_rate(HEAD, FULL) >= 0.97
    assert pass_rate(HEAD, QUICK) >= 0.95


def test_flat_picture_never_passes_however_it_is_moved():
    """A printed photo or a phone screen, tilted and rotated exactly as asked."""
    assert pass_rate(flat(), FULL) == 0
    assert pass_rate(flat(), QUICK) == 0
    # Exaggerated movements do not help a flat picture either.
    assert pass_rate(flat(), FULL, amount=1.6) == 0


def test_still_picture_cannot_follow_the_prompts():
    rng = np.random.default_rng(1)
    report = analyze_structure(capture(flat(), FULL, rng, amount=0))
    assert "POSE_NOT_REACHED" in report.failures


def test_gently_curved_photo_fails():
    assert pass_rate(curled(1.0), FULL) <= 0.02


def test_flat_picture_shows_no_parallax():
    rng = np.random.default_rng(2)
    front = project(flat(), 0, 0, rng, noise=0)
    turned = project(flat(), 30, 10, rng, noise=0)
    assert np.linalg.norm(parallax(front, turned)) < 1e-6
    real_front = project(HEAD, 0, 0, rng, noise=0)
    real_turned = project(HEAD, 30, 0, rng, noise=0)
    assert np.linalg.norm(parallax(real_front, real_turned)) > 0.15


def test_factorization_measures_nose_depth():
    rng = np.random.default_rng(3)
    views = np.stack([project(HEAD, y, p, rng, noise=0, distance=400)
                      for y, p in [(0, 0), (25, 0), (-25, 0), (0, 18), (0, -18)]])
    nonplanarity, depth = factorize(views)
    assert nonplanarity > 0.15
    assert depth == pytest.approx(0.445, abs=0.03)  # 0.42 + 0.05 * (plane offset of the mouth)
    flat_views = np.stack([project(flat(), y, p, rng, noise=0, distance=400)
                           for y, p in [(0, 0), (25, 0), (-25, 0), (0, 18), (0, -18)]])
    assert factorize(flat_views)[0] < 1e-3


def test_homography_maps_its_own_points():
    src = np.array([[0, 0], [1, 0], [0, 1], [1, 1.2]], dtype=float)
    dst = np.array([[10, 10], [30, 12], [8, 33], [29, 37]], dtype=float)
    h = homography(src, dst)
    mapped = np.c_[src, np.ones(4)] @ h.T
    assert np.allclose(mapped[:, :2] / mapped[:, 2:], dst, atol=1e-6)


def test_pose_directions_follow_the_person_not_the_image():
    rng = np.random.default_rng(4)
    s = GeometrySettings()
    base = pose(project(HEAD, 0, 0, rng, noise=0))
    for name, yaw, pitch in [(LEFT, 25, 0), (RIGHT, -25, 0), (UP, 0, -18), (DOWN, 0, 18)]:
        current = pose(project(HEAD, yaw, pitch, rng, noise=0))
        assert pose_reached(name, current, base, s), name
        assert not pose_reached(CENTER, current, base, s), name
    assert pose_reached(CENTER, base, base, s)
    assert pose_reached(LEFT, Pose(turn=0.9, tilt=base.tilt), base, s)  # a strong turn still counts
    assert pose_reached(LEFT, Pose(turn=1.2, tilt=base.tilt), base, s)  # past max_turn: followed, not used for depth
    assert not pose_reached(LEFT, Pose(turn=-1.2, tilt=base.tilt), base, s)  # the wrong way


def test_challenge_must_start_with_a_frontal_step():
    rng = np.random.default_rng(5)
    with pytest.raises(ValueError):
        analyze_structure(capture(HEAD, [LEFT, RIGHT, UP], rng))


def test_a_slight_nod_is_enough_when_the_turns_are_clear():
    """Webcam users nod only a few degrees; the turns carry the 3D evidence."""
    import synthetic
    saved = dict(synthetic.ANGLES)
    try:
        synthetic.ANGLES.update(UP=(0, -4), DOWN=(0, 4))
        assert pass_rate(HEAD, FULL) >= 0.95
        assert pass_rate(HEAD, QUICK) >= 0.95
        assert pass_rate(flat(), FULL) == 0
        assert pass_rate(flat(), QUICK) == 0
    finally:
        synthetic.ANGLES.clear()
        synthetic.ANGLES.update(saved)


def test_a_strong_turn_still_counts():
    """Turning far past the shoulder midpoint follows the prompt; it must not be a miss."""
    import synthetic
    saved = dict(synthetic.ANGLES)
    try:
        synthetic.ANGLES.update(LEFT=(62, 0), RIGHT=(-62, 0))
        assert pass_rate(HEAD, FULL) >= 0.95
        assert pass_rate(HEAD, QUICK) >= 0.95
        assert pass_rate(flat(), FULL) == 0
    finally:
        synthetic.ANGLES.clear()
        synthetic.ANGLES.update(saved)
