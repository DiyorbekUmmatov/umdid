import numpy as np
import pytest

from face_service.config import Settings
from face_service.evaluate import recognition, upper_bound_95
from face_service.matching import AMBIGUOUS, MATCH, NO_MATCH, Gallery, decide


def unit(index):
    vector = np.zeros(128)
    vector[index] = 1.0
    return vector


def test_decide_outcomes():
    assert decide({}, 0.5, 0.1).outcome == NO_MATCH
    assert decide({"a": 0.49}, 0.5, 0.1).person_id is None
    assert decide({"a": 0.8, "b": 0.2}, 0.5, 0.1).person_id == "a"
    close = decide({"a": 0.80, "b": 0.75}, 0.5, 0.1)
    assert (close.outcome, close.person_id) == (AMBIGUOUS, None)


def test_several_templates_of_one_person_do_not_compete():
    gallery = Gallery({"a": [unit(0), unit(0) + 0.01 * unit(1)], "b": [unit(2)]})
    decision = gallery.identify(unit(0), Settings())
    assert (decision.outcome, decision.person_id) == (MATCH, "a")


def test_empty_gallery_matches_nobody():
    assert Gallery({}).identify(unit(0), Settings()).outcome == NO_MATCH


@pytest.mark.parametrize("bad", [np.zeros(128), np.ones(64), np.full(128, np.nan)])
def test_invalid_embeddings_are_refused(bad):
    with pytest.raises(ValueError):
        Gallery({"a": [bad]})


def test_person_without_templates_is_refused():
    with pytest.raises(ValueError):
        Gallery({"a": []})


def test_recognition_counts_each_error_type():
    genuine = [
        ("a", {"a": 0.9, "b": 0.1}),   # correct
        ("a", {"a": 0.4, "b": 0.1}),   # missed
        ("a", {"a": 0.1, "b": 0.9}),   # taken for b, and b also wins when a is held out
    ]
    result = recognition(genuine, [{"a": 0.7, "b": 0.1}, {"a": 0.1, "b": 0.1}], 0.5, 0.1)
    assert result["employee_not_recognized"]["errors"] == 2
    assert result["employee_taken_for_another"]["errors"] == 1
    assert result["stranger_accepted"]["errors"] == 1
    assert result["held_out_employee_accepted"]["errors"] == 1


def test_zero_errors_is_not_reported_as_certainty():
    assert upper_bound_95(0, 0) is None
    assert 0.05 < upper_bound_95(0, 30) < 0.15
    assert upper_bound_95(0, 3000) < 0.002


@pytest.mark.parametrize("kwargs", [
    {"match_threshold": 0.0}, {"match_threshold": float("nan")},
    {"liveness_threshold": 1.5}, {"match_margin": -0.1},
])
def test_unsafe_settings_are_refused(kwargs):
    with pytest.raises(ValueError):
        Settings(**kwargs)


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("FACE_MATCH_THRESHOLD", "0.61")
    assert Settings.from_env().match_threshold == 0.61
