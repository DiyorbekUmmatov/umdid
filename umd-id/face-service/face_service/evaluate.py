"""Measure accuracy on your own recordings: python -m face_service.evaluate DATA_DIR

A capture is one short video or one folder with 3-5 JPEG frames:

  DATA_DIR/people/<person>/enroll/<capture>    used to build the gallery
  DATA_DIR/people/<person>/probe/<capture>     the same person on another day
  DATA_DIR/strangers/<person>/<capture>        people who are not enrolled
  DATA_DIR/attacks/<type>/<capture>            photo, screen, video replay, mask...

Prints aggregate numbers only and writes nothing to disk.
"""

from __future__ import annotations

import argparse
import json
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Mapping, Sequence

from .config import Settings
from .engine import MAX_FRAMES, MIN_FRAMES, Capture, CaptureRejected, FaceEngine, cv2
from .matching import MATCH, Gallery, decide

VIDEO_SUFFIXES = {".mp4", ".mov", ".m4v", ".webm", ".avi"}
IMAGE_SUFFIXES = {".jpg", ".jpeg"}
SWEEP = (0.36, 0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70)


def upper_bound_95(errors: int, trials: int) -> float | None:
    """One-sided 95% Wilson upper bound. Assumes independent trials."""
    if trials == 0:
        return None
    z, p = 1.645, errors / trials
    centre = p + z * z / (2 * trials)
    spread = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials))
    return min(1.0, (centre + spread) / (1 + z * z / trials))


def rate(errors: int, trials: int) -> dict:
    bound = upper_bound_95(errors, trials)
    return {
        "errors": errors,
        "trials": trials,
        "rate": round(errors / trials, 4) if trials else None,
        "upper_95": round(bound, 4) if bound is not None else None,
    }


def load_frames(path: Path) -> list[bytes]:
    if path.is_dir():
        files = sorted(p for p in path.iterdir() if p.suffix.lower() in IMAGE_SUFFIXES)
        return [p.read_bytes() for p in files]
    video = cv2.VideoCapture(str(path))
    try:
        images = []
        while len(images) < 300:
            ok, image = video.read()
            if not ok:
                break
            images.append(image)
    finally:
        video.release()
    if len(images) < MIN_FRAMES:
        raise CaptureRejected("FRAME_COUNT")
    count = min(MAX_FRAMES, len(images))
    picked = [images[(2 * i + 1) * len(images) // (2 * count)] for i in range(count)]
    frames = []
    for image in picked:
        ratio = min(1.0, 1280 / max(image.shape[:2]))
        if ratio < 1.0:
            image = cv2.resize(image, None, fx=ratio, fy=ratio, interpolation=cv2.INTER_AREA)
        frames.append(cv2.imencode(".jpg", image, [cv2.IMWRITE_JPEG_QUALITY, 90])[1].tobytes())
    return frames


def captures(folder: Path) -> Iterator[Path]:
    if folder.is_dir():
        for path in sorted(folder.iterdir()):
            if path.name.startswith("."):
                continue
            if path.is_dir() or path.suffix.lower() in VIDEO_SUFFIXES:
                yield path


def subfolders(folder: Path) -> list[Path]:
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.iterdir() if p.is_dir() and not p.name.startswith("."))


@dataclass
class Dataset:
    enrolled: dict[str, list[Capture]] = field(default_factory=dict)
    probes: list[tuple[str, Capture]] = field(default_factory=list)
    strangers: list[Capture] = field(default_factory=list)
    attacks: dict[str, list[Capture]] = field(default_factory=dict)
    rejected: dict[str, Counter] = field(default_factory=dict)
    not_enrolled: list[str] = field(default_factory=list)


def load_dataset(root: Path, engine: FaceEngine) -> Dataset:
    data = Dataset()

    def read(group: str, folder: Path) -> list[Capture]:
        result = []
        for path in captures(folder):
            try:
                result.append(engine.analyze(load_frames(path)))
            except CaptureRejected as exc:
                data.rejected.setdefault(group, Counter())[exc.reason] += 1
        return result

    for person in subfolders(root / "people"):
        templates = read("enroll", person / "enroll")[:5]
        if templates:
            data.enrolled[person.name] = templates
        else:
            data.not_enrolled.append(person.name)
        data.probes += [(person.name, c) for c in read("probe", person / "probe")]
    for person in subfolders(root / "strangers"):
        data.strangers += read("stranger", person)
    for kind in subfolders(root / "attacks"):
        data.attacks[kind.name] = read(f"attack:{kind.name}", kind)
    return data


def recognition(
    genuine: Sequence[tuple[str, Mapping[str, float]]],
    strangers: Sequence[Mapping[str, float]],
    threshold: float,
    margin: float,
) -> dict:
    """Recognition errors on their own, with liveness ignored."""
    missed = wrong = held_out = held_out_trials = 0
    for person, scores in genuine:
        decision = decide(scores, threshold, margin)
        missed += decision.person_id != person
        wrong += decision.outcome == MATCH and decision.person_id != person
        # Same probe with its owner removed: anyone returned is a false match.
        others = {p: s for p, s in scores.items() if p != person}
        if others:
            held_out_trials += 1
            held_out += decide(others, threshold, margin).outcome == MATCH
    accepted = sum(decide(s, threshold, margin).outcome == MATCH for s in strangers)
    return {
        "employee_not_recognized": rate(missed, len(genuine)),
        "employee_taken_for_another": rate(wrong, len(genuine)),
        "stranger_accepted": rate(accepted, len(strangers)),
        "held_out_employee_accepted": rate(held_out, held_out_trials),
    }


def report(data: Dataset, settings: Settings) -> dict:
    gallery = Gallery({p: [c.embedding for c in cs] for p, cs in data.enrolled.items()})
    enrolled_probes = [(p, c) for p, c in data.probes if p in data.enrolled]
    genuine = [(p, gallery.scores(c.embedding)) for p, c in enrolled_probes]
    strangers = [gallery.scores(c.embedding) for c in data.strangers]
    threshold, margin = settings.match_threshold, settings.match_margin

    def passes(capture: Capture) -> bool:
        return capture.liveness >= settings.liveness_threshold

    real = [c for _, c in data.probes] + data.strangers
    failed_end_to_end = sum(
        not passes(capture) or decide(scores, threshold, margin).person_id != person
        for (person, capture), (_, scores) in zip(enrolled_probes, genuine)
    )
    return {
        "settings": {
            "match_threshold": threshold,
            "match_margin": margin,
            "liveness_threshold": settings.liveness_threshold,
        },
        "people_enrolled": len(data.enrolled),
        "people_not_enrolled": len(data.not_enrolled),
        "captures_rejected_by_quality": {k: dict(v) for k, v in data.rejected.items()},
        "recognition": recognition(genuine, strangers, threshold, margin),
        "liveness": {
            "real_person_rejected": rate(sum(not passes(c) for c in real), len(real)),
            "attack_accepted_as_live": {
                kind: rate(sum(passes(c) for c in cs), len(cs))
                for kind, cs in data.attacks.items()
            },
        },
        "employee_failed_after_quality_checks": rate(failed_end_to_end, len(enrolled_probes)),
        "threshold_sweep": [
            {"match_threshold": t, **recognition(genuine, strangers, t, margin)} for t in SWEEP
        ],
        "note": (
            "Choose thresholds on one set of people and confirm them on another. "
            "Repeat captures of one person are not independent, so upper_95 is optimistic. "
            "Rates exclude captures rejected by quality; judge those counts separately."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("data_dir", type=Path)
    args = parser.parse_args()
    if not (args.data_dir / "people").is_dir():
        parser.error(f"{args.data_dir / 'people'} does not exist")
    settings = Settings.from_env()
    data = load_dataset(args.data_dir, FaceEngine(settings))
    print(json.dumps(report(data, settings), indent=2))


if __name__ == "__main__":
    main()
