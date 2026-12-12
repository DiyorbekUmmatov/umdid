"""Runtime settings. Threshold defaults are provisional until measured on site."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Settings:
    # Matching. SFace's published 1:1 LFW cosine threshold is 0.363. Searching many
    # people multiplies the chances of a false match, so 1:N starts stricter.
    match_threshold: float = 0.50
    match_margin: float = 0.08
    # Mean "real" probability of both MiniFASNet models over all frames.
    liveness_threshold: float = 0.80
    # 1:1 sign-in compares one person with their own templates, so it can be looser
    # than 1:N search. Still stricter than SFace's LFW threshold (0.363).
    verify_threshold: float = 0.45
    # Every frame must show the same person as the first one.
    frame_consistency: float = 0.50
    # Turned and tilted views against the frontal probe.
    pose_consistency: float = 0.30
    # Quality gates.
    min_face_px: int = 100
    min_sharpness: float = 60.0
    min_brightness: float = 45.0
    max_brightness: float = 220.0
    max_roll_degrees: float = 25.0
    max_yaw_ratio: float = 0.35
    # A second face at least this large relative to the main one blocks the capture.
    bystander_ratio: float = 0.5

    def __post_init__(self) -> None:
        for f in fields(self):
            if not math.isfinite(getattr(self, f.name)):
                raise ValueError(f"{f.name} must be finite")
        for name in ("match_threshold", "verify_threshold", "liveness_threshold",
                     "frame_consistency", "pose_consistency", "bystander_ratio"):
            if not 0.0 < getattr(self, name) <= 1.0:
                raise ValueError(f"{name} must be in (0, 1]")
        if not 0.0 <= self.match_margin <= 1.0:
            raise ValueError("match_margin must be in [0, 1]")

    @classmethod
    def from_env(cls) -> "Settings":
        """Override any field with FACE_<FIELD_NAME>, e.g. FACE_MATCH_THRESHOLD."""
        values = {}
        for f in fields(cls):
            raw = os.environ.get(f"FACE_{f.name.upper()}")
            if raw is not None:
                values[f.name] = type(f.default)(raw)
        return cls(**values)
