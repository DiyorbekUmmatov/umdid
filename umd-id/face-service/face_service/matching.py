"""1:N search. Returns a person only for a strong, unambiguous match."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Sequence

import numpy as np

from .config import Settings
from .engine import normalize

MATCH = "MATCH"
NO_MATCH = "NO_MATCH"
AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True)
class Decision:
    outcome: str
    person_id: str | None
    score: float | None


def decide(scores: Mapping[str, float], threshold: float, margin: float) -> Decision:
    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    if not ranked:
        return Decision(NO_MATCH, None, None)
    person_id, best = ranked[0]
    if best < threshold:
        return Decision(NO_MATCH, None, best)
    if len(ranked) > 1 and best - ranked[1][1] < margin:
        return Decision(AMBIGUOUS, None, best)
    return Decision(MATCH, person_id, best)


class Gallery:
    """Immutable in-memory set of templates; a person may have several."""

    def __init__(self, people: Mapping[str, Sequence[Sequence[float]]]) -> None:
        owners: list[str] = []
        rows: list[np.ndarray] = []
        for person_id, embeddings in people.items():
            if len(embeddings) == 0:
                raise ValueError("every person needs at least one embedding")
            for embedding in embeddings:
                owners.append(person_id)
                rows.append(normalize(np.asarray(embedding)))
        self.people_count = len(people)
        self._owners = owners
        self._matrix = np.stack(rows) if rows else None

    def scores(self, embedding: np.ndarray) -> dict[str, float]:
        """Best similarity per person."""
        if self._matrix is None:
            return {}
        result: dict[str, float] = {}
        for owner, score in zip(self._owners, self._matrix @ normalize(embedding)):
            result[owner] = max(result.get(owner, -1.0), float(score))
        return result

    def identify(self, embedding: np.ndarray, settings: Settings) -> Decision:
        return decide(self.scores(embedding), settings.match_threshold, settings.match_margin)
