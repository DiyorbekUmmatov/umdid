"""Internal HTTP API. Call it only from the backend, never from a tablet.

Run: FACE_SERVICE_TOKEN=... uvicorn --factory face_service.app:create_app --port 8092
Run a single worker: galleries live in this process's memory and nowhere else.
"""

from __future__ import annotations

import base64
import hmac
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Annotated, Callable, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import numpy as np
from pydantic import BaseModel, ConfigDict, Field

from .config import Settings
from .engine import (
    EMBEDDING_DIM, EMBEDDING_MODEL, MAX_FRAME_BYTES, MAX_FRAMES_PER_STEP,
    MAX_SEQUENCE_FRAMES, CaptureRejected, FaceEngine, SequenceCapture, normalize,
)
from .geometry import CENTER, DOWN, LEFT, RIGHT, UP
from .matching import Gallery

log = logging.getLogger("face_service.app")

MAX_BODY_BYTES = 32_000_000
MAX_PEOPLE = 2_000  # with 5 templates each this still fits in MAX_BODY_BYTES

Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]
GalleryId = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]{1,64}$")]
Frame = Annotated[str, Field(max_length=(MAX_FRAME_BYTES + 2) // 3 * 4)]
Embedding = Annotated[
    list[Annotated[float, Field(allow_inf_nan=False)]],
    Field(min_length=EMBEDDING_DIM, max_length=EMBEDDING_DIM),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


CHALLENGE_TTL_SECONDS = 60.0
MIN_STEP_SECONDS = 0.4      # nobody follows a head-pose prompt faster than this
MAX_OPEN_CHALLENGES = 10_000
ChallengeId = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,64}$")]


class ChallengeRequest(StrictModel):
    # quick: front + one turn + one tilt (door kiosk). full: front + all four directions.
    profile: Literal["quick", "full"] = "full"


class SequenceFrame(StrictModel):
    step: int = Field(ge=0, lt=5)
    image: Frame


class SequenceRequest(StrictModel):
    challenge_id: ChallengeId
    frames: list[SequenceFrame] = Field(min_length=3, max_length=MAX_SEQUENCE_FRAMES)


class VerifyRequest(SequenceRequest):
    embedding_model: str
    templates: list[Embedding] = Field(min_length=1, max_length=5)


@dataclass(frozen=True)
class Challenge:
    steps: tuple[str, ...]
    issued: float
    expires: float


class ChallengeStore:
    """Single-use, short-lived head-pose sequences.

    The order is random and secret until issued, so a prepared video of the person
    almost never matches it, and the time limit leaves no room to fake one.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._open: dict[str, Challenge] = {}
        self._lock = threading.Lock()

    def issue(self, profile: str) -> tuple[str, Challenge]:
        rng = secrets.SystemRandom()
        if profile == "quick":
            # Both turns carry the 3D evidence; a single nod adds unpredictability.
            moves = [LEFT, RIGHT, rng.choice((UP, DOWN))]
        else:
            moves = [LEFT, RIGHT, UP, DOWN]
        rng.shuffle(moves)
        now = self._clock()
        challenge = Challenge(steps=(CENTER, *moves), issued=now,
                              expires=now + CHALLENGE_TTL_SECONDS)
        challenge_id = secrets.token_urlsafe(24)
        with self._lock:
            for key in [k for k, c in self._open.items() if c.expires <= now]:
                del self._open[key]
            while len(self._open) >= MAX_OPEN_CHALLENGES:
                del self._open[next(iter(self._open))]
            self._open[challenge_id] = challenge
        return challenge_id, challenge

    def consume(self, challenge_id: str) -> Challenge:
        with self._lock:
            challenge = self._open.pop(challenge_id, None)
        now = self._clock()
        if challenge is None or challenge.expires <= now:
            raise CaptureRejected("CHALLENGE_EXPIRED")
        if now - challenge.issued < MIN_STEP_SECONDS * len(challenge.steps):
            raise CaptureRejected("TOO_FAST")
        return challenge


class Person(StrictModel):
    person_id: Identifier
    embeddings: list[Embedding] = Field(min_length=1, max_length=5)


Revision = Annotated[str, Field(min_length=1, max_length=128)]


class GalleryRequest(StrictModel):
    embedding_model: str
    people: list[Person] = Field(max_length=MAX_PEOPLE)
    # The caller's fingerprint of what it loaded, e.g. a hash of profile ids and dates.
    revision: Revision | None = None


class IdentifyRequest(SequenceRequest):
    # If given and different from the loaded gallery's, the gallery is reported stale
    # before the challenge is spent, so the caller can reload it and send the same capture.
    revision: Revision | None = None


class BodyLimit:
    """Rejects oversized bodies, including chunked ones, before they are parsed."""

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_bytes:
                await JSONResponse({"detail": "BODY_TOO_LARGE"}, 413)(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body: bytes | None = b"".join(chunks)

        async def replay():
            nonlocal body
            if body is None:
                return await receive()
            message = {"type": "http.request", "body": body, "more_body": False}
            body = None
            return message

        await self.app(scope, replay, send)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def on_invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's default response echoes the input, which here is biometric data.
        errors = [{"loc": list(e["loc"]), "type": e["type"]} for e in exc.errors()]
        return JSONResponse({"detail": "INVALID_REQUEST", "errors": errors}, 422)

    @app.exception_handler(CaptureRejected)
    async def on_rejected(_: Request, exc: CaptureRejected) -> JSONResponse:
        log.info("capture RETRY reason=%s step=%s", exc.reason, exc.step)
        body = {"outcome": "RETRY", "reason": exc.reason}
        if exc.step is not None:
            body["step"] = exc.step
        return JSONResponse(body)


def analyze_sequence(
    engine: FaceEngine, challenges: ChallengeStore, request: SequenceRequest,
) -> SequenceCapture:
    challenge = challenges.consume(request.challenge_id)
    grouped: list[list[bytes]] = [[] for _ in challenge.steps]
    last_step = 0
    for frame in request.frames:
        if frame.step >= len(challenge.steps) or frame.step < last_step:
            raise CaptureRejected("FRAME_ORDER")
        last_step = frame.step
        try:
            grouped[frame.step].append(base64.b64decode(frame.image, validate=True))
        except ValueError:  # includes binascii.Error and non-ASCII input
            raise CaptureRejected("INVALID_IMAGE") from None
    if any(not 1 <= len(g) <= MAX_FRAMES_PER_STEP for g in grouped):
        raise CaptureRejected("FRAME_COUNT")
    return engine.analyze_sequence(list(zip(challenge.steps, grouped)))


def liveness_verdict(engine: FaceEngine, capture: SequenceCapture) -> dict | None:
    """None if the capture is live, otherwise the response to send."""
    failures = capture.structure.failures
    report = capture.structure
    log.info("capture texture=%.3f (min %.2f) depth=%s turn_parallax=%.3f tilt_parallax=%.3f "
             "nonplanarity=%.3f failures=%s", capture.texture, engine.settings.liveness_threshold,
             None if report.depth is None else round(report.depth, 3), report.turn_parallax,
             report.tilt_parallax, report.nonplanarity, failures or "none")
    # Someone who did not turn far enough gets another try. A photo cannot turn at all,
    # so it ends up here too, and is never accepted.
    if "POSE_NOT_REACHED" in failures:
        missed = [int(k.split(":")[0]) for k, ok in capture.structure.poses_reached.items() if not ok]
        return {"outcome": "RETRY", "reason": "POSE_NOT_REACHED", "step": missed[0] if missed else None}
    if failures or capture.texture < engine.settings.liveness_threshold:
        return {"outcome": "LIVENESS_FAILED", "checks": capture.checks()}
    return None


def create_app(
    engine: FaceEngine | None = None,
    token: str | None = None,
    max_body_bytes: int = MAX_BODY_BYTES,
    challenges: ChallengeStore | None = None,
) -> FastAPI:
    # Rejection reasons (with measured pose values, never images) go to the service log.
    logging.getLogger("face_service").setLevel(logging.INFO)
    if not logging.getLogger("face_service").handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s %(message)s"))
        logging.getLogger("face_service").addHandler(handler)
    token = token if token is not None else os.environ.get("FACE_SERVICE_TOKEN", "")
    if len(token) < 32:
        raise RuntimeError("FACE_SERVICE_TOKEN must be set to at least 32 characters")
    engine = engine or FaceEngine(Settings.from_env())
    challenges = challenges or ChallengeStore()
    galleries: dict[str, Gallery] = {}
    revisions: dict[str, str | None] = {}
    galleries_lock = threading.Lock()

    def require_token(authorization: Annotated[str, Header()] = "") -> None:
        if not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            raise HTTPException(401, "UNAUTHORIZED")

    app = FastAPI(title="UMD ID face service", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimit, max_bytes=max_body_bytes)

    install_error_handlers(app)

    @app.get("/health")
    def health() -> dict:
        return {"ready": True, "embedding_model": EMBEDDING_MODEL}

    @app.post("/v1/challenges", dependencies=[Depends(require_token)])
    def create_challenge(request: ChallengeRequest) -> dict:
        """Head poses to capture, in order. Frames are taken unmirrored from the camera."""
        challenge_id, challenge = challenges.issue(request.profile)
        return {
            "challenge_id": challenge_id,
            "steps": list(challenge.steps),
            "expires_in": int(CHALLENGE_TTL_SECONDS),
            "frames_per_step": {"min": 1, "max": MAX_FRAMES_PER_STEP},
        }

    @app.post("/v1/enroll", dependencies=[Depends(require_token)])
    def enroll(request: SequenceRequest) -> dict:
        """Returns templates for the backend to encrypt and store. Nothing is kept here."""
        capture = analyze_sequence(engine, challenges, request)
        refusal = liveness_verdict(engine, capture)
        if refusal:
            return refusal
        return {
            "outcome": "OK",
            "embedding_model": EMBEDDING_MODEL,
            "templates": [t.tolist() for t in capture.templates],
            "checks": capture.checks(),
        }

    @app.post("/v1/verify", dependencies=[Depends(require_token)])
    def verify(request: VerifyRequest) -> dict:
        """1:1: is this live person the owner of these templates?"""
        if request.embedding_model != EMBEDDING_MODEL:
            raise HTTPException(409, "EMBEDDING_MODEL_MISMATCH")
        try:
            templates = np.stack([normalize(np.asarray(t)) for t in request.templates])
        except ValueError:
            raise HTTPException(422, "INVALID_EMBEDDING") from None
        capture = analyze_sequence(engine, challenges, request)
        refusal = liveness_verdict(engine, capture)
        if refusal:
            return refusal
        score = float((templates @ capture.embedding).max())
        matched = score >= engine.settings.verify_threshold
        log.info("verify score=%.3f threshold=%.2f -> %s", score, engine.settings.verify_threshold,
                 "MATCH" if matched else "NO_MATCH")
        return {
            "outcome": "MATCH" if matched else "NO_MATCH",
            "score": round(score, 4),
            "threshold": engine.settings.verify_threshold,
            "checks": capture.checks(),
        }

    @app.put("/v1/galleries/{gallery_id}", dependencies=[Depends(require_token)])
    def replace_gallery(gallery_id: GalleryId, request: GalleryRequest) -> dict:
        if request.embedding_model != EMBEDDING_MODEL:
            raise HTTPException(409, "EMBEDDING_MODEL_MISMATCH")
        people = {p.person_id: p.embeddings for p in request.people}
        if len(people) != len(request.people):
            raise HTTPException(422, "DUPLICATE_PERSON")
        try:
            gallery = Gallery(people)
        except ValueError:
            raise HTTPException(422, "INVALID_EMBEDDING") from None
        with galleries_lock:
            galleries[gallery_id] = gallery
            revisions[gallery_id] = request.revision
        return {"people": gallery.people_count}

    @app.delete("/v1/galleries/{gallery_id}", status_code=204, response_model=None,
                dependencies=[Depends(require_token)])
    def delete_gallery(gallery_id: GalleryId) -> None:
        with galleries_lock:
            galleries.pop(gallery_id, None)
            revisions.pop(gallery_id, None)

    @app.post("/v1/galleries/{gallery_id}/identify", dependencies=[Depends(require_token)])
    def identify(gallery_id: GalleryId, request: IdentifyRequest) -> dict:
        # After a restart the gallery is missing. That must not look like "unknown person".
        with galleries_lock:
            gallery = galleries.get(gallery_id)
            revision = revisions.get(gallery_id)
        if gallery is None:
            raise HTTPException(404, "GALLERY_NOT_LOADED")
        if request.revision is not None and request.revision != revision:
            raise HTTPException(409, "GALLERY_STALE")
        capture = analyze_sequence(engine, challenges, request)
        refusal = liveness_verdict(engine, capture)
        if refusal:
            return refusal
        decision = gallery.identify(capture.embedding, engine.settings)
        log.info("identify %s score=%s among %d -> %s", gallery_id,
                 None if decision.score is None else round(decision.score, 3),
                 gallery.people_count, decision.outcome)
        return {
            "outcome": decision.outcome,
            "person_id": decision.person_id,
            "score": decision.score,
            "checks": capture.checks(),
        }

    return app
