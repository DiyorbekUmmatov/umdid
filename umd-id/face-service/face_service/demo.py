"""Local camera test page: python -m face_service.demo, then http://localhost:8093

For trying recognition on this computer only. It has no login, so it listens on
the loopback address. People are kept in memory and vanish when it stops.
"""

from __future__ import annotations

import secrets
import threading
from pathlib import Path
from typing import Annotated, Literal

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import Field, StringConstraints
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .app import (
    BodyLimit, ChallengeRequest, ChallengeStore, SequenceRequest, analyze_sequence,
    install_error_handlers, liveness_verdict,
)
from .config import Settings
from .engine import FaceEngine
from .matching import Gallery

HOST = "127.0.0.1"
PORT = 8093
MAX_PEOPLE = 50
MAX_TEMPLATES = 5
PAGE = Path(__file__).with_name("demo.html")

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=40)]


class EnrollRequest(SequenceRequest):
    name: Name
    consent: Literal[True] = Field(description="The person agreed to this test")


def require_page(x_face_demo: Annotated[str, Header()] = "") -> None:
    # Other websites cannot send a custom header here without CORS permission.
    if x_face_demo != "1":
        raise HTTPException(403, "FORBIDDEN")


def create_demo_app(
    engine: FaceEngine | None = None, challenges: ChallengeStore | None = None,
) -> FastAPI:
    engine = engine or FaceEngine(Settings.from_env())
    challenges = challenges or ChallengeStore()
    settings = engine.settings
    people: dict[str, list[list[float]]] = {}
    lock = threading.Lock()

    app = FastAPI(title="Face demo", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimit, max_bytes=12_000_000)
    # Blocks DNS rebinding, where another site's name points at this computer.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
    install_error_handlers(app)

    @app.get("/")
    def page() -> HTMLResponse:
        nonce = secrets.token_urlsafe(16)
        return HTMLResponse(
            PAGE.read_text(encoding="utf-8").replace("__NONCE__", nonce),
            headers={
                "Content-Security-Policy": (
                    f"default-src 'none'; script-src 'nonce-{nonce}'; "
                    f"style-src 'nonce-{nonce}'; connect-src 'self'; media-src blob:; "
                    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                ),
                "Permissions-Policy": "camera=(self), microphone=()",
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
            },
        )

    def summary() -> dict:
        with lock:
            listed = [{"name": n, "templates": len(t)} for n, t in people.items()]
        return {
            "people": listed,
            "match_threshold": settings.match_threshold,
            "liveness_threshold": settings.liveness_threshold,
        }

    @app.get("/api/people", dependencies=[Depends(require_page)])
    def list_people() -> dict:
        return summary()

    @app.delete("/api/people", dependencies=[Depends(require_page)])
    def delete_people() -> dict:
        with lock:
            people.clear()
        return summary()

    @app.post("/api/challenge", dependencies=[Depends(require_page)])
    def challenge(request: ChallengeRequest) -> dict:
        challenge_id, issued = challenges.issue(request.profile)
        return {"challenge_id": challenge_id, "steps": list(issued.steps)}

    @app.post("/api/enroll", dependencies=[Depends(require_page)])
    def enroll(request: EnrollRequest) -> dict:
        capture = analyze_sequence(engine, challenges, request)
        refusal = liveness_verdict(engine, capture)
        if refusal:
            return refusal
        with lock:
            scores = Gallery(people).scores(capture.embedding)
            own = scores.pop(request.name, None)
            if own is not None and own < settings.match_threshold:
                return {"outcome": "DIFFERENT_PERSON"}
            # The same face under two names would make every later check ambiguous.
            if scores and max(scores.values()) >= settings.match_threshold:
                return {"outcome": "ALREADY_ENROLLED", "name": max(scores, key=scores.get)}
            if own is None and len(people) >= MAX_PEOPLE:
                return {"outcome": "LIMIT_REACHED"}
            # A new enrolment replaces the old one: one set of views per person.
            people[request.name] = [t.tolist() for t in capture.templates[:MAX_TEMPLATES]]
            count = len(people[request.name])
        return {"outcome": "OK", "name": request.name, "templates": count,
                "checks": capture.checks()}

    @app.post("/api/identify", dependencies=[Depends(require_page)])
    def identify(request: SequenceRequest) -> dict:
        capture = analyze_sequence(engine, challenges, request)
        refusal = liveness_verdict(engine, capture)
        if refusal:
            return refusal
        with lock:
            gallery = Gallery(people)
        decision = gallery.identify(capture.embedding, settings)
        return {"outcome": decision.outcome, "name": decision.person_id,
                "score": decision.score, "checks": capture.checks()}

    return app


def main() -> None:
    print(f"Open http://localhost:{PORT} on this computer. Press Ctrl+C to stop.", flush=True)
    uvicorn.run(create_demo_app(), host=HOST, port=PORT, access_log=False)


if __name__ == "__main__":
    main()
