import re

import numpy as np
import pytest
from fastapi.testclient import TestClient

from face_service import demo
from face_service.app import ChallengeStore
from face_service.engine import CaptureRejected
from test_app import Clock, FakeEngine, frame, live, unit


@pytest.fixture
def engine():
    return FakeEngine()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def client(engine, clock):
    return TestClient(demo.create_demo_app(engine, ChallengeStore(clock)),
                      base_url="http://localhost:8093", headers={"X-Face-Demo": "1"})


def answer(client, clock, **extra):
    challenge = client.post("/api/challenge", json={"profile": "quick"}).json()
    clock.now += 5
    frames = [{"step": i, "image": frame(i)} for i in range(len(challenge["steps"]))]
    return {"challenge_id": challenge["challenge_id"], "frames": frames, **extra}


def enroll(client, clock, name, **changes):
    return client.post("/api/enroll", json=answer(client, clock, name=name, consent=True) | changes)


def identify(client, clock):
    return client.post("/api/identify", json=answer(client, clock)).json()


def test_only_listens_on_this_computer():
    assert demo.HOST == "127.0.0.1"


def test_other_hostnames_are_refused(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


@pytest.mark.parametrize("method,path", [
    ("GET", "/api/people"), ("DELETE", "/api/people"), ("POST", "/api/challenge"),
    ("POST", "/api/enroll"), ("POST", "/api/identify"),
])
def test_requests_from_other_sites_are_refused(client, method, path):
    response = client.request(method, path, json={}, headers={"X-Face-Demo": ""})
    assert response.status_code == 403
    preflight = client.options(path, headers={
        "Origin": "https://evil.example", "Access-Control-Request-Method": method,
        "Access-Control-Request-Headers": "x-face-demo"})
    assert "access-control-allow-origin" not in preflight.headers


def test_page_uses_a_fresh_nonce(client):
    pages = [client.get("/") for _ in range(2)]
    nonces = [re.search(r"script-src 'nonce-([^']+)'", p.headers["content-security-policy"])[1]
              for p in pages]
    assert nonces[0] != nonces[1]
    assert f'<script nonce="{nonces[0]}">' in pages[0].text
    assert "__NONCE__" not in pages[0].text


def test_enroll_identify_and_delete(client, clock, engine):
    assert identify(client, clock)["outcome"] == "NO_MATCH"
    assert enroll(client, clock, "  Анна ").json()["name"] == "Анна"
    assert client.get("/api/people").json()["people"] == [{"name": "Анна", "templates": 2}]
    body = identify(client, clock)
    assert (body["outcome"], body["name"]) == ("MATCH", "Анна")
    assert body["checks"]["structure"]["passed"] is True
    engine.result = live(unit(7))
    assert identify(client, clock)["outcome"] == "NO_MATCH"
    assert client.delete("/api/people").json()["people"] == []


def test_consent_and_name_are_required(client, clock):
    assert enroll(client, clock, "Анна", consent=False).status_code == 422
    assert enroll(client, clock, "   ").status_code == 422
    assert client.get("/api/people").json()["people"] == []


def test_flat_capture_and_bad_frames_enroll_nobody(client, clock, engine):
    engine.result = live(unit(0), failures=("FLAT_ON_TURN", "RANK_TWO"))
    assert enroll(client, clock, "Анна").json()["outcome"] == "LIVENESS_FAILED"
    assert "name" not in identify(client, clock)
    engine.result = live(unit(0), texture=0.1)
    assert enroll(client, clock, "Анна").json()["outcome"] == "LIVENESS_FAILED"
    engine.result = CaptureRejected("TOO_DARK")
    assert enroll(client, clock, "Анна").json() == {"outcome": "RETRY", "reason": "TOO_DARK"}
    assert client.get("/api/people").json()["people"] == []


def test_names_and_faces_cannot_be_mixed_up(client, clock, engine):
    enroll(client, clock, "Анна")
    assert enroll(client, clock, "Борис").json() == {"outcome": "ALREADY_ENROLLED", "name": "Анна"}
    engine.result = live(unit(1))
    assert enroll(client, clock, "Анна").json()["outcome"] == "DIFFERENT_PERSON"
    assert client.get("/api/people").json()["people"] == [{"name": "Анна", "templates": 2}]


def test_reenrolment_replaces_the_views(client, clock):
    for _ in range(3):
        assert enroll(client, clock, "Анна").json()["templates"] == 2
    assert client.get("/api/people").json()["people"] == [{"name": "Анна", "templates": 2}]


def test_people_limit(client, clock, engine):
    for i in range(demo.MAX_PEOPLE):
        engine.result = live(unit(i))
        assert enroll(client, clock, f"p{i}").json()["outcome"] == "OK"
    engine.result = live(unit(127))
    assert enroll(client, clock, "extra").json()["outcome"] == "LIMIT_REACHED"
