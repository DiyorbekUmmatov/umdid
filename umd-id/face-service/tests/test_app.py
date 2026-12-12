import base64

import numpy as np
import pytest
from fastapi.testclient import TestClient

from face_service.app import CHALLENGE_TTL_SECONDS, ChallengeStore, create_app
from face_service.config import Settings
from face_service.engine import EMBEDDING_MODEL, CaptureRejected, SequenceCapture
from face_service.geometry import StructureReport

TOKEN = "t" * 32


def unit(index):
    vector = np.zeros(128, dtype=np.float32)
    vector[index] = 1.0
    return vector


def structure(*failures):
    reached = {"0:CENTER": True, "1:LEFT": "POSE_NOT_REACHED" not in failures, "2:UP": True}
    return StructureReport(passed=not failures, poses_reached=reached, turn_parallax=0.3,
                           tilt_parallax=0.2, nonplanarity=0.2, depth=0.5,
                           failures=list(failures))


def live(vector, texture=0.99, failures=()):
    return SequenceCapture(embedding=vector, templates=[vector, np.roll(vector, 64)], texture=texture,
                           structure=structure(*failures))


class FakeEngine:
    settings = Settings()

    def __init__(self):
        self.result = live(unit(0))
        self.steps = None

    def analyze_sequence(self, steps):
        self.steps = steps
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def engine():
    return FakeEngine()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def client(engine, clock):
    client = TestClient(create_app(engine=engine, token=TOKEN, challenges=ChallengeStore(clock)))
    client.headers["Authorization"] = f"Bearer {TOKEN}"
    return client


def frame(i):
    return base64.b64encode(bytes([i, 1, 2])).decode()


def sequence(client, clock, profile="quick", **extra):
    """Ask for a challenge and answer it with one frame per step, at a human pace."""
    challenge = client.post("/v1/challenges", json={"profile": profile}).json()
    clock.now += 5
    frames = [{"step": i, "image": frame(i)} for i in range(len(challenge["steps"]))]
    return {"challenge_id": challenge["challenge_id"], "frames": frames, **extra}


def verify_body(client, clock, *templates):
    return sequence(client, clock, embedding_model=EMBEDDING_MODEL,
                    templates=[t.tolist() for t in templates])


def gallery(**people):
    return {
        "embedding_model": EMBEDDING_MODEL,
        "people": [{"person_id": p, "embeddings": [v.tolist()]} for p, v in people.items()],
    }


def test_refuses_to_start_without_a_strong_token(engine):
    for token in ("", "short"):
        with pytest.raises(RuntimeError):
            create_app(engine=engine, token=token)


@pytest.mark.parametrize("method,path", [
    ("POST", "/v1/challenges"), ("POST", "/v1/enroll"), ("POST", "/v1/verify"),
    ("PUT", "/v1/galleries/g"), ("DELETE", "/v1/galleries/g"),
    ("POST", "/v1/galleries/g/identify"),
])
def test_every_endpoint_needs_the_token(client, method, path):
    for header in ("", "Bearer wrong", "Bearer ключ".encode()):
        response = client.request(method, path, json={}, headers={"Authorization": header})
        assert response.status_code == 401


def test_challenges_are_random_and_start_frontal(client):
    seen = set()
    for _ in range(40):
        full = client.post("/v1/challenges", json={"profile": "full"}).json()
        assert full["steps"][0] == "CENTER"
        assert sorted(full["steps"][1:]) == ["DOWN", "LEFT", "RIGHT", "UP"]
        seen.add(tuple(full["steps"]))
        quick = client.post("/v1/challenges", json={"profile": "quick"}).json()["steps"]
        assert len(quick) == 4 and quick[0] == "CENTER"
        assert {"LEFT", "RIGHT"} <= set(quick[1:]) and set(quick[1:]) & {"UP", "DOWN"}
    assert len(seen) > 5


def test_engine_receives_frames_grouped_by_pose(client, clock, engine):
    client.post("/v1/enroll", json=sequence(client, clock, profile="full"))
    assert [name for name, _ in engine.steps][0] == "CENTER"
    assert all(len(frames) == 1 for _, frames in engine.steps)


def test_challenge_is_single_use(client, clock):
    body = sequence(client, clock)
    assert client.post("/v1/enroll", json=body).json()["outcome"] == "OK"
    assert client.post("/v1/enroll", json=body).json() == {
        "outcome": "RETRY", "reason": "CHALLENGE_EXPIRED"}


def test_challenge_expires(client, clock):
    body = sequence(client, clock)
    clock.now += CHALLENGE_TTL_SECONDS
    assert client.post("/v1/enroll", json=body).json()["reason"] == "CHALLENGE_EXPIRED"


def test_answer_faster_than_a_human_is_refused(client, clock):
    body = sequence(client, clock)
    clock.now -= 4.5  # 0.5 s for three head movements
    assert client.post("/v1/enroll", json=body).json()["reason"] == "TOO_FAST"


def test_unknown_challenge_is_refused(client):
    body = {"challenge_id": "x" * 32, "frames": [{"step": i, "image": frame(i)} for i in range(3)]}
    assert client.post("/v1/enroll", json=body).json()["reason"] == "CHALLENGE_EXPIRED"


def test_every_step_needs_a_frame_and_steps_stay_in_order(client, clock):
    body = sequence(client, clock)
    body["frames"] = body["frames"][:2] + [body["frames"][1] | {"image": frame(9)}]
    assert client.post("/v1/enroll", json=body).json()["reason"] == "FRAME_COUNT"
    body = sequence(client, clock)
    body["frames"].reverse()
    assert client.post("/v1/enroll", json=body).json()["reason"] == "FRAME_ORDER"


def test_enroll_returns_templates(client, clock):
    body = client.post("/v1/enroll", json=sequence(client, clock)).json()
    assert body["outcome"] == "OK"
    assert body["embedding_model"] == EMBEDDING_MODEL
    assert len(body["templates"]) == 2
    assert body["checks"]["structure"]["passed"] is True


@pytest.mark.parametrize("result", [
    live(unit(0), texture=0.10),
    live(unit(0), failures=("FLAT_ON_TURN", "RANK_TWO")),
    live(unit(0), failures=("IMPLAUSIBLE_DEPTH",)),
])
def test_flat_or_fake_capture_reveals_no_identity_or_template(client, clock, engine, result):
    engine.result = result
    client.put("/v1/galleries/g", json=gallery(a=unit(0)))
    for path, body in [
        ("/v1/enroll", sequence(client, clock)),
        ("/v1/verify", verify_body(client, clock, unit(0))),
        ("/v1/galleries/g/identify", sequence(client, clock)),
    ]:
        response = client.post(path, json=body).json()
        assert response["outcome"] == "LIVENESS_FAILED", path
        assert not {"templates", "score", "person_id"} & response.keys(), path


def test_pose_not_followed_asks_to_retry_that_step(client, clock, engine):
    engine.result = live(unit(0), failures=("POSE_NOT_REACHED", "FLAT_ON_TURN"))
    body = client.post("/v1/enroll", json=sequence(client, clock)).json()
    assert body == {"outcome": "RETRY", "reason": "POSE_NOT_REACHED", "step": 1}


def test_verify_one_to_one(client, clock, engine):
    body = client.post("/v1/verify", json=verify_body(client, clock, unit(3), unit(0))).json()
    assert (body["outcome"], body["score"]) == ("MATCH", 1.0)
    engine.result = live(unit(5))
    body = client.post("/v1/verify", json=verify_body(client, clock, unit(0))).json()
    assert body["outcome"] == "NO_MATCH"


def test_verify_rejects_foreign_or_broken_templates(client, clock):
    body = verify_body(client, clock, unit(0)) | {"embedding_model": "other"}
    assert client.post("/v1/verify", json=body).status_code == 409
    body = verify_body(client, clock, np.zeros(128))
    assert client.post("/v1/verify", json=body).status_code == 422


def test_identify_known_and_unknown(client, clock, engine):
    assert client.put("/v1/galleries/g", json=gallery(a=unit(0), b=unit(1))).json() == {"people": 2}
    body = client.post("/v1/galleries/g/identify", json=sequence(client, clock)).json()
    assert (body["outcome"], body["person_id"]) == ("MATCH", "a")
    engine.result = live(unit(5))
    body = client.post("/v1/galleries/g/identify", json=sequence(client, clock)).json()
    assert (body["outcome"], body["person_id"]) == ("NO_MATCH", None)


def test_missing_gallery_is_an_error_not_an_unknown_person(client, clock):
    response = client.post("/v1/galleries/g/identify", json=sequence(client, clock))
    assert (response.status_code, response.json()["detail"]) == (404, "GALLERY_NOT_LOADED")
    client.put("/v1/galleries/g", json=gallery(a=unit(0)))
    assert client.delete("/v1/galleries/g").status_code == 204
    assert client.post("/v1/galleries/g/identify", json=sequence(client, clock)).status_code == 404


def test_stale_gallery_is_reported_before_the_challenge_is_spent(client, clock):
    client.put("/v1/galleries/g", json=gallery(a=unit(0)) | {"revision": "r1"})
    body = sequence(client, clock, revision="r2")
    response = client.post("/v1/galleries/g/identify", json=body)
    assert (response.status_code, response.json()["detail"]) == (409, "GALLERY_STALE")
    # Reloaded under the new revision, the same capture is still accepted.
    client.put("/v1/galleries/g", json=gallery(a=unit(0)) | {"revision": "r2"})
    assert client.post("/v1/galleries/g/identify", json=body).json()["outcome"] == "MATCH"


def test_galleries_are_isolated(client, clock):
    client.put("/v1/galleries/one", json=gallery(a=unit(0)))
    client.put("/v1/galleries/two", json=gallery(b=unit(1)))
    body = client.post("/v1/galleries/two/identify", json=sequence(client, clock)).json()
    assert body["outcome"] == "NO_MATCH"


def test_quality_problem_is_returned_as_retry(client, clock, engine):
    engine.result = CaptureRejected("TOO_DARK")
    body = client.post("/v1/enroll", json=sequence(client, clock)).json()
    assert body == {"outcome": "RETRY", "reason": "TOO_DARK"}


def test_invalid_base64_is_rejected(client, clock):
    for bad in ("@@@@", "ключ"):
        body = sequence(client, clock)
        body["frames"][0]["image"] = bad
        assert client.post("/v1/enroll", json=body).json() == {
            "outcome": "RETRY", "reason": "INVALID_IMAGE"}


def test_gallery_rejects_bad_input(client):
    bad_model = gallery(a=unit(0)) | {"embedding_model": "other"}
    assert client.put("/v1/galleries/g", json=bad_model).status_code == 409
    twice = gallery(a=unit(0))
    twice["people"] *= 2
    assert client.put("/v1/galleries/g", json=twice).status_code == 422
    assert client.put("/v1/galleries/g", json=gallery(a=np.zeros(128))).status_code == 422


def test_client_cannot_send_its_own_liveness_verdict(client, clock):
    body = sequence(client, clock) | {"livenessPassed": True}
    body["frames"][0]["image"] = "c2VjcmV0"
    response = client.post("/v1/enroll", json=body)
    assert response.status_code == 422
    assert "c2VjcmV0" not in response.text


def test_oversized_bodies_are_refused_even_when_chunked(engine):
    client = TestClient(create_app(engine=engine, token=TOKEN, max_body_bytes=1000))
    headers = {"Authorization": f"Bearer {TOKEN}"}
    assert client.post("/v1/enroll", content=b"x" * 1001, headers=headers).status_code == 413
    chunks = (b"x" * 400 for _ in range(3))
    assert client.post("/v1/enroll", content=chunks, headers=headers).status_code == 413
