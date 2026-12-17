"""V2 through HTTP: the estimate, refusals before start, the job list and its actions."""

import shutil
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tests.conftest import FakeClock
from tests.test_sign_in import JSON, csrf_header, enroll, operator
from vanity.db.models import Job
from vanity.domain.jobs import JobState

pytestmark = pytest.mark.skipif(
    shutil.which("vanity-miner") is None, reason="vanity-miner is not installed"
)


def rule(*patterns: dict[str, Any], fmt: str = "eth", case_sensitive: bool = False) -> Any:
    return {"format": fmt, "case_sensitive": case_sensitive, "patterns": list(patterns)}


@pytest.fixture
def headers(client: TestClient, sessions: sessionmaker[Session], clock: FakeClock) -> Any:
    enroll(client, sessions, clock, "alice")
    return csrf_header(client, "/jobs")


def test_estimate(client: TestClient, headers: dict[str, str]) -> None:
    body = {"rule": rule({"kind": "suffix", "text": "dead"}), "wanted": 1}
    answer = client.post("/jobs/estimate", json=body, headers=headers).json()
    assert answer["ok"] is True
    assert answer["attempts"] == pytest.approx(65536)
    assert answer["verdict"] == "ok"
    assert answer["drop"] == 0
    assert "медиан" not in answer["median"]  # a duration, not a sentence


def test_impossible_and_hopeless_rules_are_refused_before_start(
    client: TestClient, headers: dict[str, str], sessions: sessionmaker[Session]
) -> None:
    impossible = {"rule": rule({"kind": "prefix", "text": "10"}, fmt="btc-p2pkh")}
    answer = client.post("/jobs/estimate", json=impossible, headers=headers).json()
    assert answer["ok"] is False
    assert answer["error"]
    assert client.post("/jobs", json=impossible, headers=headers).status_code == 422
    hopeless = {"rule": rule({"kind": "prefix", "text": "0x" + "0123456789abcdef" * 2})}
    answer = client.post("/jobs/estimate", json=hopeless, headers=headers).json()
    assert answer["verdict"] == "refuse"
    assert answer["drop"] >= 1
    refused = client.post("/jobs", json=hopeless, headers=headers)
    assert refused.status_code == 422
    assert "уберите" in refused.json()["error"]
    with sessions() as db:
        assert db.execute(select(Job)).first() is None


def test_create_list_pause_resume_cancel(
    client: TestClient, headers: dict[str, str], sessions: sessionmaker[Session]
) -> None:
    body = {
        "rule": rule({"kind": "suffix", "text": "beef"}, {"kind": "prefix", "text": "0xbeef"}),
        "wanted": 2,
        "priority": 2,
        "time_limit_hours": 2,
        "label": "проба <b>",
    }
    created = client.post("/jobs", json=body, headers=headers).json()
    assert created["ok"] is True
    job_id = created["id"]
    listed = client.get("/jobs.json").json()["jobs"]
    assert [(j["id"], j["state"], j["label"]) for j in listed] == [(job_id, "queued", "проба <b>")]
    assert client.get("/jobs").status_code == 200
    with sessions() as db:
        job = db.execute(select(Job)).scalar_one()
        assert (job.wanted, job.priority, job.time_limit_seconds) == (2, 2, 7200)
        assert job.rule["patterns"][0] == {"kind": "suffix", "text": "beef"}

    def act(action: str) -> Any:
        return client.post(f"/jobs/{job_id}/{action}", headers=headers)

    assert act("resume").status_code == 409
    assert act("pause").json() == {"ok": True, "state": "paused"}
    assert act("resume").json() == {"ok": True, "state": "queued"}
    assert act("cancel").json() == {"ok": True, "state": "cancelled"}
    assert act("pause").status_code == 409
    assert act("explode").status_code == 422
    with sessions() as db:
        assert db.execute(select(Job.finished_at)).scalar_one() is not None


def test_other_accounts_jobs_are_invisible(
    client: TestClient, headers: dict[str, str], sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    body = {"rule": rule({"kind": "suffix", "text": "beef"})}
    job_id = client.post("/jobs", json=body, headers=headers).json()["id"]
    client.cookies.clear()
    enroll(client, sessions, clock, "bob")
    bob = csrf_header(client, "/jobs")
    assert client.get("/jobs.json").json() == {"jobs": []}
    assert client.post(f"/jobs/{job_id}/cancel", headers=bob).status_code == 409


def test_jobs_need_csrf_and_a_session(client: TestClient, headers: dict[str, str]) -> None:
    body = {"rule": rule({"kind": "suffix", "text": "beef"})}
    assert client.post("/jobs", json=body, headers=JSON).status_code == 403
    assert client.post("/jobs/estimate", json=body, headers=JSON).status_code == 403
    assert client.post("/jobs", json=body, headers=headers).status_code == 200
    client.cookies.clear()
    assert client.get("/jobs.json", follow_redirects=False).status_code in {303, 401}


def test_strict_shapes(client: TestClient, headers: dict[str, str]) -> None:
    bad = [
        {"rule": rule({"kind": "suffix", "text": "beef", "extra": 1})},
        {"rule": rule(*[{"kind": "suffix", "text": "a"}] * 9)},
        {"rule": rule({"kind": "suffix", "text": "beef"}), "wanted": 101},
        {"rule": rule({"kind": "regex", "pattern": "a" * 65})},
        {"rule": rule({"kind": "suffix", "text": "beef"}), "label": "a\nb"},
        {"rule": rule({"kind": "suffix", "text": "beef"}, fmt="doge")},
    ]
    for body in bad:
        response = client.post("/jobs", json=body, headers=headers)
        assert response.status_code == 422, body


def test_reset_cancels_open_jobs(
    client: TestClient, headers: dict[str, str], sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    body = {"rule": rule({"kind": "suffix", "text": "beef"})}
    assert client.post("/jobs", json=body, headers=headers).json()["ok"] is True
    operator(sessions, clock, "reset", "alice", confirm="alice")
    with sessions() as db:
        assert db.execute(select(Job.state)).scalar_one() == JobState.CANCELLED


def test_ed25519_formats(client: TestClient, headers: dict[str, str]) -> None:
    for fmt, text in (("sol", "Ab"), ("tor", "ab"), ("xmr", "44")):
        body = {"rule": rule({"kind": "prefix", "text": text}, fmt=fmt), "wanted": 1}
        answer = client.post("/jobs/estimate", json=body, headers=headers).json()
        assert answer["ok"] is True, (fmt, answer)
        assert answer["verdict"] == "ok"
    # Monero is searched by its start only; onion names end in "d" (version 3).
    for fmt, kind, text in (("xmr", "suffix", "ab"), ("tor", "suffix", "ab")):
        body = {"rule": rule({"kind": kind, "text": text}, fmt=fmt), "wanted": 1}
        answer = client.post("/jobs/estimate", json=body, headers=headers).json()
        assert answer["ok"] is False, (fmt, answer)
    created = client.post(
        "/jobs",
        json={
            "rule": rule({"kind": "prefix", "text": "abc"}, fmt="tor"),
            "wanted": 1,
            "priority": 1,
            "time_limit_hours": 1,
            "label": "onion",
        },
        headers=headers,
    )
    assert created.status_code in (200, 201), created.text
