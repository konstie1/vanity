"""V5 through HTTP: the live job page and the miner overview, with their event streams."""

import asyncio
import json
import shutil
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy.orm import Session, sessionmaker

from tests.conftest import FakeClock
from tests.test_sign_in import csrf_header, enroll
from vanity.db.models import Job, MinerSample
from vanity.domain.jobs import JobState
from vanity.web.context import AppContext
from vanity.web.streams import StreamLimits, StreamSlots, stream

pytestmark = pytest.mark.skipif(
    shutil.which("vanity-miner") is None, reason="vanity-miner is not installed"
)

FAST = StreamLimits(poll_seconds=0.05, heartbeat_seconds=0.1, lifetime_seconds=0.4)


@pytest.fixture
def ctx(ctx: AppContext) -> AppContext:
    return replace(ctx, streams=StreamSlots(FAST))


def events(body: str) -> list[tuple[str, Any]]:
    """(event name, data) of each event; comments as ("comment", text)."""
    parsed: list[tuple[str, Any]] = []
    for block in body.split("\n\n"):
        if not block:
            continue
        if block.startswith(":"):
            parsed.append(("comment", block[1:].strip()))
            continue
        fields = dict(line.split(": ", 1) for line in block.split("\n"))
        if "event" in fields:
            parsed.append((fields["event"], json.loads(fields["data"])))
        else:
            parsed.append(("retry", fields["retry"]))
    return parsed


def new_job(client: TestClient, label: str = "живая <i>") -> int:
    body = {
        "rule": {
            "format": "eth",
            "case_sensitive": False,
            "patterns": [{"kind": "prefix", "text": "0xbeef"}],
        },
        "wanted": 1,
        "label": label,
    }
    created = client.post("/jobs", json=body, headers=csrf_header(client, "/jobs")).json()
    return int(created["id"])


def run_it(owner_sessions: sessionmaker[Session], clock: FakeClock, job_id: int) -> None:
    """What the worker would have written: progress, a best partial match, speed samples."""
    now = clock()
    with owner_sessions() as db, db.begin():
        db.execute(
            update(Job)
            .where(Job.id == job_id)
            .values(
                state=JobState.RUNNING,
                threads=4,
                keys_tested=65536,
                run_seconds=30.0,
                best_matched=3,
                best_total=4,
                best_address="0xbEe1000000000000000000000000000000000000",
            )
        )
        for seconds_ago in (25, 15, 5):
            db.add(
                MinerSample(
                    at=now - timedelta(seconds=seconds_ago),
                    job_id=job_id,
                    address_format="eth",
                    network="eth",
                    threads=4,
                    keys_per_second=2000.0,
                    cpu_percent=390.0,
                )
            )


def test_job_stream(
    client: TestClient,
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    enroll(client, sessions, clock, "alice")
    job_id = new_job(client)
    run_it(owner_sessions, clock, job_id)
    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200
    assert 'src="/static/live.js"' in page.text
    response = client.get(f"/jobs/{job_id}/events")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-store"
    assert "connect-src 'self'" in response.headers["content-security-policy"]
    received = events(response.text)
    assert received[0] == ("retry", "3000")
    jobs = [data for name, data in received if name == "job"]
    # Nothing changed while the stream lived: one snapshot, then only keep-alive comments.
    assert len(jobs) == 1
    assert ("comment", "ping") in received
    job = jobs[0]
    assert (job["state"], job["keys_tested"], job["keys_per_second"]) == ("running", 65536, 2000)
    assert job["label"] == "живая <i>"
    assert job["chance"] == pytest.approx(1 - 2.718281828**-1, rel=1e-6)  # p = 16^-4
    assert job["wait_half"] == "уже"
    assert job["wait_ninety"] == "≈ 43 с"  # (ln 10 − 1) · 65536 keys at 2000 per second
    assert job["best"] == {
        "matched": 3,
        "total": 4,
        "address": "0xbEe1000000000000000000000000000000000000",
    }
    assert job["findings"] == []


def test_streams_only_for_the_owner_and_a_live_session(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    enroll(client, sessions, clock, "alice")
    job_id = new_job(client)
    enroll(client, sessions, clock, "bob")
    assert client.get(f"/jobs/{job_id}/events").status_code == 404
    assert client.get(f"/jobs/{job_id}").status_code == 404
    client.cookies.clear()
    assert client.get(f"/jobs/{job_id}/events").status_code == 401
    assert client.get("/overview/events").status_code == 401
    assert client.get("/overview", follow_redirects=False).status_code == 303


def test_overview_hides_other_accounts_jobs(
    client: TestClient,
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    enroll(client, sessions, clock, "alice")
    running = new_job(client)
    run_it(owner_sessions, clock, running)
    enroll(client, sessions, clock, "bob")
    queued = new_job(client, "своя")
    assert client.get("/overview").status_code == 200
    received = events(client.get("/overview/events").text)
    [data] = [data for name, data in received if name == "overview"]
    # Bob sees the miner's total load and a count of Alice's jobs, nothing of what they are.
    assert data["running"] == []
    assert data["others_running"] == {"jobs": 1, "threads": 4}
    assert "живая" not in json.dumps(data, ensure_ascii=False)
    assert data["queued"] == [{"id": queued, "label": "своя", "format": "eth", "position": 2}]
    assert data["others_queued"] == 0
    assert data["load"] == {"cpu_percent": 390.0, "threads": 4, "max_threads": 4}
    assert data["speed"] == {}
    assert data["chart"]["series"] == {}


def test_overview_shows_own_speeds(
    client: TestClient,
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    enroll(client, sessions, clock, "alice")
    running = new_job(client)
    run_it(owner_sessions, clock, running)
    received = events(client.get("/overview/events").text)
    [data] = [data for name, data in received if name == "overview"]
    assert data["running"] == [
        {
            "id": running,
            "label": "живая <i>",
            "format": "eth",
            "threads": 4,
            "cpu_percent": 390.0,
            "keys_per_second": 2000,
        }
    ]
    assert data["others_running"] == {"jobs": 0, "threads": 0}
    assert data["speed"] == {"eth": 2000}
    series = data["chart"]["series"]["eth"]
    assert len(series) == 120
    assert series[-2] == 2000  # the three samples share the last full 30 s slot


def test_stream_ends_when_the_session_goes() -> None:
    slots = StreamSlots(FAST)
    lease = slots.acquire(1)
    assert lease is not None
    answers: list[dict[str, object] | None] = [{"a": 1}, {"a": 1}, {"a": 2}, None]

    async def collect() -> list[bytes]:
        return [chunk async for chunk in stream("job", lambda: answers.pop(0), slots, lease)]

    chunks = asyncio.run(collect())
    assert chunks[1:] == [
        b'event: job\ndata: {"a":1}\n\n',
        b'event: job\ndata: {"a":2}\n\n',
        b"event: end\ndata: {}\n\n",
    ]
    # The slot is free again.
    assert all(slots.acquire(1) for _ in range(4))


def test_stream_slots_per_account_and_expiry() -> None:
    now = [0.0]
    slots = StreamSlots(StreamLimits(per_account=2, total=3), clock=lambda: now[0])
    first = slots.acquire(1)
    assert first is not None
    assert slots.acquire(1)
    assert slots.acquire(1) is None
    assert slots.acquire(2)
    assert slots.acquire(3) is None  # all three taken
    slots.release(first)
    assert slots.acquire(1)
    now[0] = 10_000.0  # leases of streams that never ended expire
    assert slots.acquire(1)
    assert slots.acquire(1)
