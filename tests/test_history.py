"""V3 through HTTP: history filters, notes, "used" marks, deletion, ciphertext for the browser."""

from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tests.conftest import FakeClock
from tests.test_sign_in import csrf_header, enroll, events, operator
from vanity.db.models import Account, AccountKey, Finding, Job
from vanity.domain.jobs import JobState
from vanity.services import findings
from vanity.services.findings import Purpose

CAFE = "0xCafe000000000000000000000000000000000001"
BEEF = "bc1qbeef00000000000000000000000000"


def add_finding(
    owner_sessions: sessionmaker[Session],
    login: str,
    address: str,
    network: str = "eth",
    label: str = "",
) -> int:
    now = datetime.now(UTC)
    with owner_sessions() as db, db.begin():
        account_id = db.execute(select(Account.id).where(Account.login == login)).scalar_one()
        key_id = db.execute(
            select(AccountKey.id).where(
                AccountKey.account_id == account_id, AccountKey.retired_at.is_(None)
            )
        ).scalar_one()
        address_format = "btc-p2wpkh" if network == "btc" else network
        job = Job(
            account_id=account_id,
            account_key_id=key_id,
            label=label,
            address_format=address_format,
            rule={},
            probability=0.5,
            encodes_every_key=True,
            wanted=1,
            found=1,
            priority=1,
            time_limit_seconds=3600,
            state=JobState.DONE,
            created_at=now,
            finished_at=now,
            updated_at=now,
        )
        db.add(job)
        db.flush()
        finding = Finding(
            account_id=account_id,
            account_key_id=key_id,
            network=network,
            address_format=address_format,
            address=address,
            sealed_key=b"\x07" * 120,
            created_at=now,
            job_id=job.id,
        )
        db.add(finding)
        db.flush()
        return finding.id


@pytest.fixture
def headers(client: TestClient, sessions: sessionmaker[Session], clock: FakeClock) -> Any:
    enroll(client, sessions, clock, "alice")
    return csrf_header(client, "/")


def test_filters(
    client: TestClient, headers: dict[str, str], owner_sessions: sessionmaker[Session]
) -> None:
    del headers
    add_finding(owner_sessions, "alice", CAFE, label="кафе")
    add_finding(owner_sessions, "alice", BEEF, "btc", "мясо")
    page = client.get("/").text
    assert CAFE in page
    assert BEEF in page
    only_btc = client.get("/", params={"network": "btc"}).text
    assert BEEF in only_btc
    assert CAFE not in only_btc
    by_label = client.get("/", params={"label": "кафе"}).text
    assert CAFE in by_label
    assert BEEF not in by_label
    searched = client.get("/", params={"q": "CAFE"}).text
    assert CAFE in searched
    assert BEEF not in searched
    # LIKE wildcards are dropped, not used as patterns: "%_" alone means no filter at all.
    assert BEEF in client.get("/", params={"q": "%_"}).text
    assert "Ничего не нашлось" in client.get("/", params={"q": "zz%zz"}).text
    assert client.get("/", params={"network": "doge"}).status_code == 200


def test_note_used_and_delete(
    client: TestClient,
    headers: dict[str, str],
    owner_sessions: sessionmaker[Session],
    sessions: sessionmaker[Session],
) -> None:
    finding_id = add_finding(owner_sessions, "alice", CAFE)
    note = client.post(f"/findings/{finding_id}/note", json={"note": "  на чай  "}, headers=headers)
    assert note.json() == {"ok": True}
    used = client.post(f"/findings/{finding_id}/used", json={"used": True}, headers=headers)
    assert used.json() == {"ok": True}
    with sessions() as db:
        row = db.execute(select(Finding)).scalar_one()
        assert row.note == "на чай"
        assert row.used_at is not None
    wrong = client.post(f"/findings/{finding_id}/delete", json={"address": BEEF}, headers=headers)
    assert wrong.status_code == 404
    gone = client.post(f"/findings/{finding_id}/delete", json={"address": CAFE}, headers=headers)
    assert gone.json() == {"ok": True}
    with sessions() as db:
        assert db.execute(select(Finding)).first() is None
    assert events(sessions)[-1] == "finding_deleted"
    again = client.post(f"/findings/{finding_id}/note", json={"note": "x"}, headers=headers)
    assert again.status_code == 404


def test_sealed_only_own_and_readable_and_logged(
    client: TestClient,
    headers: dict[str, str],
    owner_sessions: sessionmaker[Session],
    sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    del headers
    mine = add_finding(owner_sessions, "alice", CAFE)
    client.cookies.clear()
    enroll(client, sessions, clock, "bob")
    bob_headers = csrf_header(client, "/")
    theirs = add_finding(owner_sessions, "bob", BEEF, "btc")
    body = {"ids": [mine, theirs], "purpose": "show"}
    answer = client.post("/findings/sealed", json=body, headers=bob_headers)
    assert [row["id"] for row in answer.json()["findings"]] == [theirs]
    row = answer.json()["findings"][0]
    assert row["sealed"] == "07" * 120
    assert set(row) == {"id", "network", "format", "address", "sealed", "note", "created_at"}
    assert answer.headers["cache-control"] == "no-store"
    assert events(sessions)[-1] == "key_shown"
    body = {"ids": [theirs], "purpose": "export"}
    client.post("/findings/sealed", json=body, headers=bob_headers)
    assert events(sessions)[-1] == "exported"
    # After a reset the key is erased: its findings are no longer handed out.
    operator(sessions, clock, "reset", "bob", confirm="bob")
    with sessions() as db, db.begin():
        bob = db.execute(select(Account.id).where(Account.login == "bob")).scalar_one()
        assert findings.sealed(db, bob, (theirs,), Purpose.SHOW, "account:bob", "") == []


def test_history_requests_are_strict(client: TestClient, headers: dict[str, str]) -> None:
    bodies: list[dict[str, Any]] = [
        {"ids": [], "purpose": "show"},
        {"ids": [1], "purpose": "steal"},
        {"ids": [1], "purpose": "show", "extra": 1},
        {"ids": list(range(1, 1002)), "purpose": "export"},
    ]
    for body in bodies:
        assert client.post("/findings/sealed", json=body, headers=headers).status_code == 422
    for note in ("a\x00", "x" * 501):
        response = client.post("/findings/1/note", json={"note": note}, headers=headers)
        assert response.status_code == 422
    no_csrf = {"Origin": "http://testserver"}
    body = {"ids": [1], "purpose": "show"}
    assert client.post("/findings/sealed", json=body, headers=no_csrf).status_code == 403
