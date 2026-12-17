"""V0 acceptance through HTTP: first sign-in, TOTP, sign-in, the lock, reset, password change.

The server never sees a password, so these tests send what the browser would: random 32-byte
auth keys and wrapped keys of the right shape. The browser side is checked by scripts/test-js.sh.
"""

import argparse
import io
import re
import secrets
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pyotp.totp import TOTP
from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker

from tests.conftest import DATA_KEY, FakeClock
from vanity.cli.admin import account_command
from vanity.db.models import Account, AccountKey, AuditLog, Finding
from vanity.domain.accounts import AccountState
from vanity.security import open_totp_seed

MEM = 256 * 1024 * 1024
CODE = re.compile(r"[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}")
JSON = {"Origin": "http://testserver"}


def operator(
    sessions: sessionmaker[Session],
    clock: FakeClock,
    action: str,
    login: str,
    confirm: str | None = None,
) -> str:

    out = io.StringIO()
    args = argparse.Namespace(action=action, login=login, confirm=confirm)
    assert account_command(sessions, args, clock(), out) == 0, out.getvalue()
    found = CODE.search(out.getvalue())
    return found.group(0) if found else ""


def key_fields(auth_key: bytes, public_key: bytes | None = None) -> dict[str, Any]:
    return {
        "auth_key": auth_key.hex(),
        "public_key": (public_key or secrets.token_bytes(32)).hex(),
        "salt": secrets.token_bytes(16).hex(),
        "opslimit": 3,
        "memlimit": MEM,
        "wrapped": ("01" + secrets.token_bytes(72).hex()),
    }


def first(client: TestClient, login: str, code: str, auth_key: bytes) -> Any:
    return client.post(
        "/first",
        json={"login": login, "code": code, "key": key_fields(auth_key)},
        headers=JSON,
    )


def totp_now(sessions: sessionmaker[Session], login: str, clock: FakeClock) -> str:
    with sessions() as db:
        row = db.execute(select(Account).where(Account.login == login)).scalar_one()
        assert row.totp_sealed is not None
        seed = open_totp_seed(DATA_KEY, row.id, row.totp_sealed)
    assert seed is not None
    return TOTP(seed).at(clock().timestamp())


def csrf_header(client: TestClient, path: str = "/") -> dict[str, str]:
    page = client.get(path).text
    found = re.search(r'name="csrf-token" content="([0-9a-f]+)"', page)
    assert found is not None
    return {**JSON, "X-CSRF-Token": found.group(1)}


def enroll(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock, login: str
) -> bytes:
    """A complete first sign-in; returns the auth key."""
    code = operator(sessions, clock, "create", login)
    auth_key = secrets.token_bytes(32)
    response = first(client, login, code, auth_key)
    assert response.status_code == 200, response.text
    assert response.json() == {"next": "/enroll/totp"}
    assert client.get("/enroll/totp").status_code == 200
    headers = csrf_header(client, "/enroll/totp")
    confirmed = client.post(
        "/enroll/totp", json={"totp": totp_now(sessions, login, clock)}, headers=headers
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json() == {"next": "/"}
    return auth_key


def sign_in(client: TestClient, login: str, auth_key: bytes, totp: str) -> Any:
    return client.post(
        "/login", json={"login": login, "auth_key": auth_key.hex(), "totp": totp}, headers=JSON
    )


def events(sessions: sessionmaker[Session]) -> list[str]:
    with sessions() as db:
        return list(db.execute(select(AuditLog.event).order_by(AuditLog.id)).scalars())


def test_full_first_sign_in(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    enroll(client, sessions, clock, "alice")
    home = client.get("/")
    assert home.status_code == 200
    assert "Найденные адреса" in home.text
    with sessions() as db:
        row = db.execute(select(Account)).scalar_one()
        assert row.state == AccountState.ACTIVE
        assert row.invite_sha256 is None
    assert events(sessions)[-3:] == ["invite_accepted", "totp_confirmed", "enrolled"]


def test_without_or_with_a_wrong_code_no_entry(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    code = operator(sessions, clock, "create", "alice")
    wrong = "AAAA-" + code[5:] if not code.startswith("AAAA") else "BBBB-" + code[5:]
    for attempt in ("", "not a code", wrong):
        assert first(client, "alice", attempt, secrets.token_bytes(32)).status_code == 401
    assert first(client, "bob", code, secrets.token_bytes(32)).status_code == 401
    assert client.get("/", follow_redirects=False).headers["location"] == "/login"
    assert events(sessions).count("invite_refused") == 4


def test_expired_code_refused(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    code = operator(sessions, clock, "create", "alice")
    clock.advance(hours=24)
    assert first(client, "alice", code, secrets.token_bytes(32)).status_code == 401


def test_code_works_once(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    code = operator(sessions, clock, "create", "alice")
    assert first(client, "alice", code, secrets.token_bytes(32)).status_code == 200
    client.cookies.clear()
    assert first(client, "alice", code, secrets.token_bytes(32)).status_code == 401
    with sessions() as db:
        assert len(db.execute(select(AccountKey)).scalars().all()) == 1


def test_sign_in_and_totp_replay(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    auth_key = enroll(client, sessions, clock, "alice")
    client.cookies.clear()
    clock.advance(seconds=60)
    code = totp_now(sessions, "alice", clock)
    assert sign_in(client, "alice", auth_key, code).json() == {"next": "/"}
    client.cookies.clear()
    assert sign_in(client, "alice", auth_key, code).status_code == 401  # same step again
    assert sign_in(client, "alice", secrets.token_bytes(32), code).status_code == 401


def test_ten_failures_lock_for_fifteen_minutes(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock, ctx: Any
) -> None:
    auth_key = enroll(client, sessions, clock, "alice")
    client.cookies.clear()
    ctx.limiters.sign_in.limit = 1000  # the per-address limit is tested apart
    refusals: list[Any] = []
    for _ in range(10):
        clock.advance(seconds=1)
        response = sign_in(client, "alice", secrets.token_bytes(32), "000000")
        assert response.status_code == 401
        refusals.append(response.json())
    clock.advance(seconds=60)
    good = totp_now(sessions, "alice", clock)
    # Locked, even with the right password and code: the same answer as a wrong password, and
    # the same as for a login that does not exist.
    locked = sign_in(client, "alice", auth_key, good)
    log = events(sessions)
    assert log.count("sign_in_failed") == 9
    assert log.count("sign_in_locked") == 1
    assert log[-1] == "sign_in_while_locked"
    unknown = sign_in(client, "nobody", secrets.token_bytes(32), "000000")
    assert locked.status_code == unknown.status_code == 401
    assert locked.json() == unknown.json() == refusals[0] == refusals[9]
    clock.advance(minutes=15)
    assert sign_in(client, "alice", auth_key, totp_now(sessions, "alice", clock)).status_code == 200


def test_unknown_login_gets_a_stable_stand_in_salt(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    enroll(client, sessions, clock, "alice")
    real = client.post("/login/params", json={"login": "alice"}, headers=JSON).json()
    ghost = client.post("/login/params", json={"login": "ghost"}, headers=JSON).json()
    again = client.post("/login/params", json={"login": "ghost"}, headers=JSON).json()
    assert ghost == again
    assert set(ghost) == set(real)
    assert len(ghost["salt"]) == len(real["salt"]) == 32
    assert ghost["salt"] != real["salt"]
    assert (ghost["opslimit"], ghost["memlimit"]) == (3, MEM)
    assert sign_in(client, "ghost", secrets.token_bytes(32), "000000").status_code == 401


def test_reset_makes_findings_unreadable_and_pages_still_work(
    client: TestClient,
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    enroll(client, sessions, clock, "alice")
    with owner_sessions() as db, db.begin():
        account = db.execute(select(Account)).scalar_one()
        key = db.execute(select(AccountKey)).scalar_one()
        db.add(
            Finding(
                account_id=account.id,
                account_key_id=key.id,
                network="btc",
                address_format="p2pkh",
                address="1OldFindingExample",
                sealed_key=secrets.token_bytes(80),
                created_at=clock(),
            )
        )
    code = operator(sessions, clock, "reset", "alice", confirm="alice")
    client.cookies.clear()
    assert client.get("/", follow_redirects=False).status_code == 303
    first(client, "alice", code, secrets.token_bytes(32))
    headers = csrf_header(client, "/enroll/totp")
    client.post("/enroll/totp", json={"totp": totp_now(sessions, "alice", clock)}, headers=headers)
    home = client.get("/")
    assert home.status_code == 200
    assert "1OldFindingExample" in home.text
    assert "нечитаем" in home.text
    with sessions() as db:
        keys = db.execute(select(AccountKey).order_by(AccountKey.id)).scalars().all()
        assert [k.wrapped_secret_key is None for k in keys] == [True, False]


def test_disabled_account_cannot_sign_in(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    auth_key = enroll(client, sessions, clock, "alice")
    operator(sessions, clock, "disable", "alice")
    assert client.get("/", follow_redirects=False).status_code == 303  # session ended
    clock.advance(seconds=60)
    code = totp_now(sessions, "alice", clock)
    assert sign_in(client, "alice", auth_key, code).status_code == 401


def test_interrupted_totp_setup_resumes_after_sign_in(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    code = operator(sessions, clock, "create", "alice")
    auth_key = secrets.token_bytes(32)
    first(client, "alice", code, auth_key)
    client.cookies.clear()
    assert sign_in(client, "alice", auth_key, "").json() == {"next": "/enroll/totp"}
    assert client.get("/", follow_redirects=False).status_code == 303
    assert client.get("/enroll/totp").status_code == 200
    assert sign_in(client, "alice", secrets.token_bytes(32), "").status_code == 401


def test_password_change(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    old = enroll(client, sessions, clock, "alice")
    current = client.get("/account/key").json()
    headers = csrf_header(client)
    new = secrets.token_bytes(32)
    same_pk = bytes.fromhex(current["public_key"])
    wrong_old = client.post(
        "/account/password",
        json={"old_auth_key": secrets.token_bytes(32).hex(), "key": key_fields(new, same_pk)},
        headers=headers,
    )
    assert wrong_old.status_code == 401
    other_pk = client.post(
        "/account/password",
        json={"old_auth_key": old.hex(), "key": key_fields(new)},
        headers=headers,
    )
    assert other_pk.status_code == 400
    fields = key_fields(new, same_pk)
    changed = client.post(
        "/account/password", json={"old_auth_key": old.hex(), "key": fields}, headers=headers
    )
    assert changed.status_code == 200
    after = client.get("/account/key").json()
    assert after["public_key"] == current["public_key"]
    assert after["salt"] == fields["salt"]
    assert after["wrapped"] == fields["wrapped"]
    client.cookies.clear()
    clock.advance(seconds=60)
    assert sign_in(client, "alice", old, totp_now(sessions, "alice", clock)).status_code == 401
    clock.advance(seconds=60)
    assert sign_in(client, "alice", new, totp_now(sessions, "alice", clock)).status_code == 200


def test_csrf_and_origin(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    enroll(client, sessions, clock, "alice")
    body = {"old_auth_key": "00" * 32, "key": key_fields(b"\x01" * 32)}
    assert client.post("/account/password", json=body, headers=JSON).status_code == 403
    headers = csrf_header(client)
    evil = {**headers, "Origin": "http://evil.example"}
    assert client.post("/account/password", json=body, headers=evil).status_code == 403
    assert client.post("/login/params", json={"login": "a"}, headers=evil).status_code == 403
    assert client.post("/logout", headers=JSON).status_code == 403
    assert client.post("/logout", headers=headers, follow_redirects=False).status_code == 303
    assert client.get("/", follow_redirects=False).status_code == 303


def test_malformed_requests(client: TestClient) -> None:
    bad = [
        {"login": "a", "auth_key": "zz" * 32, "totp": "1"},
        {"login": "a", "auth_key": "00" * 32, "totp": "1", "extra": 1},
        {"login": "a" * 65, "auth_key": "00" * 32, "totp": "1"},
    ]
    for body in bad:
        response = client.post("/login", json=body, headers=JSON)
        assert response.status_code == 422
        assert "zz" not in response.text
    weak = key_fields(b"\x01" * 32)
    weak["memlimit"] = 64 * 1024 * 1024
    response = client.post(
        "/first", json={"login": "alice", "code": "x", "key": weak}, headers=JSON
    )
    assert response.status_code == 400


def test_security_headers(client: TestClient) -> None:
    response = client.get("/login")
    csp = response.headers["content-security-policy"]
    assert "script-src 'self' 'wasm-unsafe-eval';" in csp
    assert "unsafe-inline" not in csp
    assert "'unsafe-eval'" not in csp
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("path", ["/", "/account/key", "/account/password", "/enroll/totp"])
def test_pages_need_a_session(client: TestClient, path: str) -> None:
    assert client.get(path, follow_redirects=False).status_code in {303, 401}


def test_no_secret_in_database_dump(
    client: TestClient, sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    auth_key = enroll(client, sessions, clock, "alice")
    with sessions() as db:
        row = db.execute(select(Account)).scalar_one()
        assert row.totp_sealed is not None
        seed = open_totp_seed(DATA_KEY, row.id, row.totp_sealed)
        dump = db.execute(
            text("SELECT string_agg(row_to_json(a)::text, '') FROM account a")
        ).scalar_one()
    assert seed is not None
    assert seed not in dump
    assert auth_key.hex() not in dump
