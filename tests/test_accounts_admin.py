"""Operator commands (vanity-admin account …) against the test database, as the app's role."""

import argparse
import io
import re
from datetime import timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from tests.conftest import FakeClock
from vanity.cli.admin import account_command
from vanity.db.models import Account, AccountKey, AuditLog, Finding
from vanity.domain.accounts import AccountState, parse_invite
from vanity.domain.result import Ok
from vanity.services.accounts import invite_digest

CODE = re.compile(r"[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}")


def run(
    sessions: sessionmaker[Session],
    clock: FakeClock,
    action: str,
    login: str | None = None,
    confirm: str | None = None,
) -> tuple[int, str]:
    out = io.StringIO()

    args = argparse.Namespace(action=action, login=login, confirm=confirm)
    return account_command(sessions, args, clock(), out), out.getvalue()


def code_of(output: str) -> str:
    found = CODE.search(output)
    assert found is not None, output
    return found.group(0)


def account(sessions: sessionmaker[Session], login: str) -> Account:
    with sessions() as db:
        return db.execute(select(Account).where(Account.login == login)).scalar_one()


def events(sessions: sessionmaker[Session]) -> list[str]:
    with sessions() as db:
        return list(db.execute(select(AuditLog.event).order_by(AuditLog.id)).scalars())


def test_create_prints_a_code_and_stores_only_its_hash(
    sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    status, output = run(sessions, clock, "create", "alice")
    assert status == 0
    code = code_of(output)
    row = account(sessions, "alice")
    assert row.state == AccountState.INVITED
    match parse_invite(code):
        case Ok(canonical):
            assert row.invite_sha256 == invite_digest(canonical)
        case _:
            pytest.fail("printed code does not parse")
    assert row.invite_expires_at == clock() + timedelta(hours=24)
    with sessions() as db:
        dump = db.execute(text("SELECT row_to_json(a)::text FROM account a")).scalar_one()
    assert code not in dump
    assert code.replace("-", "") not in dump
    assert events(sessions) == ["account_created"]


def test_create_twice_refused(sessions: sessionmaker[Session], clock: FakeClock) -> None:
    assert run(sessions, clock, "create", "alice")[0] == 0
    status, output = run(sessions, clock, "create", "alice")
    assert status == 1
    assert "уже есть" in output


def test_bad_login_refused(sessions: sessionmaker[Session], clock: FakeClock) -> None:
    status, output = run(sessions, clock, "create", "Bad Login")
    assert status == 2
    assert "логин" in output


def test_list_disable_enable(sessions: sessionmaker[Session], clock: FakeClock) -> None:
    run(sessions, clock, "create", "alice")
    run(sessions, clock, "create", "bob")
    assert run(sessions, clock, "disable", "bob") == (0, "bob: отключён\n")
    status, output = run(sessions, clock, "list")
    assert status == 0
    lines = output.splitlines()
    assert lines[1].startswith("alice\tinvited\t")
    assert lines[1].split("\t")[4] == "нет"
    assert lines[2].startswith("bob\tinvited\t")
    assert lines[2].split("\t")[4] == "да"
    assert run(sessions, clock, "enable", "bob")[0] == 0
    assert not account(sessions, "bob").disabled
    assert run(sessions, clock, "disable", "nobody")[0] == 1


def test_reset_needs_the_login_twice(sessions: sessionmaker[Session], clock: FakeClock) -> None:
    run(sessions, clock, "create", "alice")
    before = account(sessions, "alice").invite_sha256
    status, _ = run(sessions, clock, "reset", "alice", confirm="alicE")
    assert status == 2
    assert account(sessions, "alice").invite_sha256 == before


def _activate_with_key(
    owner_sessions: sessionmaker[Session], login: str, clock: FakeClock
) -> tuple[int, int]:
    """An active account with a key and one finding, written directly (sign-in is tested apart)."""
    with owner_sessions() as db, db.begin():
        row = db.execute(select(Account).where(Account.login == login)).scalar_one()
        row.state = AccountState.ACTIVE
        row.invite_sha256 = None
        row.invite_expires_at = None
        row.auth_verifier = b"\x01" * 32
        row.totp_sealed = b"sealed"
        row.totp_confirmed = True
        key = AccountKey(
            account_id=row.id,
            public_key=b"\x02" * 32,
            wrapped_secret_key=b"\x01" + b"\x00" * 72,
            kdf_salt=b"\x03" * 16,
            kdf_opslimit=3,
            kdf_memlimit=256 * 1024 * 1024,
            created_at=clock(),
        )
        db.add(key)
        db.flush()
        db.add(
            Finding(
                account_id=row.id,
                account_key_id=key.id,
                network="btc",
                address_format="p2pkh",
                address="1Example",
                sealed_key=b"\x00" * 80,
                created_at=clock(),
            )
        )
        return row.id, key.id


def test_reset_erases_the_key_and_keeps_findings(
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    run(sessions, clock, "create", "alice")
    _, key_id = _activate_with_key(owner_sessions, "alice", clock)
    clock.advance(days=3)
    status, output = run(sessions, clock, "reset", "alice", confirm="alice")
    assert status == 0
    code_of(output)
    row = account(sessions, "alice")
    assert row.state == AccountState.INVITED
    assert row.auth_verifier is None
    assert row.totp_sealed is None
    with sessions() as db:
        key = db.get(AccountKey, key_id)
        assert key is not None
        assert key.wrapped_secret_key is None
        assert key.retired_at == clock()
        assert db.execute(select(Finding)).scalars().one().account_key_id == key_id
    assert events(sessions)[-1] == "account_reset"


def test_retired_key_cannot_be_rewrapped(
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    run(sessions, clock, "create", "alice")
    _, key_id = _activate_with_key(owner_sessions, "alice", clock)
    run(sessions, clock, "reset", "alice", confirm="alice")
    with pytest.raises(DBAPIError), owner_sessions() as db, db.begin():
        db.execute(
            text(
                "UPDATE account_key SET wrapped_secret_key = '\\x01', retired_at = NULL "
                "WHERE id = :id"
            ),
            {"id": key_id},
        )


def test_public_key_never_changes(
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
    clock: FakeClock,
) -> None:
    run(sessions, clock, "create", "alice")
    _, key_id = _activate_with_key(owner_sessions, "alice", clock)
    with pytest.raises(DBAPIError), owner_sessions() as db, db.begin():
        db.execute(
            text("UPDATE account_key SET public_key = :pk WHERE id = :id"),
            {"pk": b"\x09" * 32, "id": key_id},
        )
    with pytest.raises(DBAPIError), sessions() as db, db.begin():
        db.execute(text("DELETE FROM account_key WHERE id = :id"), {"id": key_id})


def test_audit_log_is_append_only(
    sessions: sessionmaker[Session], owner_sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    run(sessions, clock, "create", "alice")
    statements = ("UPDATE audit_log SET event = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log")
    for statement in statements:
        with pytest.raises(DBAPIError), owner_sessions() as db, db.begin():
            db.execute(text(statement))
        with pytest.raises(DBAPIError), sessions() as db, db.begin():
            db.execute(text(statement))


def test_every_account_command_is_logged(sessions: sessionmaker[Session], clock: FakeClock) -> None:
    run(sessions, clock, "create", "alice")
    run(sessions, clock, "list")
    run(sessions, clock, "disable", "nobody")
    run(sessions, clock, "reset", "alice")  # no --confirm: refused
    with sessions() as db:
        logged = list(db.execute(text("SELECT actor, event FROM audit_log ORDER BY id")))
    assert [tuple(row) for row in logged] == [
        ("operator", "account_created"),
        ("operator", "accounts_listed"),
        ("operator", "account_change_refused"),
        ("operator", "account_change_refused"),
    ]


def test_state_constraint_refuses_inconsistent_rows(
    sessions: sessionmaker[Session], owner_sessions: sessionmaker[Session], clock: FakeClock
) -> None:
    run(sessions, clock, "create", "alice")
    with pytest.raises(DBAPIError), owner_sessions() as db, db.begin():
        db.execute(text("UPDATE account SET state = 'active'"))
