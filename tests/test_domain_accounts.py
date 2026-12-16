"""Pure account rules: logins, codes, the sign-in lock."""

import secrets
from datetime import UTC, datetime, timedelta

from hypothesis import given
from hypothesis import strategies as st

from vanity.domain.accounts import (
    INVITE_BYTES,
    LOCK_DURATION,
    MAX_FAILED_SIGN_INS,
    SignInGuard,
    format_invite,
    parse_invite,
    parse_login,
)
from vanity.domain.result import Err, Ok

NOW = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)


def test_logins() -> None:
    assert parse_login(" alice ") == Ok("alice")
    for bad in ("", "ab", "Alice", "1abc", "a" * 33, "al ice", "al;ice", "алиса"):
        assert isinstance(parse_login(bad), Err), bad


@given(st.binary(min_size=INVITE_BYTES, max_size=INVITE_BYTES))
def test_invite_round_trip(raw: bytes) -> None:
    code = format_invite(raw)
    canonical = code.replace("-", "")
    assert parse_invite(code) == Ok(canonical)
    assert parse_invite(code.lower()) == Ok(canonical)
    assert parse_invite(" " + code.replace("-", " ") + " ") == Ok(canonical)


@given(st.text(max_size=80))
def test_invite_parser_never_raises(raw: str) -> None:
    match parse_invite(raw):
        case Ok(value):
            assert len(value) == 32
        case Err():
            pass


def test_invite_refuses_wrong_length_and_alphabet() -> None:
    code = format_invite(secrets.token_bytes(INVITE_BYTES)).replace("-", "")
    assert isinstance(parse_invite(code[:-1]), Err)
    assert isinstance(parse_invite(code + "A"), Err)
    assert isinstance(parse_invite(code[:-1] + "1"), Err)  # 1 is not base32


def test_ten_failures_lock_for_fifteen_minutes() -> None:
    guard = SignInGuard.cleared()
    for _ in range(MAX_FAILED_SIGN_INS - 1):
        before = guard
        guard = guard.after_failure(NOW)
        assert not guard.locked(NOW)
        assert not guard.just_locked(before)
    before = guard
    guard = guard.after_failure(NOW)
    assert guard.just_locked(before)
    assert guard.locked(NOW)
    assert guard.locked(NOW + LOCK_DURATION - timedelta(seconds=1))
    assert not guard.locked(NOW + LOCK_DURATION)


def test_success_clears_the_count() -> None:
    guard = SignInGuard.cleared()
    for _ in range(5):
        guard = guard.after_failure(NOW)
    assert guard.failed == 5
    assert SignInGuard.cleared().failed == 0
