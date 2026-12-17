"""First sign-in, sign-in, TOTP, sessions, password change.

The server never sees a password: it gets `auth_key`, derived in the browser, and keeps only its
SHA-256. Every expected refusal is a value; the web layer turns it into a page or a status.
"""

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from vanity.db.models import Account, AccountKey, WebSession
from vanity.domain.accounts import AccountState, Login, SignInGuard, parse_invite
from vanity.domain.result import Err, Ok, Result
from vanity.security import (
    MAX_TOKEN_LENGTH,
    new_session_token,
    new_totp_seed,
    open_totp_seed,
    seal_totp_seed,
    stand_in_salt,
    token_digest,
    totp_match_step,
)
from vanity.services import audit
from vanity.services.accounts import invite_digest
from vanity.services.audit import Event

KEY_BYTES: Final = 32
SALT_BYTES: Final = 16
MIN_OPSLIMIT: Final = 3
MIN_MEMLIMIT: Final = 256 * 1024 * 1024
MAX_OPSLIMIT: Final = 64
MAX_MEMLIMIT: Final = 4 * 1024 * 1024 * 1024
WRAPPED_BYTES: Final = 1 + 24 + 32 + 16  # version ‖ nonce ‖ ciphertext ‖ tag
ENROLL_TTL: Final = timedelta(minutes=30)
_DUMMY_VERIFIER: Final = hashlib.sha256(b"vanity: no such account").digest()


class Purpose(StrEnum):
    ENROLL = "enroll"
    FULL = "full"


class Refusal(StrEnum):
    """Why a request was refused. Wording for people lives in the web layer."""

    # Wrong login, code, key or TOTP, or a locked account: deliberately one answer, so a guess
    # learns neither that the login exists nor that it is locked. The audit log tells them apart.
    INVALID = "invalid"
    BAD_REQUEST = "bad_request"
    TOTP_REPLAY = "totp_replay"


@dataclass(frozen=True, slots=True)
class KdfParams:
    salt: bytes
    opslimit: int
    memlimit: int


@dataclass(frozen=True, slots=True)
class NewKey:
    """What the browser sends to set a password: all public or derived, nothing secret in clear."""

    auth_key: bytes
    public_key: bytes
    params: KdfParams
    wrapped: bytes


@dataclass(frozen=True, slots=True)
class SignedIn:
    account_id: int
    token: str
    purpose: Purpose


@dataclass(frozen=True, slots=True)
class CurrentKey:
    public_key: bytes
    wrapped: bytes
    params: KdfParams


def parse_params(salt: bytes, opslimit: int, memlimit: int) -> Result[KdfParams, Refusal]:
    if len(salt) != SALT_BYTES:
        return Err(Refusal.BAD_REQUEST)
    if not (MIN_OPSLIMIT <= opslimit <= MAX_OPSLIMIT and MIN_MEMLIMIT <= memlimit <= MAX_MEMLIMIT):
        return Err(Refusal.BAD_REQUEST)
    return Ok(KdfParams(salt=salt, opslimit=opslimit, memlimit=memlimit))


def parse_new_key(
    auth_key: bytes, public_key: bytes, params: KdfParams, wrapped: bytes
) -> Result[NewKey, Refusal]:
    if len(auth_key) != KEY_BYTES or len(public_key) != KEY_BYTES:
        return Err(Refusal.BAD_REQUEST)
    if len(wrapped) != WRAPPED_BYTES or wrapped[:1] != b"\x01":
        return Err(Refusal.BAD_REQUEST)
    return Ok(NewKey(auth_key=auth_key, public_key=public_key, params=params, wrapped=wrapped))


def _verifier(auth_key: bytes) -> bytes:
    return hashlib.sha256(b"vanity-auth:" + auth_key).digest()


def _account(db: Session, login: Login, *, lock: bool = False) -> Account | None:
    query = select(Account).where(Account.login == login)
    if lock:
        query = query.with_for_update()
    return db.execute(query).scalar_one_or_none()


def _current_key(db: Session, account_id: int) -> AccountKey | None:
    return db.execute(
        select(AccountKey).where(
            AccountKey.account_id == account_id, AccountKey.retired_at.is_(None)
        )
    ).scalar_one_or_none()


def kdf_params(db: Session, data_key: str, login: Login) -> KdfParams:
    """The salt for a login. Unknown, invited or disabled logins get a stable stand-in."""
    account = _account(db, login)
    key = None if account is None else _current_key(db, account.id)
    if key is None or key.wrapped_secret_key is None:
        return KdfParams(stand_in_salt(data_key, login), MIN_OPSLIMIT, MIN_MEMLIMIT)
    return KdfParams(key.kdf_salt, key.kdf_opslimit, key.kdf_memlimit)


def _new_session(db: Session, account_id: int, purpose: Purpose, expires_at: datetime) -> str:
    token = new_session_token()
    db.add(
        WebSession(
            token_sha256=token_digest(token),
            account_id=account_id,
            purpose=purpose.value,
            expires_at=expires_at,
        )
    )
    return token


def first_sign_in(
    db: Session, login: Login, code: str, key: NewKey, now: datetime, origin: str
) -> Result[SignedIn, Refusal]:
    """Spends the one-time code and stores the new key in one transaction."""
    account = _account(db, login, lock=True)
    match parse_invite(code):
        case Ok(canonical):
            presented = invite_digest(canonical)
        case Err():
            presented = b""
    valid = (
        account is not None
        and not account.disabled
        and account.state == AccountState.INVITED
        and account.invite_sha256 is not None
        and account.invite_expires_at is not None
        and now < account.invite_expires_at
        and hmac.compare_digest(account.invite_sha256, presented)
    )
    if account is None or not valid:
        account_id = None if account is None else account.id
        audit.record(db, "anonymous", Event.INVITE_REFUSED, account_id, origin)
        return Err(Refusal.INVALID)
    db.add(
        AccountKey(
            account_id=account.id,
            public_key=key.public_key,
            wrapped_secret_key=key.wrapped,
            kdf_salt=key.params.salt,
            kdf_opslimit=key.params.opslimit,
            kdf_memlimit=key.params.memlimit,
            created_at=now,
        )
    )
    account.state = AccountState.ENROLLING
    account.invite_sha256 = None
    account.invite_expires_at = None
    account.auth_verifier = _verifier(key.auth_key)
    account.totp_sealed = None
    account.totp_confirmed = False
    token = _new_session(db, account.id, Purpose.ENROLL, now + ENROLL_TTL)
    audit.record(db, f"account:{login}", Event.INVITE_ACCEPTED, account.id, origin)
    return Ok(SignedIn(account.id, token, Purpose.ENROLL))


def pending_totp_seed(db: Session, data_key: str, account_id: int) -> str:
    """The seed being set up for an enrolling account; created on first call."""
    account = db.execute(
        select(Account).where(Account.id == account_id).with_for_update()
    ).scalar_one()
    if account.totp_sealed is not None:
        seed = open_totp_seed(data_key, account.id, account.totp_sealed)
        if seed is not None:
            return seed
    seed = new_totp_seed()
    account.totp_sealed = seal_totp_seed(data_key, account.id, seed)
    return seed


def _accept_totp(account: Account, seed: str, code: str, now: datetime) -> bool:
    step = totp_match_step(seed, code, now.timestamp())
    if step is None or step <= account.totp_last_step:
        return False
    account.totp_last_step = step
    return True


def confirm_totp(
    db: Session,
    data_key: str,
    account_id: int,
    code: str,
    *,
    now: datetime,
    ttl: timedelta,
    origin: str,
) -> Result[SignedIn, Refusal]:
    account = db.execute(
        select(Account).where(Account.id == account_id).with_for_update()
    ).scalar_one()
    if account.state != AccountState.ENROLLING or account.totp_sealed is None:
        return Err(Refusal.BAD_REQUEST)
    seed = open_totp_seed(data_key, account.id, account.totp_sealed)
    if seed is None or not _accept_totp(account, seed, code, now):
        return Err(Refusal.INVALID)
    account.totp_confirmed = True
    account.state = AccountState.ACTIVE
    account.last_sign_in_at = now
    db.execute(delete(WebSession).where(WebSession.account_id == account.id))
    token = _new_session(db, account.id, Purpose.FULL, now + ttl)
    audit.record(db, f"account:{account.login}", Event.TOTP_CONFIRMED, account.id, origin)
    audit.record(db, f"account:{account.login}", Event.ENROLLED, account.id, origin)
    return Ok(SignedIn(account.id, token, Purpose.FULL))


def sign_in(
    db: Session,
    data_key: str,
    login: Login,
    auth_key: bytes,
    totp_code: str,
    *,
    now: datetime,
    ttl: timedelta,
    origin: str,
) -> Result[SignedIn, Refusal]:
    """auth_key first, then TOTP. Failures of either count toward the lock.

    An account whose TOTP setup was interrupted (ENROLLING) signs in with auth_key alone and is
    sent back to the setup; it has no TOTP yet to check.
    """
    account = _account(db, login, lock=True)
    expected = _DUMMY_VERIFIER if account is None else (account.auth_verifier or _DUMMY_VERIFIER)
    key_ok = hmac.compare_digest(expected, _verifier(auth_key))
    if account is None or account.disabled or account.state == AccountState.INVITED:
        audit.record(db, "anonymous", Event.SIGN_IN_FAILED, None, origin)
        return Err(Refusal.INVALID)
    actor = f"account:{account.login}"
    guard = SignInGuard(account.failed_sign_ins, account.locked_until)
    if guard.locked(now):
        audit.record(db, actor, Event.SIGN_IN_WHILE_LOCKED, account.id, origin)
        return Err(Refusal.INVALID)
    if key_ok and account.state == AccountState.ENROLLING:
        _store_guard(account, SignInGuard.cleared())
        token = _new_session(db, account.id, Purpose.ENROLL, now + ENROLL_TTL)
        audit.record(db, actor, Event.SIGN_IN, account.id, origin)
        return Ok(SignedIn(account.id, token, Purpose.ENROLL))
    seed = (
        None
        if account.totp_sealed is None
        else open_totp_seed(data_key, account.id, account.totp_sealed)
    )
    if key_ok and seed is not None and _accept_totp(account, seed, totp_code, now):
        _store_guard(account, SignInGuard.cleared())
        account.last_sign_in_at = now
        token = _new_session(db, account.id, Purpose.FULL, now + ttl)
        audit.record(db, actor, Event.SIGN_IN, account.id, origin)
        return Ok(SignedIn(account.id, token, Purpose.FULL))
    after = guard.after_failure(now)
    _store_guard(account, after)
    if after.just_locked(guard):
        audit.record(db, actor, Event.SIGN_IN_LOCKED, account.id, origin)
        return Err(Refusal.INVALID)
    audit.record(db, actor, Event.SIGN_IN_FAILED, account.id, origin)
    return Err(Refusal.INVALID)


def _store_guard(account: Account, guard: SignInGuard) -> None:
    account.failed_sign_ins = guard.failed
    account.locked_until = guard.locked_until


def session_account(db: Session, token: str, purpose: Purpose, now: datetime) -> Account | None:
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    row = db.get(WebSession, token_digest(token))
    if row is None or row.expires_at <= now or row.purpose != purpose.value:
        return None
    account = db.get(Account, row.account_id)
    if account is None or account.disabled:
        return None
    return account


def end_session(db: Session, token: str) -> None:
    if token and len(token) <= MAX_TOKEN_LENGTH:
        db.execute(delete(WebSession).where(WebSession.token_sha256 == token_digest(token)))


def current_key(db: Session, account_id: int) -> CurrentKey | None:
    key = _current_key(db, account_id)
    if key is None or key.wrapped_secret_key is None:
        return None
    return CurrentKey(
        public_key=key.public_key,
        wrapped=key.wrapped_secret_key,
        params=KdfParams(key.kdf_salt, key.kdf_opslimit, key.kdf_memlimit),
    )


def change_password(
    db: Session,
    account_id: int,
    old_auth_key: bytes,
    new_key: NewKey,
    origin: str,
) -> Result[None, Refusal]:
    """Same key pair, new wrapping. The old auth_key proves the old password."""
    account = db.execute(
        select(Account).where(Account.id == account_id).with_for_update()
    ).scalar_one()
    key = _current_key(db, account_id)
    if key is None or account.auth_verifier is None:
        return Err(Refusal.BAD_REQUEST)
    if not hmac.compare_digest(account.auth_verifier, _verifier(old_auth_key)):
        audit.record(
            db, f"account:{account.login}", Event.PASSWORD_CHANGE_FAILED, account.id, origin
        )
        return Err(Refusal.INVALID)
    if not hmac.compare_digest(key.public_key, new_key.public_key):
        return Err(Refusal.BAD_REQUEST)
    key.wrapped_secret_key = new_key.wrapped
    key.kdf_salt = new_key.params.salt
    key.kdf_opslimit = new_key.params.opslimit
    key.kdf_memlimit = new_key.params.memlimit
    account.auth_verifier = _verifier(new_key.auth_key)
    audit.record(db, f"account:{account.login}", Event.PASSWORD_CHANGED, account.id, origin)
    return Ok(None)
