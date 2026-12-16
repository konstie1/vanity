"""Operator actions on accounts (`vanity-admin account …`, behind scripts/owner/account.sh)."""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from vanity.db.models import Account, AccountKey, WebSession
from vanity.domain.accounts import (
    INVITE_BYTES,
    INVITE_TTL,
    AccountState,
    Login,
    format_invite,
    parse_invite,
)
from vanity.domain.result import Err, Ok, Result
from vanity.services import audit, jobs
from vanity.services.audit import OPERATOR, Event


@dataclass(frozen=True, slots=True)
class Invite:
    """The one-time code, shown once to the operator; only its hash is stored."""

    code: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class AccountRow:
    login: str
    state: AccountState
    created_at: datetime
    last_sign_in_at: datetime | None
    disabled: bool
    locked_until: datetime | None


def invite_digest(canonical_code: str) -> bytes:
    return hashlib.sha256(b"vanity-invite:" + canonical_code.encode()).digest()


def _new_invite(now: datetime) -> tuple[Invite, bytes]:
    code = format_invite(secrets.token_bytes(INVITE_BYTES))
    match parse_invite(code):
        case Ok(canonical):
            return Invite(code=code, expires_at=now + INVITE_TTL), invite_digest(canonical)
        case Err(error):  # a code we just formatted always parses
            raise AssertionError(error)


def _find(db: Session, login: Login) -> Account | None:
    return db.execute(
        select(Account).where(Account.login == login).with_for_update()
    ).scalar_one_or_none()


def create(db: Session, login: Login, now: datetime) -> Result[Invite, str]:
    if _find(db, login) is not None:
        return Err(f"аккаунт {login} уже есть")
    invite, digest = _new_invite(now)
    account = Account(
        login=login,
        state=AccountState.INVITED,
        created_at=now,
        invite_sha256=digest,
        invite_expires_at=invite.expires_at,
    )
    db.add(account)
    db.flush()
    audit.record(db, OPERATOR, Event.ACCOUNT_CREATED, account.id)
    return Ok(invite)


def listing(db: Session) -> list[AccountRow]:
    rows = db.execute(select(Account).order_by(Account.login)).scalars()
    return [
        AccountRow(
            login=row.login,
            state=AccountState(row.state),
            created_at=row.created_at,
            last_sign_in_at=row.last_sign_in_at,
            disabled=row.disabled,
            locked_until=row.locked_until,
        )
        for row in rows
    ]


def set_disabled(db: Session, login: Login, *, disabled: bool) -> Result[None, str]:
    account = _find(db, login)
    if account is None:
        return Err(f"аккаунта {login} нет")
    account.disabled = disabled
    if disabled:
        db.execute(delete(WebSession).where(WebSession.account_id == account.id))
    event = Event.ACCOUNT_DISABLED if disabled else Event.ACCOUNT_ENABLED
    audit.record(db, OPERATOR, event, account.id)
    return Ok(None)


def reset(db: Session, login: Login, now: datetime) -> Result[Invite, str]:
    """A new first-sign-in code. The current account key is erased, its findings stay unreadable."""
    account = _find(db, login)
    if account is None:
        return Err(f"аккаунта {login} нет")
    db.execute(
        update(AccountKey)
        .where(AccountKey.account_id == account.id, AccountKey.retired_at.is_(None))
        .values(retired_at=now, wrapped_secret_key=None)
    )
    jobs.cancel_all(db, account.id, now)
    db.execute(delete(WebSession).where(WebSession.account_id == account.id))
    invite, digest = _new_invite(now)
    account.state = AccountState.INVITED
    account.invite_sha256 = digest
    account.invite_expires_at = invite.expires_at
    account.auth_verifier = None
    account.totp_sealed = None
    account.totp_confirmed = False
    account.totp_last_step = -1
    account.failed_sign_ins = 0
    account.locked_until = None
    audit.record(db, OPERATOR, Event.ACCOUNT_RESET, account.id)
    return Ok(invite)
