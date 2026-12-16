"""Found addresses of one account. Ciphertext goes only to that account's browser."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from sqlalchemy import ColumnElement, and_, delete, select, true, update
from sqlalchemy.orm import Session

from vanity.db.models import AccountKey, Finding, Job
from vanity.domain.result import Err, Ok, Result
from vanity.services import audit
from vanity.services.audit import Event

MAX_NOTE: Final = 500
MAX_QUERY: Final = 128
# One request for ciphertext: enough for an export of everything a person keeps here.
MAX_SEALED: Final = 1000
NOT_FOUND: Final = "находка не найдена"


@dataclass(frozen=True, slots=True)
class Filters:
    network: str = ""
    label: str = ""
    query: str = ""  # part of an address, any case


@dataclass(frozen=True, slots=True)
class FindingRow:
    id: int
    network: str
    address_format: str
    address: str
    created_at: datetime
    # False once the key it was sealed to has been erased by a reset: no one can open it.
    readable: bool
    label: str
    note: str
    used: bool


def _filtered(account_id: int, filters: Filters) -> ColumnElement[bool]:
    conditions = [Finding.account_id == account_id]
    if filters.network:
        conditions.append(Finding.network == filters.network)
    if filters.label:
        conditions.append(Job.label == filters.label)
    if filters.query:
        # Only letters and digits reach the pattern: no LIKE wildcards from the person.
        cleaned = "".join(ch for ch in filters.query[:MAX_QUERY] if ch.isalnum())
        conditions.append(Finding.address.ilike(f"%{cleaned}%") if cleaned else true())
    return and_(*conditions)


def for_account(db: Session, account_id: int, filters: Filters | None = None) -> list[FindingRow]:
    rows = db.execute(
        select(Finding, AccountKey.retired_at, Job.label)
        .join(AccountKey, AccountKey.id == Finding.account_key_id)
        .outerjoin(Job, Job.id == Finding.job_id)
        .where(_filtered(account_id, filters or Filters()))
        .order_by(Finding.created_at.desc(), Finding.id.desc())
    ).all()
    return [
        FindingRow(
            id=finding.id,
            network=finding.network,
            address_format=finding.address_format,
            address=finding.address,
            created_at=finding.created_at,
            readable=retired_at is None,
            label=label or "",
            note=finding.note,
            used=finding.used_at is not None,
        )
        for finding, retired_at, label in rows
    ]


def labels(db: Session, account_id: int) -> list[str]:
    return list(
        db.execute(
            select(Job.label)
            .where(Job.account_id == account_id, Job.label != "")
            .distinct()
            .order_by(Job.label)
        ).scalars()
    )


def _own(account_id: int, finding_id: int) -> ColumnElement[bool]:
    return and_(Finding.id == finding_id, Finding.account_id == account_id)


def set_note(db: Session, account_id: int, finding_id: int, note: str) -> Result[None, str]:
    changed = db.execute(
        update(Finding)
        .where(_own(account_id, finding_id))
        .values(note=note.strip()[:MAX_NOTE])
        .returning(Finding.id)
    )
    return Ok(None) if changed.scalar_one_or_none() is not None else Err(NOT_FOUND)


def set_used(
    db: Session, account_id: int, finding_id: int, now: datetime, *, used: bool
) -> Result[None, str]:
    changed = db.execute(
        update(Finding)
        .where(_own(account_id, finding_id))
        .values(used_at=now if used else None)
        .returning(Finding.id)
    )
    return Ok(None) if changed.scalar_one_or_none() is not None else Err(NOT_FOUND)


def remove(
    db: Session,
    account_id: int,
    finding_id: int,
    confirm_address: str,
    actor: str,
    origin: str,
) -> Result[None, str]:
    """Deletes the row and with it the only copy of the sealed key: there is no way back."""
    address = db.execute(
        select(Finding.address).where(_own(account_id, finding_id))
    ).scalar_one_or_none()
    if address is None:
        return Err(NOT_FOUND)
    if confirm_address != address:
        return Err("для удаления нужен адрес этой находки")
    db.execute(delete(Finding).where(_own(account_id, finding_id)))
    audit.record(db, actor, Event.FINDING_DELETED, account_id, origin)
    return Ok(None)


class Purpose(StrEnum):
    SHOW = "show"
    EXPORT = "export"


@dataclass(frozen=True, slots=True)
class Sealed:
    id: int
    network: str
    address_format: str
    address: str
    sealed: bytes
    note: str
    created_at: datetime


def sealed(
    db: Session,
    account_id: int,
    ids: tuple[int, ...],
    purpose: Purpose,
    actor: str,
    origin: str,
) -> list[Sealed]:
    """Ciphertext of the account's own readable findings; the request is in the audit log.

    Opening needs the password, which only the browser has: the log records that someone with
    the session asked, not that a key was seen.
    """
    rows = db.execute(
        select(Finding)
        .join(AccountKey, AccountKey.id == Finding.account_key_id)
        .where(
            Finding.account_id == account_id,
            Finding.id.in_(ids[:MAX_SEALED]),
            AccountKey.retired_at.is_(None),
        )
        .order_by(Finding.id)
    ).scalars()
    found = [
        Sealed(
            id=row.id,
            network=row.network,
            address_format=row.address_format,
            address=row.address,
            sealed=row.sealed_key,
            note=row.note,
            created_at=row.created_at,
        )
        for row in rows
    ]
    event = Event.KEY_SHOWN if purpose is Purpose.SHOW else Event.EXPORTED
    audit.record(db, actor, event, account_id, origin)
    return found
