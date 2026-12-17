"""The audit log: who did what to which account, from where. Never keys, codes or passwords."""

from enum import StrEnum

from sqlalchemy.orm import Session

from vanity.db.models import AuditLog


class Event(StrEnum):
    ACCOUNT_CREATED = "account_created"
    ACCOUNT_DISABLED = "account_disabled"
    ACCOUNT_ENABLED = "account_enabled"
    ACCOUNT_RESET = "account_reset"
    INVITE_ACCEPTED = "invite_accepted"
    INVITE_REFUSED = "invite_refused"
    TOTP_CONFIRMED = "totp_confirmed"
    ENROLLED = "enrolled"
    SIGN_IN = "sign_in"
    SIGN_IN_FAILED = "sign_in_failed"
    SIGN_IN_LOCKED = "sign_in_locked"  # the attempt that caused the lock
    SIGN_IN_WHILE_LOCKED = "sign_in_while_locked"
    SIGN_IN_RATE_LIMITED = "sign_in_rate_limited"
    SIGN_OUT = "sign_out"
    PASSWORD_CHANGED = "password_changed"  # noqa: S105 — an event name
    PASSWORD_CHANGE_FAILED = "password_change_failed"  # noqa: S105 — an event name
    KEY_SHOWN = "key_shown"
    EXPORTED = "exported"
    FINDING_DELETED = "finding_deleted"
    # account.sh: listing the accounts, and a change it refused (unknown login, no confirmation).
    ACCOUNTS_LISTED = "accounts_listed"
    ACCOUNT_CHANGE_REFUSED = "account_change_refused"


OPERATOR = "operator"


def record(
    db: Session,
    actor: str,
    event: Event,
    account_id: int | None = None,
    origin: str = "",
) -> None:
    db.add(AuditLog(actor=actor[:64], event=event.value, account_id=account_id, origin=origin[:64]))
    db.flush()
