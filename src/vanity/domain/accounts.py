"""Pure account rules: login names, first-sign-in codes, the sign-in lock. No I/O, no clock."""

import base64
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final, NewType

from vanity.domain.result import Err, Ok, Result

Login = NewType("Login", str)
AccountId = NewType("AccountId", int)

LOGIN_PATTERN: Final = re.compile(r"[a-z][a-z0-9_-]{2,31}")
INVITE_BYTES: Final = 20  # 160 bits
INVITE_TTL: Final = timedelta(hours=24)
INVITE_GROUP: Final = 4
MAX_FAILED_SIGN_INS: Final = 10
LOCK_DURATION: Final = timedelta(minutes=15)
_INVITE_LENGTH: Final = 32  # base32 of 20 bytes, no padding
_INVITE_ALPHABET: Final = re.compile(r"[A-Z2-7]{32}")


class AccountState(StrEnum):
    INVITED = "invited"  # waiting for the first sign-in with a one-time code
    ENROLLING = "enrolling"  # code accepted; TOTP and password not finished yet
    ACTIVE = "active"


def parse_login(raw: str) -> Result[Login, str]:
    candidate = raw.strip()
    if LOGIN_PATTERN.fullmatch(candidate) is None:
        return Err("логин: 3–32 символа, латиница в нижнем регистре, цифры, «_» и «-», с буквы")
    return Ok(Login(candidate))


def format_invite(raw: bytes) -> str:
    """A code the operator can read aloud: base32 in groups of four."""
    text = base64.b32encode(raw).decode("ascii").rstrip("=")
    return "-".join(text[i : i + INVITE_GROUP] for i in range(0, len(text), INVITE_GROUP))


def parse_invite(raw: str) -> Result[str, str]:
    """The canonical form of a typed code: dashes and spaces dropped, upper case."""
    compact = re.sub(r"[\s-]", "", raw).upper()
    if len(compact) != _INVITE_LENGTH or _INVITE_ALPHABET.fullmatch(compact) is None:
        return Err("код не похож на код первого входа")
    return Ok(compact)


@dataclass(frozen=True, slots=True)
class SignInGuard:
    """Consecutive failed sign-ins and the lock they caused."""

    failed: int
    locked_until: datetime | None

    def locked(self, now: datetime) -> bool:
        return self.locked_until is not None and now < self.locked_until

    def after_failure(self, now: datetime) -> "SignInGuard":
        failed = self.failed + 1
        if failed >= MAX_FAILED_SIGN_INS:
            return SignInGuard(failed=0, locked_until=now + LOCK_DURATION)
        return SignInGuard(failed=failed, locked_until=self.locked_until)

    @staticmethod
    def cleared() -> "SignInGuard":
        return SignInGuard(failed=0, locked_until=None)

    def just_locked(self, before: "SignInGuard") -> bool:
        return self.locked_until is not None and self.locked_until != before.locked_until
