"""Token, CSRF, TOTP, rate-limit and at-rest encryption primitives. No I/O; time is passed in."""

import base64
import hashlib
import hmac
import secrets
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
    crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
)
from nacl.encoding import RawEncoder
from nacl.exceptions import CryptoError
from nacl.hash import blake2b
from pyotp.totp import TOTP

TOTP_PERIOD: Final = 30
TOTP_DIGITS: Final = 6
TOTP_SEED_BYTES: Final = 20
MAX_TOKEN_LENGTH: Final = 128
SALT_BYTES: Final = 16
_TOTP_AAD: Final = b"vanity/totp-seed/v1:"


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def csrf_token(session_token: str, key: str) -> str:
    return hmac.new(key.encode(), b"csrf:" + session_token.encode(), hashlib.sha256).hexdigest()


def csrf_valid(session_token: str, key: str, presented: str) -> bool:
    return hmac.compare_digest(csrf_token(session_token, key), presented)


def _subkey(data_key: str, purpose: bytes) -> bytes:
    """Independent 32-byte keys from the one `data_key` secret (keyed, personalised BLAKE2b)."""
    return blake2b(
        b"",
        digest_size=32,
        key=hashlib.sha256(data_key.encode()).digest(),
        person=purpose.ljust(16, b"\0"),
        encoder=RawEncoder,
    )


def seal_totp_seed(data_key: str, account_id: int, seed: str) -> bytes:
    """nonce ‖ XChaCha20-Poly1305(seed), bound to the account by the associated data."""
    nonce = secrets.token_bytes(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
    sealed = crypto_aead_xchacha20poly1305_ietf_encrypt(
        seed.encode(),
        _TOTP_AAD + str(account_id).encode(),
        nonce,
        _subkey(data_key, b"vanity-totp"),
    )
    return nonce + sealed


def open_totp_seed(data_key: str, account_id: int, sealed: bytes) -> str | None:
    nonce = sealed[:crypto_aead_xchacha20poly1305_ietf_NPUBBYTES]
    body = sealed[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES:]
    try:
        plain = crypto_aead_xchacha20poly1305_ietf_decrypt(
            body, _TOTP_AAD + str(account_id).encode(), nonce, _subkey(data_key, b"vanity-totp")
        )
    except CryptoError:
        return None
    return plain.decode()


def stand_in_salt(data_key: str, login: str) -> bytes:
    """What an unknown login gets instead of a real salt: stable, and unrelated to real ones."""
    digest = hmac.new(_subkey(data_key, b"vanity-salt"), login.encode(), "sha256").digest()
    return digest[:SALT_BYTES]


def new_totp_seed() -> str:
    return base64.b32encode(secrets.token_bytes(TOTP_SEED_BYTES)).decode("ascii")


def totp_uri(seed: str, login: str) -> str:
    return TOTP(seed, digits=TOTP_DIGITS, interval=TOTP_PERIOD).provisioning_uri(
        name=login, issuer_name="vanity"
    )


def totp_match_step(seed: str, code: str, now_unix: float, window: int = 1) -> int | None:
    """The time step the code belongs to, or None. Caller rejects steps <= the last accepted one."""
    code = code.strip()
    if len(code) != TOTP_DIGITS or not code.isdigit():
        return None
    totp = TOTP(seed, digits=TOTP_DIGITS, interval=TOTP_PERIOD)
    current = int(now_unix // TOTP_PERIOD)
    matched: int | None = None
    # Check every candidate without early exit so timing does not reveal which offset matched.
    for step in range(current - window, current + window + 1):
        if hmac.compare_digest(totp.at(step * TOTP_PERIOD), code):
            matched = step
    return matched


@dataclass(slots=True)
class RateLimiter:
    """Sliding-window limiter per key. In-process: the app runs as a single worker."""

    limit: int
    window_seconds: float
    clock: Callable[[], float]
    _hits: dict[str, deque[float]] = field(default_factory=dict[str, deque[float]])
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def allow(self, key: str) -> bool:
        now = self.clock()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - self.window_seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            if len(self._hits) > 10_000:  # noqa: PLR2004 — bound memory under key flooding
                self._hits = {
                    k: v for k, v in self._hits.items() if v and v[-1] > now - self.window_seconds
                }
            return True
