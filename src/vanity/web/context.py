"""Everything a request needs, built once at startup and passed explicitly (no module globals)."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from sqlalchemy.orm import Session, sessionmaker

from vanity.config import AppConfig
from vanity.security import RateLimiter
from vanity.web.streams import StreamLimits, StreamSlots

TEMPLATES_DIR: Final = Path(__file__).parent / "templates"
STATIC_DIR: Final = Path(__file__).parent / "static"


def utc_now() -> datetime:
    return datetime.now(UTC)


def make_templates() -> Jinja2Templates:
    environment = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return Jinja2Templates(env=environment)


@dataclass(frozen=True, slots=True)
class Limiters:
    """Per client address. The per-account lock (10 failures → 15 min) lives in the database."""

    sign_in: RateLimiter
    invite: RateLimiter
    # Rule checks start a miner process each: per account.
    rules: RateLimiter


def make_limiters(monotonic: Callable[[], float] = time.monotonic) -> Limiters:
    return Limiters(
        sign_in=RateLimiter(limit=20, window_seconds=60, clock=monotonic),
        invite=RateLimiter(limit=10, window_seconds=600, clock=monotonic),
        rules=RateLimiter(limit=60, window_seconds=60, clock=monotonic),
    )


@dataclass(frozen=True, slots=True)
class AppContext:
    config: AppConfig
    sessions: sessionmaker[Session]
    clock: Callable[[], datetime] = utc_now
    limiters: Limiters = field(default_factory=make_limiters)
    templates: Jinja2Templates = field(default_factory=make_templates)
    streams: StreamSlots = field(default_factory=lambda: StreamSlots(StreamLimits()))
