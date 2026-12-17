"""Server-sent events for the live pages.

A stream polls a snapshot every couple of seconds and sends it only when it changed, with a
comment line now and then so proxies keep the connection. Every poll checks the session again:
a signed-out or expired session ends the stream. A stream lives a few minutes at most (the
browser's EventSource reconnects by itself), and an account holds only a few at once; leases
expire on their own, so a stream that never started cannot hold a slot for ever.
"""

import asyncio
import json
import secrets
import threading
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Final

from starlette.concurrency import run_in_threadpool

# Returned by a snapshot function when the stream has nothing more to show (session or job gone).
GONE: Final = None
type Snapshot = dict[str, object] | None


@dataclass(frozen=True, slots=True)
class StreamLimits:
    poll_seconds: float = 2.0
    heartbeat_seconds: float = 15.0
    lifetime_seconds: float = 300.0
    per_account: int = 4
    # uvicorn serves at most 100 connections (cli/admin.py): streams leave most of them to pages.
    total: int = 32
    reconnect_milliseconds: int = 3000


@dataclass(slots=True)
class StreamSlots:
    """Open streams per account. In-process: the app runs as a single worker."""

    limits: StreamLimits
    clock: Callable[[], float] = time.monotonic
    _leases: dict[str, tuple[int, float]] = field(default_factory=dict[str, tuple[int, float]])
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def acquire(self, account_id: int) -> str | None:
        now = self.clock()
        # A lease outlives its stream by a margin; past that it is a leak and is dropped.
        expires = now + self.limits.lifetime_seconds + 60
        with self._lock:
            self._leases = {k: v for k, v in self._leases.items() if v[1] > now}
            own = sum(1 for owner, _ in self._leases.values() if owner == account_id)
            if own >= self.limits.per_account or len(self._leases) >= self.limits.total:
                return None
            lease = secrets.token_hex(8)
            self._leases[lease] = (account_id, expires)
            return lease

    def release(self, lease: str) -> None:
        with self._lock:
            self._leases.pop(lease, None)


def _event(name: str, payload: str) -> bytes:
    # json.dumps never emits a newline, so one data line carries the whole payload.
    return f"event: {name}\ndata: {payload}\n\n".encode()


async def stream(
    name: str,
    snapshot: Callable[[], Snapshot],
    slots: StreamSlots,
    lease: str,
    clock: Callable[[], float] = time.monotonic,
) -> AsyncIterator[bytes]:
    limits = slots.limits
    started = clock()
    sent_at = started
    last = ""
    try:
        yield f"retry: {limits.reconnect_milliseconds}\n\n".encode()
        while True:
            current = await run_in_threadpool(snapshot)
            now = clock()
            if current is GONE:
                yield _event("end", "{}")
                return
            payload = json.dumps(current, ensure_ascii=False, separators=(",", ":"))
            if payload != last:
                yield _event(name, payload)
                last, sent_at = payload, now
            elif now - sent_at >= limits.heartbeat_seconds:
                yield b": ping\n\n"
                sent_at = now
            if now - started >= limits.lifetime_seconds:
                return
            await asyncio.sleep(limits.poll_seconds)
    finally:
        slots.release(lease)
