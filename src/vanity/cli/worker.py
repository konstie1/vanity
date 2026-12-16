"""`vanity-worker`: runs search jobs until SIGTERM, then puts running jobs back in the queue."""

import logging
import os
import signal
import threading
from pathlib import Path
from types import FrameType
from typing import Final

from pydantic import Field
from sqlalchemy.exc import OperationalError

from vanity.config import DatabaseSecrets, DatabaseSettings
from vanity.db.session import engine_for, make_session_factory
from vanity.logs import setup_logging
from vanity.web.context import utc_now
from vanity.worker import POLL_SECONDS, Worker

_log = logging.getLogger("vanity.worker")

# Lowest CPU priority for the worker and the miners it starts: other services on the host come
# first.
NICENESS: Final = 19
RETRY_SECONDS: Final = 5.0
# Touched after every successful poll; the container healthcheck reads its age.
HEARTBEAT: Final = Path("/tmp/worker-alive")  # noqa: S108 - a private tmpfs in the container


class WorkerSettings(DatabaseSettings):
    miner_binary: Path = Field(default=Path("/usr/local/bin/vanity-miner"))


def main() -> int:
    setup_logging()
    settings = WorkerSettings()
    secrets = DatabaseSecrets(_secrets_dir=settings.secrets_dir)  # type: ignore[call-arg]
    if not settings.miner_binary.is_file():
        _log.error("miner binary not found")
        return 1
    os.nice(NICENESS)
    engine = engine_for(settings, secrets.postgres_password)
    worker = Worker(
        sessions=make_session_factory(engine), binary=settings.miner_binary, clock=utc_now
    )
    stopping = threading.Event()

    def on_signal(signum: int, frame: FrameType | None) -> None:
        del signum, frame
        stopping.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        worker.recover()
        _log.info("worker started")
        while not stopping.wait(POLL_SECONDS):
            try:
                worker.tick()
                HEARTBEAT.touch()
            except OperationalError:
                # The database is away (restart, network): miners keep going, the next tick
                # writes what they reported meanwhile.
                _log.warning("database unavailable, retrying")
                stopping.wait(RETRY_SECONDS)
    finally:
        worker.shutdown()
        engine.dispose()
        _log.info("worker stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
