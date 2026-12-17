"""The miner worker against the real `vanity-miner` binary and the database, with the miner role,
and that no found key reaches a log.

Each test keeps the 4-thread limit and the miners inherit this process's lowest CPU priority.
Account keys are generated here; the sealed findings are opened only to check their size.
"""

import base64
import logging
import os
import shutil
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from nacl.public import PrivateKey, SealedBox
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session, sessionmaker

from vanity.db.models import Account, AccountKey, Finding, Job, MinerSample
from vanity.db.session import make_session_factory
from vanity.domain.accounts import AccountState
from vanity.domain.jobs import MAX_THREADS, JobState, Priority
from vanity.worker import Worker

BINARY = shutil.which("vanity-miner")
pytestmark = pytest.mark.skipif(BINARY is None, reason="vanity-miner is not installed")
EASY: dict[str, object] = {
    "format": "eth",
    "case_sensitive": False,
    "patterns": [{"kind": "suffix", "text": "a"}],
}
# About 10^12 tries: never found while a test runs.
ENDLESS: dict[str, object] = {
    "format": "eth",
    "case_sensitive": False,
    "patterns": [{"kind": "prefix", "text": "0x0123456789"}],
}


@pytest.fixture(scope="module", autouse=True)
def lowest_priority() -> None:
    os.nice(19 - os.nice(0))


@pytest.fixture
def miner_sessions(miner_engine: Engine, sessions: sessionmaker[Session]) -> sessionmaker[Session]:
    del sessions  # cleaned tables
    return make_session_factory(miner_engine)


@pytest.fixture
def secret() -> PrivateKey:
    return PrivateKey.generate()


@pytest.fixture
def key_id(owner_sessions: sessionmaker[Session], secret: PrivateKey) -> int:
    now = datetime.now(UTC)
    with owner_sessions() as db, db.begin():
        account = Account(
            login="alice",
            state=AccountState.ACTIVE,
            created_at=now,
            auth_verifier=b"\x01" * 32,
            totp_sealed=b"sealed",
            totp_confirmed=True,
        )
        db.add(account)
        db.flush()
        key = AccountKey(
            account_id=account.id,
            public_key=bytes(secret.public_key),
            wrapped_secret_key=b"\x01" + b"\x00" * 72,
            kdf_salt=b"\x03" * 16,
            kdf_opslimit=3,
            kdf_memlimit=256 * 1024 * 1024,
            created_at=now,
        )
        db.add(key)
        db.flush()
        return key.id


@pytest.fixture
def worker(miner_sessions: sessionmaker[Session]) -> Iterator[Worker]:
    assert BINARY is not None
    worker = Worker(sessions=miner_sessions, binary=Path(BINARY), clock=lambda: datetime.now(UTC))
    yield worker
    worker.shutdown()


type NewJob = Callable[..., int]


@pytest.fixture
def new_job(sessions: sessionmaker[Session], key_id: int) -> NewJob:
    """A job as the web would create it (with the application's role)."""

    def create(
        rule: dict[str, object] = ENDLESS,
        wanted: int = 1,
        priority: Priority = Priority.NORMAL,
        time_limit: int = 3600,
    ) -> int:
        now = datetime.now(UTC)
        with sessions() as db, db.begin():
            owner = db.execute(select(AccountKey.account_id).where(AccountKey.id == key_id))
            job = Job(
                account_id=owner.scalar_one(),
                account_key_id=key_id,
                address_format=str(rule["format"]),
                rule=rule,
                probability=1e-12,
                encodes_every_key=True,
                wanted=wanted,
                priority=priority,
                time_limit_seconds=time_limit,
                state=JobState.QUEUED,
                created_at=now,
                updated_at=now,
            )
            db.add(job)
            db.flush()
            return job.id

    return create


def job_row(sessions: sessionmaker[Session], job_id: int) -> Job:
    with sessions() as db:
        return db.execute(select(Job).where(Job.id == job_id)).scalar_one()


def run_until(worker: Worker, done: Callable[[], bool], seconds: float = 30.0) -> float:
    started = time.monotonic()
    while not done():
        assert time.monotonic() - started < seconds, "timed out"
        worker.tick()
        assert sum(run.threads for run in worker.running.values()) <= MAX_THREADS
        time.sleep(0.05)
    return time.monotonic() - started


def test_finds_and_seals(
    worker: Worker, new_job: NewJob, sessions: sessionmaker[Session], secret: PrivateKey
) -> None:
    job_id = new_job(EASY, wanted=3)
    run_until(worker, lambda: job_row(sessions, job_id).state == JobState.DONE)
    run_until(worker, lambda: not worker.running)
    job = job_row(sessions, job_id)
    assert (job.found, job.threads, job.error) == (3, 0, None)
    assert job.started_at is not None
    assert job.finished_at is not None
    with sessions() as db:
        findings = db.execute(select(Finding).where(Finding.job_id == job_id)).scalars().all()
    assert len(findings) == 3
    for finding in findings:
        assert finding.address.lower().endswith("a")
        assert finding.address_format == "eth"
        assert finding.network == "eth"
        # version, kind, 32-byte key, then the address: the envelope names its own address.
        opened = SealedBox(secret).decrypt(finding.sealed_key)
        assert opened[34:].decode() == finding.address


def test_cancel_stops_within_two_seconds(
    worker: Worker, new_job: NewJob, sessions: sessionmaker[Session]
) -> None:
    job_id = new_job()
    run_until(worker, lambda: job_row(sessions, job_id).state == JobState.RUNNING)
    with sessions() as db, db.begin():
        db.execute(
            update(Job)
            .where(Job.id == job_id)
            .values(state=JobState.CANCELLED, finished_at=datetime.now(UTC))
        )
    elapsed = run_until(worker, lambda: not worker.running, seconds=2.0)
    assert elapsed < 2.0
    job = job_row(sessions, job_id)
    assert (job.state, job.threads) == (JobState.CANCELLED, 0)
    assert job.keys_tested > 0


def test_pause_and_resume(worker: Worker, new_job: NewJob, sessions: sessionmaker[Session]) -> None:
    job_id = new_job()
    run_until(worker, lambda: job_row(sessions, job_id).state == JobState.RUNNING)
    with sessions() as db, db.begin():
        db.execute(update(Job).where(Job.id == job_id).values(state=JobState.PAUSED))
    run_until(worker, lambda: not worker.running)
    assert job_row(sessions, job_id).state == JobState.PAUSED
    with sessions() as db, db.begin():
        db.execute(update(Job).where(Job.id == job_id).values(state=JobState.QUEUED))
    run_until(worker, lambda: job_row(sessions, job_id).state == JobState.RUNNING)


def test_threads_are_shared_by_priority(
    worker: Worker, new_job: NewJob, sessions: sessionmaker[Session]
) -> None:
    first = new_job()
    run_until(worker, lambda: job_row(sessions, first).threads == MAX_THREADS)
    second = new_job()
    run_until(worker, lambda: job_row(sessions, second).threads == 2)
    run_until(worker, lambda: job_row(sessions, first).threads == 2)
    low = [new_job(priority=Priority.LOW) for _ in range(2)]
    urgent = new_job(priority=Priority.HIGH)
    # Five jobs, four threads: one each by priority, then age; the newest low one waits.
    run_until(worker, lambda: job_row(sessions, urgent).threads == 1)
    run_until(worker, lambda: job_row(sessions, low[1]).state == JobState.QUEUED)
    for job_id in (first, second, low[0], urgent):
        run_until(worker, lambda job_id=job_id: job_row(sessions, job_id).threads == 1)


def test_time_limit(
    worker: Worker,
    new_job: NewJob,
    sessions: sessionmaker[Session],
    owner_sessions: sessionmaker[Session],
) -> None:
    job_id = new_job(time_limit=60)
    with owner_sessions() as db, db.begin():
        db.execute(update(Job).where(Job.id == job_id).values(run_seconds=58.5))
    run_until(worker, lambda: job_row(sessions, job_id).state == JobState.EXPIRED, seconds=10)
    run_until(worker, lambda: not worker.running)
    assert job_row(sessions, job_id).finished_at is not None


def test_restart_requeues(
    worker: Worker,
    new_job: NewJob,
    sessions: sessionmaker[Session],
    miner_sessions: sessionmaker[Session],
) -> None:
    job_id = new_job()
    run_until(worker, lambda: job_row(sessions, job_id).state == JobState.RUNNING)
    for run in worker.running.values():
        run.process.kill()  # as if the worker's container died
    worker.running.clear()
    restarted = Worker(sessions=miner_sessions, binary=worker.binary, clock=worker.clock)
    restarted.recover()
    assert job_row(sessions, job_id).state == JobState.QUEUED
    try:
        run_until(restarted, lambda: job_row(sessions, job_id).state == JobState.RUNNING)
    finally:
        restarted.shutdown()
    assert job_row(sessions, job_id).state == JobState.QUEUED


def test_miner_role_cannot_touch_the_rule(
    miner_sessions: sessionmaker[Session], new_job: NewJob
) -> None:
    job_id = new_job()
    with pytest.raises(Exception, match="permission denied"), miner_sessions.begin() as db:
        db.execute(update(Job).where(Job.id == job_id).values(wanted=5))
    with pytest.raises(Exception, match="permission denied"), miner_sessions.begin() as db:
        db.execute(select(AccountKey.wrapped_secret_key))
    with pytest.raises(Exception, match="permission denied"), miner_sessions.begin() as db:
        db.execute(select(Account.login))


def test_best_partial_match_and_samples(
    worker: Worker,
    new_job: NewJob,
    sessions: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("vanity.worker.SAMPLE_SECONDS", 1.0)
    job_id = new_job()
    run_until(worker, lambda: job_row(sessions, job_id).best_matched >= 2, seconds=20.0)
    job = job_row(sessions, job_id)
    assert job.best_total == 10
    assert job.best_address.lower().startswith("0x0")
    with sessions() as db:
        samples = db.execute(select(MinerSample).where(MinerSample.job_id == job_id)).scalars()
        rows = list(samples)
    assert rows
    assert all(row.threads == MAX_THREADS and row.network == "eth" for row in rows)
    assert all(row.keys_per_second >= 0 for row in rows)
    assert any(row.keys_per_second > 0 for row in rows)
    # CPU use is measured from the second sample of a miner on.
    assert any(row.cpu_percent is not None and row.cpu_percent > 0 for row in rows) or len(rows) < 2


# ---- no found key ever reaches a log: real miner, real worker, every curve and key kind; the
# known keys are searched for, in every encoding they could be written in, in everything the
# run printed (our logs and the miner's own stdout/stderr, captured at the descriptor level).

RULES: dict[str, dict[str, Any]] = {
    "eth": EASY,
    "btc-p2pkh": {
        "format": "btc-p2pkh",
        "case_sensitive": False,
        "patterns": [{"kind": "contains", "text": "ab"}],
    },
    "tor": {
        "format": "tor",
        "case_sensitive": False,
        "patterns": [{"kind": "prefix", "text": "a"}],
    },
    "sol": {
        "format": "sol",
        "case_sensitive": False,
        "patterns": [{"kind": "contains", "text": "a"}],
    },
    "xmr": {
        "format": "xmr",
        "case_sensitive": False,
        "patterns": [{"kind": "prefix", "text": "44"}],
    },
}


def encodings(key: bytes) -> list[str]:
    """Ways a key could appear in text; parts of a 64-byte key are searched for on their own."""
    pieces = [key, *([key[:32], key[32:]] if len(key) == 64 else [])]
    forms: list[str] = []
    for piece in pieces:
        forms += [
            piece.hex(),
            piece.hex().upper(),
            base64.b64encode(piece).decode(),
            base64.urlsafe_b64encode(piece).decode().rstrip("="),
            str(list(piece))[1:-1],  # a byte list as JSON or Rust Debug would print it
            str(int.from_bytes(piece, "big")),
        ]
    return forms


@pytest.mark.parametrize("address_format", list(RULES))
def test_found_keys_never_appear_in_logs(
    address_format: str,
    *,
    worker: Worker,
    new_job: NewJob,
    sessions: sessionmaker[Session],
    secret: PrivateKey,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    job_id = new_job(RULES[address_format], wanted=2)
    run_until(worker, lambda: job_row(sessions, job_id).state == JobState.DONE, seconds=120.0)
    run_until(worker, lambda: not worker.running)
    with sessions() as db:
        sealed = db.execute(select(Finding.sealed_key).where(Finding.job_id == job_id)).scalars()
        # version, kind, key, address: the key is the bytes between kind and address.
        opened = [SealedBox(secret).decrypt(box) for box in sealed]
    keys = [plain[2 : 2 + (64 if plain[1] in {3, 4} else 32)] for plain in opened]
    assert len(keys) == 2
    printed = capfd.readouterr()
    everything = f"{caplog.text}\n{printed.out}\n{printed.err}"
    assert caplog.records, "the run logged nothing: the search would prove nothing"
    for key in keys:
        for form in encodings(key):
            assert form not in everything
