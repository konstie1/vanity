"""The miner worker: runs search jobs from the database on at most 4 threads in total.

It polls the job table a few times a second: the web only changes rows (new job, pause, cancel),
and this process reacts within a poll. Every miner is a child `vanity-miner run`; a new thread
share or a restart starts it again from fresh random points, which loses nothing.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from vanity.db.models import AccountKey, Finding, Job, MinerSample
from vanity.domain.jobs import (
    ACTIVE,
    AddressFormat,
    JobState,
    Priority,
    Waiting,
    changes,
    expired,
    parse_format,
    share_threads,
)
from vanity.domain.result import Err, Ok
from vanity.miner import Best, Broken, Finished, Hit, MinerJob, MinerProcess, Progress

_log = logging.getLogger("vanity.worker")

POLL_SECONDS: Final = 0.25
FLUSH_SECONDS: Final = 2.0
STOP_GRACE_SECONDS: Final = 5.0
# A miner's first seconds include thread start-up; its speed is measured after that.
WARM_UP_SECONDS: Final = 3.0
# Weight of a new measurement in the stored speed.
SPEED_WEIGHT: Final = 0.2
# Live views: one speed and CPU sample per running job this often, kept this long.
SAMPLE_SECONDS: Final = 10.0
SAMPLES_KEPT: Final = timedelta(hours=2)
_ACTIVE_STATES: Final = tuple(state.value for state in ACTIVE)


@dataclass(frozen=True, slots=True)
class JobInfo:
    """What the worker needs to run a job and to store its findings."""

    job_id: int
    account_id: int
    account_key_id: int
    public_key: bytes
    address_format: AddressFormat
    rule: object
    encodes_every_key: bool
    remaining: int
    # The job's stored best partial match, as (share, matched); a new one must beat it.
    stored_best: tuple[float, int]


@dataclass(slots=True)
class Running:
    info: JobInfo
    process: MinerProcess
    threads: int
    started: float
    keys: int = 0
    flushed_keys: int = 0
    flushed_at: float = 0.0
    stopping_since: float | None = None
    # The state the job ends in once the miner exits; None: back to the queue, or left as the
    # web set it (paused, cancelled).
    outcome: JobState | None = None
    error: str | None = None
    finished: bool = False
    # Findings read from the miner but not yet in the database (it may be away for a while).
    unsaved: list[Hit] = field(default_factory=list[Hit])
    best: Best | None = None
    sampled_at: float = 0.0
    sampled_keys: int = 0
    sampled_cpu: float | None = None


@dataclass(slots=True)
class Worker:
    sessions: sessionmaker[Session]
    binary: Path
    clock: Callable[[], datetime]
    monotonic: Callable[[], float] = time.monotonic
    running: dict[int, Running] = field(default_factory=dict[int, Running])

    def recover(self) -> None:
        """After a restart nothing runs: every running job goes back to the queue."""
        with self.sessions.begin() as session:
            session.execute(
                update(Job)
                .where(Job.state == JobState.RUNNING)
                .values(state=JobState.QUEUED, threads=0, updated_at=self.clock())
            )

    def tick(self) -> None:
        now = self.monotonic()
        for job_id, run in list(self.running.items()):
            self._collect(run)
            self._save(run)
            self._flush(run, now)
            self._sample(run, now)
            if run.stopping_since is not None and run.process.exited():
                self._finish(run)
                del self.running[job_id]
            elif run.stopping_since is not None and now - run.stopping_since > STOP_GRACE_SECONDS:
                _log.warning("miner did not stop, killed", extra={"job_id": job_id})
                run.process.kill()
        self._schedule(now)

    def shutdown(self) -> None:
        """Stop every miner and put its job back in the queue."""
        now = self.monotonic()
        for run in self.running.values():
            self._stop(run, now, None)
        deadline = now + STOP_GRACE_SECONDS
        while self.running and self.monotonic() < deadline:
            self.tick_stopping()
            time.sleep(0.05)
        for run in self.running.values():
            run.process.kill()
            self._collect(run)
            self._save(run)
            self._finish(run)
        self.running.clear()

    def tick_stopping(self) -> None:
        now = self.monotonic()
        for job_id, run in list(self.running.items()):
            self._collect(run)
            self._save(run)
            self._flush(run, now)
            if run.process.exited():
                self._finish(run)
                del self.running[job_id]

    # --- miners ---

    def _stop(self, run: Running, now: float, outcome: JobState | None) -> None:
        if run.stopping_since is None:
            run.stopping_since = now
            run.outcome = outcome
            run.process.stop()

    def _collect(self, run: Running) -> None:
        for event in run.process.events():
            match event:
                case Progress(keys=keys, best=best):
                    run.keys = max(run.keys, keys)
                    if best is not None and (run.best is None or best.share > run.best.share):
                        run.best = best
                case Hit():
                    run.unsaved.append(event)
                case Finished(event="done"):
                    run.finished = True
                    run.stopping_since = run.stopping_since or self.monotonic()
                    run.outcome = JobState.DONE
                case Finished():
                    run.finished = True
                    run.stopping_since = run.stopping_since or self.monotonic()
                case Broken(reason=reason):
                    _log.error("miner failed", extra={"job_id": run.info.job_id, "reason": reason})
                    run.stopping_since = run.stopping_since or self.monotonic()
                    run.outcome = JobState.FAILED
                    run.error = "miner_output"
                    run.process.kill()

    def _save(self, run: Running) -> None:
        """Findings go to the database in one transaction; on failure they stay for the next."""
        if not run.unsaved:
            return
        info = run.info
        now = self.clock()
        with self.sessions.begin() as session:
            for hit in run.unsaved:
                session.add(
                    Finding(
                        account_id=info.account_id,
                        account_key_id=info.account_key_id,
                        network=info.address_format.network.value,
                        address_format=info.address_format.name_in_miner,
                        address=hit.address,
                        sealed_key=bytes.fromhex(hit.sealed),
                        created_at=now,
                        job_id=info.job_id,
                    )
                )
            session.execute(
                update(Job)
                .where(Job.id == info.job_id)
                .values(found=func.least(Job.found + len(run.unsaved), Job.wanted), updated_at=now)
            )
        _log.info("addresses found", extra={"job_id": info.job_id, "count": len(run.unsaved)})
        run.unsaved.clear()

    def _flush(self, run: Running, now: float) -> None:
        since = now - (run.flushed_at or run.started)
        if since < FLUSH_SECONDS and run.stopping_since is None:
            return
        keys = run.keys - run.flushed_keys
        if keys <= 0 and since < FLUSH_SECONDS:
            return
        best = run.best if run.best and run.best.share > run.info.stored_best else None
        with self.sessions.begin() as session:
            session.execute(
                update(Job)
                .where(Job.id == run.info.job_id)
                .values(
                    keys_tested=Job.keys_tested + keys,
                    run_seconds=Job.run_seconds + since,
                    updated_at=self.clock(),
                    **(
                        {
                            "best_matched": best.matched,
                            "best_total": best.total,
                            "best_address": best.address,
                        }
                        if best
                        else {}
                    ),
                )
            )
            if (
                keys > 0
                and run.stopping_since is None
                and run.flushed_at - run.started >= WARM_UP_SECONDS
            ):
                self._record_speed(session, run, keys / since / run.threads)
        if best:
            run.info = replace(run.info, stored_best=best.share)
        run.flushed_keys = run.keys
        run.flushed_at = now

    def _sample(self, run: Running, now: float) -> None:
        """Speed and CPU use of one running miner over the last SAMPLE_SECONDS, for the live
        views; samples older than SAMPLES_KEPT go."""
        since = now - (run.sampled_at or run.started)
        if since < SAMPLE_SECONDS or run.stopping_since is not None:
            return
        cpu = run.process.cpu_seconds()
        cpu_percent = (
            None
            if cpu is None or run.sampled_cpu is None
            else max(0.0, (cpu - run.sampled_cpu) / since * 100)
        )
        moment = self.clock()
        with self.sessions.begin() as session:
            session.add(
                MinerSample(
                    at=moment,
                    job_id=run.info.job_id,
                    address_format=run.info.address_format.name_in_miner,
                    network=run.info.address_format.network.value,
                    threads=run.threads,
                    keys_per_second=max(0, run.keys - run.sampled_keys) / since,
                    cpu_percent=None if cpu_percent is None else min(cpu_percent, 1000.0),
                )
            )
            session.execute(delete(MinerSample).where(MinerSample.at < moment - SAMPLES_KEPT))
        run.sampled_at = now
        run.sampled_keys = run.keys
        run.sampled_cpu = cpu

    def _record_speed(self, session: Session, run: Running, keys_per_second: float) -> None:
        session.execute(
            text(
                "INSERT INTO miner_speed (address_format, encodes_every_key, keys_per_second, "
                "measured_at) VALUES (:format, :every, :speed, :at) "
                "ON CONFLICT (address_format, encodes_every_key) DO UPDATE SET "
                "keys_per_second = miner_speed.keys_per_second * (1 - :weight) "
                "+ EXCLUDED.keys_per_second * :weight, measured_at = EXCLUDED.measured_at"
            ),
            {
                "format": run.info.address_format.name_in_miner,
                "every": run.info.encodes_every_key,
                "speed": keys_per_second,
                "at": self.clock(),
                "weight": SPEED_WEIGHT,
            },
        )

    def _finish(self, run: Running) -> None:
        now = self.clock()
        job = Job.id == run.info.job_id
        with self.sessions.begin() as session:
            session.execute(update(Job).where(job).values(threads=0, updated_at=now))
            # Only a job still active is moved: a pause or cancel from the web stays as it is.
            still_active = Job.state.in_(_ACTIVE_STATES)
            match run.outcome:
                case JobState.DONE | JobState.EXPIRED | JobState.FAILED as state:
                    session.execute(
                        update(Job)
                        .where(job, still_active)
                        .values(state=state, error=run.error, finished_at=now)
                    )
                case _:
                    session.execute(
                        update(Job).where(job, still_active).values(state=JobState.QUEUED)
                    )

    # --- scheduling ---

    def _schedule(self, now: float) -> None:
        with self.sessions.begin() as session:
            rows = session.execute(
                select(Job, AccountKey.public_key, AccountKey.retired_at)
                .join(AccountKey, AccountKey.id == Job.account_key_id)
                .where(Job.state.in_(_ACTIVE_STATES))
            ).all()
            jobs = {row[0].id: (row[0], row[1], row[2]) for row in rows}
            closing = self._close_finished_jobs(session, jobs)
        for job_id in closing:
            jobs.pop(job_id, None)
        for job_id, run in self.running.items():
            if job_id not in jobs:
                self._stop(run, now, None)  # paused or cancelled from the web
            else:
                job = jobs[job_id][0]
                if expired(self._run_seconds(job, run, now), job.time_limit_seconds):
                    self._stop(run, now, JobState.EXPIRED)
        waiting = [
            Waiting(job_id=job.id, priority=Priority(job.priority), order=job.id)
            for job, _, _ in jobs.values()
        ]
        plan = share_threads(waiting)
        live = {
            job_id: run.threads
            for job_id, run in self.running.items()
            if run.stopping_since is None
        }
        wanted = changes(plan, live)
        for job_id in wanted.stop:
            self._stop(self.running[job_id], now, None)
        # A new miner starts only when every stopped one has exited, so that no more than 4
        # threads ever run at once.
        if any(run.stopping_since is not None for run in self.running.values()):
            return
        for job_id, threads in wanted.start.items():
            if job_id in self.running:  # stopping; starts again once it has exited
                continue
            job, public_key, _ = jobs[job_id]
            self._start(job, public_key, threads, now)

    def _close_finished_jobs(
        self, session: Session, jobs: dict[int, tuple[Job, bytes, datetime | None]]
    ) -> list[int]:
        """Jobs that must end without a miner: expired in the queue, all found, key retired."""
        now = self.clock()
        closing: list[int] = []
        for job_id, (job, _, retired_at) in jobs.items():
            if job_id in self.running:
                continue
            outcome: tuple[JobState, str | None] | None = None
            if job.found >= job.wanted:
                outcome = (JobState.DONE, None)
            elif retired_at is not None:
                outcome = (JobState.FAILED, "key_retired")
            elif expired(job.run_seconds, job.time_limit_seconds):
                outcome = (JobState.EXPIRED, None)
            if outcome is not None:
                state, error = outcome
                session.execute(
                    update(Job)
                    .where(Job.id == job_id, Job.state.in_(_ACTIVE_STATES))
                    .values(state=state, error=error, threads=0, finished_at=now, updated_at=now)
                )
                closing.append(job_id)
        return closing

    def _run_seconds(self, job: Job, run: Running, now: float) -> float:
        return job.run_seconds + (now - (run.flushed_at or run.started))

    def _start(self, job: Job, public_key: bytes, threads: int, now: float) -> None:
        match parse_format(job.address_format):
            case Ok(address_format):
                pass
            case Err():  # the table's CHECK allows only known formats; a bug if reached
                msg = f"job {job.id}: unknown address format"
                raise RuntimeError(msg)
        info = JobInfo(
            job_id=job.id,
            account_id=job.account_id,
            account_key_id=job.account_key_id,
            public_key=public_key,
            address_format=address_format,
            rule=job.rule,
            encodes_every_key=job.encodes_every_key,
            remaining=job.wanted - job.found,
            stored_best=(job.best_matched / job.best_total, job.best_matched)
            if job.best_total
            else (0.0, 0),
        )
        process = MinerProcess(
            self.binary,
            MinerJob(rule=job.rule, account_key=public_key, count=info.remaining, threads=threads),
        )
        self.running[job.id] = Running(info=info, process=process, threads=threads, started=now)
        moment = self.clock()
        with self.sessions.begin() as session:
            session.execute(
                update(Job)
                .where(Job.id == job.id, Job.state.in_(_ACTIVE_STATES))
                .values(
                    state=JobState.RUNNING,
                    threads=threads,
                    started_at=func.coalesce(Job.started_at, moment),
                    updated_at=moment,
                )
            )
        _log.info("miner started", extra={"job_id": job.id, "threads": threads})
