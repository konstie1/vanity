"""What the live pages show: one job of an account, and the miner as a whole.

Each function reads a consistent snapshot and returns plain JSON-ready data; the stream decides
whether it changed. Other accounts' jobs appear only in the miner's total load and as counts: never
their labels, rules, formats, networks, speeds or addresses.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from vanity.db.models import Finding, Job, MinerSample
from vanity.domain.jobs import MAX_THREADS, MAX_WANTED, JobState, describe
from vanity.domain.live import (
    CHART_SLOT,
    CHART_SPAN,
    Sample,
    job_speed,
    miner_load,
    speed_by_network,
    speed_chart,
)
from vanity.domain.progress import outlook


def _samples(db: Session, since: datetime, job_id: int | None = None) -> list[Sample]:
    query = select(MinerSample).where(MinerSample.at >= since)
    if job_id is not None:
        query = query.where(MinerSample.job_id == job_id)
    return [
        Sample(
            at=row.at,
            job_id=row.job_id,
            network=row.network,
            threads=row.threads,
            keys_per_second=row.keys_per_second,
            cpu_percent=row.cpu_percent,
        )
        for row in db.execute(query).scalars()
    ]


def _wait(value: timedelta | None) -> str | None:
    if value is None:
        return None
    return "уже" if value == timedelta(0) else describe(value)


def job_view(db: Session, account_id: int, job_id: int, now: datetime) -> dict[str, object] | None:
    """One of the account's own jobs; None if there is no such job of this account."""
    job = db.execute(
        select(Job).where(Job.id == job_id, Job.account_id == account_id)
    ).scalar_one_or_none()
    if job is None:
        return None
    state = JobState(job.state)
    speed = (
        job_speed(_samples(db, now - timedelta(minutes=1), job.id), job.id, now)
        if state is JobState.RUNNING
        else None
    )
    chances = outlook(job.probability, job.keys_tested, job.wanted, speed or 0.0)
    findings = db.execute(
        select(Finding.id, Finding.address, Finding.created_at)
        .where(Finding.job_id == job.id, Finding.account_id == account_id)
        .order_by(Finding.id)
        .limit(MAX_WANTED)
    ).all()
    return {
        "id": job.id,
        "label": job.label,
        "format": job.address_format,
        "state": state.value,
        "found": job.found,
        "wanted": job.wanted,
        "threads": job.threads,
        "keys_tested": job.keys_tested,
        "run": describe(timedelta(seconds=job.run_seconds)),
        "keys_per_second": None if speed is None else round(speed),
        "chance": chances.chance_now,
        "wait_half": _wait(chances.wait_half),
        "wait_ninety": _wait(chances.wait_ninety),
        "best": {
            "matched": job.best_matched,
            "total": job.best_total,
            "address": job.best_address,
        }
        if job.best_total
        else None,
        "findings": [
            {"id": row.id, "address": row.address, "at": row.created_at.isoformat()}
            for row in findings
        ],
        "error": job.error,
    }


def _active_jobs(db: Session) -> Sequence[Job]:
    return (
        db.execute(
            select(Job)
            .where(Job.state.in_([JobState.QUEUED.value, JobState.RUNNING.value]))
            .order_by(Job.priority.desc(), Job.id)
        )
        .scalars()
        .all()
    )


def overview(db: Session, account_id: int, now: datetime) -> dict[str, object]:
    """The miner as one account sees it: its total load and queue length, and the account's own
    jobs, speeds and chart. Of other accounts only counts: no networks, speeds or labels."""
    samples = _samples(db, now - CHART_SPAN - CHART_SLOT)
    latest = {s.job_id: s for s in sorted(samples, key=lambda s: s.at) if now - s.at < CHART_SLOT}
    load = miner_load(samples, now)
    running: list[dict[str, object]] = []
    queued: list[dict[str, object]] = []
    others_running = others_threads = others_queued = 0
    own_ids: set[int] = set()
    for position, job in enumerate(_active_jobs(db), start=1):
        own = job.account_id == account_id
        if own:
            own_ids.add(job.id)
        if job.state == JobState.RUNNING.value:
            if not own:
                others_running += 1
                others_threads += job.threads
                continue
            sample = latest.get(job.id)
            running.append(
                {
                    "id": job.id,
                    "label": job.label,
                    "format": job.address_format,
                    "threads": job.threads,
                    "cpu_percent": None if sample is None else sample.cpu_percent,
                    "keys_per_second": None if sample is None else round(sample.keys_per_second),
                }
            )
        elif own:
            queued.append(
                {
                    "id": job.id,
                    "label": job.label,
                    "format": job.address_format,
                    "position": position,
                }
            )
        else:
            others_queued += 1
    # Jobs that stopped within the hour count too: the chart covers them.
    own_ids |= set(
        db.execute(
            select(Job.id).where(
                Job.account_id == account_id, Job.id.in_({s.job_id for s in samples})
            )
        ).scalars()
    )
    own_samples = [s for s in samples if s.job_id in own_ids]
    chart = speed_chart(own_samples, now)
    return {
        "load": {
            "cpu_percent": load.cpu_percent,
            "threads": load.threads,
            "max_threads": MAX_THREADS,
        },
        "running": running,
        "others_running": {"jobs": others_running, "threads": others_threads},
        "queued": queued,
        "others_queued": others_queued,
        "speed": {
            network: round(value) for network, value in speed_by_network(own_samples, now).items()
        },
        "chart": {
            "end": int(chart.end.timestamp()),
            "slot_seconds": int(CHART_SLOT.total_seconds()),
            "series": {
                network: [round(v) for v in points] for network, points in chart.series.items()
            },
        },
    }
