"""Live views from speed samples: pure functions, no I/O, no clock.

The worker writes one sample per running job about every 10 s. A view sums jobs (each counted
once per time slot, as the mean of its samples in it) per network.
"""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

CURRENT_WINDOW: Final = timedelta(seconds=30)
CHART_SPAN: Final = timedelta(hours=1)
CHART_SLOT: Final = timedelta(seconds=30)
CHART_POINTS: Final = int(CHART_SPAN / CHART_SLOT)


@dataclass(frozen=True, slots=True)
class Sample:
    at: datetime
    job_id: int
    network: str
    threads: int
    keys_per_second: float
    cpu_percent: float | None


def _recent(samples: Iterable[Sample], now: datetime) -> list[Sample]:
    return [s for s in samples if now - CURRENT_WINDOW < s.at <= now]


def _latest_per_job(samples: Iterable[Sample]) -> dict[int, Sample]:
    latest: dict[int, Sample] = {}
    for sample in samples:
        if sample.job_id not in latest or sample.at > latest[sample.job_id].at:
            latest[sample.job_id] = sample
    return latest


def job_speed(samples: Iterable[Sample], job_id: int, now: datetime) -> float | None:
    """A job's keys per second: the mean of its samples in the last 30 s; None without any."""
    own = [s.keys_per_second for s in _recent(samples, now) if s.job_id == job_id]
    return sum(own) / len(own) if own else None


def speed_by_network(samples: Iterable[Sample], now: datetime) -> dict[str, float]:
    """Keys per second per network now: each running job's latest sample of the last 30 s."""
    totals: defaultdict[str, float] = defaultdict(float)
    for sample in _latest_per_job(_recent(samples, now)).values():
        totals[sample.network] += sample.keys_per_second
    return dict(sorted(totals.items()))


@dataclass(frozen=True, slots=True)
class Load:
    cpu_percent: float | None  # of the miner processes together; 100 = one core busy
    threads: int


def miner_load(samples: Iterable[Sample], now: datetime) -> Load:
    latest = _latest_per_job(_recent(samples, now)).values()
    measured = [s.cpu_percent for s in latest if s.cpu_percent is not None]
    return Load(
        cpu_percent=sum(measured) if measured else None,
        threads=sum(s.threads for s in latest),
    )


@dataclass(frozen=True, slots=True)
class Chart:
    """Keys per second per network over the last hour, one point per 30 s slot, oldest first.
    `end` is the end of the last slot."""

    end: datetime
    series: Mapping[str, Sequence[float]]


def speed_chart(samples: Iterable[Sample], now: datetime) -> Chart:
    # Slots end on whole multiples of CHART_SLOT, so a chart sent again shifts, never blurs.
    slot = CHART_SLOT.total_seconds()
    end = datetime.fromtimestamp((now.timestamp() // slot + 1) * slot, tz=now.tzinfo)
    start = end - CHART_SPAN
    per_job: defaultdict[tuple[str, int, int], list[float]] = defaultdict(list)
    for sample in samples:
        if start <= sample.at < end:
            index = int((sample.at - start) / CHART_SLOT)
            per_job[sample.network, index, sample.job_id].append(sample.keys_per_second)
    series: dict[str, list[float]] = {}
    for (network, index, _), speeds in per_job.items():
        points = series.setdefault(network, [0.0] * CHART_POINTS)
        points[index] += sum(speeds) / len(speeds)
    return Chart(end=end, series=dict(sorted(series.items())))
