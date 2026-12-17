import math
import random
from datetime import timedelta

from hypothesis import given
from hypothesis import strategies as st

from vanity.domain.jobs import (
    ACTIVE,
    MAX_THREADS,
    NOMINAL_SPEED,
    Action,
    AddressFormat,
    JobState,
    Priority,
    Verdict,
    Waiting,
    apply,
    changes,
    characters_to_drop,
    describe,
    estimate,
    parse_format,
    share_threads,
)
from vanity.domain.result import Err, Ok

waiting_jobs = st.lists(
    st.builds(
        Waiting,
        job_id=st.integers(1, 10_000),
        priority=st.sampled_from(Priority),
        order=st.integers(0, 10_000),
    ),
    max_size=12,
    unique_by=lambda job: job.job_id,
)


@given(waiting_jobs)
def test_threads_never_exceed_four_and_go_by_priority(jobs: list[Waiting]) -> None:
    plan = share_threads(jobs)
    assert set(plan) == {job.job_id for job in jobs}
    assert sum(plan.values()) == (MAX_THREADS if jobs else 0)
    assert all(0 <= threads <= MAX_THREADS for threads in plan.values())
    running = [job for job in jobs if plan[job.job_id] > 0]
    waiting = [job for job in jobs if plan[job.job_id] == 0]
    assert len(running) == min(len(jobs), MAX_THREADS)
    for started in running:
        for idle in waiting:
            assert (started.priority, -started.order) >= (idle.priority, -idle.order)


def test_thread_shares() -> None:
    def shares(count: int) -> list[int]:
        jobs = [Waiting(job_id=i, priority=Priority.NORMAL, order=i) for i in range(count)]
        plan = share_threads(jobs)
        return [plan[i] for i in range(count)]

    assert shares(1) == [4]
    assert shares(2) == [2, 2]
    assert shares(3) == [2, 1, 1]
    assert shares(5) == [1, 1, 1, 1, 0]


def test_transitions() -> None:
    assert apply(JobState.RUNNING, Action.PAUSE) == Ok(JobState.PAUSED)
    assert apply(JobState.QUEUED, Action.CANCEL) == Ok(JobState.CANCELLED)
    assert apply(JobState.PAUSED, Action.RESUME) == Ok(JobState.QUEUED)
    assert apply(JobState.PAUSED, Action.CANCEL) == Ok(JobState.CANCELLED)
    for finished in (JobState.DONE, JobState.CANCELLED, JobState.EXPIRED, JobState.FAILED):
        for action in Action:
            assert isinstance(apply(finished, action), Err)
    for active in ACTIVE:
        assert isinstance(apply(active, Action.RESUME), Err)


def test_formats() -> None:
    assert parse_format("eth") == Ok(AddressFormat.ETH)
    assert isinstance(parse_format("doge"), Err)
    assert {f.network for f in AddressFormat} == {"btc", "eth", "tron", "sol", "tor", "xmr"}


def test_single_hit_estimate_is_exact() -> None:
    result = estimate(1 / 1000, 1000.0)
    assert math.isclose(result.median.total_seconds(), math.log(2), rel_tol=1e-6)
    assert math.isclose(result.p90.total_seconds(), math.log(10), rel_tol=1e-6)
    assert result.attempts == 1000
    assert result.verdict is Verdict.OK


def test_several_hits_match_simulation() -> None:
    # Sum of 10 exponential waits (mean 1): compare the approximation with a simulation.
    rng = random.Random(7)  # noqa: S311 - simulation of waiting times, not security
    sums = sorted(sum(rng.expovariate(1.0) for _ in range(10)) for _ in range(20_000))
    simulated_median, simulated_p90 = sums[10_000], sums[18_000]
    result = estimate(1.0, 1.0, wanted=10)
    assert math.isclose(result.median.total_seconds(), simulated_median, rel_tol=0.02)
    assert math.isclose(result.p90.total_seconds(), simulated_p90, rel_tol=0.02)


@given(st.floats(1e-30, 1.0), st.floats(1.0, 1e8), st.integers(1, 100))
def test_estimate_is_ordered(probability: float, speed: float, wanted: int) -> None:
    result = estimate(probability, speed, wanted)
    assert result.median <= result.p90


def test_verdicts_and_advice() -> None:
    month_and_a_bit = estimate(1 / (40 * 86400 * 1000), 1000.0)
    assert month_and_a_bit.verdict is Verdict.WARN
    centuries = estimate(1e-20, 2_000_000.0)
    assert centuries.verdict is Verdict.REFUSE
    drop = characters_to_drop(centuries, AddressFormat.BTC_P2PKH)
    assert drop >= 1
    shorter = estimate(1e-20 * 58**drop, 2_000_000.0)
    assert shorter.verdict is not Verdict.REFUSE


def test_describe() -> None:
    assert describe(timedelta(milliseconds=200)) == "меньше секунды"
    assert describe(timedelta(seconds=45)) == "≈ 45 с"
    assert describe(timedelta(days=1)) == "≈ 1 день"
    assert describe(timedelta(days=3)) == "≈ 3 дня"
    assert describe(timedelta(days=12)) == "≈ 12 дней"
    assert describe(timedelta(days=365 * 21)) == "≈ 21 год"
    assert describe(timedelta(days=365 * 5)) == "≈ 5 лет"


def test_changes_restart_on_new_share() -> None:
    result = changes(plan={1: 2, 2: 2, 3: 0}, running={1: 4, 3: 1, 9: 2})
    assert result.stop == frozenset({1, 3, 9})
    assert result.start == {2: 2}
    steady = changes(plan={1: 4}, running={1: 4})
    assert steady.stop == frozenset()
    assert steady.start == {}


@given(waiting_jobs, st.dictionaries(st.integers(1, 10_000), st.integers(1, 4), max_size=4))
def test_changes_never_exceed_four_threads(jobs: list[Waiting], running: dict[int, int]) -> None:
    plan = share_threads(jobs)
    result = changes(plan, running)
    kept = {job_id: t for job_id, t in running.items() if job_id not in result.stop}
    assert sum(kept.values()) + sum(result.start.values()) <= MAX_THREADS


def test_every_format_has_a_nominal_speed() -> None:
    for address_format in AddressFormat:
        for every_key in (False, True):
            assert NOMINAL_SPEED[address_format, every_key] > 0
