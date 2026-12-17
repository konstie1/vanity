"""Pure rules of search jobs: formats, states and their transitions, how the 4 miner threads are
shared, and the time estimate. No I/O, no clock."""

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from enum import Enum, IntEnum, StrEnum
from typing import Final

from vanity.domain.result import Err, Ok, Result

MAX_THREADS: Final = 4
MAX_WANTED: Final = 100
MAX_LABEL: Final = 64
MIN_TIME_LIMIT: Final = timedelta(minutes=1)
MAX_TIME_LIMIT: Final = timedelta(days=365)
WARN_AFTER: Final = timedelta(days=30)
REFUSE_AFTER: Final = timedelta(days=365)
# Expected time quantiles of a geometric wait: P(done by n tries) = 1 − (1 − p)^n ≈ 1 − e^(−pn).
_MEDIAN: Final = math.log(2)
_P90: Final = math.log(10)
_Z90: Final = 1.2815515655446004  # standard normal 90th percentile


class Network(StrEnum):
    BTC = "btc"
    ETH = "eth"
    TRON = "tron"
    SOL = "sol"
    TOR = "tor"
    XMR = "xmr"


class AddressFormat(Enum):
    """value: (miner name, network, label, characters per position after the fixed start)."""

    BTC_P2PKH = ("btc-p2pkh", Network.BTC, "Bitcoin 1… (P2PKH)", 58)
    BTC_P2SH_P2WPKH = ("btc-p2sh-p2wpkh", Network.BTC, "Bitcoin 3… (P2SH-P2WPKH)", 58)
    BTC_P2WPKH = ("btc-p2wpkh", Network.BTC, "Bitcoin bc1q… (SegWit)", 32)
    BTC_P2TR = ("btc-p2tr", Network.BTC, "Bitcoin bc1p… (Taproot, медленно)", 32)
    ETH = ("eth", Network.ETH, "Ethereum 0x…", 16)
    TRON = ("tron", Network.TRON, "TRON T…", 58)
    SOL = ("sol", Network.SOL, "Solana (медленнее остальных)", 58)
    TOR = ("tor", Network.TOR, "Tor v3 .onion", 32)
    XMR = ("xmr", Network.XMR, "Monero 4… (только начало)", 58)

    @property
    def name_in_miner(self) -> str:
        return self.value[0]

    @property
    def network(self) -> Network:
        return self.value[1]

    @property
    def label(self) -> str:
        return self.value[2]

    @property
    def alphabet_size(self) -> int:
        return self.value[3]


def parse_format(raw: str) -> Result[AddressFormat, str]:
    for candidate in AddressFormat:
        if candidate.name_in_miner == raw:
            return Ok(candidate)
    return Err("неизвестный формат адреса")


class JobState(StrEnum):
    QUEUED = "queued"  # waiting for threads (also after a restart or a resume)
    RUNNING = "running"
    PAUSED = "paused"
    DONE = "done"  # all wanted addresses found
    CANCELLED = "cancelled"
    EXPIRED = "expired"  # the time limit ran out
    FAILED = "failed"


ACTIVE: Final = frozenset({JobState.QUEUED, JobState.RUNNING})
FINISHED: Final = frozenset({JobState.DONE, JobState.CANCELLED, JobState.EXPIRED, JobState.FAILED})


class Action(StrEnum):
    PAUSE = "pause"
    RESUME = "resume"
    CANCEL = "cancel"


def apply(state: JobState, action: Action) -> Result[JobState, str]:
    """The state a person's action leads to, or why it is not possible now."""
    match action:
        case Action.PAUSE if state in ACTIVE:
            return Ok(JobState.PAUSED)
        case Action.RESUME if state is JobState.PAUSED:
            return Ok(JobState.QUEUED)
        case Action.CANCEL if state in ACTIVE or state is JobState.PAUSED:
            return Ok(JobState.CANCELLED)
        case Action.PAUSE | Action.RESUME | Action.CANCEL:
            return Err("сейчас это действие недоступно")


class Priority(IntEnum):
    LOW = 0
    NORMAL = 1
    HIGH = 2


@dataclass(frozen=True, slots=True)
class Waiting:
    """An active job as the scheduler sees it."""

    job_id: int
    priority: Priority
    order: int  # creation order: earlier first among equals


def share_threads(jobs: list[Waiting]) -> dict[int, int]:
    """Threads per job: the 4 threads go to the first jobs by priority, then age.

    One job gets 4, two get 2 + 2, three 2 + 1 + 1, four 1 each; the others wait (0).
    """
    ranked = sorted(jobs, key=lambda job: (-job.priority, job.order))
    running = ranked[:MAX_THREADS]
    plan = {job.job_id: 0 for job in ranked}
    if not running:
        return plan
    base, extra = divmod(MAX_THREADS, len(running))
    for index, job in enumerate(running):
        plan[job.job_id] = base + (1 if index < extra else 0)
    return plan


@dataclass(frozen=True, slots=True)
class Estimate:
    attempts: float  # expected tries, 1/p
    median: timedelta
    p90: timedelta

    @property
    def verdict(self) -> "Verdict":
        if self.p90 > REFUSE_AFTER:
            return Verdict.REFUSE
        if self.p90 > WARN_AFTER:
            return Verdict.WARN
        return Verdict.OK


class Verdict(StrEnum):
    OK = "ok"
    WARN = "warn"  # more than 30 days at the 90th percentile
    REFUSE = "refuse"  # more than a year


def estimate(probability: float, keys_per_second: float, wanted: int = 1) -> Estimate:
    """Time to find `wanted` addresses at `keys_per_second`, from the chance of one key.

    The number of tries for `wanted` hits is a sum of geometric waits, i.e. about Gamma(wanted)
    in units of 1/p. One hit: exact quantiles ln 2 and ln 10. More: the Wilson–Hilferty
    approximation of the Gamma quantiles.
    """
    if not 0 < probability <= 1 or keys_per_second <= 0 or wanted < 1:
        msg = "probability, speed and count must be positive"
        raise ValueError(msg)
    median, p90 = _gamma_quantiles(wanted)
    seconds_per_unit = 1 / probability / keys_per_second
    return Estimate(
        attempts=wanted / probability,
        median=_seconds(median * seconds_per_unit),
        p90=_seconds(p90 * seconds_per_unit),
    )


def _gamma_quantiles(shape: int) -> tuple[float, float]:
    if shape == 1:
        return _MEDIAN, _P90
    root = math.sqrt(shape)

    def quantile(z: float) -> float:
        return shape * (1 - 1 / (9 * shape) + z / (3 * root)) ** 3

    return quantile(0.0), quantile(_Z90)


def _seconds(value: float) -> timedelta:
    return timedelta(seconds=min(value, timedelta.max.total_seconds() / 2))


def characters_to_drop(estimate: Estimate, address_format: AddressFormat) -> int:
    """How many pattern characters fewer bring the 90th percentile under a year."""
    if estimate.p90 <= REFUSE_AFTER:
        return 0
    ratio = estimate.p90 / REFUSE_AFTER
    return math.ceil(math.log(ratio) / math.log(address_format.alphabet_size))


def describe(duration: timedelta) -> str:
    """A rough human duration in Russian: «меньше секунды», «≈ 4 мин», «≈ 3 дня», «≈ 2 года»."""
    seconds = duration.total_seconds()
    if seconds < 1:
        return "меньше секунды"
    steps = (
        (365 * 86400, ("год", "года", "лет")),
        (86400, ("день", "дня", "дней")),
        (3600, ("ч", "ч", "ч")),
        (60, ("мин", "мин", "мин")),
        (1, ("с", "с", "с")),
    )
    for size, forms in steps:
        if seconds >= size:
            amount = round(seconds / size)
            return f"≈ {amount} {_plural(amount, forms)}"
    return "меньше секунды"


_ONE_ENDINGS: Final = frozenset({1})
_FEW_ENDINGS: Final = frozenset({2, 3, 4})
_TEENS: Final = frozenset(range(11, 15))


def _plural(amount: int, forms: tuple[str, str, str]) -> str:
    """Russian plural: 1 год, 2 года, 5 лет; 11–14 always take the last form."""
    one, few, many = forms
    if amount % 100 in _TEENS:
        return many
    if amount % 10 in _ONE_ENDINGS:
        return one
    if amount % 10 in _FEW_ENDINGS:
        return few
    return many


@dataclass(frozen=True, slots=True)
class Changes:
    stop: frozenset[int]  # running miners to stop (job left the plan or its share changed)
    start: Mapping[int, int]  # job id → threads, for jobs with no miner now


def changes(plan: Mapping[int, int], running: Mapping[int, int]) -> Changes:
    """From the threads each job should have and those its running miner has, what to change.

    A miner's thread count is fixed for its life, so a new share means stop, then start again
    from fresh random points once the old one has exited.
    """
    stop = frozenset(
        job_id for job_id, threads in running.items() if plan.get(job_id, 0) != threads
    )
    start = {
        job_id: threads for job_id, threads in plan.items() if threads > 0 and job_id not in running
    }
    return Changes(stop=stop, start=start)


def expired(run_seconds: float, time_limit_seconds: int) -> bool:
    return run_seconds >= time_limit_seconds


# Keys per second per thread before the worker has measured anything (docs/bench.md, 4 threads
# divided by 4, rounded down): (format, whether every key is encoded in full) → speed.
NOMINAL_SPEED: Final[Mapping[tuple[AddressFormat, bool], float]] = {
    (AddressFormat.BTC_P2PKH, False): 470_000,
    (AddressFormat.BTC_P2PKH, True): 188_000,
    (AddressFormat.BTC_P2SH_P2WPKH, False): 370_000,
    (AddressFormat.BTC_P2SH_P2WPKH, True): 149_000,
    (AddressFormat.BTC_P2WPKH, False): 590_000,
    (AddressFormat.BTC_P2WPKH, True): 368_000,
    (AddressFormat.BTC_P2TR, False): 4_500,
    (AddressFormat.BTC_P2TR, True): 4_500,
    (AddressFormat.ETH, False): 480_000,
    (AddressFormat.ETH, True): 289_000,
    (AddressFormat.TRON, False): 490_000,
    (AddressFormat.TRON, True): 212_000,
    (AddressFormat.SOL, False): 17_000,
    (AddressFormat.SOL, True): 17_000,
    (AddressFormat.TOR, False): 769_000,
    (AddressFormat.TOR, True): 303_000,
    # Monero takes prefixes only, which never need the full address of every key.
    (AddressFormat.XMR, False): 699_000,
    (AddressFormat.XMR, True): 699_000,
}
