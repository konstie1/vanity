"""Search jobs of one account: checking a rule, the time estimate, creating, listing, actions.

The miner binary is the authority on rules: the form is parsed into a strict shape here, then
`vanity-miner rules` accepts it (and gives the chance of one key) or says why not.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from vanity.db.models import AccountKey, Job, MinerSpeed
from vanity.domain.jobs import (
    FINISHED,
    MAX_LABEL,
    MAX_THREADS,
    MAX_WANTED,
    NOMINAL_SPEED,
    Action,
    AddressFormat,
    Estimate,
    JobState,
    Priority,
    Verdict,
    apply,
    characters_to_drop,
    describe,
    estimate,
    parse_format,
)
from vanity.domain.result import Err, Ok, Result
from vanity.miner import check_rule

MAX_OPEN_JOBS: Final = 20
MAX_TEXT: Final = 100
MAX_HOURS: Final = 365 * 24


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Prefix(Strict):
    kind: Literal["prefix"]
    text: str = Field(min_length=1, max_length=MAX_TEXT)


class Suffix(Strict):
    kind: Literal["suffix"]
    text: str = Field(min_length=1, max_length=MAX_TEXT)


class Contains(Strict):
    kind: Literal["contains"]
    text: str = Field(min_length=1, max_length=MAX_TEXT)


class PrefixSuffix(Strict):
    kind: Literal["prefix_suffix"]
    prefix: str = Field(min_length=1, max_length=MAX_TEXT)
    suffix: str = Field(min_length=1, max_length=MAX_TEXT)


class Repeat(Strict):
    kind: Literal["repeat"]
    count: int = Field(ge=2, le=64)
    character: str | None = Field(default=None, min_length=1, max_length=1)


class DigitsOnly(Strict):
    kind: Literal["digits_only"]


class LettersOnly(Strict):
    kind: Literal["letters_only"]


class Regex(Strict):
    kind: Literal["regex"]
    pattern: str = Field(min_length=1, max_length=64)


type PatternForm = Annotated[
    Prefix | Suffix | Contains | PrefixSuffix | Repeat | DigitsOnly | LettersOnly | Regex,
    Field(discriminator="kind"),
]


class RuleForm(Strict):
    format: str = Field(max_length=32)
    case_sensitive: bool
    patterns: tuple[PatternForm, ...] = Field(min_length=1, max_length=8)

    def spec(self) -> dict[str, object]:
        """The RuleSpec JSON the miner reads."""
        return self.model_dump(mode="json", exclude_none=True)


class EstimateRequest(Strict):
    rule: RuleForm
    wanted: int = Field(default=1, ge=1, le=MAX_WANTED)


class JobRequest(EstimateRequest):
    priority: Priority = Priority.NORMAL
    time_limit_hours: int = Field(default=24 * 7, ge=1, le=MAX_HOURS)
    label: str = Field(default="", max_length=MAX_LABEL, pattern=r"^[^\x00-\x1f\x7f]*$")


@dataclass(frozen=True, slots=True)
class Assessment:
    address_format: AddressFormat
    probability: float
    encodes_every_key: bool
    keys_per_second: float  # all 4 threads
    estimate: Estimate

    def as_json(self) -> dict[str, object]:
        verdict = self.estimate.verdict
        return {
            "ok": True,
            "probability": self.probability,
            "attempts": self.estimate.attempts,
            "keys_per_second": round(self.keys_per_second),
            "median": describe(self.estimate.median),
            "p90": describe(self.estimate.p90),
            "verdict": verdict.value,
            "drop": characters_to_drop(self.estimate, self.address_format),
            "slow": self.address_format is AddressFormat.BTC_P2TR,
        }


def speed(db: Session, address_format: AddressFormat, *, every_key: bool) -> float:
    """Keys per second per thread: measured by the worker, else the nominal figure."""
    measured = db.execute(
        select(MinerSpeed.keys_per_second).where(
            MinerSpeed.address_format == address_format.name_in_miner,
            MinerSpeed.encodes_every_key == every_key,
        )
    ).scalar_one_or_none()
    return measured if measured is not None else NOMINAL_SPEED[address_format, every_key]


def assess(db: Session, binary: Path, request: EstimateRequest) -> Result[Assessment, str]:
    match parse_format(request.rule.format):
        case Err(error):
            return Err(error)
        case Ok(address_format):
            pass
    match check_rule(binary, request.rule.spec()):
        case Err(error):
            return Err(error)
        case Ok(accepted):
            pass
    keys_per_second = speed(db, address_format, every_key=accepted.encodes_every_key) * MAX_THREADS
    return Ok(
        Assessment(
            address_format=address_format,
            probability=accepted.probability,
            encodes_every_key=accepted.encodes_every_key,
            keys_per_second=keys_per_second,
            estimate=estimate(accepted.probability, keys_per_second, request.wanted),
        )
    )


def create(
    db: Session, binary: Path, account_id: int, request: JobRequest, now: datetime
) -> Result[int, str]:
    open_jobs = db.execute(
        select(func.count())
        .select_from(Job)
        .where(Job.account_id == account_id, Job.state.not_in([s.value for s in FINISHED]))
    ).scalar_one()
    if open_jobs >= MAX_OPEN_JOBS:
        return Err(f"не больше {MAX_OPEN_JOBS} незавершённых задач")
    key_id = db.execute(
        select(AccountKey.id).where(
            AccountKey.account_id == account_id, AccountKey.retired_at.is_(None)
        )
    ).scalar_one_or_none()
    if key_id is None:
        return Err("у аккаунта нет ключа")
    match assess(db, binary, request):
        case Err(error):
            return Err(error)
        case Ok(assessment):
            pass
    if assessment.estimate.verdict is Verdict.REFUSE:
        drop = characters_to_drop(assessment.estimate, assessment.address_format)
        return Err(f"дольше года даже в 9 случаях из 10: уберите символов — {drop}")
    job = Job(
        account_id=account_id,
        account_key_id=key_id,
        label=request.label.strip(),
        address_format=assessment.address_format.name_in_miner,
        rule=request.rule.spec(),
        probability=assessment.probability,
        encodes_every_key=assessment.encodes_every_key,
        wanted=request.wanted,
        priority=request.priority,
        time_limit_seconds=request.time_limit_hours * 3600,
        state=JobState.QUEUED,
        created_at=now,
        updated_at=now,
    )
    db.add(job)
    db.flush()
    return Ok(job.id)


@dataclass(frozen=True, slots=True)
class JobRow:
    id: int
    label: str
    address_format: str
    rule: dict[str, object]
    state: JobState
    found: int
    wanted: int
    priority: int
    threads: int
    keys_tested: int
    expected_keys: float  # for all wanted addresses
    run_seconds: float
    time_limit_seconds: int
    created_at: datetime
    error: str | None

    def as_json(self) -> dict[str, object]:
        return {
            "id": self.id,
            "label": self.label,
            "format": self.address_format,
            "rule": self.rule,
            "state": self.state.value,
            "found": self.found,
            "wanted": self.wanted,
            "priority": self.priority,
            "threads": self.threads,
            "keys_tested": self.keys_tested,
            # Share of the expected work done; above 1 is plain bad luck.
            "progress": self.keys_tested / self.expected_keys,
            "run": describe(timedelta(seconds=self.run_seconds)),
            "limit": describe(timedelta(seconds=self.time_limit_seconds)),
            "created_at": self.created_at.isoformat(),
            "error": self.error,
        }


def for_account(db: Session, account_id: int) -> list[JobRow]:
    jobs = db.execute(
        select(Job).where(Job.account_id == account_id).order_by(Job.id.desc()).limit(200)
    ).scalars()
    return [
        JobRow(
            id=job.id,
            label=job.label,
            address_format=job.address_format,
            rule=job.rule,
            state=JobState(job.state),
            found=job.found,
            wanted=job.wanted,
            priority=job.priority,
            threads=job.threads,
            keys_tested=job.keys_tested,
            expected_keys=job.wanted / job.probability,
            run_seconds=job.run_seconds,
            time_limit_seconds=job.time_limit_seconds,
            created_at=job.created_at,
            error=job.error,
        )
        for job in jobs
    ]


def act(
    db: Session, account_id: int, job_id: int, action: Action, now: datetime
) -> Result[JobState, str]:
    """Pause, resume or cancel one of the account's own jobs."""
    job = db.execute(
        select(Job).where(Job.id == job_id, Job.account_id == account_id).with_for_update()
    ).scalar_one_or_none()
    if job is None:
        return Err("задача не найдена")
    match apply(JobState(job.state), action):
        case Err(error):
            return Err(error)
        case Ok(state):
            pass
    finished_at = now if state in FINISHED else None
    db.execute(
        update(Job)
        .where(Job.id == job_id)
        .values(state=state, finished_at=finished_at, updated_at=now)
    )
    return Ok(state)


def cancel_all(db: Session, account_id: int, now: datetime) -> None:
    """On an account reset: its key is erased, so findings of open jobs could never be read."""
    db.execute(
        update(Job)
        .where(Job.account_id == account_id, Job.state.not_in([s.value for s in FINISHED]))
        .values(state=JobState.CANCELLED, finished_at=now, updated_at=now)
    )
