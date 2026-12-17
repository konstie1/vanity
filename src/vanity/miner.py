"""The `vanity-miner` binary as seen from Python: rule checks and running search jobs.

Everything that comes back from the binary is parsed into strict types here, once. Keys never
pass through this module: the miner prints only addresses and keys already sealed to the account.
"""

import json
import os
import queue
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from vanity.domain.result import Err, Ok, Result

MAX_LINE: Final = 4096
RULE_CHECK_TIMEOUT: Final = 10.0
HEX_BYTES: Final = r"^(?:[0-9a-f]{2})+$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class RuleAccepted(_Strict):
    ok: Literal[True]
    probability: float = Field(gt=0, le=1)
    attempts: float = Field(ge=1)
    encodes_every_key: bool


class RuleRefused(_Strict):
    ok: Literal[False]
    error: str = Field(max_length=500)


_RULE_ANSWER: Final = TypeAdapter[RuleAccepted | RuleRefused](
    Annotated[RuleAccepted | RuleRefused, Field(discriminator="ok")]
)


class Best(_Strict):
    """The closest address so far that did not match: public data, shown to the job's owner.
    A Monero address is cut after its first block (marked with "…")."""

    matched: int = Field(ge=1, le=128)
    total: int = Field(ge=1, le=128)
    address: str = Field(min_length=1, max_length=128, pattern=r"^[0-9A-Za-z]+…?$")

    @property
    def share(self) -> tuple[float, int]:
        return (self.matched / self.total, self.matched)


class Progress(_Strict):
    event: Literal["progress"]
    keys: int = Field(ge=0)
    best: Best | None = None


class Hit(_Strict):
    event: Literal["finding"]
    address: str = Field(min_length=20, max_length=128, pattern=r"^[0-9A-Za-z]+$")
    sealed: str = Field(min_length=96, max_length=512, pattern=HEX_BYTES)


class Finished(_Strict):
    event: Literal["done", "stopped"]


type Event = Progress | Hit | Finished
_EVENT: Final = TypeAdapter[Event](Annotated[Event, Field(discriminator="event")])


@dataclass(frozen=True, slots=True)
class Broken:
    """The miner's output stopped making sense or ended without a final event."""

    reason: str


def check_rule(binary: Path, rule: object) -> Result[RuleAccepted, str]:
    """Ask the miner whether a rule is valid and how likely one key is to match it."""
    try:
        completed = subprocess.run(  # noqa: S603 - fixed binary, JSON on stdin, no shell
            [str(binary), "rules"],
            input=json.dumps(rule),
            capture_output=True,
            text=True,
            timeout=RULE_CHECK_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return Err("проверка правила не удалась")
    line = completed.stdout.strip()
    if completed.returncode != 0 or not line or len(line) > MAX_LINE:
        return Err("проверка правила не удалась")
    try:
        answer = _RULE_ANSWER.validate_json(line)
    except ValidationError:
        return Err("проверка правила не удалась")
    match answer:
        case RuleAccepted():
            return Ok(answer)
        case RuleRefused(error=error):
            return Err(error)


@dataclass(frozen=True, slots=True)
class MinerJob:
    rule: object  # the RuleSpec JSON, already accepted by check_rule
    account_key: bytes  # X25519 public key the findings are sealed to
    count: int
    threads: int


class MinerProcess:
    """One `vanity-miner run`. Events are read on a thread and collected with `events()`."""

    def __init__(self, binary: Path, job: MinerJob) -> None:
        self._events: queue.SimpleQueue[Event | Broken] = queue.SimpleQueue()
        self._process = subprocess.Popen(  # noqa: S603 - fixed binary, JSON on stdin, no shell
            [str(binary), "run"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        stdin = self._stdin()
        stdin.write(
            json.dumps(
                {
                    "rule": job.rule,
                    "account_key": job.account_key.hex(),
                    "count": job.count,
                    "threads": job.threads,
                }
            )
            + "\n"
        )
        stdin.flush()
        stdout = self._process.stdout
        if stdout is None:  # Popen with PIPE always sets it
            msg = "miner stdout missing"
            raise RuntimeError(msg)
        self._reader = threading.Thread(target=self._read, args=(stdout,), daemon=True)
        self._reader.start()

    def _stdin(self) -> IO[str]:
        stdin = self._process.stdin
        if stdin is None:  # Popen with PIPE always sets it
            msg = "miner stdin missing"
            raise RuntimeError(msg)
        return stdin

    def _read(self, stdout: IO[str]) -> None:
        for line in iter(lambda: stdout.readline(MAX_LINE + 1), ""):
            if len(line) > MAX_LINE:
                self._events.put(Broken("line too long"))
                return
            try:
                event = _EVENT.validate_json(line)
            except ValidationError:
                self._events.put(Broken("unexpected output"))
                return
            self._events.put(event)
            if isinstance(event, Finished):
                return
        self._events.put(Broken("output ended"))

    def events(self) -> list[Event | Broken]:
        collected: list[Event | Broken] = []
        while True:
            try:
                collected.append(self._events.get_nowait())
            except queue.Empty:
                return collected

    def stop(self) -> None:
        """Ask the miner to stop; it answers with a final `stopped` and exits."""
        stdin = self._stdin()
        try:
            stdin.write("stop\n")
            stdin.flush()
            stdin.close()
        except (BrokenPipeError, ValueError):
            pass  # already gone or already closed: nothing left to stop

    def exited(self) -> bool:
        return self._process.poll() is not None

    def cpu_seconds(self) -> float | None:
        """CPU time the miner has used (user + system), from /proc; None if unreadable."""
        try:
            stat = Path(f"/proc/{self._process.pid}/stat").read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            return None
        # Fields after the command name, which is in parentheses and may contain spaces.
        fields = stat[stat.rfind(")") + 2 :].split()
        try:
            ticks = int(fields[11]) + int(fields[12])  # utime, stime: fields 14 and 15
        except (IndexError, ValueError):
            return None
        return ticks / os.sysconf("SC_CLK_TCK")

    def kill(self) -> None:
        self._process.kill()
        self._process.wait(timeout=5)
