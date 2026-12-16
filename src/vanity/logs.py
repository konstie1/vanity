"""Structured JSON logs. Identifiers and outcomes only — no notes, tokens, cookies or PII."""

import json
import logging
import sys
import traceback
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Final, override

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")

_EXTRA_FIELDS: Final = ("method", "path", "status", "duration_ms", "principal", "event", "account")


def safe_traceback(error: BaseException | None) -> list[str]:
    """Exception types and code locations, without messages.

    A message can quote data: PostgreSQL's «Failing row contains (…)» lists a whole row, for
    example a person's contact.
    """
    lines: list[str] = []
    seen: set[int] = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        lines.append(type(error).__name__)
        lines.extend(
            f"  {frame.filename}:{frame.lineno} {frame.name}"
            for frame in traceback.extract_tb(error.__traceback__)
        )
        error = error.__cause__ or error.__context__
    return lines


class JsonFormatter(logging.Formatter):
    @override
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": request_id_var.get(),
        }
        payload.update(
            {name: getattr(record, name) for name in _EXTRA_FIELDS if hasattr(record, name)},
        )
        if record.exc_info is not None:
            payload["traceback"] = safe_traceback(record.exc_info[1])
        return json.dumps(payload, ensure_ascii=False)


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    # uvicorn's access log includes query strings; our middleware logs paths only.
    logging.getLogger("uvicorn.access").disabled = True
    for name in ("uvicorn", "uvicorn.error"):
        logging.getLogger(name).handlers = []
        logging.getLogger(name).propagate = True
