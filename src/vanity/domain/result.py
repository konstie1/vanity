"""Errors as values: `Ok(value) | Err(error)`, matched exhaustively by the caller."""

from dataclasses import dataclass
from typing import Generic, TypeVar

# Covariant: an Ok[None] is a Result[Invite | None, …]. PEP 695 syntax would infer invariance
# for dataclass fields, hence classic type variables here.
T_co = TypeVar("T_co", covariant=True)
E_co = TypeVar("E_co", covariant=True)


@dataclass(frozen=True, slots=True)
class Ok(Generic[T_co]):  # noqa: UP046 — covariance, see above
    value: T_co


@dataclass(frozen=True, slots=True)
class Err(Generic[E_co]):  # noqa: UP046 — covariance, see above
    error: E_co


type Result[T, E] = Ok[T] | Err[E]
