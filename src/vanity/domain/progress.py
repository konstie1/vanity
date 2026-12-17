"""How far a running job has got, in chances: pure functions, no I/O, no clock.

The tries until `wanted` hits are a Poisson process in the number of keys: after `k` keys with a
chance `p` each, the hits are Poisson(λ = p·k). So the chance that `k` keys have found `wanted`
addresses is P(Poisson(λ) ≥ wanted), and the keys by which that chance reaches q are the q-quantile
of Gamma(wanted) divided by p.
"""

import math
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

_BISECTION_STEPS: Final = 200


def chance_found(probability: float, keys: float, wanted: int) -> float:
    """The chance that `keys` tries have found at least `wanted` addresses."""
    if not 0 < probability <= 1 or keys < 0 or wanted < 1:
        msg = "probability in (0, 1], keys ≥ 0 and wanted ≥ 1"
        raise ValueError(msg)
    expected = probability * keys
    if expected == 0:
        return 0.0
    if expected < wanted + 1:
        return _upper_tail(expected, wanted)
    # P(X < wanted) = Σ_{i<wanted} e^−λ λ^i / i!, summed in logarithms (λ may be huge); the
    # result is not small here, so 1 − sum loses nothing.
    logs = [-expected + i * math.log(expected) - math.lgamma(i + 1) for i in range(wanted)]
    top = max(logs)
    below = math.exp(top) * sum(math.exp(value - top) for value in logs)
    return min(1.0, max(0.0, 1.0 - below))


def _upper_tail(expected: float, wanted: int) -> float:
    """P(Poisson(λ) ≥ n) for λ < n + 1, without cancellation: the regularised lower incomplete
    gamma series λ^n e^−λ / n! · Σ_k λ^k / ((n+1)…(n+k))."""
    term, total = 1.0, 1.0
    k = 0
    while term > total * 1e-17:
        k += 1
        term *= expected / (wanted + k)
        total += term
    log_head = wanted * math.log(expected) - expected - math.lgamma(wanted + 1)
    return min(1.0, math.exp(log_head) * total)


def keys_for_chance(probability: float, wanted: int, chance: float) -> float:
    """The number of tries by which `wanted` addresses are found with this chance."""
    if not 0 < chance < 1:
        msg = "chance in (0, 1)"
        raise ValueError(msg)
    low, high = 0.0, float(wanted)
    while chance_found(1.0, high, wanted) < chance:
        high *= 2
    for _ in range(_BISECTION_STEPS):
        middle = (low + high) / 2
        if chance_found(1.0, middle, wanted) < chance:
            low = middle
        else:
            high = middle
        if high - low <= 1e-12 * high:
            break
    return high / probability


@dataclass(frozen=True, slots=True)
class Outlook:
    """What a job's page shows about chances. Waits are None without a speed to go by."""

    chance_now: float
    wait_half: timedelta | None  # until the chance reaches 50 %; zero once it has
    wait_ninety: timedelta | None  # until 90 %


def outlook(probability: float, keys: float, wanted: int, keys_per_second: float) -> Outlook:
    def wait(chance: float) -> timedelta | None:
        if keys_per_second <= 0:
            return None
        left = max(0.0, keys_for_chance(probability, wanted, chance) - keys)
        seconds = min(left / keys_per_second, timedelta.max.total_seconds() / 2)
        return timedelta(seconds=seconds)

    return Outlook(
        chance_now=chance_found(probability, keys, wanted),
        wait_half=wait(0.5),
        wait_ninety=wait(0.9),
    )
