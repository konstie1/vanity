"""Chances of a running job against closed forms and their own inverse."""

import math
from datetime import timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from vanity.domain.progress import chance_found, keys_for_chance, outlook


def test_one_address_is_a_geometric_wait() -> None:
    # One hit: P = 1 − e^(−pk); half at ln 2 / p, 90 % at ln 10 / p.
    p = 1e-6
    assert chance_found(p, 1e6, 1) == pytest.approx(1 - math.exp(-1))
    assert keys_for_chance(p, 1, 0.5) == pytest.approx(math.log(2) / p, rel=1e-9)
    assert keys_for_chance(p, 1, 0.9) == pytest.approx(math.log(10) / p, rel=1e-9)


def test_several_addresses() -> None:
    # Two hits: P(X ≥ 2) = 1 − e^−λ (1 + λ).
    assert chance_found(1e-3, 2000, 2) == pytest.approx(1 - math.exp(-2) * 3)
    assert chance_found(1e-3, 0, 2) == 0.0
    # A very long search: certain, without overflow.
    assert chance_found(1e-3, 1e12, 100) == 1.0


@given(
    st.floats(min_value=1e-30, max_value=1.0),
    st.integers(min_value=1, max_value=100),
    st.floats(min_value=0.01, max_value=0.99),
)
def test_keys_for_chance_inverts_chance_found(p: float, wanted: int, chance: float) -> None:
    keys = keys_for_chance(p, wanted, chance)
    assert chance_found(p, keys, wanted) == pytest.approx(chance, abs=1e-6)


@given(
    st.floats(min_value=1e-20, max_value=1.0),
    st.floats(min_value=0, max_value=1e25),
    st.floats(min_value=0, max_value=1e25),
    st.integers(min_value=1, max_value=100),
)
def test_more_keys_never_lower_the_chance(p: float, a: float, b: float, wanted: int) -> None:
    low, high = sorted((a, b))
    assert 0.0 <= chance_found(p, low, wanted) <= chance_found(p, high, wanted) <= 1.0


def test_outlook() -> None:
    p, speed = 1e-6, 1000.0
    fresh = outlook(p, 0, 1, speed)
    assert fresh.chance_now == 0.0
    assert fresh.wait_half == timedelta(seconds=math.log(2) / p / speed)
    late = outlook(p, 1e7, 1, speed)  # past both points: nothing left to wait for
    assert late.wait_half == timedelta(0)
    assert late.wait_ninety == timedelta(0)
    assert outlook(p, 0, 1, 0).wait_half is None
    with pytest.raises(ValueError, match="probability"):
        chance_found(0, 1, 1)
