"""Live views from speed samples."""

from datetime import UTC, datetime, timedelta

from hypothesis import given
from hypothesis import strategies as st

from vanity.domain.live import (
    CHART_POINTS,
    Sample,
    job_speed,
    miner_load,
    speed_by_network,
    speed_chart,
)

NOW = datetime(2026, 1, 1, 12, 0, 5, tzinfo=UTC)


def sample(seconds_ago: float, job_id: int, network: str, speed: float, cpu: float | None = 100):
    return Sample(NOW - timedelta(seconds=seconds_ago), job_id, network, 2, speed, cpu)


SAMPLES = [
    sample(25, 1, "eth", 900.0),
    sample(15, 1, "eth", 1000.0),
    sample(5, 1, "eth", 1100.0, 190.0),
    sample(8, 2, "tor", 3000.0, None),
    sample(60, 3, "sol", 70.0),  # stopped a minute ago
]


def test_current_views() -> None:
    assert job_speed(SAMPLES, 1, NOW) == 1000.0
    assert job_speed(SAMPLES, 3, NOW) is None
    assert speed_by_network(SAMPLES, NOW) == {"eth": 1100.0, "tor": 3000.0}
    load = miner_load(SAMPLES, NOW)
    assert (load.cpu_percent, load.threads) == (190.0, 4)
    assert miner_load([], NOW).cpu_percent is None


def test_chart_counts_each_job_once_per_slot() -> None:
    chart = speed_chart(SAMPLES, NOW)
    assert chart.end == datetime(2026, 1, 1, 12, 0, 30, tzinfo=UTC)
    assert set(chart.series) == {"eth", "sol", "tor"}
    eth = chart.series["eth"]
    assert len(eth) == CHART_POINTS
    # 25 s and 15 s ago fall in the slot 11:59:30–12:00:00 (mean 950); 5 s ago in the last one.
    assert eth[-2:] == [950.0, 1100.0]
    assert sum(eth) == 2050.0


@given(
    st.lists(
        st.tuples(
            st.floats(min_value=-600, max_value=4000),
            st.integers(min_value=1, max_value=5),
            st.sampled_from(["btc", "eth", "tor"]),
            st.floats(min_value=0, max_value=1e7),
        ),
        max_size=200,
    )
)
def test_chart_is_bounded(rows: list[tuple[float, int, str, float]]) -> None:
    samples = [sample(ago, job, network, speed) for ago, job, network, speed in rows]
    chart = speed_chart(samples, NOW)
    for points in chart.series.values():
        assert len(points) == CHART_POINTS
        assert all(point >= 0 for point in points)
