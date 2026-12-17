"""live progress: a job's best partial match, and speed samples of the last two hours

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-17 02:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "job", sa.Column("best_matched", sa.SmallInteger, nullable=False, server_default="0")
    )
    op.add_column(
        "job", sa.Column("best_total", sa.SmallInteger, nullable=False, server_default="0")
    )
    op.add_column(
        "job", sa.Column("best_address", sa.String(128), nullable=False, server_default="")
    )
    op.create_check_constraint(
        "job_best", "job", "best_matched BETWEEN 0 AND best_total AND best_total <= 128"
    )
    op.create_table(
        "miner_sample",
        sa.Column("id", sa.BigInteger, primary_key=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("job_id", sa.BigInteger, sa.ForeignKey("job.id"), nullable=False),
        sa.Column("address_format", sa.String(16), nullable=False),
        sa.Column("network", sa.String(8), nullable=False),
        sa.Column("threads", sa.SmallInteger, nullable=False),
        sa.Column("keys_per_second", sa.Float, nullable=False),
        sa.Column("cpu_percent", sa.Float),
        sa.CheckConstraint("threads BETWEEN 1 AND 4", name="miner_sample_threads"),
        sa.CheckConstraint("keys_per_second >= 0", name="miner_sample_speed"),
        sa.CheckConstraint(
            "cpu_percent IS NULL OR cpu_percent BETWEEN 0 AND 1000", name="miner_sample_cpu"
        ),
    )
    op.create_index("ix_miner_sample_at", "miner_sample", ["at"])


def downgrade() -> None:
    op.drop_index("ix_miner_sample_at", "miner_sample")
    op.drop_table("miner_sample")
    op.drop_constraint("job_best", "job", type_="check")
    op.drop_column("job", "best_address")
    op.drop_column("job", "best_total")
    op.drop_column("job", "best_matched")
