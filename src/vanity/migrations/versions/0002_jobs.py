"""search jobs, the miner's measured speed, findings linked to their job

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-16 21:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TZ = sa.DateTime(timezone=True)
FORMATS = "('btc-p2pkh', 'btc-p2sh-p2wpkh', 'btc-p2wpkh', 'btc-p2tr', 'eth', 'tron')"
STATES = "('queued', 'running', 'paused', 'done', 'cancelled', 'expired', 'failed')"


def upgrade() -> None:
    op.create_table(
        "job",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("account.id"), nullable=False),
        # The key findings are sealed to: the account's current key when the job was made.
        sa.Column("account_key_id", sa.Integer(), sa.ForeignKey("account_key.id"), nullable=False),
        sa.Column("label", sa.String(64), nullable=False, server_default=""),
        sa.Column("address_format", sa.String(16), nullable=False),
        sa.Column("rule", postgresql.JSONB(), nullable=False),
        sa.Column("probability", sa.Float(), nullable=False),
        sa.Column("encodes_every_key", sa.Boolean(), nullable=False),
        sa.Column("wanted", sa.SmallInteger(), nullable=False),
        sa.Column("found", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column("priority", sa.SmallInteger(), nullable=False),
        sa.Column("time_limit_seconds", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("threads", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column("keys_tested", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("run_seconds", sa.Float(), nullable=False, server_default="0"),
        # A short code, never free text from the miner.
        sa.Column("error", sa.String(32)),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("started_at", TZ),
        sa.Column("finished_at", TZ),
        sa.Column("updated_at", TZ, nullable=False),
        sa.CheckConstraint(f"address_format IN {FORMATS}", name="job_format"),
        sa.CheckConstraint(f"state IN {STATES}", name="job_state"),
        sa.CheckConstraint("wanted BETWEEN 1 AND 100", name="job_wanted"),
        sa.CheckConstraint("found BETWEEN 0 AND wanted", name="job_found"),
        sa.CheckConstraint("priority BETWEEN 0 AND 2", name="job_priority"),
        sa.CheckConstraint("threads BETWEEN 0 AND 4", name="job_threads"),
        sa.CheckConstraint("time_limit_seconds BETWEEN 60 AND 31536000", name="job_time_limit"),
        sa.CheckConstraint("probability > 0 AND probability <= 1", name="job_probability"),
        sa.CheckConstraint("keys_tested >= 0 AND run_seconds >= 0", name="job_counters"),
        sa.CheckConstraint(
            "(state IN ('done', 'cancelled', 'expired', 'failed')) = (finished_at IS NOT NULL)",
            name="job_finished_at",
        ),
    )
    op.create_index(
        "job_active", "job", ["state"], postgresql_where=sa.text("state IN ('queued', 'running')")
    )
    op.create_index("job_account", "job", ["account_id", "created_at"])
    # Keys per second per thread, measured on running jobs, for the time estimate.
    op.create_table(
        "miner_speed",
        sa.Column("address_format", sa.String(16), primary_key=True),
        sa.Column("encodes_every_key", sa.Boolean(), primary_key=True),
        sa.Column("keys_per_second", sa.Float(), nullable=False),
        sa.Column("measured_at", TZ, nullable=False),
        sa.CheckConstraint(f"address_format IN {FORMATS}", name="miner_speed_format"),
        sa.CheckConstraint("keys_per_second > 0", name="miner_speed_positive"),
    )
    op.add_column("finding", sa.Column("job_id", sa.BigInteger(), sa.ForeignKey("job.id")))
    op.create_index("finding_job", "finding", ["job_id"])


def downgrade() -> None:
    op.drop_index("finding_job", "finding")
    op.drop_column("finding", "job_id")
    op.drop_table("miner_speed")
    op.drop_index("job_account", "job")
    op.drop_index("job_active", "job")
    op.drop_table("job")
