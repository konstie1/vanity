"""Solana, Tor v3 and Monero job formats

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-17 01:00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = "('btc-p2pkh', 'btc-p2sh-p2wpkh', 'btc-p2wpkh', 'btc-p2tr', 'eth', 'tron')"
NEW = (
    "('btc-p2pkh', 'btc-p2sh-p2wpkh', 'btc-p2wpkh', 'btc-p2tr', 'eth', 'tron', 'sol', 'tor', 'xmr')"
)
CONSTRAINTS = (("job", "job_format"), ("miner_speed", "miner_speed_format"))


def _replace(formats: str) -> None:
    for table, name in CONSTRAINTS:
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, f"address_format IN {formats}")


def upgrade() -> None:
    _replace(NEW)


def downgrade() -> None:
    # Fails while jobs or speeds of the new formats exist: they would have to be deleted first,
    # which a downgrade must not do on its own.
    _replace(OLD)
