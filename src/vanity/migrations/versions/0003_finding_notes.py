"""a person's note and a "used" mark on findings

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-16 23:40:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("finding", sa.Column("note", sa.String(500), nullable=False, server_default=""))
    op.add_column("finding", sa.Column("used_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    op.drop_column("finding", "used_at")
    op.drop_column("finding", "note")
