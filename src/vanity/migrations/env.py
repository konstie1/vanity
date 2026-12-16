"""Alembic environment: the app's config and secrets, or a connection passed by the caller."""

from alembic import context
from sqlalchemy import Connection

from vanity.config import load_config
from vanity.db.models import Base
from vanity.db.session import make_engine

target_metadata = Base.metadata


def _run(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_online() -> None:
    passed = context.config.attributes.get("connection")
    if isinstance(passed, Connection):
        _run(passed)
        return
    engine = make_engine(load_config())
    with engine.connect() as connection:
        _run(connection)
    engine.dispose()


run_online()
