"""Fixtures: a migrated throwaway PostgreSQL (started by scripts/test.sh), app with a fake clock."""

import os
import secrets
import shutil
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

from vanity.cli.admin import migrate
from vanity.config import AppConfig, Secrets, Settings
from vanity.db.roles import APP_ROLE, MINER_ROLE
from vanity.db.session import engine_for, make_engine, make_session_factory
from vanity.web.app import create_app
from vanity.web.context import AppContext

APP_PASSWORD = SecretStr(secrets.token_urlsafe(24))
MINER_PASSWORD = SecretStr(secrets.token_urlsafe(24))
SESSION_KEY = "test-session-key-0123456789abcdef0123456789"
DATA_KEY = "test-data-key-0123456789abcdef0123456789abcdef"


@dataclass
class FakeClock:
    now: datetime

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


def _test_config() -> AppConfig:
    port = os.environ.get("VANITY_TEST_DB_PORT")
    password_file = os.environ.get("VANITY_TEST_DB_PASSWORD_FILE")
    if not port or not password_file:
        pytest.skip("database tests need scripts/test.sh")
    settings = Settings(
        mode="dev",
        db_host=os.environ.get("VANITY_TEST_DB_HOST", "127.0.0.1"),
        db_port=int(port),
        db_name="vanity_test",
        allowed_hosts="testserver",
        miner_binary=Path(shutil.which("vanity-miner") or "/usr/local/bin/vanity-miner"),
    )
    app_secrets = Secrets(
        postgres_password=SecretStr(Path(password_file).read_text(encoding="utf-8")),
        session_key=SecretStr(SESSION_KEY),
        data_key=SecretStr(DATA_KEY),
    )
    return AppConfig(settings=settings, secrets=app_secrets)


@pytest.fixture(scope="session")
def app_config() -> AppConfig:
    return _test_config()


@pytest.fixture(scope="session")
def engine(app_config: AppConfig) -> Iterator[Engine]:
    """The schema owner: migrations, cleaning between tests, checks of the triggers."""
    engine = make_engine(app_config)
    migrate(engine, APP_PASSWORD, MINER_PASSWORD)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def app_engine(app_config: AppConfig, engine: Engine) -> Iterator[Engine]:
    """The application's role: everything under test runs with its rights."""
    del engine  # only needs to exist: the role is created after the migrations
    settings = app_config.settings.model_copy(update={"db_user": APP_ROLE})
    app_engine = engine_for(settings, APP_PASSWORD)
    yield app_engine
    app_engine.dispose()


@pytest.fixture(scope="session")
def miner_engine(app_config: AppConfig, engine: Engine) -> Iterator[Engine]:
    """The miner worker's role."""
    del engine
    settings = app_config.settings.model_copy(update={"db_user": MINER_ROLE})
    miner_engine = engine_for(settings, MINER_PASSWORD)
    yield miner_engine
    miner_engine.dispose()


@pytest.fixture
def sessions(engine: Engine, app_engine: Engine) -> sessionmaker[Session]:
    with engine.begin() as connection:
        tables = connection.execute(
            text(
                "SELECT string_agg(quote_ident(tablename), ', ') FROM pg_tables "
                "WHERE schemaname = 'public' AND tablename <> 'alembic_version'",
            ),
        ).scalar_one()
        # The audit log refuses TRUNCATE; only the schema owner can switch that off, for a test.
        connection.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_truncate"))
        connection.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        connection.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_truncate"))
    return make_session_factory(app_engine)


@pytest.fixture
def owner_sessions(engine: Engine, sessions: sessionmaker[Session]) -> sessionmaker[Session]:
    """As the schema owner: shows that triggers hold even where rights would allow a change."""
    del sessions  # cleaned tables
    return make_session_factory(engine)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(datetime(2026, 12, 16, 10, 0, tzinfo=UTC))


@pytest.fixture
def ctx(app_config: AppConfig, sessions: sessionmaker[Session], clock: FakeClock) -> AppContext:
    return AppContext(config=app_config, sessions=sessions, clock=clock)


@pytest.fixture
def client(ctx: AppContext) -> Iterator[TestClient]:
    with TestClient(create_app(ctx)) as test_client:
        yield test_client
