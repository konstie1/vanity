"""Engine and session factory. The password is passed as a connect argument, never in a URL."""

from pydantic import SecretStr
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from vanity.config import AppConfig, DatabaseSettings


def make_engine(app_config: AppConfig) -> Engine:
    return engine_for(app_config.settings, app_config.secrets.postgres_password)


def engine_for(settings: DatabaseSettings, password: SecretStr) -> Engine:
    return create_engine(
        settings.database_url,
        connect_args={
            "password": password.get_secret_value(),
            "connect_timeout": 5,
            "options": "-c statement_timeout=15000 -c idle_in_transaction_session_timeout=30000",
        },
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=5,
        hide_parameters=True,
    )


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)
