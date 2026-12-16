"""Configuration: non-secret settings from VANITY_* env, secrets only from files (/run/secrets)."""

import ipaddress
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Final, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

SECRETS_DIR: Final = Path("/run/secrets")
MIN_KEY_LENGTH: Final = 32


class DatabaseSettings(BaseSettings):
    """What every process that talks to the database needs: migrations, web, miner worker."""

    model_config = SettingsConfigDict(env_prefix="VANITY_", extra="forbid", frozen=True)

    db_host: str = "db"
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = "vanity"
    db_user: str = "vanity"
    secrets_dir: Path = SECRETS_DIR

    @property
    def database_url(self) -> str:
        return f"postgresql+psycopg://{self.db_user}@{self.db_host}:{self.db_port}/{self.db_name}"


class Settings(DatabaseSettings):
    """The web application's settings."""

    # "prod" is the default so that a missing variable never silently disables Secure cookies.
    mode: Literal["dev", "prod"] = "prod"
    tls_terminated: bool = False
    session_ttl_hours: int = Field(default=8, ge=1, le=72)
    # Checks rules and gives the chance of one key (`vanity-miner rules`); never searches here.
    miner_binary: Path = Path("/usr/local/bin/vanity-miner")
    # Host names the app answers to, comma-separated, with the port where it is not the
    # scheme's default (`name.example,192.0.2.1:8000`). Any other Host header is refused.
    allowed_hosts: str = Field(default="", validate_default=True)
    # Address or network of the reverse proxy in front of the app. X-Forwarded-For and
    # X-Forwarded-Proto are believed from it only; unset, they are ignored from everyone.
    trusted_proxy: str | None = None

    @field_validator("trusted_proxy")
    @classmethod
    def _proxy_is_an_address(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        # An address or a network, never a wildcard.
        ipaddress.ip_network(value.strip(), strict=False)
        return value.strip()

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts_are_plain(cls, value: str) -> str:
        hosts = [host.strip() for host in value.split(",")]
        if not value.strip() or not all(hosts) or any("*" in host or "/" in host for host in hosts):
            msg = "allowed_hosts: comma-separated host names, no wildcards"
            raise ValueError(msg)
        return ",".join(host.lower() for host in hosts)

    @model_validator(mode="after")
    def _tls_outside_dev(self) -> "Settings":
        if self.mode == "prod" and not self.tls_terminated:
            msg = "outside dev mode the app must run behind TLS (VANITY_TLS_TERMINATED=true)"
            raise ValueError(msg)
        return self

    @property
    def hosts(self) -> frozenset[str]:
        return frozenset(self.allowed_hosts.split(","))

    @property
    def secure_cookies(self) -> bool:
        """Secure cookies always, whatever the scheme of a request (see render.cookie_secure)."""
        return self.mode == "prod"


class FileSecrets(BaseSettings):
    """Read from files named after the fields; never from the environment."""

    model_config = SettingsConfigDict(extra="forbid", frozen=True)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        del settings_cls, env_settings, dotenv_settings
        return (init_settings, file_secret_settings)


class MigrationSecrets(FileSecrets):
    """Only the one-off migration container has these."""

    postgres_password: SecretStr = Field(min_length=1)  # the schema owner
    app_db_password: SecretStr = Field(min_length=16)  # set for the application's role
    miner_db_password: SecretStr = Field(min_length=16)  # set for the miner worker's role


class DatabaseSecrets(FileSecrets):
    """Processes that only need their own database password (the miner worker)."""

    postgres_password: SecretStr = Field(min_length=1)


class Secrets(FileSecrets):
    """The application's secrets. Its database password belongs to VANITY_DB_USER."""

    postgres_password: SecretStr
    session_key: SecretStr
    # Encrypts TOTP seeds at rest and derives the stand-in salt for unknown logins.
    data_key: SecretStr

    @field_validator("session_key", "data_key")
    @classmethod
    def _long_enough(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value().strip()) < MIN_KEY_LENGTH:
            msg = "key is too short"
            raise ValueError(msg)
        return value


@dataclass(frozen=True, slots=True)
class AppConfig:
    settings: Settings
    secrets: Secrets


def load_config() -> AppConfig:
    """Fail fast: invalid config or missing secrets stop the process at startup."""
    settings = Settings()
    secrets = Secrets(_secrets_dir=settings.secrets_dir)  # type: ignore[call-arg]
    return AppConfig(settings=settings, secrets=secrets)


@cache
def config() -> AppConfig:
    return load_config()
