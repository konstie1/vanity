"""Server-side admin entry point (runs inside the app container).

vanity-admin migrate                      as the schema owner: migrations, the application's role
vanity-admin serve                        as the application's role: serve HTTP; never migrates
vanity-admin account create LOGIN         prints a one-time first-sign-in code (24 h)
vanity-admin account list
vanity-admin account disable|enable LOGIN
vanity-admin account reset LOGIN --confirm LOGIN
"""

import argparse
import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import TextIO

import uvicorn
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from pydantic import SecretStr
from sqlalchemy import Engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from vanity.config import AppConfig, DatabaseSettings, MigrationSecrets, load_config
from vanity.db.roles import can_change_schema, set_up_app_role, set_up_miner_role
from vanity.db.session import engine_for, make_engine, make_session_factory
from vanity.domain.accounts import Login, parse_login
from vanity.domain.result import Err, Ok, Result
from vanity.logs import setup_logging
from vanity.services import accounts, audit
from vanity.services.accounts import Invite
from vanity.services.audit import OPERATOR, Event
from vanity.web.app import create_app
from vanity.web.context import AppContext, utc_now

_log = logging.getLogger("vanity.admin")
_MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"

RESET_WARNING = (
    "Сброс: аккаунт получит новый код первого входа, пароль и TOTP задаются заново.\n"
    "Ключ аккаунта будет стёрт. Все уже найденные ключи этого аккаунта станут нечитаемыми\n"
    "навсегда — восстановить их не сможет никто."
)


def migrate(engine: Engine, app_password: SecretStr, miner_password: SecretStr) -> None:
    """As the schema owner: migrations, then the rights of the application's and miner's roles."""
    alembic_config = AlembicConfig()
    alembic_config.set_main_option("script_location", str(_MIGRATIONS))
    with engine.begin() as connection:
        alembic_config.attributes["connection"] = connection
        command.upgrade(alembic_config, "head")
        set_up_app_role(connection, app_password)
        set_up_miner_role(connection, miner_password)
    _log.info("migrations applied", extra={"event": "migrate"})


def startup_problem(engine: Engine) -> str | None:
    """Why the application must not start on this database, or None."""
    alembic_config = AlembicConfig()
    alembic_config.set_main_option("script_location", str(_MIGRATIONS))
    head = ScriptDirectory.from_config(alembic_config).get_current_head()
    with engine.connect() as connection:
        if can_change_schema(connection):
            return "the application's database role can change the schema; use vanity_app"
        if not inspect(connection).has_table("alembic_version"):
            return "the database has no tables: run vanity-admin migrate"
        current = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
    return None if current == head else "the database is not at the current migration"


def serve(app_config: AppConfig) -> None:
    engine = make_engine(app_config)
    problem = startup_problem(engine)
    if problem is not None:
        raise SystemExit(problem)
    ctx = AppContext(config=app_config, sessions=make_session_factory(engine))
    uvicorn.run(
        create_app(ctx),
        # Inside the container only; the host publishes the port on the VPN address alone.
        host="0.0.0.0",  # noqa: S104
        port=8000,
        log_config=None,
        access_log=False,
        server_header=False,
        proxy_headers=False,
        timeout_graceful_shutdown=10,
        limit_concurrency=100,
    )


def _invite_text(login: str, invite: Invite) -> str:
    return (
        f"Код первого входа для {login}: {invite.code}\n"
        f"Действует до {invite.expires_at:%Y-%m-%d %H:%M} UTC, срабатывает один раз.\n"
        "Передай его человеку лично; больше он нигде не показывается.\n"
    )


def _when(moment: datetime | None) -> str:
    return "—" if moment is None else f"{moment:%Y-%m-%d %H:%M}"


def account_command(
    sessions: sessionmaker[Session],
    args: argparse.Namespace,
    now: datetime,
    out: TextIO,
) -> int:
    """Runs one `account` subcommand; returns the exit code. Errors go to `out` as text."""
    action: str = args.action
    if action == "list":
        with sessions() as db, db.begin():
            rows = accounts.listing(db)
            audit.record(db, OPERATOR, Event.ACCOUNTS_LISTED)
        out.write("логин\tсостояние\tсоздан\tпоследний вход\tотключён\tзаблокирован до\n")
        for row in rows:
            locked = _when(row.locked_until) if row.locked_until and row.locked_until > now else "—"
            out.write(
                f"{row.login}\t{row.state.value}\t{_when(row.created_at)}\t"
                f"{_when(row.last_sign_in_at)}\t{'да' if row.disabled else 'нет'}\t{locked}\n"
            )
        return 0
    match parse_login(args.login):
        case Err(error):
            out.write(f"ошибка: {error}\n")
            return 2
        case Ok(login):
            pass
    if action == "reset" and args.confirm != login:
        with sessions() as db, db.begin():
            audit.record(db, OPERATOR, Event.ACCOUNT_CHANGE_REFUSED)
        out.write("ошибка: --confirm должен повторять логин; ничего не изменено\n")
        return 2
    with sessions() as db, db.begin():
        result = _change(db, action, login, now)
    if isinstance(result, Err):
        with sessions() as db, db.begin():
            audit.record(db, OPERATOR, Event.ACCOUNT_CHANGE_REFUSED)
    match result:
        case Ok(text):
            out.write(text)
            return 0
        case Err(error):
            out.write(f"ошибка: {error}\n")
            return 1


def _change(db: Session, action: str, login: Login, now: datetime) -> Result[str, str]:
    """The operator's change; on success, the text to show them."""
    match action:
        case "create":
            return _as_text(login, accounts.create(db, login, now))
        case "reset":
            return _as_text(login, accounts.reset(db, login, now))
        case "disable" | "enable":
            disabled = action == "disable"
            match accounts.set_disabled(db, login, disabled=disabled):
                case Ok():
                    return Ok(f"{login}: {'отключён' if disabled else 'включён'}\n")
                case Err(error):
                    return Err(error)
        case _:
            return Err(f"неизвестное действие {action}")


def _as_text(login: str, result: Result[Invite, str]) -> Result[str, str]:
    match result:
        case Ok(invite):
            return Ok(_invite_text(login, invite))
        case Err(error):
            return Err(error)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vanity-admin")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve")
    commands.add_parser("migrate")
    account = commands.add_parser("account")
    actions = account.add_subparsers(dest="action", required=True)
    actions.add_parser("list")
    for name in ("create", "disable", "enable"):
        actions.add_parser(name).add_argument("login")
    reset = actions.add_parser("reset")
    reset.add_argument("login")
    reset.add_argument("--confirm", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    match args.command:
        case "serve":
            setup_logging()
            serve(load_config())
        case "migrate":
            setup_logging()
            settings = DatabaseSettings()
            secrets = MigrationSecrets(_secrets_dir=settings.secrets_dir)  # type: ignore[call-arg]
            engine = engine_for(settings, secrets.postgres_password)
            migrate(engine, secrets.app_db_password, secrets.miner_db_password)
            engine.dispose()
        case "account":
            engine = make_engine(load_config())
            try:
                return account_command(make_session_factory(engine), args, utc_now(), sys.stdout)
            finally:
                engine.dispose()
        case _:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
