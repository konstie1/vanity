"""Database roles of the processes. They work with rows and cannot change the schema or triggers.

Migrations run as the schema owner in a separate one-off container. The web application gets only
the password of `vanity_app`, the miner worker only that of `vanity_miner`; neither owns anything.
Everything here is safe to run again.
"""

from typing import Final, cast

import psycopg
from psycopg import sql
from pydantic import SecretStr
from sqlalchemy import Connection, text

APP_ROLE: Final = "vanity_app"
# The miner's worker: reads jobs and public keys, writes job progress and findings. Nothing else.
MINER_ROLE: Final = "vanity_miner"
# Columns of `job` the worker may change; the rest (rule, owner, limits) are the web's.
MINER_JOB_COLUMNS: Final = (
    "state",
    "found",
    "threads",
    "keys_tested",
    "run_seconds",
    "error",
    "best_matched",
    "best_total",
    "best_address",
    "started_at",
    "finished_at",
    "updated_at",
)
# Public parts of an account key; never its wrapped secret half or salts.
MINER_KEY_COLUMNS: Final = ("id", "account_id", "public_key", "retired_at")
# Rows that are only added. Triggers refuse changes as well; the role has no right to try.
APPEND_ONLY: Final = ("audit_log",)
# Retired, never deleted: findings keep pointing at them.
NO_DELETE: Final = ("account_key",)

type Statements = list[sql.Composed]


def _raw(connection: Connection) -> "psycopg.Connection[tuple[object, ...]]":
    return cast("psycopg.Connection[tuple[object, ...]]", connection.connection.driver_connection)


def _names(names: tuple[str, ...]) -> sql.Composed:
    return sql.SQL(", ").join(map(sql.Identifier, names))


def _login_role(connection: Connection, name: str, password: SecretStr) -> Statements:
    """A login role that owns nothing and starts without rights on any table."""
    raw = _raw(connection)
    exists = connection.execute(
        text("SELECT 1 FROM pg_roles WHERE rolname = :name"), {"name": name}
    ).first()
    # Only the SCRAM verifier is sent, so the password cannot end up in a server log.
    verifier = raw.pgconn.encrypt_password(
        password.get_secret_value().encode(), name.encode(), b"scram-sha-256"
    ).decode()
    role = sql.Identifier(name)
    database = sql.Identifier(raw.info.dbname)
    statements: Statements = []
    if exists is None:
        statements.append(sql.SQL("CREATE ROLE {}").format(role))
    statements += [
        sql.SQL(
            "ALTER ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
            "NOINHERIT PASSWORD {}"
        ).format(role, sql.Literal(verifier)),
        sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(database),
        sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(database, role),
        sql.SQL("REVOKE CREATE ON SCHEMA public FROM PUBLIC").format(),
        sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(role),
        sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {}").format(role),
        sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role),
    ]
    return statements


def _run(connection: Connection, statements: Statements) -> None:
    with _raw(connection).cursor() as cursor:
        for statement in statements:
            cursor.execute(statement)


def set_up_app_role(connection: Connection, password: SecretStr) -> None:
    """Creates or updates the web application's role and resets its rights. After every
    migration."""
    role = sql.Identifier(APP_ROLE)
    statements = _login_role(connection, APP_ROLE, password)
    statements += [
        sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}").format(
            role
        ),
        sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {}").format(role),
        sql.SQL("REVOKE INSERT, UPDATE, DELETE ON alembic_version FROM {}").format(role),
        sql.SQL("REVOKE UPDATE, DELETE ON {} FROM {}").format(_names(APPEND_ONLY), role),
        sql.SQL("REVOKE DELETE ON {} FROM {}").format(_names(NO_DELETE), role),
        # Measured speed and samples are the worker's to write; the web only reads them.
        sql.SQL("REVOKE INSERT, UPDATE, DELETE ON miner_speed, miner_sample FROM {}").format(role),
    ]
    _run(connection, statements)


def set_up_miner_role(connection: Connection, password: SecretStr) -> None:
    """Creates or updates the miner worker's role: column-level rights only. After every
    migration."""
    role = sql.Identifier(MINER_ROLE)
    statements = _login_role(connection, MINER_ROLE, password)
    statements += [
        sql.SQL("GRANT SELECT ON job TO {}").format(role),
        sql.SQL("GRANT UPDATE ({}) ON job TO {}").format(_names(MINER_JOB_COLUMNS), role),
        sql.SQL("GRANT SELECT ({}) ON account_key TO {}").format(_names(MINER_KEY_COLUMNS), role),
        # INSERT … RETURNING id needs to read the new row's id, and nothing more.
        sql.SQL("GRANT INSERT, SELECT (id) ON finding TO {}").format(role),
        sql.SQL("GRANT USAGE ON SEQUENCE finding_id_seq TO {}").format(role),
        sql.SQL("GRANT SELECT, INSERT, UPDATE ON miner_speed TO {}").format(role),
        # Samples: written, and deleted after two hours; nothing else.
        sql.SQL("GRANT INSERT, DELETE, SELECT (id, at) ON miner_sample TO {}").format(role),
        sql.SQL("GRANT USAGE ON SEQUENCE miner_sample_id_seq TO {}").format(role),
    ]
    _run(connection, statements)


def can_change_schema(connection: Connection) -> bool:
    """True if the current role could switch triggers off, directly or through another role."""
    return bool(
        connection.execute(
            text(
                """
                SELECT r.rolsuper OR r.rolcreaterole
                    OR has_schema_privilege(current_user, 'public', 'CREATE')
                    OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid)
                    OR EXISTS (
                        SELECT 1 FROM pg_class c
                        WHERE c.relnamespace = 'public'::regnamespace AND c.relowner = r.oid
                    )
                    OR EXISTS (
                        SELECT 1 FROM pg_class c
                        WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
                          AND has_table_privilege(current_user, c.oid, 'TRUNCATE, TRIGGER')
                    )
                FROM pg_roles r WHERE r.rolname = current_user
                """
            )
        ).scalar_one()
    )
