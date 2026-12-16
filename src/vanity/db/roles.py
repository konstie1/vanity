"""The application's database role: it works with rows and cannot change the schema or triggers.

Migrations run as the schema owner in a separate one-off container. The application gets only the
password of `vanity_app`, which owns nothing. Everything here is safe to run again.
"""

from typing import Final, cast

import psycopg
from psycopg import sql
from pydantic import SecretStr
from sqlalchemy import Connection, text

APP_ROLE: Final = "vanity_app"
# Rows that are only added. Triggers refuse changes as well; the role has no right to try.
APPEND_ONLY: Final = ("audit_log",)
# Retired, never deleted: findings keep pointing at them.
NO_DELETE: Final = ("account_key",)


def set_up_app_role(connection: Connection, password: SecretStr) -> None:
    """Creates or updates the role and resets its rights. Run after every migration."""
    raw = cast("psycopg.Connection[tuple[object, ...]]", connection.connection.driver_connection)
    exists = connection.execute(
        text("SELECT 1 FROM pg_roles WHERE rolname = :name"), {"name": APP_ROLE}
    ).first()
    # Only the SCRAM verifier is sent, so the password cannot end up in a server log.
    verifier = raw.pgconn.encrypt_password(
        password.get_secret_value().encode(), APP_ROLE.encode(), b"scram-sha-256"
    ).decode()
    role = sql.Identifier(APP_ROLE)
    database = sql.Identifier(raw.info.dbname)
    statements: list[sql.Composed] = []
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
        sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}").format(
            role
        ),
        sql.SQL("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {}").format(role),
        sql.SQL("REVOKE INSERT, UPDATE, DELETE ON alembic_version FROM {}").format(role),
        sql.SQL("REVOKE UPDATE, DELETE ON {} FROM {}").format(
            sql.SQL(", ").join(map(sql.Identifier, APPEND_ONLY)), role
        ),
        sql.SQL("REVOKE DELETE ON {} FROM {}").format(
            sql.SQL(", ").join(map(sql.Identifier, NO_DELETE)), role
        ),
    ]
    with raw.cursor() as cursor:
        for statement in statements:
            cursor.execute(statement)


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
