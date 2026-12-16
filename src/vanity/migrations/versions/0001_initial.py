"""initial schema: accounts, account keys, findings, sessions, audit log

Revision ID: 0001
Revises:
Create Date: 2026-12-16 02:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TZ = sa.DateTime(timezone=True)

# The states and what each one must and must not hold; the application keeps the same rules,
# the database refuses a row that breaks them anyway.
ACCOUNT_STATE_CHECK = """
    (state = 'invited' AND invite_sha256 IS NOT NULL AND invite_expires_at IS NOT NULL
        AND auth_verifier IS NULL AND totp_sealed IS NULL AND NOT totp_confirmed)
 OR (state = 'enrolling' AND invite_sha256 IS NULL AND auth_verifier IS NOT NULL
        AND NOT totp_confirmed)
 OR (state = 'active' AND invite_sha256 IS NULL AND auth_verifier IS NOT NULL
        AND totp_sealed IS NOT NULL AND totp_confirmed)
"""

APPEND_ONLY_SQL = (
    """
    CREATE FUNCTION vanity_forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME USING ERRCODE = 'P0001';
    END $$
    """,
    (
        "CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION vanity_forbid_change()"
    ),
    # A public key never changes, so findings sealed to it stay with the same account. While the
    # key is current its wrapping may change (a new password); a retired key stays erased.
    """
    CREATE FUNCTION vanity_account_key_guard() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'account keys are retired, not deleted' USING ERRCODE = 'P0001';
        END IF;
        IF NEW.public_key IS DISTINCT FROM OLD.public_key
           OR NEW.account_id IS DISTINCT FROM OLD.account_id
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR OLD.retired_at IS NOT NULL
        THEN
            RAISE EXCEPTION 'account key % cannot change this way', OLD.id USING ERRCODE = 'P0001';
        END IF;
        RETURN NEW;
    END $$
    """,
    (
        "CREATE TRIGGER account_key_guard BEFORE UPDATE OR DELETE ON account_key "
        "FOR EACH ROW EXECUTE FUNCTION vanity_account_key_guard()"
    ),
)


def upgrade() -> None:
    op.create_table(
        "account",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("login", sa.String(32), nullable=False, unique=True),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("disabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("invite_sha256", sa.LargeBinary(32)),
        sa.Column("invite_expires_at", TZ),
        sa.Column("auth_verifier", sa.LargeBinary(32)),
        sa.Column("totp_sealed", sa.LargeBinary()),
        sa.Column("totp_confirmed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("totp_last_step", sa.BigInteger(), nullable=False, server_default="-1"),
        sa.Column("failed_sign_ins", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", TZ),
        sa.Column("last_sign_in_at", TZ),
        sa.CheckConstraint("login ~ '^[a-z][a-z0-9_-]{2,31}$'", name="account_login_format"),
        sa.CheckConstraint(ACCOUNT_STATE_CHECK, name="account_state_fields"),
        sa.CheckConstraint("octet_length(invite_sha256) = 32", name="account_invite_len"),
        sa.CheckConstraint("octet_length(auth_verifier) = 32", name="account_verifier_len"),
        sa.CheckConstraint("failed_sign_ins >= 0", name="account_failed_non_negative"),
    )
    op.create_index(
        "account_invite_unique",
        "account",
        ["invite_sha256"],
        unique=True,
        postgresql_where=sa.text("invite_sha256 IS NOT NULL"),
    )
    op.create_table(
        "account_key",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("account.id"), nullable=False),
        sa.Column("public_key", sa.LargeBinary(32), nullable=False),
        sa.Column("wrapped_secret_key", sa.LargeBinary()),
        sa.Column("kdf_salt", sa.LargeBinary(16), nullable=False),
        sa.Column("kdf_opslimit", sa.Integer(), nullable=False),
        sa.Column("kdf_memlimit", sa.BigInteger(), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
        sa.Column("retired_at", TZ),
        sa.CheckConstraint("octet_length(public_key) = 32", name="account_key_pk_len"),
        sa.CheckConstraint("octet_length(kdf_salt) = 16", name="account_key_salt_len"),
        sa.CheckConstraint(
            "(retired_at IS NULL) = (wrapped_secret_key IS NOT NULL)",
            name="account_key_retired_means_erased",
        ),
    )
    op.create_index(
        "account_key_one_current",
        "account_key",
        ["account_id"],
        unique=True,
        postgresql_where=sa.text("retired_at IS NULL"),
    )
    op.create_index("account_key_public_unique", "account_key", ["public_key"], unique=True)
    op.create_table(
        "finding",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("account.id"), nullable=False),
        sa.Column("account_key_id", sa.Integer(), sa.ForeignKey("account_key.id"), nullable=False),
        sa.Column("network", sa.String(16), nullable=False),
        sa.Column("address_format", sa.String(16), nullable=False),
        sa.Column("address", sa.String(128), nullable=False),
        sa.Column("sealed_key", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", TZ, nullable=False),
    )
    op.create_index("finding_account", "finding", ["account_id", "created_at"])
    op.create_table(
        "web_session",
        sa.Column("token_sha256", sa.LargeBinary(32), primary_key=True),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("account.id"), nullable=False),
        sa.Column("purpose", sa.String(8), nullable=False),
        sa.Column("expires_at", TZ, nullable=False),
        sa.CheckConstraint("purpose IN ('enroll', 'full')", name="web_session_purpose"),
    )
    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("at", TZ, nullable=False, server_default=sa.func.now()),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("event", sa.String(64), nullable=False),
        sa.Column("account_id", sa.Integer(), sa.ForeignKey("account.id")),
        sa.Column("origin", sa.String(64), nullable=False, server_default=""),
    )
    for statement in APPEND_ONLY_SQL:
        op.execute(statement)


def downgrade() -> None:
    op.drop_table("audit_log")
    op.drop_table("web_session")
    op.drop_table("finding")
    op.drop_table("account_key")
    op.drop_table("account")
    op.execute("DROP FUNCTION vanity_forbid_change()")
    op.execute("DROP FUNCTION vanity_account_key_guard()")
