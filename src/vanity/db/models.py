"""Tables. Invariants that matter for security are also CHECK constraints in the migration."""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    SmallInteger,
    String,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "account"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login: Mapped[str] = mapped_column(String(32), unique=True)
    state: Mapped[str] = mapped_column(String(16))
    disabled: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # INVITED: hash of the one-time code and its end of validity.
    invite_sha256: Mapped[bytes | None] = mapped_column(LargeBinary(32))
    invite_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # SHA-256 of the key the browser derives from the password; never the password.
    auth_verifier: Mapped[bytes | None] = mapped_column(LargeBinary(32))
    # TOTP seed encrypted with a server key; while ENROLLING, the one being confirmed.
    totp_sealed: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_confirmed: Mapped[bool] = mapped_column(default=False)
    totp_last_step: Mapped[int] = mapped_column(BigInteger, default=-1)
    failed_sign_ins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_sign_in_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AccountKey(Base):
    """The account's X25519 key pair; the secret half only wrapped by the browser."""

    __tablename__ = "account_key"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("account.id"))
    public_key: Mapped[bytes] = mapped_column(LargeBinary(32))
    # NULL after a reset: the key is erased, findings sealed to it can no longer be opened.
    wrapped_secret_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    kdf_salt: Mapped[bytes] = mapped_column(LargeBinary(16))
    kdf_opslimit: Mapped[int] = mapped_column(Integer)
    kdf_memlimit: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Finding(Base):
    """A found address. The key is only ever stored sealed to an account key."""

    __tablename__ = "finding"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("account.id"))
    account_key_id: Mapped[int] = mapped_column(ForeignKey("account_key.id"))
    network: Mapped[str] = mapped_column(String(16))
    address_format: Mapped[str] = mapped_column(String(16))
    address: Mapped[str] = mapped_column(String(128))
    sealed_key: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    job_id: Mapped[int | None] = mapped_column(ForeignKey("job.id"))
    note: Mapped[str] = mapped_column(String(500), default="")
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Job(Base):
    """A search job. The miner's worker moves it between states; people pause and cancel it."""

    __tablename__ = "job"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("account.id"))
    account_key_id: Mapped[int] = mapped_column(ForeignKey("account_key.id"))
    label: Mapped[str] = mapped_column(String(64), default="")
    address_format: Mapped[str] = mapped_column(String(16))
    # The rule as the miner reads it (vanity-miner RuleSpec), already checked by it.
    rule: Mapped[dict[str, Any]] = mapped_column(JSONB)
    probability: Mapped[float] = mapped_column(Float)
    encodes_every_key: Mapped[bool]
    wanted: Mapped[int] = mapped_column(SmallInteger)
    found: Mapped[int] = mapped_column(SmallInteger, default=0)
    priority: Mapped[int] = mapped_column(SmallInteger)
    time_limit_seconds: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16))
    threads: Mapped[int] = mapped_column(SmallInteger, default=0)
    keys_tested: Mapped[int] = mapped_column(BigInteger, default=0)
    run_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    error: Mapped[str | None] = mapped_column(String(32))
    # The closest address so far that did not match (public data), and how close it came.
    best_matched: Mapped[int] = mapped_column(SmallInteger, default=0)
    best_total: Mapped[int] = mapped_column(SmallInteger, default=0)
    best_address: Mapped[str] = mapped_column(String(128), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MinerSpeed(Base):
    """Keys per second per thread, measured on running jobs."""

    __tablename__ = "miner_speed"

    address_format: Mapped[str] = mapped_column(String(16), primary_key=True)
    encodes_every_key: Mapped[bool] = mapped_column(primary_key=True)
    keys_per_second: Mapped[float] = mapped_column(Float)
    measured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MinerSample(Base):
    """One running job's speed and CPU use over about ten seconds; kept for two hours."""

    __tablename__ = "miner_sample"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("job.id"))
    address_format: Mapped[str] = mapped_column(String(16))
    network: Mapped[str] = mapped_column(String(8))
    threads: Mapped[int] = mapped_column(SmallInteger)
    keys_per_second: Mapped[float] = mapped_column(Float)
    cpu_percent: Mapped[float | None] = mapped_column(Float)


class WebSession(Base):
    __tablename__ = "web_session"

    token_sha256: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("account.id"))
    # "enroll": between the one-time code and the end of the first sign-in; "full": signed in.
    purpose: Mapped[str] = mapped_column(String(8))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AuditLog(Base):
    """Append-only: the database refuses updates and deletes."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    actor: Mapped[str] = mapped_column(String(64))
    event: Mapped[str] = mapped_column(String(64))
    account_id: Mapped[int | None] = mapped_column(ForeignKey("account.id"))
    origin: Mapped[str] = mapped_column(String(64), default="")
