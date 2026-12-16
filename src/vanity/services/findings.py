"""Found addresses of one account. Ciphertext goes only to that account's browser."""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from vanity.db.models import AccountKey, Finding


@dataclass(frozen=True, slots=True)
class FindingRow:
    id: int
    network: str
    address_format: str
    address: str
    created_at: datetime
    # False once the key it was sealed to has been erased by a reset: no one can open it.
    readable: bool


def for_account(db: Session, account_id: int) -> list[FindingRow]:
    rows = db.execute(
        select(Finding, AccountKey.retired_at)
        .join(AccountKey, AccountKey.id == Finding.account_key_id)
        .where(Finding.account_id == account_id)
        .order_by(Finding.created_at.desc(), Finding.id.desc())
    ).all()
    return [
        FindingRow(
            id=finding.id,
            network=finding.network,
            address_format=finding.address_format,
            address=finding.address,
            created_at=finding.created_at,
            readable=retired_at is None,
        )
        for finding, retired_at in rows
    ]
