"""The signed-in pages: the history of findings, its notes and marks, ciphertext for the browser."""

from typing import Annotated, Final

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from vanity.domain.jobs import Network
from vanity.domain.result import Err, Ok, Result
from vanity.services import findings
from vanity.services.findings import MAX_NOTE, MAX_QUERY, MAX_SEALED, Filters, Purpose
from vanity.web.deps import Ctx, Db, SignedInAccount, check_csrf, client_ip
from vanity.web.render import page

router = APIRouter()

# Notices are codes, not text from the URL: a crafted link cannot put words on the page.
NOTICES: Final = {"password": "Пароль изменён. Ключи остались прежними."}
FindingId = Annotated[int, Path(ge=1, le=2**62)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class NoteRequest(Strict):
    note: str = Field(max_length=MAX_NOTE, pattern=r"^[^\x00-\x08\x0b-\x1f\x7f]*$")


class UsedRequest(Strict):
    used: bool


class DeleteRequest(Strict):
    address: str = Field(max_length=128)


class SealedRequest(Strict):
    ids: tuple[Annotated[int, Field(ge=1, le=2**62)], ...] = Field(
        min_length=1, max_length=MAX_SEALED
    )
    purpose: Purpose


@router.get("/", response_class=HTMLResponse)
def home(
    request: Request,
    ctx: Ctx,
    db: Db,
    account: SignedInAccount,
    network: Annotated[str, Query(max_length=16)] = "",
    label: Annotated[str, Query(max_length=64)] = "",
    q: Annotated[str, Query(max_length=MAX_QUERY)] = "",
) -> HTMLResponse:
    known = {n.value for n in Network}
    filters = Filters(network=network if network in known else "", label=label, query=q)
    rows = findings.for_account(db, account.id, filters)
    notice = NOTICES.get(request.query_params.get("ok", ""))
    return page(
        request,
        ctx,
        "home.html",
        {
            "signed_in": True,
            "login": account.login,
            "findings": rows,
            "unreadable": sum(1 for row in rows if not row.readable),
            "notice": notice,
            "filters": filters,
            "networks": sorted(known),
            "labels": findings.labels(db, account.id),
        },
    )


def _answer(result: Result[None, str]) -> JSONResponse:
    match result:
        case Ok():
            return JSONResponse({"ok": True})
        case Err(error):
            return JSONResponse({"ok": False, "error": error}, status_code=404)


@router.post("/findings/{finding_id}/note", dependencies=[Depends(check_csrf)])
def finding_note(
    db: Db, account: SignedInAccount, finding_id: FindingId, body: NoteRequest
) -> JSONResponse:
    return _answer(findings.set_note(db, account.id, finding_id, body.note))


@router.post("/findings/{finding_id}/used", dependencies=[Depends(check_csrf)])
def finding_used(
    ctx: Ctx, db: Db, account: SignedInAccount, finding_id: FindingId, body: UsedRequest
) -> JSONResponse:
    return _answer(findings.set_used(db, account.id, finding_id, ctx.clock(), used=body.used))


@router.post("/findings/{finding_id}/delete", dependencies=[Depends(check_csrf)])
def finding_delete(
    request: Request,
    db: Db,
    account: SignedInAccount,
    finding_id: FindingId,
    body: DeleteRequest,
) -> JSONResponse:
    actor = f"account:{account.login}"
    return _answer(
        findings.remove(db, account.id, finding_id, body.address, actor, client_ip(request))
    )


@router.post("/findings/sealed", dependencies=[Depends(check_csrf)])
def finding_sealed(
    request: Request, db: Db, account: SignedInAccount, body: SealedRequest
) -> JSONResponse:
    """Ciphertext for the browser, which opens it with the password; never a plain key."""
    actor = f"account:{account.login}"
    rows = findings.sealed(db, account.id, body.ids, body.purpose, actor, client_ip(request))
    return JSONResponse(
        {
            "findings": [
                {
                    "id": row.id,
                    "network": row.network,
                    "format": row.address_format,
                    "address": row.address,
                    "sealed": row.sealed.hex(),
                    "note": row.note,
                    "created_at": row.created_at.isoformat(),
                }
                for row in rows
            ]
        }
    )
