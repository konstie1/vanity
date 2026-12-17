"""Live pages: one job's progress and the miner overview, each with its event stream."""

from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response, StreamingResponse
from sqlalchemy.orm import Session

from vanity.services import auth, live
from vanity.services.auth import Purpose
from vanity.web.context import AppContext
from vanity.web.deps import SESSION_COOKIE, Ctx, Db, SignedInAccount
from vanity.web.render import page
from vanity.web.streams import Snapshot, stream

router = APIRouter()

JobId = Annotated[int, Path(ge=1, le=2**62)]
_STREAM_HEADERS = {"cache-control": "no-store", "x-accel-buffering": "no"}
# A snapshot for an account (and its session token, checked again on every poll).
type View = Callable[[AppContext, int, str], Snapshot]


@router.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_page(
    request: Request, ctx: Ctx, db: Db, account: SignedInAccount, job_id: JobId
) -> HTMLResponse:
    if live.job_view(db, account.id, job_id, ctx.clock()) is None:
        raise HTTPException(status_code=404, detail="Задача не найдена.")
    context = {"signed_in": True, "login": account.login, "job_id": job_id}
    return page(request, ctx, "job.html", context)


@router.get("/overview", response_class=HTMLResponse)
def overview_page(request: Request, ctx: Ctx, account: SignedInAccount) -> HTMLResponse:
    return page(request, ctx, "overview.html", {"signed_in": True, "login": account.login})


def _account_id(ctx: AppContext, token: str) -> int | None:
    with ctx.sessions() as db:
        account = auth.session_account(db, token, Purpose.FULL, ctx.clock())
        return None if account is None else account.id


def _open(ctx: AppContext, token: str, name: str, view: View) -> Response:
    """Checks the session, takes a stream slot and starts the stream. Answers plain statuses:
    EventSource does not reconnect after one, and the page says why."""
    account_id = _account_id(ctx, token)
    if account_id is None:
        return PlainTextResponse("signed out", status_code=401)
    if view(ctx, account_id, token) is None:
        return PlainTextResponse("not found", status_code=404)
    lease = ctx.streams.acquire(account_id)
    if lease is None:
        return PlainTextResponse("too many live pages open", status_code=429)

    def snapshot() -> Snapshot:
        return view(ctx, account_id, token)

    return StreamingResponse(
        stream(name, snapshot, ctx.streams, lease),
        media_type="text/event-stream",
        headers=_STREAM_HEADERS,
    )


def _signed_in(db: Session, ctx: AppContext, account_id: int, token: str) -> bool:
    account = auth.session_account(db, token, Purpose.FULL, ctx.clock())
    return account is not None and account.id == account_id


@router.get("/jobs/{job_id}/events")
def job_events(request: Request, ctx: Ctx, job_id: JobId) -> Response:
    def view(ctx: AppContext, account_id: int, token: str) -> Snapshot:
        with ctx.sessions() as db, db.begin():
            if not _signed_in(db, ctx, account_id, token):
                return None
            return live.job_view(db, account_id, job_id, ctx.clock())

    return _open(ctx, request.cookies.get(SESSION_COOKIE, ""), "job", view)


@router.get("/overview/events")
def overview_events(request: Request, ctx: Ctx) -> Response:
    def view(ctx: AppContext, account_id: int, token: str) -> Snapshot:
        with ctx.sessions() as db, db.begin():
            if not _signed_in(db, ctx, account_id, token):
                return None
            return live.overview(db, account_id, ctx.clock())

    return _open(ctx, request.cookies.get(SESSION_COOKIE, ""), "overview", view)
