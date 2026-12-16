"""Request dependencies: database transaction, sessions, same-origin and CSRF checks."""

from collections.abc import Iterator
from typing import Annotated, Final

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from vanity.db.models import Account
from vanity.security import csrf_valid
from vanity.services import auth
from vanity.services.auth import Purpose
from vanity.web.context import AppContext

SESSION_COOKIE: Final = "vanity_session"
CSRF_HEADER: Final = "x-csrf-token"


class LoginRequiredError(Exception):
    """No valid session for the purpose; turned into a redirect for browsers."""

    def __init__(self, purpose: Purpose) -> None:
        super().__init__(purpose.value)
        self.purpose = purpose


def app_context(request: Request) -> AppContext:
    ctx = request.app.state.ctx
    if not isinstance(ctx, AppContext):
        msg = "application context missing"
        raise TypeError(msg)
    return ctx


Ctx = Annotated[AppContext, Depends(app_context)]


def database(ctx: Ctx) -> Iterator[Session]:
    with ctx.sessions() as session, session.begin():
        yield session


Db = Annotated[Session, Depends(database)]


def client_ip(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown"


def same_origin(request: Request) -> bool:
    """Browsers send Origin on POST; it must be this very scheme and allowed host.

    The Host header is already one of the allowed names (HostMiddleware); the scheme is the one
    the browser used, as the trusted proxy reports it.
    """
    origin = request.headers.get("origin")
    if origin is None:
        return True
    host = request.headers.get("host", "").lower()
    return origin.lower() == f"{request.url.scheme}://{host}"


def require_same_origin(request: Request) -> None:
    if not same_origin(request):
        raise HTTPException(status_code=403, detail="cross-origin request refused")


def _account_for(request: Request, ctx: AppContext, db: Session, purpose: Purpose) -> Account:
    token = request.cookies.get(SESSION_COOKIE, "")
    account = auth.session_account(db, token, purpose, ctx.clock())
    if account is None:
        raise LoginRequiredError(purpose)
    return account


def check_csrf(request: Request, ctx: Ctx) -> None:
    """Synchronizer token bound to the session cookie, sent by our scripts in a header."""
    require_same_origin(request)
    session_token = request.cookies.get(SESSION_COOKIE, "")
    presented = request.headers.get(CSRF_HEADER, "")
    key = ctx.config.secrets.session_key.get_secret_value()
    if not session_token or not presented or not csrf_valid(session_token, key, presented):
        raise HTTPException(status_code=403, detail="CSRF check failed")


def signed_in(request: Request, ctx: Ctx, db: Db) -> Account:
    return _account_for(request, ctx, db, Purpose.FULL)


def enrolling(request: Request, ctx: Ctx, db: Db) -> Account:
    return _account_for(request, ctx, db, Purpose.ENROLL)


SignedInAccount = Annotated[Account, Depends(signed_in)]
EnrollingAccount = Annotated[Account, Depends(enrolling)]
