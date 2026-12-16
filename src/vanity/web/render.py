"""Template rendering and the session cookie."""

from collections.abc import Mapping

from fastapi import Request
from fastapi.responses import HTMLResponse, Response

from vanity.security import csrf_token
from vanity.services.auth import SignedIn
from vanity.web.context import AppContext
from vanity.web.deps import SESSION_COOKIE


def page(
    request: Request,
    ctx: AppContext,
    name: str,
    context: Mapping[str, object] | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    session_token = request.cookies.get(SESSION_COOKIE, "")
    key = ctx.config.secrets.session_key.get_secret_value()
    full: dict[str, object] = {
        "csrf": csrf_token(session_token, key) if session_token else "",
        "dev_mode": ctx.config.settings.mode == "dev",
        "signed_in": False,
    }
    full.update(context or {})
    return ctx.templates.TemplateResponse(request, name, full, status_code=status_code)


def set_session(response: Response, ctx: AppContext, signed_in: SignedIn, max_age: int) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        signed_in.token,
        max_age=max_age,
        httponly=True,
        samesite="strict",
        secure=ctx.config.settings.secure_cookies,
        path="/",
    )


def clear_session(response: Response, ctx: AppContext) -> None:
    response.delete_cookie(
        SESSION_COOKIE,
        path="/",
        httponly=True,
        samesite="strict",
        secure=ctx.config.settings.secure_cookies,
    )
