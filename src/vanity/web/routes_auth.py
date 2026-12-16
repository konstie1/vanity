"""Sign-in pages and their JSON endpoints. The browser derives every key; we get hex strings."""

import base64
import io
from datetime import timedelta
from typing import Final

import segno
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from vanity.domain.accounts import Login, parse_login
from vanity.domain.result import Err, Ok, Result
from vanity.security import totp_uri
from vanity.services import audit, auth
from vanity.services.audit import Event
from vanity.services.auth import KdfParams, NewKey, Purpose, Refusal, SignedIn
from vanity.web.context import AppContext
from vanity.web.deps import (
    SESSION_COOKIE,
    Ctx,
    Db,
    EnrollingAccount,
    SignedInAccount,
    check_csrf,
    client_ip,
    require_same_origin,
)
from vanity.web.render import clear_session, page, set_session

router = APIRouter()

HEX32: Final = r"^[0-9a-f]{64}$"
HEX16: Final = r"^[0-9a-f]{32}$"
WRAPPED_HEX: Final = r"^[0-9a-f]{146}$"
MESSAGES: Final = {
    Refusal.INVALID: "Не подошло. Проверь логин, пароль и код.",
    Refusal.LOCKED: "Слишком много неудачных попыток подряд. Вход закрыт на 15 минут.",
    Refusal.BAD_REQUEST: "Запрос повреждён. Обнови страницу и попробуй ещё раз.",
    Refusal.TOTP_REPLAY: "Этот код уже использован. Дождись следующего.",
}
STATUS: Final = {
    Refusal.INVALID: 401,
    Refusal.LOCKED: 429,
    Refusal.BAD_REQUEST: 400,
    Refusal.TOTP_REPLAY: 401,
}
RATE_LIMITED: Final = "Слишком много попыток с этого адреса. Подожди минуту."


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ParamsRequest(Strict):
    login: str = Field(max_length=64)


class KeyFields(Strict):
    auth_key: str = Field(pattern=HEX32)
    public_key: str = Field(pattern=HEX32)
    salt: str = Field(pattern=HEX16)
    opslimit: int = Field(ge=0, le=1 << 32)
    memlimit: int = Field(ge=0, le=1 << 40)
    wrapped: str = Field(pattern=WRAPPED_HEX)


class FirstSignIn(Strict):
    login: str = Field(max_length=64)
    code: str = Field(max_length=64)
    key: KeyFields


class SignIn(Strict):
    login: str = Field(max_length=64)
    auth_key: str = Field(pattern=HEX32)
    totp: str = Field(max_length=16)


class TotpCode(Strict):
    totp: str = Field(max_length=16)


class PasswordChange(Strict):
    old_auth_key: str = Field(pattern=HEX32)
    key: KeyFields


def _refused(refusal: Refusal) -> JSONResponse:
    return JSONResponse({"error": MESSAGES[refusal]}, status_code=STATUS[refusal])


def _new_key(fields: KeyFields) -> Result[NewKey, Refusal]:
    match auth.parse_params(bytes.fromhex(fields.salt), fields.opslimit, fields.memlimit):
        case Err(error):
            return Err(error)
        case Ok(params):
            return auth.parse_new_key(
                bytes.fromhex(fields.auth_key),
                bytes.fromhex(fields.public_key),
                params,
                bytes.fromhex(fields.wrapped),
            )


def _signed_in_response(request: Request, ctx: AppContext, signed_in: SignedIn) -> JSONResponse:
    match signed_in.purpose:
        case Purpose.ENROLL:
            target, max_age = "/enroll/totp", int(auth.ENROLL_TTL.total_seconds())
        case Purpose.FULL:
            target = "/"
            max_age = int(timedelta(hours=ctx.config.settings.session_ttl_hours).total_seconds())
    response = JSONResponse({"next": target})
    set_session(request, response, ctx, signed_in, max_age)
    return response


def _params_json(params: KdfParams) -> dict[str, object]:
    return {"salt": params.salt.hex(), "opslimit": params.opslimit, "memlimit": params.memlimit}


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, ctx: Ctx) -> HTMLResponse:
    return page(request, ctx, "login.html")


@router.post("/login/params", dependencies=[Depends(require_same_origin)])
def login_params(request: Request, ctx: Ctx, db: Db, body: ParamsRequest) -> JSONResponse:
    """Salt and Argon2id parameters for a login; unknown logins get a stand-in of the same form."""
    if not ctx.limiters.sign_in.allow(f"ip:{client_ip(request)}"):
        return JSONResponse({"error": RATE_LIMITED}, status_code=429)
    login = body.login.strip()
    match parse_login(login):
        case Ok(valid):
            params = auth.kdf_params(db, ctx.config.secrets.data_key.get_secret_value(), valid)
        case Err():
            params = auth.kdf_params(
                db, ctx.config.secrets.data_key.get_secret_value(), Login("-" + login[:63])
            )
    return JSONResponse(_params_json(params))


@router.post("/login", dependencies=[Depends(require_same_origin)])
def login(request: Request, ctx: Ctx, db: Db, body: SignIn) -> JSONResponse:
    ip = client_ip(request)
    if not ctx.limiters.sign_in.allow(f"ip:{ip}"):
        audit.record(db, "anonymous", Event.SIGN_IN_RATE_LIMITED, None, ip)
        return JSONResponse({"error": RATE_LIMITED}, status_code=429)
    match parse_login(body.login):
        case Err():
            return _refused(Refusal.INVALID)
        case Ok(login_name):
            pass
    ttl = timedelta(hours=ctx.config.settings.session_ttl_hours)
    result = auth.sign_in(
        db,
        ctx.config.secrets.data_key.get_secret_value(),
        login_name,
        bytes.fromhex(body.auth_key),
        body.totp,
        now=ctx.clock(),
        ttl=ttl,
        origin=ip,
    )
    match result:
        case Err(refusal):
            return _refused(refusal)
        case Ok(signed_in):
            return _signed_in_response(request, ctx, signed_in)


@router.get("/first", response_class=HTMLResponse)
def first_page(request: Request, ctx: Ctx) -> HTMLResponse:
    return page(
        request,
        ctx,
        "first.html",
        {"opslimit": auth.MIN_OPSLIMIT, "memlimit": auth.MIN_MEMLIMIT},
    )


@router.post("/first", dependencies=[Depends(require_same_origin)])
def first(request: Request, ctx: Ctx, db: Db, body: FirstSignIn) -> JSONResponse:
    ip = client_ip(request)
    if not ctx.limiters.invite.allow(f"ip:{ip}"):
        return JSONResponse({"error": RATE_LIMITED}, status_code=429)
    match parse_login(body.login), _new_key(body.key):
        case Ok(login_name), Ok(new_key):
            pass
        case (Err(), _):
            return _refused(Refusal.INVALID)
        case (_, Err(refusal)):
            return _refused(refusal)
    match auth.first_sign_in(db, login_name, body.code, new_key, ctx.clock(), ip):
        case Err(refusal):
            return _refused(refusal)
        case Ok(signed_in):
            return _signed_in_response(request, ctx, signed_in)


def _qr_svg(uri: str) -> str:
    buffer = io.BytesIO()
    segno.make(uri, error="m").save(buffer, kind="svg", scale=5, border=2, xmldecl=False)
    return buffer.getvalue().decode("utf-8")


@router.get("/enroll/totp", response_class=HTMLResponse)
def totp_page(request: Request, ctx: Ctx, db: Db, account: EnrollingAccount) -> HTMLResponse:
    seed = auth.pending_totp_seed(db, ctx.config.secrets.data_key.get_secret_value(), account.id)
    uri = totp_uri(seed, account.login)
    # The seed goes to this page only, which is not cached (Cache-Control: no-store).
    return page(
        request,
        ctx,
        "enroll_totp.html",
        {"qr_svg_uri": "data:image/svg+xml;base64," + _b64(_qr_svg(uri)), "seed": seed},
    )


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


@router.post("/enroll/totp", dependencies=[Depends(check_csrf)])
def totp_confirm(
    request: Request, ctx: Ctx, db: Db, account: EnrollingAccount, body: TotpCode
) -> JSONResponse:
    ttl = timedelta(hours=ctx.config.settings.session_ttl_hours)
    data_key = ctx.config.secrets.data_key.get_secret_value()
    match auth.confirm_totp(
        db, data_key, account.id, body.totp, now=ctx.clock(), ttl=ttl, origin=client_ip(request)
    ):
        case Err(refusal):
            return _refused(refusal)
        case Ok(signed_in):
            return _signed_in_response(request, ctx, signed_in)


@router.get("/account/key")
def account_key(db: Db, account: SignedInAccount) -> JSONResponse:
    """What the browser needs to unwrap the account key: public or encrypted values only."""
    key = auth.current_key(db, account.id)
    if key is None:
        return JSONResponse({"error": "no key"}, status_code=404)
    return JSONResponse(
        {
            "login": account.login,
            "public_key": key.public_key.hex(),
            "wrapped": key.wrapped.hex(),
            **_params_json(key.params),
        }
    )


@router.get("/account/password", response_class=HTMLResponse)
def password_page(request: Request, ctx: Ctx, account: SignedInAccount) -> HTMLResponse:
    return page(request, ctx, "password.html", {"signed_in": True, "login": account.login})


@router.post("/account/password", dependencies=[Depends(check_csrf)])
def password_change(
    request: Request, db: Db, account: SignedInAccount, body: PasswordChange
) -> JSONResponse:
    match _new_key(body.key):
        case Err(refusal):
            return _refused(refusal)
        case Ok(new_key):
            pass
    match auth.change_password(
        db, account.id, bytes.fromhex(body.old_auth_key), new_key, client_ip(request)
    ):
        case Err(refusal):
            return _refused(refusal)
        case Ok():
            return JSONResponse({"next": "/?ok=password"})


@router.post("/logout", dependencies=[Depends(check_csrf)])
def logout(request: Request, ctx: Ctx, db: Db, account: SignedInAccount) -> Response:
    auth.end_session(db, request.cookies.get(SESSION_COOKIE, ""))
    audit.record(db, f"account:{account.login}", Event.SIGN_OUT, account.id, client_ip(request))
    response = RedirectResponse("/login", status_code=303)
    clear_session(request, response, ctx)
    return response
