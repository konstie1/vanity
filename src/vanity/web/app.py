"""FastAPI application factory."""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.exceptions import HTTPException as StarletteHTTPException
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from vanity.services.auth import Purpose
from vanity.web import routes_auth, routes_jobs, routes_live, routes_main
from vanity.web.context import STATIC_DIR, AppContext
from vanity.web.deps import LoginRequiredError
from vanity.web.middleware import HostMiddleware, SecurityMiddleware
from vanity.web.render import page

_log = logging.getLogger("vanity.app")


def _wants_json(request: Request) -> bool:
    return request.method != "GET" or "application/json" in request.headers.get("accept", "")


def create_app(ctx: AppContext) -> FastAPI:
    app = FastAPI(title="vanity", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.ctx = ctx
    settings = ctx.config.settings
    # Outermost last: the proxy's headers first (client address, scheme), then security
    # headers and limits around everything, then the Host check.
    app.add_middleware(HostMiddleware, hosts=settings.hosts)
    app.add_middleware(SecurityMiddleware)
    if settings.trusted_proxy is not None:
        app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=settings.trusted_proxy)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.include_router(routes_auth.router)
    app.include_router(routes_main.router)
    app.include_router(routes_jobs.router)
    app.include_router(routes_live.router)

    @app.get("/health", include_in_schema=False)
    def health() -> JSONResponse:
        with ctx.sessions() as session:
            session.execute(text("SELECT 1"))
        return JSONResponse({"status": "ok"})

    @app.exception_handler(LoginRequiredError)
    def _login_required(request: Request, error: LoginRequiredError) -> Response:
        if _wants_json(request):
            return JSONResponse({"error": "Сессия истекла. Войди снова."}, status_code=401)
        target = "/login" if error.purpose == Purpose.FULL else "/login?enroll=1"
        return RedirectResponse(target, status_code=303)

    @app.exception_handler(StarletteHTTPException)
    def _http_error(request: Request, error: StarletteHTTPException) -> Response:
        if _wants_json(request):
            return JSONResponse({"error": str(error.detail)}, status_code=error.status_code)
        context = {"status": error.status_code, "message": str(error.detail)}
        return page(request, ctx, "error.html", context, status_code=error.status_code)

    @app.exception_handler(RequestValidationError)
    def _invalid(request: Request, _: RequestValidationError) -> Response:
        # Field-level detail would echo the submitted values; the browser built them, so a
        # generic answer is enough.
        message = "Запрос повреждён. Обнови страницу и попробуй ещё раз."
        if _wants_json(request):
            return JSONResponse({"error": message}, status_code=422)
        return page(request, ctx, "error.html", {"status": 422, "message": message}, 422)

    _log.info("app created", extra={"event": "startup"})
    return app
