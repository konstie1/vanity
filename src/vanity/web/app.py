"""FastAPI application factory."""

import logging

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from vanity.web.context import STATIC_DIR, AppContext
from vanity.web.middleware import SecurityMiddleware

_log = logging.getLogger("vanity.app")


def create_app(ctx: AppContext) -> FastAPI:
    app = FastAPI(title="vanity", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.ctx = ctx
    app.add_middleware(SecurityMiddleware)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/health", include_in_schema=False)
    def health() -> JSONResponse:
        with ctx.sessions() as session:
            session.execute(text("SELECT 1"))
        return JSONResponse({"status": "ok"})

    _log.info("app created", extra={"event": "startup"})
    return app
