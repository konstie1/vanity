"""The signed-in pages."""

from typing import Final

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from vanity.services import findings
from vanity.web.deps import Ctx, Db, SignedInAccount
from vanity.web.render import page

router = APIRouter()

# Notices are codes, not text from the URL: a crafted link cannot put words on the page.
NOTICES: Final = {"password": "Пароль изменён. Ключи остались прежними."}


@router.get("/", response_class=HTMLResponse)
def home(request: Request, ctx: Ctx, db: Db, account: SignedInAccount) -> HTMLResponse:
    rows = findings.for_account(db, account.id)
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
        },
    )
