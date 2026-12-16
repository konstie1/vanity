"""Search jobs: the form with a live estimate, the list, pause / resume / cancel."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request
from fastapi.responses import HTMLResponse, JSONResponse

from vanity.domain.jobs import Action, AddressFormat, Priority
from vanity.domain.result import Err, Ok
from vanity.services import jobs
from vanity.services.jobs import EstimateRequest, JobRequest
from vanity.web.deps import Ctx, Db, SignedInAccount, check_csrf
from vanity.web.render import page

router = APIRouter()

RATE_LIMITED = "слишком много проверок, подождите минуту"


@router.get("/jobs", response_class=HTMLResponse)
def jobs_page(request: Request, ctx: Ctx, account: SignedInAccount) -> HTMLResponse:
    return page(
        request,
        ctx,
        "jobs.html",
        {
            "signed_in": True,
            "login": account.login,
            "formats": [(f.name_in_miner, f.label) for f in AddressFormat],
            "priorities": [(p.value, label) for p, label in _PRIORITY_LABELS.items()],
        },
    )


_PRIORITY_LABELS = {Priority.LOW: "низкий", Priority.NORMAL: "обычный", Priority.HIGH: "высокий"}


@router.get("/jobs.json")
def jobs_list(db: Db, account: SignedInAccount) -> JSONResponse:
    return JSONResponse({"jobs": [row.as_json() for row in jobs.for_account(db, account.id)]})


@router.post("/jobs/estimate", dependencies=[Depends(check_csrf)])
def jobs_estimate(
    ctx: Ctx, db: Db, account: SignedInAccount, body: EstimateRequest
) -> JSONResponse:
    if not ctx.limiters.rules.allow(f"account:{account.id}"):
        return JSONResponse({"ok": False, "error": RATE_LIMITED}, status_code=429)
    match jobs.assess(db, ctx.config.settings.miner_binary, body):
        case Ok(assessment):
            return JSONResponse(assessment.as_json())
        case Err(error):
            return JSONResponse({"ok": False, "error": error})


@router.post("/jobs", dependencies=[Depends(check_csrf)])
def jobs_create(ctx: Ctx, db: Db, account: SignedInAccount, body: JobRequest) -> JSONResponse:
    if not ctx.limiters.rules.allow(f"account:{account.id}"):
        return JSONResponse({"ok": False, "error": RATE_LIMITED}, status_code=429)
    match jobs.create(db, ctx.config.settings.miner_binary, account.id, body, ctx.clock()):
        case Ok(job_id):
            return JSONResponse({"ok": True, "id": job_id})
        case Err(error):
            return JSONResponse({"ok": False, "error": error}, status_code=422)


@router.post("/jobs/{job_id}/{action}", dependencies=[Depends(check_csrf)])
def jobs_action(
    ctx: Ctx,
    db: Db,
    account: SignedInAccount,
    job_id: Annotated[int, Path(ge=1, le=2**62)],
    action: Action,
) -> JSONResponse:
    match jobs.act(db, account.id, job_id, action, ctx.clock()):
        case Ok(state):
            return JSONResponse({"ok": True, "state": state.value})
        case Err(error):
            return JSONResponse({"ok": False, "error": error}, status_code=409)
