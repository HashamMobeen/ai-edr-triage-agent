"""JSON API and server-rendered UI. Approving an action only writes a decision row."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from triage.agent.enrichment import enrich
from triage.agent.guardrails import decode_powershell
from triage.agent.tools import get_process_context
from triage.api import webhook
from triage.api.auth import (
    COOKIE,
    is_authenticated,
    key_matches,
    require_api_key,
    require_login,
    session_cookie_value,
)
from triage.data import attack_version, mitre_techniques
from triage.db import ActionAlreadyDecided, NotFound
from triage.models import (
    SEVERITY_ORDER,
    ActionStatus,
    Alert,
    ProposedAction,
    Severity,
    Source,
    TriageResult,
    TriageStatus,
)

api = APIRouter(tags=["api"])
ui = APIRouter(include_in_schema=False)
WRITE = [Depends(require_api_key)]
UI_WRITE = [Depends(require_login)]

BANNER = "Actions are proposals only. Nothing is executed."


# Helpers -----------------------------------------------------------------------


def _state(request: Request):
    return request.app.state


def _alert_or_404(request: Request, alert_id: int) -> Alert:
    try:
        return _state(request).db.get_alert(alert_id)
    except NotFound as exc:
        raise HTTPException(404, str(exc)) from None


def _decide(
    request: Request,
    action_id: int,
    decision: ActionStatus,
    note: str,
    background: BackgroundTasks,
) -> dict:
    state = _state(request)
    db = state.db
    try:
        record = db.decide(action_id, decision, note[:1000])
    except NotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except ActionAlreadyDecided as exc:
        raise HTTPException(409, str(exc)) from None
    body = {"decision": record.model_dump(mode="json"), "executed": False, "note": BANNER}
    if state.settings.webhook_url:
        action = db.get_action(action_id)
        event = webhook.decision_event(
            body["decision"],
            action,
            db.get_alert(action.alert_id),
            db.latest_triage_result(action.alert_id),
        )
        background.add_task(
            webhook.send, state.settings.webhook_url, event, state.webhook_deliveries
        )
    return body


def _run_batch(state, ids: list[int]) -> None:
    batch = state.batch
    try:
        for alert_id in ids:
            result = state.agent.triage_and_store(alert_id)
            batch.done += 1
            if result.status == TriageStatus.needs_human:
                batch.needs_human += 1
    except Exception as exc:  # keep the UI informed instead of failing silently
        batch.error = str(exc)[:300]
    finally:
        batch.running = False


def _stale_ids(state) -> list[int]:
    return state.db.stale_alert_ids(state.provider.name, state.provider.model)


def _start_batch(
    request: Request, background: BackgroundTasks, limit: int | None, scope: str = "untriaged"
) -> dict:
    state = _state(request)
    batch = state.batch
    with batch.lock:
        if batch.running:
            return {"started": False, **batch.as_dict()}
        ids = state.db.untriaged_alert_ids() if scope == "untriaged" else _stale_ids(state)
        if limit:
            ids = ids[:limit]
        batch.running = bool(ids)
        batch.total, batch.done, batch.needs_human, batch.error = len(ids), 0, 0, ""
    if ids:
        background.add_task(_run_batch, state, ids)
    return {"started": bool(ids), **batch.as_dict()}


class AlertItem(BaseModel):
    alert: Alert
    triage: TriageResult | None = None


class AlertDetail(AlertItem):
    actions: list[ProposedAction] = Field(default_factory=list)


class DecisionBody(BaseModel):
    note: str = Field(default="", max_length=1000)


# JSON API ------------------------------------------------------------------------


@api.get("/alerts", response_model=list[AlertItem])
def list_alerts(
    request: Request,
    severity: Severity | None = None,
    status: Annotated[str | None, Query(pattern="^(ok|needs_human|untriaged)$")] = None,
    source: Source | None = None,
    limit: Annotated[int, Query(ge=1, le=2000)] = 500,
):
    rows = _state(request).db.list_alerts(
        severity=severity.value if severity else None,
        status=status,
        source=source.value if source else None,
        limit=limit,
    )
    return [AlertItem(alert=a, triage=t) for a, t in rows]


@api.post("/alerts", status_code=201, dependencies=WRITE)
def ingest_alerts(request: Request, alerts: Annotated[list[Alert], Field(max_length=1000)]):
    """Ingest normalised alerts. Duplicates (same source and external_id) are ignored."""
    clean = [a.model_copy(update={"id": None}) for a in alerts]
    return {"ids": _state(request).db.insert_alerts(clean)}


class DemoSeed(BaseModel):
    seed: int = 42
    count: int = Field(default=300, ge=1, le=2000)


@api.post("/demo/seed", status_code=201, dependencies=WRITE)
def seed_demo(request: Request, body: DemoSeed | None = None):
    """Load the seeded synthetic demo set (idempotent for the same seed)."""
    from triage.generator.generate import generate_demo

    body = body or DemoSeed()
    db = _state(request).db
    ids = db.insert_alerts(generate_demo(body.seed, body.count))
    return {"inserted_or_existing": len(ids), "total_alerts": db.count_alerts()}


@api.get("/alerts/{alert_id}", response_model=AlertDetail)
def get_alert(request: Request, alert_id: int):
    alert = _alert_or_404(request, alert_id)
    db = _state(request).db
    return AlertDetail(
        alert=alert,
        triage=db.latest_triage_result(alert_id),
        actions=db.list_actions(alert_id=alert_id),
    )


@api.post("/alerts/{alert_id}/triage", response_model=TriageResult, dependencies=WRITE)
def triage_alert(request: Request, alert_id: int):
    _alert_or_404(request, alert_id)
    return _state(request).agent.triage_and_store(alert_id)


@api.post("/triage/batch", status_code=202, dependencies=WRITE)
def triage_batch(
    request: Request,
    background: BackgroundTasks,
    limit: Annotated[int | None, Query(ge=1)] = None,
    scope: Annotated[str, Query(pattern="^(untriaged|stale)$")] = "untriaged",
):
    """Triage untriaged alerts, or with scope=stale re-triage alerts whose latest verdict
    came from a different provider or model than the one configured now."""
    return _start_batch(request, background, limit, scope)


@api.get("/triage/batch")
def batch_status(request: Request):
    return _state(request).batch.as_dict()


@api.get("/actions", response_model=list[ProposedAction])
def list_actions(request: Request, status: ActionStatus | None = None):
    return _state(request).db.list_actions(status=status.value if status else None)


@api.post("/actions/{action_id}/approve", dependencies=WRITE)
def approve_action(
    request: Request,
    action_id: int,
    background: BackgroundTasks,
    body: DecisionBody | None = None,
):
    note = body.note if body else ""
    return _decide(request, action_id, ActionStatus.approved, note, background)


@api.post("/actions/{action_id}/reject", dependencies=WRITE)
def reject_action(
    request: Request,
    action_id: int,
    background: BackgroundTasks,
    body: DecisionBody | None = None,
):
    note = body.note if body else ""
    return _decide(request, action_id, ActionStatus.rejected, note, background)


@api.get("/audit")
def audit(request: Request, limit: Annotated[int, Query(ge=1, le=5000)] = 500):
    return _state(request).db.audit_log(limit)


@api.post("/mock/webhook", status_code=202, tags=["mock"])
async def mock_webhook_receive(request: Request):
    """A stand-in receiver so the webhook can be demonstrated without another service."""
    raw = await request.body()
    if len(raw) > 20_000:
        raise HTTPException(413, "event too large")
    try:
        import json

        event = json.loads(raw)
    except ValueError:
        raise HTTPException(400, "expected a JSON body") from None
    _state(request).mock_webhook_events.appendleft(event)
    return {"received": True}


@api.get("/mock/webhook", tags=["mock"])
def mock_webhook_events(request: Request):
    """Events received by the mock receiver, newest first (kept in memory, at most 100)."""
    return list(_state(request).mock_webhook_events)


@api.get("/webhook/deliveries")
def webhook_deliveries(request: Request):
    """Recent outgoing webhook deliveries and their HTTP status."""
    return list(_state(request).webhook_deliveries)


@api.get("/health")
def health(request: Request):
    state = _state(request)
    h = state.provider.health()
    return {
        "status": "ok" if h.reachable else "degraded",
        **h.as_dict(),
        "alerts": state.db.count_alerts(),
    }


# UI ------------------------------------------------------------------------------


def _render(request: Request, template: str, **ctx) -> HTMLResponse:
    state = _state(request)
    ctx.setdefault("banner", BANNER)
    ctx.setdefault("provider", state.provider)
    ctx.setdefault("auth_enabled", state.settings.auth_enabled)
    ctx.setdefault("authed", is_authenticated(request))
    ctx.setdefault("demo_mode", state.settings.demo_mode)
    return state.templates.TemplateResponse(request, template, ctx)


@ui.get("/", response_class=HTMLResponse)
def queue_page(
    request: Request,
    severity: str = "",
    status: str = "",
    source: str = "",
):
    db = _state(request).db
    severity = severity if severity in {s.value for s in Severity} else ""
    status = status if status in ("ok", "needs_human", "untriaged") else ""
    source = source if source in {s.value for s in Source} else ""
    rows = db.list_alerts(
        severity=severity or None, status=status or None, source=source or None, limit=1000
    )
    pending = len(db.list_actions(status="pending"))
    return _render(
        request,
        "queue.html",
        rows=rows,
        filters={"severity": severity, "status": status, "source": source},
        severities=[s.value for s in reversed(SEVERITY_ORDER)],
        sources=[s.value for s in Source],
        untriaged=len(db.untriaged_alert_ids()),
        stale=len(_stale_ids(_state(request))),
        pending=pending,
        batch=_state(request).batch.as_dict(),
    )


@ui.get("/ui/alerts/{alert_id}", response_class=HTMLResponse)
def alert_page(request: Request, alert_id: int):
    alert = _alert_or_404(request, alert_id)
    db = _state(request).db
    context = get_process_context(db, alert)
    techs = mitre_techniques()
    return _render(
        request,
        "alert.html",
        alert=alert,
        result=db.latest_triage_result(alert_id),
        actions=db.list_actions(alert_id=alert_id),
        tree=context["process_tree"],
        related=context["related"],
        enrichment=enrich(alert, context["related"]),
        decoded=decode_powershell(alert.command_line),
        technique_urls={tid: t["url"] for tid, t in techs.items()},
    )


@ui.post("/ui/alerts/{alert_id}/triage", dependencies=UI_WRITE)
def alert_triage_form(request: Request, alert_id: int):
    _alert_or_404(request, alert_id)
    _state(request).agent.triage_and_store(alert_id)
    return RedirectResponse(f"/ui/alerts/{alert_id}", status_code=303)


@ui.post("/ui/triage/batch", dependencies=UI_WRITE)
def batch_form(
    request: Request, background: BackgroundTasks, scope: Annotated[str, Form()] = "untriaged"
):
    _start_batch(request, background, None, "stale" if scope == "stale" else "untriaged")
    return RedirectResponse("/", status_code=303)


@ui.post("/ui/actions/{action_id}/{verb}", response_class=HTMLResponse, dependencies=UI_WRITE)
def action_form(
    request: Request,
    action_id: int,
    verb: str,
    background: BackgroundTasks,
    note: Annotated[str, Form(max_length=1000)] = "",
):
    decision = {"approve": ActionStatus.approved, "reject": ActionStatus.rejected}.get(verb)
    if decision is None:
        raise HTTPException(404, "unknown action verb")
    error = ""
    try:
        _decide(request, action_id, decision, note, background)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise
        error = exc.detail
    action = _state(request).db.get_action(action_id)
    if request.headers.get("HX-Request"):
        return _render(request, "_action.html", action=action, error=error)
    return RedirectResponse(f"/ui/alerts/{action.alert_id}#actions", status_code=303)


@ui.get("/ui/audit", response_class=HTMLResponse)
def audit_page(request: Request):
    return _render(request, "audit.html", rows=_state(request).db.audit_log(1000))


@ui.get("/ui/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    state = _state(request)
    return _render(
        request,
        "settings.html",
        settings=state.settings,
        health=state.provider.health(),
        deliveries=list(state.webhook_deliveries)[:10],
        attack_version=attack_version(),
        technique_count=len(mitre_techniques()),
    )


# Login ---------------------------------------------------------------------------


def _safe_next(target: str) -> str:
    # Only same-site paths, so the login page cannot be used as an open redirect.
    return target if target.startswith("/") and not target.startswith("//") else "/"


@ui.get("/ui/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/"):
    if not _state(request).settings.auth_enabled:
        return RedirectResponse(_safe_next(next), status_code=303)
    return _render(request, "login.html", next=_safe_next(next), error="")


@ui.post("/ui/login", response_class=HTMLResponse)
def login(
    request: Request,
    key: Annotated[str, Form(max_length=500)] = "",
    next: Annotated[str, Form()] = "/",
):
    target = _safe_next(next)
    if not _state(request).settings.auth_enabled:
        return RedirectResponse(target, status_code=303)
    if not key_matches(request, key):
        resp = _render(request, "login.html", next=target, error="That key is not valid.")
        resp.status_code = 401
        return resp
    resp = RedirectResponse(target, status_code=303)
    resp.set_cookie(
        COOKIE,
        session_cookie_value(request),
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        max_age=12 * 3600,
    )
    return resp


@ui.post("/ui/logout")
def logout():
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp
