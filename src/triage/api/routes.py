"""JSON API and server-rendered UI. Approving an action only writes a decision row."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from triage.agent.enrichment import enrich
from triage.agent.guardrails import decode_powershell
from triage.agent.tools import get_process_context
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

BANNER = "Actions are proposals only. Nothing is executed."


# Helpers -----------------------------------------------------------------------


def _state(request: Request):
    return request.app.state


def _alert_or_404(request: Request, alert_id: int) -> Alert:
    try:
        return _state(request).db.get_alert(alert_id)
    except NotFound as exc:
        raise HTTPException(404, str(exc)) from None


def _decide(request: Request, action_id: int, decision: ActionStatus, note: str) -> dict:
    db = _state(request).db
    try:
        record = db.decide(action_id, decision, note[:1000])
    except NotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except ActionAlreadyDecided as exc:
        raise HTTPException(409, str(exc)) from None
    return {"decision": record.model_dump(mode="json"), "executed": False, "note": BANNER}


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


def _start_batch(request: Request, background: BackgroundTasks, limit: int | None) -> dict:
    state = _state(request)
    batch = state.batch
    with batch.lock:
        if batch.running:
            return {"started": False, **batch.as_dict()}
        ids = state.db.untriaged_alert_ids()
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


@api.post("/alerts", status_code=201)
def ingest_alerts(request: Request, alerts: Annotated[list[Alert], Field(max_length=1000)]):
    """Ingest normalised alerts. Duplicates (same source and external_id) are ignored."""
    clean = [a.model_copy(update={"id": None}) for a in alerts]
    return {"ids": _state(request).db.insert_alerts(clean)}


class DemoSeed(BaseModel):
    seed: int = 42
    count: int = Field(default=300, ge=1, le=2000)


@api.post("/demo/seed", status_code=201)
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


@api.post("/alerts/{alert_id}/triage", response_model=TriageResult)
def triage_alert(request: Request, alert_id: int):
    _alert_or_404(request, alert_id)
    return _state(request).agent.triage_and_store(alert_id)


@api.post("/triage/batch", status_code=202)
def triage_batch(
    request: Request,
    background: BackgroundTasks,
    limit: Annotated[int | None, Query(ge=1)] = None,
):
    return _start_batch(request, background, limit)


@api.get("/triage/batch")
def batch_status(request: Request):
    return _state(request).batch.as_dict()


@api.get("/actions", response_model=list[ProposedAction])
def list_actions(request: Request, status: ActionStatus | None = None):
    return _state(request).db.list_actions(status=status.value if status else None)


@api.post("/actions/{action_id}/approve")
def approve_action(request: Request, action_id: int, body: DecisionBody | None = None):
    return _decide(request, action_id, ActionStatus.approved, body.note if body else "")


@api.post("/actions/{action_id}/reject")
def reject_action(request: Request, action_id: int, body: DecisionBody | None = None):
    return _decide(request, action_id, ActionStatus.rejected, body.note if body else "")


@api.get("/audit")
def audit(request: Request, limit: Annotated[int, Query(ge=1, le=5000)] = 500):
    return _state(request).db.audit_log(limit)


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


@ui.post("/ui/alerts/{alert_id}/triage")
def alert_triage_form(request: Request, alert_id: int):
    _alert_or_404(request, alert_id)
    _state(request).agent.triage_and_store(alert_id)
    return RedirectResponse(f"/ui/alerts/{alert_id}", status_code=303)


@ui.post("/ui/triage/batch")
def batch_form(request: Request, background: BackgroundTasks):
    _start_batch(request, background, None)
    return RedirectResponse("/", status_code=303)


@ui.post("/ui/actions/{action_id}/{verb}", response_class=HTMLResponse)
def action_form(
    request: Request,
    action_id: int,
    verb: str,
    note: Annotated[str, Form(max_length=1000)] = "",
):
    decision = {"approve": ActionStatus.approved, "reject": ActionStatus.rejected}.get(verb)
    if decision is None:
        raise HTTPException(404, "unknown action verb")
    error = ""
    try:
        _decide(request, action_id, decision, note)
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
        attack_version=attack_version(),
        technique_count=len(mitre_techniques()),
    )
