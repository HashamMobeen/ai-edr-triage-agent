"""FastAPI application factory.

uvicorn triage.api.main:app --reload
"""

from __future__ import annotations

import logging
import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from triage import __version__
from triage.agent.pipeline import TriageAgent
from triage.api.auth import LoginRequired
from triage.config import Settings, get_settings
from triage.db import Database
from triage.llm.base import LLMProvider
from triage.llm.factory import build_provider

UI_DIR = Path(__file__).resolve().parent.parent / "ui"
log = logging.getLogger(__name__)


@dataclass
class BatchStatus:
    running: bool = False
    total: int = 0
    done: int = 0
    needs_human: int = 0
    error: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def as_dict(self) -> dict:
        return {
            "running": self.running,
            "total": self.total,
            "done": self.done,
            "needs_human": self.needs_human,
            "error": self.error,
        }


def create_app(
    settings: Settings | None = None,
    *,
    db: Database | None = None,
    provider: LLMProvider | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=settings.log_level)
    db = db or Database(settings.database_path)
    provider = provider or build_provider(settings)

    app = FastAPI(
        title="AI-EDR Triage Agent",
        version=__version__,
        description="Triage proposals only. Nothing is executed.",
    )
    app.state.settings = settings
    app.state.db = db
    app.state.provider = provider
    app.state.agent = TriageAgent(provider, settings, db)
    app.state.batch = BatchStatus()
    app.state.webhook_deliveries = deque(maxlen=50)
    app.state.mock_webhook_events = deque(maxlen=100)
    app.state.templates = Jinja2Templates(directory=str(UI_DIR / "templates"))
    app.mount("/static", StaticFiles(directory=str(UI_DIR / "static")), name="static")

    from triage.api.routes import api, ui

    app.include_router(api)
    app.include_router(ui)

    @app.exception_handler(LoginRequired)
    def _to_login(request: Request, exc: LoginRequired):
        return RedirectResponse(f"/ui/login?next={request.url.path}", status_code=303)

    if settings.demo_mode:
        _seed_demo(app)
    return app


def _seed_demo(app: FastAPI) -> None:
    from triage.demo import seed

    result = seed(app.state.db)
    log.info("demo mode: %s", result)
    # The offline provider is instant, so triage the rest now; a real model would take hours
    # on a CPU host, so those alerts stay untriaged for the visitor to try one at a time.
    if result["seeded"] and app.state.provider.name == "fake":
        app.state.agent.triage_untriaged()


def __getattr__(name: str):
    # Build the default app lazily so importing this module in tests has no side effects.
    if name == "app":
        global app
        app = create_app()
        return app
    raise AttributeError(name)
