"""Optional API-key login.

With APP_API_KEY unset everything is open, as for a single analyst on their own machine.
With it set, reading stays open but anything that changes state (running triage, approving
or rejecting, loading data) needs the key: as an ``X-API-Key`` header for the API, or a
session cookie set by the login page for the browser. The cookie is SameSite=Lax, so
other sites cannot submit forms with it.
"""

from __future__ import annotations

import hashlib
import hmac

from fastapi import HTTPException, Request

COOKIE = "triage_session"


def _session_token(key: str) -> str:
    return hmac.new(key.encode(), b"triage-session-v1", hashlib.sha256).hexdigest()


def key_matches(request: Request, candidate: str | None) -> bool:
    key = request.app.state.settings.app_api_key
    return bool(candidate) and hmac.compare_digest(candidate.encode(), key.encode())


def is_authenticated(request: Request) -> bool:
    settings = request.app.state.settings
    if not settings.auth_enabled:
        return True
    if key_matches(request, request.headers.get("X-API-Key")):
        return True
    cookie = request.cookies.get(COOKIE, "")
    return hmac.compare_digest(cookie.encode(), _session_token(settings.app_api_key).encode())


def require_api_key(request: Request) -> None:
    """Dependency for API routes that change state."""
    if not is_authenticated(request):
        raise HTTPException(
            401,
            "API key required: send it in the X-API-Key header",
            {"WWW-Authenticate": "API-Key"},
        )


class LoginRequired(Exception):
    """Raised by UI routes; the app turns it into a redirect to the login page."""


def require_login(request: Request) -> None:
    """Dependency for UI form posts that change state."""
    if not is_authenticated(request):
        raise LoginRequired()


def session_cookie_value(request: Request) -> str:
    return _session_token(request.app.state.settings.app_api_key)
