from datetime import UTC, datetime

import httpx
import pytest
from fastapi.testclient import TestClient

from triage.api import webhook
from triage.api.main import create_app
from triage.config import Settings
from triage.db import Database
from triage.demo import export, load_snapshot, seed
from triage.generator.scenarios import ransomware_demo_sequence
from triage.llm.fake import FakeProvider, OfflineProvider

T0 = datetime(2026, 3, 2, 9, 0, tzinfo=UTC)
KEY = "correct-horse-battery"


def make(settings: Settings, provider=None, alerts=True):
    db = Database(":memory:")
    ids = db.insert_alerts(ransomware_demo_sequence(T0)) if alerts else []
    app = create_app(settings, db=db, provider=provider or OfflineProvider())
    return TestClient(app), db, ids


@pytest.fixture
def locked():
    return make(Settings(llm_provider="fake", app_api_key=KEY))


# Login -----------------------------------------------------------------------


def test_settings_read_new_variables(monkeypatch):
    monkeypatch.setenv("APP_API_KEY", "s3cr3t-key-value")
    monkeypatch.setenv("WEBHOOK_URL", " http://x/hook ")
    monkeypatch.setenv("DEMO_MODE", "True")
    s = Settings.from_env(dotenv=None)
    assert s.auth_enabled and s.webhook_url == "http://x/hook" and s.demo_mode
    assert "s3cr3t" not in repr(s)


def test_api_writes_need_the_key(locked):
    client, _, ids = locked
    assert client.get("/alerts").status_code == 200  # reading stays open
    assert client.get("/health").status_code == 200
    for path in (f"/alerts/{ids[0]}/triage", "/triage/batch", "/demo/seed"):
        assert client.post(path).status_code == 401, path
    assert client.post("/alerts", json=[]).status_code == 401
    assert client.post("/triage/batch", headers={"X-API-Key": "wrong"}).status_code == 401
    ok = client.post(f"/alerts/{ids[0]}/triage", headers={"X-API-Key": KEY})
    assert ok.status_code == 200
    action = client.get("/actions").json()[0]["id"]
    assert client.post(f"/actions/{action}/approve").status_code == 401
    assert client.post(f"/actions/{action}/approve", headers={"X-API-Key": KEY}).status_code == 200


def test_ui_hides_controls_until_login(locked):
    client, _, ids = locked
    client.post(f"/alerts/{ids[0]}/triage", headers={"X-API-Key": KEY})
    page = client.get(f"/ui/alerts/{ids[0]}").text
    assert "to approve or reject" in page and "Re-run triage" not in page
    assert "Log in" in client.get("/").text and "Triage all untriaged" not in client.get("/").text

    action = client.get("/actions").json()[0]["id"]
    r = client.post(f"/ui/actions/{action}/approve", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/ui/login")
    assert client.get("/actions").json()[0]["status"] == "pending"

    bad = client.post("/ui/login", data={"key": "nope", "next": "/"})
    assert bad.status_code == 401 and "not valid" in bad.text
    good = client.post(
        "/ui/login", data={"key": KEY, "next": f"/ui/alerts/{ids[0]}"}, follow_redirects=False
    )
    assert good.status_code == 303 and good.headers["location"] == f"/ui/alerts/{ids[0]}"
    assert "httponly" in good.headers["set-cookie"].lower()
    assert "samesite=lax" in good.headers["set-cookie"].lower()

    page = client.get(f"/ui/alerts/{ids[0]}").text
    assert "Approve" in page and "Log out" in page
    assert client.post(f"/ui/actions/{action}/approve", follow_redirects=False).status_code == 303
    assert client.get("/actions").json()[0]["status"] == "approved"

    client.post("/ui/logout")
    client.cookies.clear()
    assert "Log in" in client.get("/").text


def test_forged_cookie_is_rejected(locked):
    client, _, _ = locked
    client.cookies.set("triage_session", "0" * 64)
    assert client.post("/ui/triage/batch", follow_redirects=False).status_code == 303
    assert "Log in" in client.get("/").text


@pytest.mark.parametrize("target", ["https://evil.example/", "//evil.example", "javascript:x"])
def test_login_does_not_redirect_off_site(locked, target):
    client, _, _ = locked
    r = client.post("/ui/login", data={"key": KEY, "next": target}, follow_redirects=False)
    assert r.headers["location"] == "/"
    assert 'value="/"' in client.get("/ui/login", params={"next": target}).text


def test_login_page_redirects_when_auth_is_off():
    client, _, _ = make(Settings(llm_provider="fake"))
    assert client.get("/ui/login", follow_redirects=False).status_code == 303
    assert client.post("/ui/login", data={"key": "x"}, follow_redirects=False).status_code == 303
    assert "Log in" not in client.get("/").text


# Re-triage when the model changes ------------------------------------------------


def test_stale_alerts_are_retriaged_with_the_current_model():
    db = Database(":memory:")
    ids = db.insert_alerts(ransomware_demo_sequence(T0))
    old = create_app(Settings(llm_provider="fake"), db=db, provider=OfflineProvider("old-model"))
    TestClient(old).post("/triage/batch")
    assert db.stale_alert_ids("fake", "old-model") == []

    client = TestClient(
        create_app(Settings(llm_provider="fake"), db=db, provider=OfflineProvider())
    )
    assert db.stale_alert_ids("fake", "offline-rules") == ids
    assert "Re-triage 12 from other models" in client.get("/").text
    assert client.post("/triage/batch", params={"scope": "nope"}).status_code == 422
    r = client.post("/triage/batch", params={"scope": "stale"}).json()
    assert r["started"] and r["total"] == 12
    assert db.stale_alert_ids("fake", "offline-rules") == []
    assert all(t.model_name == "offline-rules" for _, t in db.list_alerts())
    assert client.post("/ui/triage/batch", data={"scope": "stale"}).status_code == 200


# Webhook -----------------------------------------------------------------------


def test_decisions_are_sent_to_the_webhook(monkeypatch):
    client, _, ids = make(Settings(llm_provider="fake", webhook_url="http://hooks.test/in"))
    sent = []

    def fake_post(url, json, timeout):
        sent.append((url, json))
        return client.post("/mock/webhook", json=json)

    monkeypatch.setattr(webhook.httpx, "post", fake_post)
    client.post(f"/alerts/{ids[0]}/triage")
    action = client.get("/actions").json()[0]
    client.post(f"/actions/{action['id']}/approve", json={"note": "go"})

    url, event = sent[0]
    assert url == "http://hooks.test/in"
    assert event["type"] == "triage.decision" and event["executed"] is False
    assert event["decision"] == "approved" and event["analyst_note"] == "go"
    assert event["action"]["type"] == action["action"] and event["alert"]["host"] == "WS-FIN-007"
    assert event["verdict"]["model"] == "fake/offline-rules"
    assert client.get("/mock/webhook").json()[0]["action"]["id"] == action["id"]
    assert client.get("/webhook/deliveries").json()[0]["status"] == 202
    assert "hooks.test" in client.get("/ui/settings").text


def test_webhook_failure_does_not_break_decisions(monkeypatch):
    client, _, ids = make(Settings(llm_provider="fake", webhook_url="http://down.test/"))

    def refuse(url, json, timeout):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(webhook.httpx, "post", refuse)
    client.post(f"/alerts/{ids[0]}/triage")
    action = client.get("/actions").json()[0]["id"]
    assert client.post(f"/actions/{action}/reject").status_code == 200
    delivery = client.get("/webhook/deliveries").json()[0]
    assert delivery["status"] is None and delivery["error"] == "ConnectError"


def test_no_webhook_when_unset(monkeypatch):
    client, _, ids = make(Settings(llm_provider="fake"))
    monkeypatch.setattr(webhook.httpx, "post", lambda *a, **k: pytest.fail("should not send"))
    client.post(f"/alerts/{ids[0]}/triage")
    client.post(f"/actions/{client.get('/actions').json()[0]['id']}/approve")
    assert client.get("/webhook/deliveries").json() == []


def test_mock_receiver_validates_input():
    client, _, _ = make(Settings(llm_provider="fake"), alerts=False)
    assert client.post("/mock/webhook", content=b"not json").status_code == 400
    assert client.post("/mock/webhook", content=b"x" * 30_000).status_code == 413
    for i in range(105):
        client.post("/mock/webhook", json={"n": i})
    events = client.get("/mock/webhook").json()
    assert len(events) == 100 and events[0] == {"n": 104}


# Demo mode -----------------------------------------------------------------------


def test_snapshot_holds_real_model_verdicts():
    snap = load_snapshot()
    assert len(snap) >= 12
    assert all(v["provider"] == "ollama" for v in snap.values())


def test_seed_fills_an_empty_database_once():
    db = Database(":memory:")
    first = seed(db)
    assert first["seeded"] and first["alerts"] == 300
    assert first["verdicts"] == len(load_snapshot())
    assert seed(db)["seeded"] is False
    top_alert, top = db.list_alerts()[0]
    assert top.provider == "ollama" and top.severity.value == "critical"


def test_demo_app_triages_the_rest_offline():
    db = Database(":memory:")
    client = TestClient(
        create_app(Settings(llm_provider="fake", demo_mode=True), db=db, provider=OfflineProvider())
    )
    assert db.untriaged_alert_ids() == []
    providers = {t.provider for _, t in db.list_alerts(limit=1000)}
    assert providers == {"ollama", "fake"}
    assert "Public demo with synthetic data" in client.get("/").text


def test_demo_app_with_a_real_model_leaves_the_rest_untriaged():
    db = Database(":memory:")
    model = FakeProvider()
    model.name = "ollama"  # any real provider: too slow to triage 300 alerts at startup
    create_app(Settings(demo_mode=True), db=db, provider=model)
    assert len(db.untriaged_alert_ids()) == 300 - len(load_snapshot())


def test_export_roundtrip(tmp_path):
    src = tmp_path / "src.db"
    db = Database(src)
    seed(db)
    out = tmp_path / "snap.json"
    assert export(str(src), out) == len(load_snapshot())
    assert '"provider": "ollama"' in out.read_text()
