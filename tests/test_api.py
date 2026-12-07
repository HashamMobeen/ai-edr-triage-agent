from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from triage.api.main import create_app
from triage.config import Settings
from triage.db import Database
from triage.generator.scenarios import ransomware_demo_sequence
from triage.llm.fake import FakeProvider, OfflineProvider

T0 = datetime(2026, 3, 2, 9, 0, tzinfo=UTC)
SETTINGS = Settings(llm_provider="fake", database_path=":memory:")


@pytest.fixture
def app_db():
    db = Database(":memory:")
    ids = db.insert_alerts(ransomware_demo_sequence(T0))
    app = create_app(SETTINGS, db=db, provider=OfflineProvider())
    return TestClient(app), db, ids


def test_health(app_db):
    client, _, _ = app_db
    body = client.get("/health").json()
    assert body["status"] == "ok" and body["provider"] == "fake"
    assert body["reachable"] is True and body["alerts"] == 12


def test_list_and_get_alerts(app_db):
    client, _, ids = app_db
    items = client.get("/alerts").json()
    assert len(items) == 12 and all(i["triage"] is None for i in items)
    assert "label_severity" in items[0]["alert"]
    assert len(client.get("/alerts", params={"status": "untriaged"}).json()) == 12
    assert client.get("/alerts", params={"status": "bogus"}).status_code == 422
    assert client.get("/alerts", params={"source": "ai_edr"}).json() == []
    detail = client.get(f"/alerts/{ids[0]}").json()
    assert detail["alert"]["parent_process"] == "winword.exe" and detail["actions"] == []
    assert client.get("/alerts/9999").status_code == 404


def test_triage_one_and_filter_by_severity(app_db):
    client, _, ids = app_db
    r = client.post(f"/alerts/{ids[0]}/triage")
    assert r.status_code == 200
    result = r.json()
    assert result["status"] == "ok" and result["severity"] in ("high", "critical")
    sev = result["severity"]
    assert [i["alert"]["id"] for i in client.get("/alerts", params={"severity": sev}).json()] == [
        ids[0]
    ]
    assert client.post("/alerts/9999/triage").status_code == 404


def test_batch_triage(app_db):
    client, db, _ = app_db
    r = client.post("/triage/batch")
    assert r.status_code == 202 and r.json()["started"] is True and r.json()["total"] == 12
    status = client.get("/triage/batch").json()
    assert status["running"] is False and status["done"] == 12
    assert db.untriaged_alert_ids() == []
    assert client.post("/triage/batch").json()["started"] is False


def test_approve_and_reject_write_audit_rows(app_db):
    client, _, ids = app_db
    client.post(f"/alerts/{ids[0]}/triage")
    pending = client.get("/actions", params={"status": "pending"}).json()
    kinds = {a["action"]: a["id"] for a in pending}
    assert {"isolate_host", "kill_process"} <= set(kinds)

    ok = client.post(f"/actions/{kinds['isolate_host']}/approve", json={"note": "confirmed"})
    assert ok.status_code == 200 and ok.json()["executed"] is False
    assert client.post(f"/actions/{kinds['kill_process']}/reject").status_code == 200
    again = client.post(f"/actions/{kinds['isolate_host']}/reject")
    assert again.status_code == 409
    assert client.post("/actions/9999/approve").status_code == 404

    audit = client.get("/audit").json()
    assert [(r["action"], r["decision"]) for r in audit] == [
        ("kill_process", "rejected"),
        ("isolate_host", "approved"),
    ]
    assert audit[1]["analyst_note"] == "confirmed" and audit[1]["host"] == "WS-FIN-007"
    statuses = {a["action"]: a["status"] for a in client.get("/actions").json()}
    assert statuses["isolate_host"] == "approved" and statuses["kill_process"] == "rejected"


def test_needs_human_through_api():
    db = Database(":memory:")
    ids = db.insert_alerts(ransomware_demo_sequence(T0)[:1])
    client = TestClient(create_app(SETTINGS, db=db, provider=FakeProvider("garbage")))
    result = client.post(f"/alerts/{ids[0]}/triage").json()
    assert result["status"] == "needs_human"
    assert client.get("/actions").json() == []
    assert len(client.get("/alerts", params={"status": "needs_human"}).json()) == 1


def test_ingest_and_demo_seed():
    db = Database(":memory:")
    client = TestClient(create_app(SETTINGS, db=db, provider=OfflineProvider()))
    alert = ransomware_demo_sequence(T0)[0].model_dump(mode="json")
    alert["id"] = 77
    r = client.post("/alerts", json=[alert])
    assert r.status_code == 201 and r.json()["ids"] == [1]
    assert client.post("/alerts", json=[{"host": "x"}]).status_code == 422
    out = client.post("/demo/seed", json={"seed": 1, "count": 40}).json()
    assert out["total_alerts"] == 41
    assert client.post("/demo/seed", json={"seed": 1, "count": 40}).json()["total_alerts"] == 41


# UI --------------------------------------------------------------------------


def test_ui_pages_render_with_banner(app_db):
    client, _, ids = app_db
    for path in ("/", f"/ui/alerts/{ids[0]}", "/ui/audit", "/ui/settings"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert "Actions are proposals only. Nothing is executed." in r.text
    assert "Triage all untriaged" in client.get("/").text
    assert client.get("/ui/alerts/9999").status_code == 404
    assert client.get("/static/style.css").status_code == 200
    assert "offline-rules" in client.get("/ui/settings").text


def test_ui_full_demo_flow(app_db):
    client, _, ids = app_db
    r = client.post("/ui/triage/batch", follow_redirects=False)
    assert r.status_code == 303
    queue = client.get("/").text
    assert "critical" in queue and "untriaged" not in queue.split("<tbody>")[1]
    page = client.get(f"/ui/alerts/{ids[0]}").text
    assert "Approve" in page and "T1204.002" in page and "winword.exe" in page

    actions = {a["action"]: a["id"] for a in client.get(f"/alerts/{ids[0]}").json()["actions"]}
    # HTMX request returns the updated fragment
    frag = client.post(
        f"/ui/actions/{actions['isolate_host']}/approve",
        data={"note": "ransomware confirmed"},
        headers={"HX-Request": "true"},
    )
    assert frag.status_code == 200 and "approved" in frag.text and "<html" not in frag.text
    # Plain form post redirects back to the alert
    plain = client.post(
        f"/ui/actions/{actions['kill_process']}/reject", data={}, follow_redirects=False
    )
    assert plain.status_code == 303 and plain.headers["location"].endswith("#actions")
    dup = client.post(
        f"/ui/actions/{actions['kill_process']}/approve", headers={"HX-Request": "true"}
    )
    assert "already" in dup.text
    assert client.post(f"/ui/actions/{actions['kill_process']}/explode").status_code == 404

    audit = client.get("/ui/audit").text
    assert "ransomware confirmed" in audit and "rejected" in audit

    rerun = client.post(f"/ui/alerts/{ids[0]}/triage", follow_redirects=False)
    assert rerun.status_code == 303


def test_ui_filters_ignore_bad_values(app_db):
    client, _, _ = app_db
    assert (
        client.get("/", params={"severity": "nope", "status": "x", "source": "y"}).status_code
        == 200
    )
    assert client.get("/", params={"status": "untriaged"}).status_code == 200


def test_default_app_is_lazy(monkeypatch, tmp_path):
    import triage.api.main as main

    monkeypatch.setenv("LLM_PROVIDER", "fake")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "t.db"))
    monkeypatch.delattr(main, "app", raising=False)
    assert main.app.title == "AI-EDR Triage Agent"
    with pytest.raises(AttributeError):
        main.not_a_thing  # noqa: B018
