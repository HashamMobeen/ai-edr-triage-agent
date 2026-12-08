import pytest

from triage.config import Settings
from triage.db import ActionAlreadyDecided, Database, NotFound
from triage.models import (
    ActionStatus,
    ActionType,
    Alert,
    Decision,
    EventType,
    ModelVerdict,
    ProposedActionDraft,
    Severity,
    TriageResult,
    verdict_json_schema,
)


def make_alert(**kw) -> Alert:
    base = dict(
        host="WS-DEMO-01",
        user="demo.user",
        event_type=EventType.process,
        process_name="powershell.exe",
        parent_process="winword.exe",
        command_line="powershell -enc AAAA",
    )
    base.update(kw)
    return Alert(**base)


def test_config_reads_environment(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "OpenAI_Compatible")
    monkeypatch.setenv("LLM_MODEL", "some-model")
    monkeypatch.setenv("LLM_BASE_URL", "http://localhost:1234/v1/")
    monkeypatch.setenv("CONFIDENCE_THRESHOLD", "0.7")
    monkeypatch.setenv("MAX_FIELD_CHARS", "300")
    s = Settings.from_env(dotenv=None)
    assert s.llm_provider == "openai_compatible"
    assert s.llm_model == "some-model"
    assert s.llm_base_url == "http://localhost:1234/v1"
    assert s.confidence_threshold == 0.7
    assert s.max_field_chars == 300


def test_config_rejects_bad_number(monkeypatch):
    monkeypatch.setenv("LLM_TIMEOUT", "soon")
    with pytest.raises(ValueError):
        Settings.from_env(dotenv=None)


def test_config_dotenv_does_not_override_env(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nLLM_MODEL=from-file\nLOG_LEVEL='debug'\n")
    monkeypatch.setenv("LLM_MODEL", "from-env")
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    s = Settings.from_env(dotenv=env_file)
    assert s.llm_model == "from-env"
    assert s.log_level == "DEBUG"


def test_api_key_hidden_from_repr():
    assert "secret" not in repr(Settings(llm_api_key="secret"))


def test_database_creates_tables(db):
    assert {"alerts", "triage_results", "proposed_actions", "decisions"} <= set(db.table_names())


def test_database_on_disk(tmp_path):
    path = tmp_path / "sub" / "t.db"
    d = Database(path)
    d.insert_alert(make_alert())
    d.close()
    assert Database(path).count_alerts() == 1


def test_alert_roundtrip_and_dedupe(db):
    a = make_alert(external_id="x1", source="ai_edr", remote_port=443)
    first = db.insert_alert(a)
    assert db.insert_alert(a) == first
    got = db.get_alert(first)
    assert got.remote_port == 443 and got.host == "WS-DEMO-01"
    with pytest.raises(NotFound):
        db.get_alert(999)


def _result(alert_id, severity=Severity.high, actions=None):
    return TriageResult(
        alert_id=alert_id,
        severity=severity,
        confidence=0.8,
        summary="s",
        recommended_actions=actions
        or [
            ProposedActionDraft(action=ActionType.kill_process, target="powershell.exe"),
            ProposedActionDraft(action=ActionType.isolate_host, target="WS-DEMO-01"),
        ],
        model_name="m",
        provider="fake",
    )


def test_triage_creates_pending_actions_and_decisions_are_logged(db):
    aid = db.insert_alert(make_alert())
    db.save_triage_result(_result(aid))
    actions = db.list_actions(status="pending")
    assert len(actions) == 2
    db.decide(actions[0].id, ActionStatus.approved, "confirmed")
    db.decide(actions[1].id, ActionStatus.rejected)
    with pytest.raises(ActionAlreadyDecided):
        db.decide(actions[0].id, ActionStatus.rejected)
    log = db.audit_log()
    assert [r["decision"] for r in log] == ["rejected", "approved"]
    assert log[1]["analyst_note"] == "confirmed"


def test_decisions_are_append_only(db):
    aid = db.insert_alert(make_alert())
    db.save_triage_result(_result(aid))
    act = db.list_actions()[0]
    db.decide(act.id, ActionStatus.approved)
    import sqlite3

    with pytest.raises(sqlite3.DatabaseError):
        db._conn.execute("DELETE FROM decisions")
    with pytest.raises(sqlite3.DatabaseError):
        db._conn.execute("UPDATE decisions SET decision = 'rejected'")


def test_retriage_keeps_decided_actions(db):
    aid = db.insert_alert(make_alert())
    db.save_triage_result(_result(aid))
    first = db.list_actions()[0]
    db.decide(first.id, ActionStatus.approved)
    db.save_triage_result(
        _result(
            aid,
            actions=[ProposedActionDraft(action=ActionType.collect_more_data, target="WS-DEMO-01")],
        )
    )
    statuses = sorted((a.action.value, a.status.value) for a in db.list_actions(alert_id=aid))
    assert statuses == [("collect_more_data", "pending"), ("kill_process", "approved")]


def test_list_alerts_sorted_by_severity(db):
    low = db.insert_alert(make_alert(host="A"))
    crit = db.insert_alert(make_alert(host="B"))
    untriaged = db.insert_alert(make_alert(host="C"))
    db.save_triage_result(_result(low, Severity.low))
    db.save_triage_result(_result(crit, Severity.critical))
    ids = [a.id for a, _ in db.list_alerts()]
    assert ids == [crit, low, untriaged]
    assert [a.id for a, _ in db.list_alerts(status="untriaged")] == [untriaged]
    assert [a.id for a, _ in db.list_alerts(severity="low")] == [low]
    assert db.untriaged_alert_ids() == [untriaged]


def test_decision_cannot_be_pending():
    with pytest.raises(ValueError):
        Decision(action_id=1, decision=ActionStatus.pending)


def test_severity_rank_helpers():
    assert Severity.high.rank == 3
    assert Severity.from_rank(10) == Severity.critical
    assert Severity.from_rank(-1) == Severity.benign


def test_verdict_schema_matches_model():
    schema = verdict_json_schema()
    assert set(schema["required"]) == set(ModelVerdict.model_fields)


def test_verdict_accepts_percent_confidence():
    base = dict(severity="high", summary="s")
    assert ModelVerdict(confidence=85, **base).confidence == 0.85
    assert ModelVerdict(confidence=0.4, **base).confidence == 0.4
    with pytest.raises(ValueError):
        ModelVerdict(confidence=250, **base)
