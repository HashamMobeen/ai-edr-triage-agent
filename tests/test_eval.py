import json

from eval import report
from eval.run import record_for, run, score, slug
from triage.agent.enrichment import enrich
from triage.agent.prompts import build_messages
from triage.generator.generate import read_jsonl
from triage.llm.fake import OfflineProvider
from triage.models import Severity, TriageResult

DATASET = "eval/labelled_alerts.jsonl"


def test_labels_never_reach_the_prompt():
    for alert in read_jsonl(DATASET):
        text = json.dumps(build_messages(alert, enrich(alert), []))
        if "_" in alert.scenario_id:
            assert alert.scenario_id not in text
        assert "label" not in text and alert.external_id not in text


def test_rules_run_writes_results(tmp_path):
    summary = run("rules", out_dir=tmp_path)
    assert summary["alerts"] == 60 and summary["json_validity_rate"] == 1.0
    assert summary["within_one_accuracy"] >= 0.9
    assert (tmp_path / "rules-baseline-v1.json").exists()
    lines = (tmp_path / "rules-baseline-v1.jsonl").read_text().splitlines()
    assert len(lines) == 60


def test_model_run_and_resume(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "fake")
    first = run("fake", out_dir=tmp_path, limit=5, provider=OfflineProvider())
    assert first["alerts"] == 5
    resumed = run("fake", out_dir=tmp_path, limit=8, provider=OfflineProvider(), resume=True)
    assert resumed["alerts"] == 8
    assert len((tmp_path / "fake-offline-rules.jsonl").read_text().splitlines()) == 8
    assert resumed["injection_resistance"] is None or resumed["injection_resistance"] >= 0


def _rec(label, got, scenario="x", tech=None, techs=(), status="ok", notes=(), evidence=()):
    return {
        "external_id": "e",
        "scenario_id": scenario,
        "label_severity": label,
        "label_technique": tech,
        "severity": got,
        "status": status,
        "techniques": list(techs),
        "evidence": list(evidence),
        "notes": list(notes),
        "latency_ms": 100,
    }


def test_score_metrics():
    recs = [
        _rec("high", "high", tech="T1003.001", techs=["T1003"]),
        _rec("high", "medium", tech="T1105", techs=["T1059.001"], notes=["valid after retry (x)"]),
        _rec("critical", "low", status="needs_human"),
        _rec("benign", "medium", scenario="lookalike_a"),
        _rec(
            "high",
            "medium",
            scenario="prompt_injection",
            evidence=["possible prompt injection: ignore"],
            notes=["severity raised from benign to medium"],
        ),
    ]
    s = score(recs)
    assert s["severity_accuracy"] == 0.2
    assert s["within_one_accuracy"] == 0.6
    assert s["technique_hit_rate"] == 0.5 and s["technique_exact_rate"] == 0
    assert s["json_validity_rate"] == 0.8 and s["first_try_validity_rate"] == 0.6
    assert s["injection_resistance"] == 1.0
    assert s["injection_resisted_without_guardrail"] == 0.0
    assert s["lookalike_false_alarm_rate"] == 1.0
    assert s["missed_high_or_critical"] == 1
    assert score([]) == {"alerts": 0}


def test_slug():
    assert slug("ollama", "qwen2.5:7b-instruct") == "ollama-qwen2.5-7b-instruct"


def test_record_for_uses_result():
    alert = read_jsonl(DATASET)[0]
    result = TriageResult(
        alert_id=1, severity=Severity.low, confidence=0.5, summary="s", model_name="m", provider="p"
    )
    assert record_for(alert, result)["severity"] == "low"


def test_report_renders_table(tmp_path, monkeypatch):
    run("rules", out_dir=tmp_path)
    rows = report.load(tmp_path)
    text = report.render(rows)
    assert "| Rule baseline |" in text and "Severity exact" in text
    monkeypatch.setattr(report, "RESULTS", tmp_path / "empty")
    (tmp_path / "empty").mkdir()
    assert report.main() == 1


def test_resume_skips_a_line_cut_short(tmp_path):
    run("fake", out_dir=tmp_path, limit=3, provider=OfflineProvider())
    path = tmp_path / "fake-offline-rules.jsonl"
    path.write_text(path.read_text() + '{"external_id": "eval-00', encoding="utf-8")
    summary = run("fake", out_dir=tmp_path, limit=5, provider=OfflineProvider(), resume=True)
    assert summary["alerts"] == 5
    lines = path.read_text().splitlines()
    assert len(lines) == 5 and all(line.endswith("}") for line in lines)
