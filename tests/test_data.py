import hashlib
import ipaddress
import re

import pytest

from tests.fixtures import ai_edr_sample
from triage.data import attack_version, indicators, match_techniques, mitre_techniques
from triage.generator.generate import (
    generate_demo,
    generate_eval,
    main,
    read_jsonl,
    to_jsonl,
)
from triage.generator.scenarios import SCENARIOS
from triage.importers.ai_edr import read_events, row_to_alert
from triage.models import EventType, Severity, Source

ALLOWED_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def test_mitre_subset_is_well_formed():
    techs = mitre_techniques()
    assert 40 <= len(techs) <= 60
    assert attack_version()
    for tid, t in techs.items():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", tid)
        assert t["name"] and t["keywords"]
        assert t["url"].startswith("https://attack.mitre.org/techniques/")


def test_keyword_matching_uses_word_boundaries():
    hits = match_techniques("powershell.exe -enc AAAA launched by winword.exe")
    assert "T1059.001" in hits and "T1027.010" in hits
    assert "T1059.001" not in match_techniques("mypowershellish tool")


def test_indicators_are_documentation_ranges():
    for ip in indicators()["malicious_ips"] + indicators()["trusted_ips"]:
        assert any(ipaddress.ip_address(ip) in n for n in ALLOWED_NETS)


def test_generator_is_deterministic():
    a = to_jsonl(generate_demo(seed=5, target=80))
    assert a == to_jsonl(generate_demo(seed=5, target=80))
    assert a != to_jsonl(generate_demo(seed=6, target=80))
    assert to_jsonl(generate_eval()) == to_jsonl(generate_eval())


def test_demo_set_covers_every_scenario():
    alerts = generate_demo()
    assert len(alerts) == 300
    seen = {a.scenario_id for a in alerts}
    assert set(SCENARIOS) <= seen
    assert "ransomware_demo" in seen
    assert all(a.label_severity is not None for a in alerts)


def test_eval_file_matches_generator():
    stored = read_jsonl("eval/labelled_alerts.jsonl")
    assert to_jsonl(stored) == to_jsonl(generate_eval())
    assert len(stored) == 60
    assert sum(a.scenario_id == "prompt_injection" for a in stored) == 6
    assert sum(a.scenario_id.startswith("lookalike_") for a in stored) == 10
    assert {a.label_severity for a in stored} == set(Severity)


def test_labelled_techniques_exist_in_subset():
    techs = mitre_techniques()
    for a in generate_demo() + generate_eval():
        if a.label_technique:
            assert a.label_technique in techs, a.label_technique


def test_no_real_ips_in_generated_data():
    for a in generate_demo() + generate_eval():
        text = " ".join(a.text_fields().values())
        for ip in IP_RE.findall(text):
            assert any(ipaddress.ip_address(ip) in n for n in ALLOWED_NETS), ip


def test_cli_writes_file(tmp_path):
    out = tmp_path / "demo.jsonl"
    main(["demo", "--count", "20", "--out", str(out)])
    assert len(read_jsonl(out)) == 20
    main(["eval", "--out", str(tmp_path / "e.jsonl")])
    assert len(read_jsonl(tmp_path / "e.jsonl")) == 60


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_importer_maps_rows_and_never_writes(tmp_path):
    src = ai_edr_sample.build(tmp_path / "edr.db")
    before = _digest(src)
    alerts = read_events(src, min_score=30)
    assert _digest(src) == before
    # notepad (score 5) is below the threshold; system_stats is not an alert type
    assert [a.external_id for a in alerts] == ["event-1", "event-2", "event-3", "event-6"]
    proc, net, file, odd = alerts
    assert proc.source == Source.ai_edr and proc.event_type == EventType.process
    assert proc.process_name == "mimikatz.exe" and proc.parent_process == "cmd.exe"
    assert proc.command_line == "mimikatz.exe privilege::debug sekurlsa::logonpasswords"
    assert proc.user == "LAB\\test.user" and proc.raw_score == 95.0
    assert net.event_type == EventType.network and net.remote_port == 4444
    assert net.process_name == "powershell.exe" and net.file_path is None
    assert file.event_type == EventType.file
    assert file.file_path.endswith("payload.exe") and file.process_name is None
    assert odd.remote_port is None and odd.label_severity is None
    assert len(read_events(src, min_score=0, limit=2)) == 2


def test_importer_into_database_is_idempotent(tmp_path, db):
    src = ai_edr_sample.build(tmp_path / "edr.db")
    db.insert_alerts(read_events(src))
    db.insert_alerts(read_events(src))
    assert db.count_alerts() == 4


def test_importer_handles_bad_rows():
    assert row_to_alert({"id": 1, "event_type": "unknown", "data": "{}"}) is None
    a = row_to_alert(
        {
            "id": 2,
            "event_type": "process_created",
            "data": "not json",
            "risk_score": None,
            "timestamp": None,
        }
    )
    assert a.process_name is None and a.raw_score is None


def test_importer_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_events(tmp_path / "nope.db")
