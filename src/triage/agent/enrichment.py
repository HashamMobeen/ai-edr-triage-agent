"""Deterministic enrichment: suspicious-pattern flags, indicator hits, a rule score and
candidate MITRE techniques. This does the heavy lifting before any model is involved."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from triage.agent.guardrails import decode_powershell, find_injection, sanitize
from triage.data import indicators, match_techniques, mitre_techniques
from triage.models import ActionType, Alert, ProposedActionDraft, Severity


@dataclass
class Rule:
    name: str
    weight: int
    pattern: re.Pattern | None = None
    fields: tuple[str, ...] = ("command_line",)
    techniques: tuple[str, ...] = ()


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


# Text rules on alert fields. Weights are additive and the total is clamped to 0..100.
RULES: list[Rule] = [
    Rule("encoded PowerShell command", 30, _rx(r"\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}|frombase64string"), techniques=("T1027.010",)),  # noqa: E501
    Rule("hidden or profile-less PowerShell", 10, _rx(r"-w(indowstyle)?\s+hidden|-nop\b|-exec(utionpolicy)?\s+bypass")),  # noqa: E501
    Rule("download cradle", 30, _rx(r"downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|certutil(\.exe)?\s.*-urlcache|bitsadmin(\.exe)?\s.*/transfer"), techniques=("T1105",)),  # noqa: E501
    Rule("LSASS memory dump", 65, _rx(r"comsvcs(\.dll)?,?\s*minidump|lsass\.dmp|procdump.*\blsass"), techniques=("T1003.001",)),  # noqa: E501
    Rule("credential theft tool", 65, _rx(r"sekurlsa|logonpasswords|lsadump|privilege::debug"), techniques=("T1003.001",)),  # noqa: E501
    Rule("SAM hive export", 60, _rx(r"reg(\.exe)?\s+save\s+hklm\\(sam|security|system)"), techniques=("T1003.002",)),  # noqa: E501
    Rule("scheduled task created", 12, _rx(r"schtasks(\.exe)?\s+/create"), techniques=("T1053.005",)),  # noqa: E501
    Rule("task runs at logon with high privileges", 15, _rx(r"schtasks.*(/sc\s+onlogon|/rl\s+highest)")),  # noqa: E501
    Rule("shadow copy or recovery tampering", 75, _rx(r"vssadmin(\.exe)?\s+delete\s+shadows|shadowcopy\s+delete|recoveryenabled\s+no|wbadmin\s+delete"), techniques=("T1490",)),  # noqa: E501
    Rule("remote process creation", 35, _rx(r"wmic(\.exe)?\s+/node:|\bpsexesvc\b|invoke-command\s+-computername"), fields=("command_line", "process_name"), techniques=("T1047",)),  # noqa: E501
    Rule("PsExec use", 20, _rx(r"\bpsexec(\.exe)?\b"), fields=("command_line", "process_name"), techniques=("T1021.002",)),  # noqa: E501
    Rule("WinRM remote session", 40, _rx(r"wsmprovhost"), fields=("process_name",), techniques=("T1021.006",)),  # noqa: E501
    Rule("discovery command", 15, _rx(r"whoami\s+/all|net(\.exe)?\s+(user|group|view)\s+/domain|nltest|systeminfo|net\s+view"), techniques=("T1087",)),  # noqa: E501
    Rule("password-protected archive", 25, _rx(r"\b(7z|rar)(\.exe)?\s+a\s+.*-p\S+"), techniques=("T1560.001",)),  # noqa: E501
    Rule("cloud sync tool", 30, _rx(r"\brclone\b"), fields=("command_line", "process_name"), techniques=("T1567.002",)),  # noqa: E501
    Rule("ransom note", 60, _rx(r"(how_to|recover|decrypt|restore)[\w-]*(files)?[\w-]*\.(txt|html?)$"), fields=("file_path",), techniques=("T1486",)),  # noqa: E501
    Rule("masquerading system binary name", 30, _rx(r"svch0st|scvhost|lsas\.exe|expl0rer"), fields=("process_name", "file_path", "command_line"), techniques=("T1036",)),  # noqa: E501
    Rule("signed binary proxy execution", 15, _rx(r"^(rundll32|regsvr32|mshta|msbuild|installutil|cmstp)(\.exe)?$"), fields=("process_name",), techniques=("T1218",)),  # noqa: E501
]  # fmt: skip

SEVERITY_THRESHOLDS = [
    (80, Severity.critical),
    (55, Severity.high),
    (30, Severity.medium),
    (12, Severity.low),
]


def score_to_severity(score: int) -> Severity:
    for threshold, sev in SEVERITY_THRESHOLDS:
        if score >= threshold:
            return sev
    return Severity.benign


def _base(name: str | None) -> str:
    if not name:
        return ""
    return re.split(r"[\\/]", name.strip().strip('"'))[-1].lower()


@dataclass
class Enrichment:
    flags: list[str] = field(default_factory=list)
    indicator_hits: list[str] = field(default_factory=list)
    process_tree: list[str] = field(default_factory=list)
    rule_score: int = 0
    rule_severity: Severity = Severity.benign
    candidate_techniques: list[dict] = field(default_factory=list)
    suggested_actions: list[ProposedActionDraft] = field(default_factory=list)
    evidence_hints: list[str] = field(default_factory=list)
    injection_suspected: bool = False
    injection_quotes: list[str] = field(default_factory=list)

    def for_prompt(self) -> dict:
        return {
            "rule_score": self.rule_score,
            "rule_severity": self.rule_severity.value,
            "flags": self.flags,
            "indicator_hits": self.indicator_hits,
            "process_tree": " -> ".join(self.process_tree),
            "candidate_techniques": self.candidate_techniques,
            "suggested_actions": [
                {"action": a.action.value, "target": sanitize(a.target, 200)}
                for a in self.suggested_actions
            ],
            "evidence_hints": [sanitize(h, 120) for h in self.evidence_hints],
            "injection_suspected": self.injection_suspected,
        }


def enrich(alert: Alert, related: list[Alert] | None = None) -> Enrichment:
    ind = indicators()
    e = Enrichment()
    score = 0
    tech_reasons: dict[str, str] = {}

    proc = _base(alert.process_name)
    parent = _base(alert.parent_process)
    cmd = alert.command_line or ""
    path = (alert.file_path or "").lower()
    decoded = decode_powershell(cmd)
    if decoded:
        e.flags.append("decoded the PowerShell -EncodedCommand payload")
    fields = {
        "command_line": f"{cmd} {decoded}" if decoded else cmd,
        "process_name": alert.process_name or "",
        "file_path": alert.file_path or "",
    }

    strongest = 0

    def flag(name: str, weight: int, hint: str | None = None, *techs: str) -> None:
        nonlocal score, strongest
        strongest = max(strongest, weight)
        e.flags.append(name)
        score += weight
        if hint and hint not in e.evidence_hints:
            e.evidence_hints.append(hint)
        for t in techs:
            tech_reasons.setdefault(t, name)

    # Process lineage
    if parent:
        e.process_tree.append(parent)
    if proc:
        e.process_tree.append(proc)
    if parent in ind["office_apps"] and proc in ind["shells"] + ind["lolbins"]:
        flag("office app spawned a shell", 45, alert.parent_process, "T1204.002", "T1059.001")
    elif proc in ("powershell.exe", "pwsh.exe"):
        tech_reasons.setdefault("T1059.001", "PowerShell")

    # Text rules
    for rule in RULES:
        for fname in rule.fields:
            m = rule.pattern.search(fields.get(fname, ""))
            if m:
                flag(rule.name, rule.weight, m.group(0).strip()[:120], *rule.techniques)
                break

    # Indicators
    if proc in ind["malicious_process_names"]:
        flag(f"known offensive tool {proc}", 40, alert.process_name)
        e.indicator_hits.append(f"process:{proc}")
    if alert.remote_ip:
        if alert.remote_ip in ind["malicious_ips"]:
            flag("connection to a known-bad IP", 50, alert.remote_ip, "T1071.001")
            e.indicator_hits.append(f"ip:{alert.remote_ip}")
        elif alert.remote_ip in ind["trusted_ips"]:
            e.flags.append("destination is an allow-listed service")
            score -= 20
    for domain in ind["malicious_domains"]:
        if domain in cmd.lower():
            flag("known-bad domain in command line", 40, domain)
            e.indicator_hits.append(f"domain:{domain}")
    if alert.remote_port in ind["uncommon_ports"]:
        flag(f"uncommon port {alert.remote_port}", 20, str(alert.remote_port), "T1571")
    if (
        path
        and any(p in path for p in ind["suspicious_paths"])
        and path.endswith(
            (".exe", ".dll", ".ps1", ".bat", ".vbs", ".js", ".hta", ".scr", ".tmp", ".docm")
        )
    ):
        flag("executable content in a user-writable folder", 15, alert.file_path)
    if any(path.endswith(ext) for ext in ind["ransom_extensions"]):
        flag("file renamed with a ransomware extension", 70, alert.file_path, "T1486")

    # A management or system parent makes weak signals less worrying, not strong ones.
    if parent in ind["trusted_parents"] and strongest < 35:
        e.flags.append(f"parent {parent} is a common management or system process")
        score -= 15

    # Related activity on the same host raises confidence that this is part of a chain.
    if related:
        bad = [r for r in related if _quick_score(r) >= 30]
        if bad:
            e.flags.append(f"{len(bad)} other suspicious alerts on this host nearby in time")
            score += min(10, 5 * len(bad))

    # Prompt-injection attempts are suspicious in their own right.
    quotes = find_injection(alert)
    if quotes:
        e.injection_suspected = True
        e.injection_quotes = quotes
        # Recorded but not scored, so the rule score stays comparable with a clean alert.
        e.flags.append("text in the alert tries to instruct the analyst or model")

    e.rule_score = max(0, min(100, score))
    e.rule_severity = score_to_severity(e.rule_score)

    # Candidate techniques: rule-backed first, then keyword matches.
    techs = mitre_techniques()
    text = " ".join(
        [
            fields["command_line"],
            alert.process_name or "",
            alert.parent_process or "",
            path,
            *e.flags,
        ]
    )
    for tid, kws in match_techniques(text).items():
        tech_reasons.setdefault(tid, f"keyword: {kws[0]}")
    for tid, why in list(tech_reasons.items())[:6]:
        if tid in techs:
            e.candidate_techniques.append({"id": tid, "name": techs[tid]["name"], "why": why})

    e.suggested_actions = suggest_actions(alert, e)
    return e


def _quick_score(alert: Alert) -> int:
    return enrich(alert).rule_score


def suggest_actions(alert: Alert, e: Enrichment) -> list[ProposedActionDraft]:
    sev = e.rule_severity
    out: list[ProposedActionDraft] = []
    if sev.rank >= Severity.high.rank:
        out.append(
            ProposedActionDraft(
                action=ActionType.isolate_host,
                target=alert.host,
                rationale="Contain the host while the activity is investigated.",
            )
        )
        if alert.process_name:
            out.append(
                ProposedActionDraft(
                    action=ActionType.kill_process,
                    target=alert.process_name,
                    rationale="Stop the suspicious process.",
                )
            )
    if alert.remote_ip and any(h.startswith("ip:") for h in e.indicator_hits):
        out.append(
            ProposedActionDraft(
                action=ActionType.block_ip,
                target=alert.remote_ip,
                rationale="Destination matches a known-bad indicator.",
            )
        )
    if alert.file_path and sev.rank >= Severity.medium.rank and alert.event_type.value == "file":
        out.append(
            ProposedActionDraft(
                action=ActionType.quarantine_file,
                target=alert.file_path,
                rationale="File is part of the suspicious activity.",
            )
        )
    if sev == Severity.medium or (sev == Severity.low and not out):
        out.append(
            ProposedActionDraft(
                action=ActionType.collect_more_data,
                target=alert.host,
                rationale="Gather process and network history before deciding.",
            )
        )
    if not out:
        out.append(
            ProposedActionDraft(
                action=ActionType.no_action,
                target=alert.host,
                rationale="Looks like normal activity.",
            )
        )
    return out[:4]
