"""Bundled reference data: a verified MITRE ATT&CK subset and synthetic indicator lists."""

from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources


@cache
def _load(name: str) -> dict:
    return json.loads(resources.files(__package__).joinpath(name).read_text(encoding="utf-8"))


@cache
def mitre_techniques() -> dict[str, dict]:
    return {t["id"]: t for t in _load("mitre_subset.json")["techniques"]}


def attack_version() -> str:
    return _load("mitre_subset.json")["attack_version"]


@cache
def indicators() -> dict:
    return _load("indicators.json")


@cache
def _keyword_patterns() -> list[tuple[str, re.Pattern]]:
    out = []
    for tid, tech in mitre_techniques().items():
        for kw in tech["keywords"]:
            start = r"\b" if kw[0].isalnum() else ""
            end = r"\b" if kw[-1].isalnum() else ""
            out.append((tid, re.compile(start + re.escape(kw) + end, re.IGNORECASE)))
    return out


def match_techniques(text: str) -> dict[str, list[str]]:
    """Technique ids whose keywords appear in text, with the keywords that matched."""
    hits: dict[str, list[str]] = {}
    for tid, pattern in _keyword_patterns():
        m = pattern.search(text)
        if m:
            hits.setdefault(tid, []).append(m.group(0).lower())
    return hits
