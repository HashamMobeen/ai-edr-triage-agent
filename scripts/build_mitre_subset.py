"""Rebuild src/triage/data/mitre_subset.json from the official ATT&CK STIX bundle.

Names, tactics and URLs come from MITRE's data; only the keyword lists are ours.

Usage:
    curl -L -o enterprise-attack.json \
      https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
    python scripts/build_mitre_subset.py enterprise-attack.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "src" / "triage" / "data" / "mitre_subset.json"

# Technique id -> lowercase keywords matched against the enrichment text.
KEYWORDS: dict[str, list[str]] = {
    "T1059": ["script interpreter", "cmd.exe", "wscript", "cscript"],
    "T1059.001": ["powershell", "pwsh", "invoke-expression", "iex"],
    "T1059.003": ["cmd.exe", "cmd /c", "windows command shell"],
    "T1059.005": ["vbscript", ".vbs", "macro"],
    "T1059.007": ["javascript", ".js", "jscript"],
    "T1204.002": ["user opened", "office app spawned", "malicious file", ".docm", ".xlsm"],
    "T1566.001": ["attachment", "outlook", "phishing"],
    "T1027": ["obfuscat", "base64"],
    "T1027.010": ["encoded command", "-enc", "-encodedcommand", "frombase64string"],
    "T1140": ["certutil -decode", "frombase64string", "decode"],
    "T1105": [
        "download",
        "downloadstring",
        "downloadfile",
        "invoke-webrequest",
        "certutil -urlcache",
        "bitsadmin /transfer",
    ],
    "T1218": ["lolbin", "signed binary proxy"],
    "T1218.005": ["mshta"],
    "T1218.010": ["regsvr32", "scrobj.dll"],
    "T1218.011": ["rundll32"],
    "T1003": ["credential dump", "mimikatz", "sekurlsa", "hashdump"],
    "T1003.001": ["lsass", "comsvcs.dll", "minidump", "procdump"],
    "T1003.002": ["reg save hklm\\sam", "hklm\\sam", "sam hive"],
    "T1053.005": ["schtasks", "scheduled task"],
    "T1547.001": ["currentversion\\run", "startup folder", "run key"],
    "T1543.003": ["sc create", "new-service", "windows service"],
    "T1021": ["remote service", "lateral"],
    "T1021.001": ["mstsc", "rdp", "port 3389"],
    "T1021.002": ["admin$", "c$", "psexec", "port 445", "smb"],
    "T1021.006": ["winrm", "wsmprovhost", "enter-pssession", "invoke-command", "port 5985"],
    "T1569.002": ["psexesvc", "service execution"],
    "T1047": ["wmic", "wmiprvse", "invoke-wmimethod"],
    "T1071": ["beacon", "c2", "command and control"],
    "T1071.001": ["http beacon", "user-agent", "web protocol"],
    "T1571": ["non-standard port", "uncommon port", "port 4444", "port 8443"],
    "T1573": ["encrypted channel", "tls to raw ip"],
    "T1486": ["encrypt", "ransom", ".locked", "mass rename"],
    "T1490": ["vssadmin delete shadows", "shadowcopy delete", "bcdedit", "wbadmin delete"],
    "T1489": ["net stop", "sc stop", "stop-service"],
    "T1041": ["exfiltration over c2"],
    "T1048": ["exfil", "ftp", "large upload"],
    "T1567.002": ["rclone", "mega.nz", "cloud storage"],
    "T1560.001": ["7z a", "rar a", "compress-archive", "archive"],
    "T1074": ["staged", "staging"],
    "T1074.001": ["staging folder", "local staging"],
    "T1082": ["systeminfo", "hostname.exe"],
    "T1087": ["net user", "whoami /all", "get-aduser"],
    "T1018": ["net view", "nltest", "ping sweep"],
    "T1083": ["dir /s", "get-childitem -recurse", "tree /f"],
    "T1036": ["masquerad", "renamed binary", "svchost in wrong path"],
    "T1112": ["reg add", "set-itemproperty", "modify registry"],
    "T1197": ["bitsadmin", "start-bitstransfer"],
    "T1219": ["anydesk", "teamviewer", "remote access tool"],
    "T1553": ["unsigned", "trust control"],
    "T1070.004": ["file deletion", "del /f", "remove-item", "sdelete"],
    "T1685": ["set-mppreference", "disable defender", "disablerealtimemonitoring"],
    "T1685.005": ["wevtutil cl", "clear-eventlog"],
}


def main(stix_path: str) -> None:
    bundle = json.loads(Path(stix_path).read_text(encoding="utf-8"))
    version = next(
        (o.get("x_mitre_version") for o in bundle["objects"] if o["type"] == "x-mitre-collection"),
        "unknown",
    )
    found: dict[str, dict] = {}
    for obj in bundle["objects"]:
        if obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref["external_id"] in KEYWORDS:
                found[ref["external_id"]] = {
                    "id": ref["external_id"],
                    "name": obj["name"],
                    "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
                    "url": ref["url"],
                    "keywords": KEYWORDS[ref["external_id"]],
                }
    missing = sorted(set(KEYWORDS) - set(found))
    if missing:
        raise SystemExit(f"not found in ATT&CK {version}: {missing}")
    techniques = [found[k] for k in sorted(found, key=lambda t: [int(x) for x in t[1:].split(".")])]
    OUT.write_text(
        json.dumps({"attack_version": version, "techniques": techniques}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {len(techniques)} techniques from ATT&CK {version} to {OUT}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "enterprise-attack.json")
