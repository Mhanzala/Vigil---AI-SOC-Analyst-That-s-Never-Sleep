"""MITRE ATT&CK (Enterprise) technique lookup.

A built-in table of common techniques means Vigil works offline. Load the full catalogue with
`python manage.py import_attack enterprise-attack.json` (from github.com/mitre/cti); DB entries
take precedence over the built-in table.
"""
from __future__ import annotations

import re

TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# id: (name, tactics). Sub-techniques list their own tactics for clarity.
BUILTIN: dict[str, tuple[str, list[str]]] = {
    "T1003": ("OS Credential Dumping", ["credential-access"]),
    "T1003.001": ("LSASS Memory", ["credential-access"]),
    "T1018": ("Remote System Discovery", ["discovery"]),
    "T1021": ("Remote Services", ["lateral-movement"]),
    "T1021.001": ("Remote Desktop Protocol", ["lateral-movement"]),
    "T1027": ("Obfuscated Files or Information", ["defense-evasion"]),
    "T1046": ("Network Service Discovery", ["discovery"]),
    "T1048": ("Exfiltration Over Alternative Protocol", ["exfiltration"]),
    "T1053": ("Scheduled Task/Job", ["execution", "persistence", "privilege-escalation"]),
    "T1053.005": ("Scheduled Task", ["execution", "persistence", "privilege-escalation"]),
    "T1059": ("Command and Scripting Interpreter", ["execution"]),
    "T1059.001": ("PowerShell", ["execution"]),
    "T1059.003": ("Windows Command Shell", ["execution"]),
    "T1070.001": ("Clear Windows Event Logs", ["defense-evasion"]),
    "T1071": ("Application Layer Protocol", ["command-and-control"]),
    "T1078": ("Valid Accounts", ["defense-evasion", "persistence", "privilege-escalation", "initial-access"]),
    "T1087": ("Account Discovery", ["discovery"]),
    "T1105": ("Ingress Tool Transfer", ["command-and-control"]),
    "T1110": ("Brute Force", ["credential-access"]),
    "T1110.001": ("Password Guessing", ["credential-access"]),
    "T1110.003": ("Password Spraying", ["credential-access"]),
    "T1136": ("Create Account", ["persistence"]),
    "T1190": ("Exploit Public-Facing Application", ["initial-access"]),
    "T1218": ("System Binary Proxy Execution", ["defense-evasion"]),
    "T1218.011": ("Rundll32", ["defense-evasion"]),
    "T1486": ("Data Encrypted for Impact", ["impact"]),
    "T1490": ("Inhibit System Recovery", ["impact"]),
    "T1547.001": ("Registry Run Keys / Startup Folder", ["persistence", "privilege-escalation"]),
    "T1562.001": ("Disable or Modify Tools", ["defense-evasion"]),
    "T1566": ("Phishing", ["initial-access"]),
    "T1566.001": ("Spearphishing Attachment", ["initial-access"]),
    "T1569.002": ("Service Execution", ["execution"]),
}


def normalise_id(value: str) -> str | None:
    v = str(value).strip().upper()
    return v if TECHNIQUE_ID.match(v) else None


def lookup(tid: str) -> dict | None:
    """Return {"id", "name", "tactics"} or None if the ID is unknown or malformed."""
    tid = normalise_id(tid)
    if not tid:
        return None
    from .models import AttackTechnique

    row = AttackTechnique.objects.filter(pk=tid).first()
    if row:
        return {"id": tid, "name": row.name, "tactics": row.tactics}
    if tid in BUILTIN:
        name, tactics = BUILTIN[tid]
        return {"id": tid, "name": name, "tactics": tactics}
    return None


def resolve(ids, *, keep_unknown: bool = False) -> list[dict]:
    """Validate and describe technique IDs, de-duplicated, order preserved."""
    out, seen = [], set()
    for raw in ids or []:
        tid = normalise_id(raw)
        if not tid or tid in seen:
            continue
        seen.add(tid)
        info = lookup(tid)
        if info:
            out.append(info)
        elif keep_unknown:
            out.append({"id": tid, "name": "", "tactics": []})
    return out
