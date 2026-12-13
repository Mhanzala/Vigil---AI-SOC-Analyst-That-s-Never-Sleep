"""Parse Sigma rules and match alerts to them."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .attack import normalise_id
from .models import SigmaRule

_TACTIC = re.compile(r"^[a-z][a-z_\-]+$")  # attack.execution, attack.credential_access


def parse_tags(tags) -> tuple[list[str], list[str]]:
    """`attack.t1059.001` -> technique T1059.001; `attack.execution` -> tactic execution.
    Group (attack.g0016) and software (attack.s0002) tags are ignored."""
    techniques, tactics = [], []
    for t in tags or []:
        t = str(t).strip().lower()
        if not t.startswith("attack."):
            continue
        body = t.removeprefix("attack.")
        if tid := normalise_id(body):
            if tid not in techniques:
                techniques.append(tid)
        elif _TACTIC.match(body):
            tactic = body.replace("_", "-")
            if tactic not in tactics:
                tactics.append(tactic)
    return techniques, tactics


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def parse_rule(text: str) -> dict:
    """Parse one Sigma YAML document into SigmaRule fields. Raises ValueError if invalid."""
    docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    if not docs:
        raise ValueError("No YAML mapping found")
    d = docs[0]
    if not d.get("id") or not d.get("title"):
        raise ValueError("Sigma rule needs `id` and `title`")
    techniques, tactics = parse_tags(d.get("tags"))
    return {
        "rule_id": str(d["id"]),
        "title": str(d["title"])[:512],
        "description": str(d.get("description", "")),
        "status": str(d.get("status", "")),
        "level": str(d.get("level", "")).lower(),
        "logsource": d.get("logsource") or {},
        "tags": [str(t) for t in _as_list(d.get("tags"))],
        "techniques": techniques,
        "tactics": tactics,
        "falsepositives": [str(x) for x in _as_list(d.get("falsepositives"))],
        "references": [str(x) for x in _as_list(d.get("references"))],
        "raw": text,
    }


def import_path(path: str | Path) -> tuple[int, int, list[str]]:
    """Import a .yml file or a directory tree. Returns (created, updated, errors)."""
    p = Path(path)
    files = [p] if p.is_file() else sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")])
    created = updated = 0
    errors: list[str] = []
    for f in files:
        try:
            fields = parse_rule(f.read_text(encoding="utf-8"))
        except (ValueError, yaml.YAMLError, UnicodeDecodeError) as e:
            errors.append(f"{f}: {e}")
            continue
        _, was_created = SigmaRule.objects.update_or_create(
            rule_id=fields.pop("rule_id"), defaults={**fields, "source_path": str(f)}
        )
        created += was_created
        updated += not was_created
    return created, updated, errors


def find_rule(rule_id: str, title: str = "") -> SigmaRule | None:
    """Match an alert to a rule: by Sigma id first, then exact title."""
    if rule_id:
        if r := SigmaRule.objects.filter(rule_id=rule_id).first():
            return r
        if r := SigmaRule.objects.filter(title__iexact=rule_id).first():
            return r
    if title:
        return SigmaRule.objects.filter(title__iexact=title).first()
    return None
