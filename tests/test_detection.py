import json
from pathlib import Path

import pytest
from django.core.management import call_command
from rest_framework.test import APIClient

from alerts.models import Alert
from detection.attack import resolve
from detection.models import AttackTechnique, SigmaRule
from detection.sigma import parse_rule, parse_tags
from triage.prompts import build_user_prompt

SAMPLES = Path(__file__).resolve().parent.parent / "detection" / "sample_rules"
SCHTASKS_ID = "598220a5-b94b-4c82-9e13-03505098450e"
VSS_ID = "1adab3a9-869a-44ab-8322-d46001d5123c"


# --- parsing --------------------------------------------------------------------

def test_parse_tags_splits_techniques_and_tactics():
    techs, tactics = parse_tags(["attack.t1059.001", "attack.execution", "attack.defense_evasion",
                                 "attack.g0016", "attack.s0002", "cve.2021-44228", "attack.T1027"])
    assert techs == ["T1059.001", "T1027"]
    assert tactics == ["execution", "defense-evasion"]


def test_parse_rule_requires_id_and_title():
    with pytest.raises(ValueError):
        parse_rule("title: no id here\nlevel: low\n")


@pytest.mark.django_db
def test_resolve_validates_and_names():
    out = resolve(["t1053.005", "T1053.005", "nonsense", "T9999"], keep_unknown=True)
    assert out[0] == {"id": "T1053.005", "name": "Scheduled Task",
                      "tactics": ["execution", "persistence", "privilege-escalation"]}
    assert [t["id"] for t in out] == ["T1053.005", "T9999"]  # dedupe; malformed dropped


# --- importers -----------------------------------------------------------------

@pytest.mark.django_db
def test_import_sample_rules_is_idempotent():
    call_command("import_sigma", str(SAMPLES))
    assert SigmaRule.objects.count() == 5
    call_command("import_sigma", str(SAMPLES))
    assert SigmaRule.objects.count() == 5
    r = SigmaRule.objects.get(rule_id=SCHTASKS_ID)
    assert r.techniques == ["T1053.005"] and r.severity == 3
    assert any("Backup" in fp for fp in r.falsepositives)


@pytest.mark.django_db
def test_import_attack_stix_bundle(tmp_path):
    bundle = {"objects": [
        {"type": "attack-pattern", "name": "Example Tech",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1234"}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
        {"type": "attack-pattern", "name": "Old", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1111"}]},
        {"type": "intrusion-set", "name": "APT-X"},
    ]}
    f = tmp_path / "attack.json"
    f.write_text(json.dumps(bundle))
    call_command("import_attack", str(f))
    assert list(AttackTechnique.objects.values_list("id", flat=True)) == ["T1234"]
    assert resolve(["T1234"])[0]["name"] == "Example Tech"


# --- prompt ---------------------------------------------------------------------

def test_prompt_includes_rule_intent_and_false_positives():
    rule = {"title": "Sched", "level": "medium", "description": "persistence via schtasks",
            "falsepositives": ["Backup agents"], "tactics": ["persistence"],
            "techniques": [{"id": "T1053.005", "name": "Scheduled Task", "tactics": ["persistence"]}]}
    p = build_user_prompt({"source": "x", "severity": 3, "title": "t", "raw": {}}, [], rule=rule)
    assert "Rule's known false positives: Backup agents" in p
    assert "T1053.005 Scheduled Task (persistence)" in p


# --- end-to-end -----------------------------------------------------------------

pipeline = pytest.mark.django_db(transaction=True)


@pytest.fixture
def api(settings):
    call_command("import_sigma", str(SAMPLES))
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION=f"Bearer {settings.VIGIL_INGEST_TOKEN}")
    return c


def ingest(api, eid, title, rule_id, severity=3):
    r = api.post("/api/alerts/ingest", {"source": "sysmon", "external_id": eid, "title": title,
                                        "rule_id": rule_id, "severity": severity}, format="json")
    return Alert.objects.get(pk=r.data["id"])


@pipeline
def test_triage_attaches_rule_and_attack_mapping(api):
    a = ingest(api, "d1", "schtasks /create by unknown.exe", SCHTASKS_ID)
    t = a.triage
    assert t.sigma_rule.rule_id == SCHTASKS_ID
    assert t.mitre_techniques[0] == {"id": "T1053.005", "name": "Scheduled Task",
                                     "tactics": ["execution", "persistence", "privilege-escalation"]}


@pipeline
def test_rule_matched_by_title_when_no_id(api):
    a = ingest(api, "d2", "Scheduled Task Created via Schtasks", "")
    assert a.triage.sigma_rule is not None


@pipeline
def test_critical_rule_raises_severity_and_forces_escalation(api):
    a = ingest(api, "d3", "vssadmin delete shadows /all /quiet", VSS_ID, severity=2)
    assert a.triage.effective_severity == 5
    assert a.triage.escalated is True  # critical + not confirmed malicious → strong tier


@pipeline
def test_hallucinated_techniques_dropped_once_catalogue_loaded(api, monkeypatch):
    from triage import graph

    AttackTechnique.objects.create(id="T1053.005", name="Scheduled Task", tactics=["persistence"])
    mapped = graph._map_techniques(None, ["T1053.005", "T9999.999", "garbage"])
    assert [t["id"] for t in mapped] == ["T1053.005"]


@pipeline
def test_metrics_report_top_techniques(api):
    a = ingest(api, "d4", "schtasks /create", SCHTASKS_ID)
    api.post(f"/api/alerts/{a.id}/feedback", {"verdict": "true_positive", "analyst": "h"}, format="json")
    top = api.get("/api/metrics").data["top_attack_techniques"]
    assert top[0]["id"] == "T1053.005" and top[0]["count"] == 1
