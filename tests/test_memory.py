from types import SimpleNamespace

import pytest
from rest_framework.test import APIClient

from alerts.models import Alert
from llm.models import LLMCall
from memory.embeddings import alert_text, cosine, hash_embed

pytestmark = pytest.mark.django_db(transaction=True)

BACKUP = "Scheduled task created by veeam backup agent on host srv-files-01 user svc_backup"


@pytest.fixture
def api(settings):
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION=f"Bearer {settings.VIGIL_INGEST_TOKEN}")
    return c


def ingest(api, eid, title, severity=3, rule="win-schtask-create"):
    r = api.post("/api/alerts/ingest", {"source": "wazuh", "external_id": eid, "title": title,
                                        "severity": severity, "rule_id": rule}, format="json")
    return Alert.objects.get(pk=r.data["id"])


def feedback(api, alert, verdict, analyst="hanzala"):
    return api.post(f"/api/alerts/{alert.id}/feedback",
                    {"verdict": verdict, "analyst": analyst}, format="json")


# --- embeddings ----------------------------------------------------------------

def _emb(title):
    return hash_embed(alert_text(SimpleNamespace(source="wazuh", rule_id="r", title=title,
                                                 description="")), 256)


def test_volatile_values_are_masked():
    a = _emb("Outbound beacon to 45.83.64.1 hash " + "a" * 64)
    b = _emb("Outbound beacon to 91.12.7.200 hash " + "b" * 64)
    assert cosine(a, b) > 0.99


def test_unrelated_alerts_are_dissimilar():
    assert cosine(_emb(BACKUP), _emb("Mimikatz credential dumping via lsass access")) < 0.4


# --- feedback API ---------------------------------------------------------------

def test_feedback_records_agreement_and_can_be_updated(api):
    a = ingest(api, "f1", BACKUP)
    r = feedback(api, a, a.triage.verdict)
    assert r.status_code == 201 and r.data["agreed"] is True
    other = "true_positive" if a.triage.verdict != "true_positive" else "false_positive"
    r = feedback(api, a, other)
    assert r.status_code == 200 and r.data["agreed"] is False


def test_feedback_must_be_final(api):
    a = ingest(api, "f2", BACKUP)
    assert feedback(api, a, "needs_review").status_code == 400


# --- learning from analysts ---------------------------------------------------------

def test_confirmed_precedent_resolves_repeat_alert_cheaply(api):
    first = ingest(api, "p1", BACKUP)
    assert first.triage.escalated is True  # no intel → fast tier unsure → strong tier
    feedback(api, first, "false_positive")

    repeat = ingest(api, "p2", BACKUP.replace("srv-files-01", "srv-files-02"))
    t = repeat.triage
    assert t.precedents and t.precedents[0]["alert_id"] == first.id
    assert t.verdict == "false_positive"
    assert t.escalated is False  # handled by the fast tier alone
    assert LLMCall.objects.filter(alert=repeat).count() == 1
    assert t.total_cost_usd < first.triage.total_cost_usd


def test_unconfirmed_verdicts_are_never_used_as_precedents(api):
    ingest(api, "u1", BACKUP)  # no analyst feedback
    repeat = ingest(api, "u2", BACKUP)
    assert repeat.triage.precedents == []


def test_malicious_intel_overrides_benign_precedent(api):
    first = ingest(api, "m1", "Outbound connection from srv-files-01 to 45.83.64.1")
    feedback(api, first, "false_positive")
    bad = ingest(api, "m2", "Outbound connection from srv-files-01 to 185.220.101.4")
    assert bad.triage.precedents  # it did recall the benign precedent...
    assert bad.triage.verdict == "true_positive"  # ...but intel won


# --- metrics --------------------------------------------------------------------

def test_metrics_track_missed_threats(api):
    a = ingest(api, "x1", "DNS lookup to 8.8.8.8")  # Vigil: false_positive
    b = ingest(api, "x2", "Connection to 185.220.101.4")  # Vigil: true_positive
    feedback(api, a, "true_positive")  # analyst: it was real → a miss
    feedback(api, b, "true_positive")
    m = api.get("/api/metrics").data
    assert m["alerts_triaged"] == 2
    assert m["analyst_reviewed"] == 2
    assert m["agreement_rate"] == 0.5
    assert m["missed_threats"] == 1 and m["missed_threat_rate"] == 0.5
    assert m["confusion"]["false_positive->true_positive"] == 1
