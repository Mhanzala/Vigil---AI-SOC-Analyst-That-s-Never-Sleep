import pytest
from rest_framework.test import APIClient

from alerts.models import Alert
from llm.models import LLMCall

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def api(settings):
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION=f"Bearer {settings.VIGIL_INGEST_TOKEN}")
    return c


def ingest(api, **kw):
    body = {"source": "wazuh", "external_id": kw.pop("eid", "1"), "title": "t", "severity": 3, **kw}
    return api.post("/api/alerts/ingest", body, format="json")


def test_auth_required():
    r = APIClient().post("/api/alerts/ingest", {}, format="json")
    assert r.status_code == 401


def test_malicious_ip_is_true_positive_on_fast_tier(api):
    r = ingest(api, title="Outbound connection to 185.220.101.4", severity=3)
    assert r.status_code == 202
    a = Alert.objects.get(pk=r.data["id"])
    assert a.status == "triaged"
    assert a.triage.verdict == "true_positive"
    assert a.triage.escalated is False
    assert a.enrichments.filter(ioc_value="185.220.101.4").exists()
    assert LLMCall.objects.filter(alert=a).count() == 1


def test_grey_zone_escalates_to_strong_tier(api):
    r = ingest(api, title="SSH brute force from 45.83.64.1")
    a = Alert.objects.get(pk=r.data["id"])
    assert a.triage.escalated is True
    assert a.triage.verdict == "benign_positive"
    assert a.triage.model_path == ["mock:fast", "mock:strong"]
    assert list(LLMCall.objects.filter(alert=a).values_list("tier", flat=True).order_by("id")) == ["fast", "strong"]


def test_budget_blocks_escalation(api, settings):
    settings.TRIAGE_MAX_COST_USD = 0.000001
    a = Alert.objects.get(pk=ingest(api, title="Login from 45.83.64.1").data["id"])
    assert a.triage.escalated is False
    assert a.triage.verdict == "needs_review"


def test_critical_fp_never_auto_closed_without_strong(api, settings):
    settings.TRIAGE_MAX_COST_USD = 0.000001  # force no escalation
    a = Alert.objects.get(pk=ingest(api, title="DNS to 8.8.8.8", severity=5).data["id"])
    assert a.triage.verdict == "needs_review"


def test_duplicate_is_deduped(api):
    ingest(api, eid="dup", title="x 8.8.8.8")
    r = ingest(api, eid="dup", title="x 8.8.8.8")
    assert r.status_code == 200 and r.data["duplicate"] is True
    assert Alert.objects.filter(external_id="dup").count() == 1


def test_cost_per_alert_is_within_target(api):
    for i, ip in enumerate(["185.220.101.4", "8.8.8.8", "45.83.64.1"]):
        ingest(api, eid=f"c{i}", title=f"Conn to {ip}")
    costs = [float(a.triage.total_cost_usd) for a in Alert.objects.all()]
    assert all(c > 0 for c in costs)
    assert sum(costs) / len(costs) < 0.02  # blended target: 1-2 cents per alert


def test_list_and_filter(api):
    ingest(api, eid="a", title="Conn to 185.220.101.4")
    ingest(api, eid="b", title="Conn to 8.8.8.8")
    r = api.get("/api/alerts?verdict=true_positive")
    assert r.status_code == 200
    assert [x["external_id"] for x in r.data] == ["a"]
