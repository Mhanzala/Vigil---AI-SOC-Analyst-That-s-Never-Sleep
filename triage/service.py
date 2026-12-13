import logging
from decimal import Decimal

from django.db import transaction

from alerts.models import Alert, Enrichment, TriageResult

from .graph import GRAPH

log = logging.getLogger(__name__)


def run_triage(alert: Alert) -> TriageResult:
    state = GRAPH.invoke({
        "alert": {
            "id": alert.id, "source": alert.source, "title": alert.title,
            "description": alert.description, "severity": alert.severity,
            "rule_id": alert.rule_id, "raw": alert.raw,
        },
        "cost_usd": 0.0,
        "model_path": [],
        "escalated": False,
    })
    final = state["final"]
    with transaction.atomic():
        alert.enrichments.all().delete()
        Enrichment.objects.bulk_create([
            Enrichment(alert=alert, ioc_type=e["ioc_type"], ioc_value=e["ioc_value"],
                       provider=e["provider"], malicious_score=e["malicious_score"],
                       data={"summary": e["summary"], **e["data"]})
            for e in state.get("enrichments", [])
        ])
        result, _ = TriageResult.objects.update_or_create(
            alert=alert,
            defaults=dict(
                verdict=final["verdict"], confidence=final["confidence"],
                priority=final["priority"], summary=final["summary"],
                reasoning=final["reasoning"], recommended_actions=final["recommended_actions"],
                mitre_techniques=final["mitre_techniques"], escalated=state.get("escalated", False),
                model_path=state.get("model_path", []),
                total_cost_usd=Decimal(str(round(state.get("cost_usd", 0), 6))),
                precedents=state.get("precedents", []),
                sigma_rule_id=(state.get("rule") or {}).get("id"),
                effective_severity=state["alert"]["severity"],
            ),
        )
        alert.status = Alert.Status.TRIAGED
        alert.error = ""
        alert.save(update_fields=["status", "error", "updated_at"])
    try:
        from memory.store import remember

        remember(alert, model_verdict=result.verdict)
    except Exception:  # noqa: BLE001
        log.exception("Could not store memory for alert %s", alert.id)
    return result
