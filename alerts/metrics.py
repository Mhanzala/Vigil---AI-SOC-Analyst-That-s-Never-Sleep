"""Accuracy and efficiency metrics: the numbers that show whether Vigil is worth paying for."""
from __future__ import annotations

from collections import Counter

from django.conf import settings
from django.db.models import Avg, Count, Q

from .models import AnalystFeedback, TriageResult

BENIGN = {"false_positive", "benign_positive"}


def compute_metrics() -> dict:
    triage = TriageResult.objects.aggregate(
        triaged=Count("id"),
        escalated=Count("id", filter=Q(escalated=True)),
        avg_cost=Avg("total_cost_usd"),
        auto_closable=Count(
            "id",
            filter=Q(verdict__in=BENIGN, confidence__gte=settings.TRIAGE_ESCALATION_CONFIDENCE),
        ),
    )
    n = triage["triaged"] or 0
    fb = list(AnalystFeedback.objects.values_list("model_verdict", "verdict"))
    reviewed = len(fb)
    agreed = sum(1 for m, a in fb if m == a)
    # The metric that matters most: real threats Vigil called benign.
    missed = sum(1 for m, a in fb if m in BENIGN and a == "true_positive")
    false_alarms = sum(1 for m, a in fb if m == "true_positive" and a in BENIGN)
    actual_tp = sum(1 for _, a in fb if a == "true_positive")

    def rate(x, d):
        return round(x / d, 4) if d else None

    return {
        "alerts_triaged": n,
        "escalation_rate": rate(triage["escalated"], n),
        "avg_cost_usd": round(float(triage["avg_cost"] or 0), 6),
        "auto_closable_rate": rate(triage["auto_closable"], n),
        "analyst_reviewed": reviewed,
        "agreement_rate": rate(agreed, reviewed),
        "missed_threats": missed,
        "missed_threat_rate": rate(missed, actual_tp),
        "false_alarms": false_alarms,
        "confusion": {f"{m}->{a}": c for (m, a), c in sorted(Counter(fb).items())},
        "top_attack_techniques": _top_techniques(),
    }


def _top_techniques(limit: int = 10) -> list[dict]:
    """Most frequent ATT&CK techniques among alerts judged malicious (by an analyst if
    reviewed, otherwise by Vigil)."""
    counts: Counter = Counter()
    names: dict[str, str] = {}
    rows = TriageResult.objects.select_related("alert__feedback").only(
        "verdict", "mitre_techniques", "alert__feedback__verdict")
    for t in rows.iterator():
        fb = getattr(t.alert, "feedback", None)
        if (fb.verdict if fb else t.verdict) != "true_positive":
            continue
        for tech in t.mitre_techniques or []:
            if isinstance(tech, dict) and tech.get("id"):
                counts[tech["id"]] += 1
                names.setdefault(tech["id"], tech.get("name", ""))
    return [{"id": i, "name": names[i], "count": c} for i, c in counts.most_common(limit)]
