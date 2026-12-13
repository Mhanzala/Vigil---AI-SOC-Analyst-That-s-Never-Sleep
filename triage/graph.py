"""LangGraph triage loop.

    extract_iocs -> enrich -> recall -> fast_triage --(confident)--> finalize
                                         \\--(unsure / high severity, within budget)--> strong_triage -> finalize
"""
from __future__ import annotations

import logging
from typing import Any, TypedDict

from django.conf import settings
from langgraph.graph import END, StateGraph

from enrichment.iocs import extract_iocs
from enrichment.providers import enrich_iocs
from llm import router

from .prompts import SYSTEM, build_user_prompt, parse_verdict

log = logging.getLogger(__name__)


class TriageState(TypedDict, total=False):
    alert: dict[str, Any]
    iocs: list[dict]
    enrichments: list[dict]
    fast: dict
    strong: dict
    final: dict
    cost_usd: float
    model_path: list[str]
    escalated: bool
    precedents: list[dict]


def node_extract(state: TriageState) -> TriageState:
    a = state["alert"]
    iocs = extract_iocs(a["title"], a.get("description", ""), raw=a.get("raw"))
    return {"iocs": [{"type": i.type, "value": i.value} for i in iocs]}


def node_enrich(state: TriageState) -> TriageState:
    from enrichment.iocs import IOC

    results = enrich_iocs([IOC(i["type"], i["value"]) for i in state["iocs"]])
    return {"enrichments": [
        {"provider": r.provider, "ioc_type": r.ioc.type, "ioc_value": r.ioc.value,
         "malicious_score": r.malicious_score, "summary": r.summary, "data": r.data}
        for r in results
    ]}


def node_recall(state: TriageState) -> TriageState:
    """Pull analyst-confirmed verdicts on similar past alerts (pgvector)."""
    from types import SimpleNamespace

    from memory.store import recall

    a = state["alert"]
    view = SimpleNamespace(id=a.get("id"), source=a["source"], rule_id=a.get("rule_id", ""),
                           title=a["title"], description=a.get("description", ""))
    try:
        hits = recall(view)
    except Exception:  # noqa: BLE001 - memory is an aid, never a blocker
        log.exception("Recall failed for alert %s", a.get("id"))
        hits = []
    return {"precedents": [{"alert_id": h.alert_id, "title": h.title, "verdict": h.verdict,
                            "similarity": round(h.similarity, 3)} for h in hits]}


def _run_tier(state: TriageState, tier: str, first_pass: dict | None = None) -> tuple[dict, float, str]:
    prompt = build_user_prompt(state["alert"], state.get("enrichments", []), first_pass,
                               precedents=state.get("precedents", []))
    resp = router.complete(tier, SYSTEM, prompt, alert_id=state["alert"].get("id"))
    return parse_verdict(resp.text), resp.cost_usd, resp.spec


def node_fast(state: TriageState) -> TriageState:
    verdict, cost, spec = _run_tier(state, "fast")
    return {"fast": verdict, "cost_usd": state.get("cost_usd", 0) + cost,
            "model_path": [*state.get("model_path", []), spec]}


def node_strong(state: TriageState) -> TriageState:
    verdict, cost, spec = _run_tier(state, "strong", first_pass=state["fast"])
    return {"strong": verdict, "escalated": True, "cost_usd": state.get("cost_usd", 0) + cost,
            "model_path": [*state.get("model_path", []), spec]}


def should_escalate(state: TriageState) -> str:
    fast = state["fast"]
    reasons = []
    if fast["verdict"] == "needs_review":
        reasons.append("fast tier returned needs_review")
    if fast["confidence"] < settings.TRIAGE_ESCALATION_CONFIDENCE:
        reasons.append(f"confidence {fast['confidence']:.2f} below threshold")
    if state["alert"]["severity"] >= settings.TRIAGE_ESCALATION_SEVERITY and fast["verdict"] != "true_positive":
        reasons.append("critical severity not confirmed malicious")
    if not reasons:
        return "finalize"
    prompt_chars = len(build_user_prompt(state["alert"], state.get("enrichments", []), fast,
                                         precedents=state.get("precedents", []))) + len(SYSTEM)
    projected = state.get("cost_usd", 0) + router.estimate_cost("strong", prompt_chars, 800)
    if projected > settings.TRIAGE_MAX_COST_USD:
        return "finalize"  # over budget: finalize rails will hold risky verdicts for humans
    return "strong_triage"


def node_finalize(state: TriageState) -> TriageState:
    final = dict(state.get("strong") or state["fast"])
    # Safety rail: never auto-close a critical alert as FP without the strong tier agreeing.
    if (state["alert"]["severity"] >= settings.TRIAGE_ESCALATION_SEVERITY
            and final["verdict"] == "false_positive" and not state.get("escalated")):
        final["verdict"] = "needs_review"
        final["summary"] = "Critical alert held for human review. " + final["summary"]
    return {"final": final}


def build_graph():
    g = StateGraph(TriageState)
    g.add_node("extract_iocs", node_extract)
    g.add_node("enrich", node_enrich)
    g.add_node("recall", node_recall)
    g.add_node("fast_triage", node_fast)
    g.add_node("strong_triage", node_strong)
    g.add_node("finalize", node_finalize)
    g.set_entry_point("extract_iocs")
    g.add_edge("extract_iocs", "enrich")
    g.add_edge("enrich", "recall")
    g.add_edge("recall", "fast_triage")
    g.add_conditional_edges("fast_triage", should_escalate,
                            {"strong_triage": "strong_triage", "finalize": "finalize"})
    g.add_edge("strong_triage", "finalize")
    g.add_edge("finalize", END)
    return g.compile()


GRAPH = build_graph()
