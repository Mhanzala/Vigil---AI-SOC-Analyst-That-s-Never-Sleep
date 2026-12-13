# Vigil — AI SOC Analyst

Automated first-line triage of security alerts. Alerts come in from a SIEM/EDR webhook. Vigil pulls out indicators, enriches them with threat intel, and has a cheap model triage every alert. Only uncertain or critical alerts go to a stronger model. Every model call is logged with its cost.

## Pipeline (LangGraph)

```
POST /api/alerts/ingest ──► Celery: triage_alert
  extract_iocs ─► enrich (VirusTotal · AbuseIPDB · GreyNoise, Redis-cached)
              ─► fast_triage ─┬─ confident ───────────────────────► finalize
                              └─ unsure / critical, within budget ─► strong_triage ─► finalize
```

Escalation rules (all set in `.env`):
- the fast tier returns `needs_review`, or its confidence is below `TRIAGE_ESCALATION_CONFIDENCE`
- severity ≥ `TRIAGE_ESCALATION_SEVERITY` and not confirmed malicious
- **and** the projected cost stays under `TRIAGE_MAX_COST_USD`

Safety rails:
- Alert content is fenced as untrusted data, because log content can be written by an attacker to try prompt injection.
- Unparseable model output becomes `needs_review`.
- A critical alert is never auto-closed as a false positive unless the strong tier has agreed.

## Run

```bash
cp .env.example .env          # add API keys; mock models work with no keys
docker compose up --build
curl -X POST localhost:8000/api/alerts/ingest \
  -H "Authorization: Bearer change-me-long-random-string" -H "Content-Type: application/json" \
  -d '{"source":"wazuh","external_id":"42","title":"Outbound to 185.220.101.4","severity":3}'
curl -H "Authorization: Bearer ..." localhost:8000/api/alerts/1
```

Real models: set `LLM_FAST_MODEL=anthropic:<model>` / `LLM_STRONG_MODEL=...` (or `openai:`), and put current prices in `LLM_PRICING_JSON` so the cost ledger is accurate.

## Tests

![CI](https://github.com/Mhanzala/Vigil---AI-SOC-Analyst-That-s-Never-Sleep/actions/workflows/ci.yml/badge.svg)

```bash
pip install -r requirements.txt && pytest
```

The tests run fully offline using a mock model and fake intel provider. They cover routing, escalation, the budget cap, the critical-alert rail, dedupe, and the 1–2¢ blended-cost target.

## Layout

| App | Role |
|---|---|
| `alerts` | Models, ingest/list/detail API, Celery task, admin |
| `enrichment` | IOC extraction (refanging, private-IP filtering), intel providers |
| `llm` | Provider abstraction, tier router, `LLMCall` cost ledger |
| `triage` | Prompts, verdict parsing, LangGraph graph, persistence |

## Next

1. pgvector embeddings of triaged alerts to retrieve similar past verdicts (few-shot memory + analyst feedback loop)
2. Analyst feedback endpoint (agree/override) feeding accuracy metrics
3. Sigma rule context injected into prompts
4. Connectors: Wazuh, Microsoft Sentinel, Elastic
5. Dashboard (queue, verdict mix, cost per alert, escalation rate)
6. Multi-tenant orgs + API keys per tenant
