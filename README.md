# Vigil — AI SOC Analyst

Automated first-line triage of security alerts. Alerts come in from a SIEM/EDR webhook. Vigil pulls out indicators, enriches them with threat intel, and has a cheap model triage every alert. Only uncertain or critical alerts go to a stronger model. Every model call is logged with its cost.

## Pipeline (LangGraph)

```
POST /api/alerts/ingest ──► Celery: triage_alert
  rule_context (Sigma rule + MITRE ATT&CK) ─►
  extract_iocs ─► enrich (VirusTotal · AbuseIPDB · GreyNoise, Redis-cached)
              ─► recall (pgvector: analyst-confirmed similar alerts)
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

## Detection rules and MITRE ATT&CK

Vigil matches each alert to the Sigma rule that fired (by Sigma `id`, then by title) and gives the
model three things from it: the rule's intent, its documented false positives, and its ATT&CK mapping.
"Is this the backup agent the rule warns about, or a real attacker?" is exactly the question an analyst asks.

- A rule's `level` can **raise** an alert's effective severity (a `critical` rule forces escalation),
  but it never lowers it.
- Verdicts carry ATT&CK techniques: the rule's techniques first, then any extra ones the model gives.
  Once the full ATT&CK catalogue is imported, technique IDs the model invents are dropped.
- `GET /api/metrics` lists the most common techniques among confirmed malicious alerts.

```bash
# Five sample rules load automatically on start. To load the full SigmaHQ library:
git clone --depth 1 https://github.com/SigmaHQ/sigma
docker compose exec web python manage.py import_sigma sigma/rules
# Full ATT&CK catalogue (enterprise-attack.json from github.com/mitre/cti):
docker compose exec web python manage.py import_attack enterprise-attack.json
```

## Learning from analysts

Analysts confirm or override each verdict with `POST /api/alerts/<id>/feedback`
(`{"verdict": "false_positive", "analyst": "name", "note": "..."}`). The verdicts they confirm become
**precedents**. When a similar alert arrives later, Vigil finds the closest confirmed cases (by cosine
similarity, using an HNSW index in pgvector) and shows them to the model. A repeat of a known-benign
alert is then settled by the cheap tier, with no escalation.

- Only analyst-confirmed verdicts are recalled. Vigil never learns from its own unreviewed guesses.
- Volatile values (IPs, hashes, URLs, long numbers) are masked before embedding, so "same behaviour,
  different IP" still counts as a match.
- Fresh malicious threat intel always overrides a benign precedent.

`GET /api/metrics` returns agreement rate, **missed threats** (real attacks Vigil called benign),
false alarms, escalation rate, auto-closable rate and average cost per alert.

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
| `memory` | Alert embeddings, pgvector store, precedent recall |
| `detection` | Sigma rule library, ATT&CK catalogue, importers |

## Next

1. ~~pgvector memory + analyst feedback loop~~ (v0.2.0)
2. ~~Sigma rule context + ATT&CK mapping~~ (v0.3.0)
3. Connectors: Wazuh, Microsoft Sentinel, Elastic
4. Dashboard (queue, verdict mix, cost per alert, escalation rate)
5. Multi-tenant orgs + API keys per tenant
