# Changelog

All notable changes to Vigil are recorded here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-13

### Added
- Analyst feedback API (`POST /api/alerts/<id>/feedback`) to confirm or override verdicts.
- Alert memory: embeddings stored in pgvector (HNSW, cosine) with a portable fallback.
- `recall` step in the triage graph: analyst-confirmed similar alerts are given to the model as precedents.
- Metrics API (`GET /api/metrics`): agreement rate, missed threats, false alarms, escalation and cost.
- CI job that runs the full suite on Postgres + pgvector.

### Changed
- Triage results now record which precedents were used.

## [0.1.0] - 2026-12-13

### Added
- Alert ingest API (`POST /api/alerts/ingest`) with bearer-token auth and deduplication.
- IOC extraction (IPs, domains, URLs, hashes) with refanging and private-IP filtering.
- Threat-intel enrichment via VirusTotal, AbuseIPDB and GreyNoise, cached in Redis.
- Model-agnostic LLM layer with fast/strong tier routing and a per-call cost ledger.
- LangGraph triage loop: escalates on low confidence or critical severity, within a per-alert budget.
- Safety rails: prompt-injection fencing, safe fallback on unparseable output, no auto-closing of critical alerts.
- Docker Compose stack (Django, Celery, Redis, Postgres + pgvector).
- Offline test suite and CI on GitHub Actions.
