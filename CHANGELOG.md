# Changelog

All notable changes to Vigil are recorded here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-13

### Added
- Sigma rule library (`detection` app) with `import_sigma` for single files or whole rule trees.
- MITRE ATT&CK catalogue: offline built-in table plus `import_attack` for the full STIX bundle.
- `rule_context` step in the triage graph: rule intent, known false positives and ATT&CK mapping go into the prompt.
- Five original sample Sigma rules, loaded automatically on start.
- `top_attack_techniques` in the metrics API.

### Changed
- `mitre_techniques` on triage results now holds `{id, name, tactics}` objects.
- A rule's level can raise an alert's effective severity; it is recorded on the triage result.
- Technique IDs the model invents are dropped once the full ATT&CK catalogue is loaded.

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
