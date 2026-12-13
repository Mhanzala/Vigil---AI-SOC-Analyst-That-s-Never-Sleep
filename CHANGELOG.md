# Changelog

All notable changes to Vigil are recorded here. Versions follow [Semantic Versioning](https://semver.org/).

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
