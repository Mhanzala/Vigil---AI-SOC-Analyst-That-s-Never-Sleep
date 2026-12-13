# Vigil development log

One entry per working session: what was built, why, and what was learned.

## 2026-12-13: MVP core (v0.1.0)

**Built:** the end-to-end triage pipeline: ingest → IOC extraction → threat-intel enrichment → fast-tier LLM verdict → conditional escalation to a strong tier → stored verdict with full cost trail.

**Key decisions:**
- *Tiered models:* most alerts are routine, so a cheap model handles them and only uncertain or critical alerts reach the expensive one. This is how Vigil targets a blended cost of 1–2¢ per alert.
- *Alert text is untrusted:* attackers can write into logs, so alert content is fenced and the model is told never to follow instructions inside it.
- *Fail safe, not silent:* unparseable output becomes `needs_review`, and critical alerts are never auto-closed as false positives without the strong tier agreeing.

**Next:** pgvector memory of past verdicts and an analyst feedback loop.
