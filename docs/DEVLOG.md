# Vigil development log

One entry per working session: what was built, why, and what was learned.

## 2026-12-13: MVP core (v0.1.0)

**Built:** the end-to-end triage pipeline: ingest → IOC extraction → threat-intel enrichment → fast-tier LLM verdict → conditional escalation to a strong tier → stored verdict with full cost trail.

**Key decisions:**
- *Tiered models:* most alerts are routine, so a cheap model handles them and only uncertain or critical alerts reach the expensive one. This is how Vigil targets a blended cost of 1–2¢ per alert.
- *Alert text is untrusted:* attackers can write into logs, so alert content is fenced and the model is told never to follow instructions inside it.
- *Fail safe, not silent:* unparseable output becomes `needs_review`, and critical alerts are never auto-closed as false positives without the strong tier agreeing.

**Next:** pgvector memory of past verdicts and an analyst feedback loop.

## 2026-12-13: Analyst feedback and alert memory (v0.2.0)

**Built:** a feedback loop. Analysts confirm or override verdicts. Confirmed alerts are embedded and stored in pgvector, and similar confirmed cases are recalled as precedents when new alerts arrive.

**Why it matters:** most SOC noise repeats, with the same benign backup job firing the same rule night after night. Once an analyst has closed it once, Vigil should close the next one cheaply and with confidence. In tests, a repeat alert went from fast + strong tier to fast tier alone, at a lower cost.

**Key decisions:**
- *Recall only confirmed verdicts.* If Vigil learned from its own unreviewed outputs, any mistake would reinforce itself. Human-confirmed ground truth is the only thing it learns from.
- *Mask volatile values before embedding.* IPs, hashes and URLs change between instances of the same behaviour, so masking them makes similarity reflect behaviour rather than indicators.
- *Intel beats memory.* A benign precedent can never outweigh fresh evidence of malicious infrastructure.
- *Measure missed threats first.* Agreement rate alone hides the costly error: a real attack closed as benign. The metrics API reports it separately.

**Next:** Sigma rule context in prompts, mapped to MITRE ATT&CK.

## 2026-12-13: Sigma rule context and MITRE ATT&CK mapping (v0.3.0)

**Built:** Vigil now knows which detection rule fired and why. Each alert is matched to its Sigma rule, and the model sees the rule's intent, its documented false positives and its ATT&CK techniques. Every verdict comes out mapped to named techniques and tactics.

**Why it matters:** an analyst's first question is "what was this rule trying to catch, and what usually trips it by accident?" The answer sits in the rule's `falsepositives` field, which a model working only from the alert text cannot see. ATT&CK mapping also turns a stream of verdicts into a picture of the threats a customer actually faces (`top_attack_techniques`).

**Key decisions:**
- *Severity only goes up.* A `critical` rule (e.g. shadow-copy deletion, a ransomware precursor) forces strong-tier review even when the SIEM sent the alert as low severity. Nothing a rule says can lower an alert's priority.
- *Don't trust the model's technique IDs.* LLMs can produce plausible-looking ATT&CK IDs that don't exist. Rule mappings come first, and once the official catalogue is loaded, IDs not in it are discarded.
- *Original sample rules, external libraries by import.* The bundled rules are written for Vigil. The SigmaHQ community library is imported by the user rather than shipped inside a proprietary product.

**Next:** connectors (Wazuh first) so real alerts flow in without hand-written API calls.
