"""Model-agnostic LLM layer. Add a provider by subclassing LLMProvider and registering it."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

import httpx
from django.conf import settings


@dataclass
class LLMResponse:
    text: str
    input_tokens: int
    output_tokens: int


class LLMProvider:
    name = "base"

    def __init__(self, model: str):
        self.model = model

    def complete(self, system: str, user: str, max_tokens: int = 800) -> LLMResponse:
        raise NotImplementedError


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def complete(self, system, user, max_tokens=800):
        r = httpx.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": settings.ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": self.model,
                "max_tokens": max_tokens,
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
            timeout=60,
        )
        r.raise_for_status()
        d = r.json()
        text = "".join(b.get("text", "") for b in d["content"] if b.get("type") == "text")
        u = d.get("usage", {})
        return LLMResponse(text, u.get("input_tokens", 0), u.get("output_tokens", 0))


class OpenAIProvider(LLMProvider):
    name = "openai"

    def complete(self, system, user, max_tokens=800):
        r = httpx.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
            json={
                "model": self.model,
                "max_tokens": max_tokens,
                "temperature": 0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            },
            timeout=60,
        )
        r.raise_for_status()
        d = r.json()
        u = d.get("usage", {})
        return LLMResponse(
            d["choices"][0]["message"]["content"],
            u.get("prompt_tokens", 0),
            u.get("completion_tokens", 0),
        )


class MockProvider(LLMProvider):
    """Deterministic offline model for tests and demos.

    Reads the `MAX_INTEL_SCORE:` line the triage prompt includes. The `fast` model is
    deliberately unsure in the grey zone so the escalation path gets exercised.
    """

    name = "mock"

    def complete(self, system, user, max_tokens=800):
        m = re.search(r"MAX_INTEL_SCORE:\s*([0-9.]+|none)", user)
        score = None if not m or m.group(1) == "none" else float(m.group(1))
        strong = self.model != "fast"
        prec = re.search(r"TOP_PRECEDENT:\s*(\w+)\s+([0-9.]+)", user)
        if score is not None and score >= 0.7:
            out = dict(verdict="true_positive", confidence=0.92, priority=4,
                       summary="Indicator is flagged malicious by threat intel.")
        elif prec and float(prec.group(2)) >= 0.9:
            out = dict(verdict=prec.group(1), confidence=0.9, priority=2,
                       summary="Matches an analyst-confirmed precedent.")
        elif score is not None and score <= 0.1:
            out = dict(verdict="false_positive", confidence=0.86, priority=1,
                       summary="Indicators are clean or known-benign.")
        elif strong:
            out = dict(verdict="benign_positive", confidence=0.78, priority=2,
                       summary="Activity is real but consistent with benign behaviour.")
        else:
            out = dict(verdict="needs_review", confidence=0.45, priority=3,
                       summary="Insufficient evidence for a confident verdict.")
        rt = re.search(r"RULE_TECHNIQUES:([^\n]*)", user)
        out.update(reasoning=f"[mock:{self.model}] score={score}",
                   recommended_actions=["Review source host activity"],
                   mitre_techniques=rt.group(1).split() if rt else [])
        text = json.dumps(out)
        return LLMResponse(text, len(system + user) // 4, len(text) // 4)


PROVIDERS: dict[str, type[LLMProvider]] = {
    p.name: p for p in (AnthropicProvider, OpenAIProvider, MockProvider)
}


# ---- Pricing (USD per 1M tokens) -----------------------------------------
# Prices change: set real figures for the models you use via LLM_PRICING_JSON, e.g.
#   LLM_PRICING_JSON='{"anthropic:my-fast-model": [in_price, out_price], ...}'
_DEFAULT_PRICING = {"mock:fast": (0.25, 1.25), "mock:strong": (3.0, 15.0)}
_FALLBACK = (float(os.getenv("LLM_DEFAULT_PRICE_IN", "3")), float(os.getenv("LLM_DEFAULT_PRICE_OUT", "15")))


def price_for(spec: str) -> tuple[float, float]:
    table = dict(_DEFAULT_PRICING)
    if raw := os.getenv("LLM_PRICING_JSON"):
        table.update({k: tuple(v) for k, v in json.loads(raw).items()})
    return table.get(spec, _FALLBACK)


def cost_usd(spec: str, input_tokens: int, output_tokens: int) -> float:
    pin, pout = price_for(spec)
    return (input_tokens * pin + output_tokens * pout) / 1_000_000
