"""Tier routing + cost ledger. Callers ask for a tier, never a vendor."""
from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal

from django.conf import settings

from .models import LLMCall
from .providers import PROVIDERS, LLMResponse, cost_usd, price_for

TIERS = {"fast": "LLM_FAST_MODEL", "strong": "LLM_STRONG_MODEL"}


@dataclass
class RoutedResponse(LLMResponse):
    spec: str
    tier: str
    cost_usd: float


def spec_for(tier: str) -> str:
    return getattr(settings, TIERS[tier])


def estimate_cost(tier: str, prompt_chars: int, max_tokens: int) -> float:
    pin, pout = price_for(spec_for(tier))
    return (prompt_chars / 4 * pin + max_tokens * pout) / 1_000_000


def complete(tier: str, system: str, user: str, *, alert_id: int | None = None,
             max_tokens: int = 800) -> RoutedResponse:
    spec = spec_for(tier)
    provider_name, _, model = spec.partition(":")
    provider = PROVIDERS[provider_name](model)
    started = time.monotonic()
    ok = True
    try:
        resp = provider.complete(system, user, max_tokens=max_tokens)
    except Exception:
        ok = False
        raise
    finally:
        latency = int((time.monotonic() - started) * 1000)
        if not ok:
            LLMCall.objects.create(alert_id=alert_id, tier=tier, provider=provider_name,
                                   model=model, latency_ms=latency, ok=False)
    c = cost_usd(spec, resp.input_tokens, resp.output_tokens)
    LLMCall.objects.create(
        alert_id=alert_id, tier=tier, provider=provider_name, model=model,
        input_tokens=resp.input_tokens, output_tokens=resp.output_tokens,
        cost_usd=Decimal(str(round(c, 6))), latency_ms=latency,
    )
    return RoutedResponse(resp.text, resp.input_tokens, resp.output_tokens, spec, tier, c)
