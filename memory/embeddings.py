"""Embeddings for alert similarity. Fixed dimension so the pgvector column never changes."""
from __future__ import annotations

import hashlib
import math
import re

import httpx
from django.conf import settings

_TOKEN = re.compile(r"[a-z0-9_\-\.\\/]{2,}")
# Volatile values are replaced with placeholders so "same behaviour, different IP" still matches.
_VOLATILE = [
    (re.compile(r"\b[a-f0-9]{32,64}\b", re.I), " HASH "),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), " IPADDR "),
    (re.compile(r"\bhttps?://\S+", re.I), " URL "),
    (re.compile(r"\b\d{3,}\b"), " NUM "),
]


def alert_text(alert) -> str:
    """Canonical text for an alert: stable fields first, volatile values masked."""
    text = f"{alert.source} {alert.rule_id} {alert.title} {alert.description}"
    for pat, repl in _VOLATILE:
        text = pat.sub(repl, text)
    return " ".join(text.lower().split())[:4000]


def _normalise(v: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def hash_embed(text: str, dim: int) -> list[float]:
    """Free, offline feature-hashing embedder (unigrams + bigrams). Good enough for
    near-duplicate alert matching; swap for a semantic model via EMBEDDING_MODEL."""
    toks = _TOKEN.findall(text.lower())
    feats = toks + [f"{a}|{b}" for a, b in zip(toks, toks[1:])]
    v = [0.0] * dim
    for f in feats:
        h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "big")
        v[h % dim] += 1.0 if (h >> 63) & 1 else -1.0
    return _normalise(v)


def openai_embed(text: str, model: str, dim: int) -> list[float]:
    r = httpx.post(
        "https://api.openai.com/v1/embeddings",
        headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
        json={"model": model, "input": text, "dimensions": dim},
        timeout=30,
    )
    r.raise_for_status()
    return _normalise(r.json()["data"][0]["embedding"])


def embed(text: str) -> list[float]:
    spec = settings.EMBEDDING_MODEL
    dim = settings.EMBEDDING_DIM
    if spec == "hash":
        return hash_embed(text, dim)
    provider, _, model = spec.partition(":")
    if provider == "openai":
        return openai_embed(text, model, dim)
    raise ValueError(f"Unknown EMBEDDING_MODEL {spec!r}")


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))  # inputs are unit-normalised
