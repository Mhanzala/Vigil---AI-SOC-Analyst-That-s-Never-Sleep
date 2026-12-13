"""Write and search alert memories. pgvector on Postgres; brute-force cosine elsewhere."""
from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings
from django.db import connection

from .embeddings import alert_text, cosine, embed
from .models import AlertMemory


@dataclass
class Precedent:
    alert_id: int
    title: str
    verdict: str
    similarity: float


def _vec_literal(v: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in v) + "]"


def _pg() -> bool:
    return connection.vendor == "postgresql"


def remember(alert, model_verdict: str = "") -> AlertMemory:
    text = alert_text(alert)
    vec = embed(text)
    mem, _ = AlertMemory.objects.update_or_create(
        alert=alert, defaults={"text": text, "embedding": vec, "model_verdict": model_verdict}
    )
    if _pg():
        with connection.cursor() as c:
            c.execute("UPDATE memory_alertmemory SET embedding_vec = %s::vector WHERE id = %s",
                      [_vec_literal(vec), mem.id])
    return mem


def confirm(alert, verdict: str) -> None:
    mem = getattr(alert, "memory", None) or remember(alert)
    mem.confirmed_verdict = verdict
    mem.save(update_fields=["confirmed_verdict", "updated_at"])


def recall(alert, k: int | None = None, min_similarity: float | None = None) -> list[Precedent]:
    """Most similar *analyst-confirmed* past alerts, excluding this one."""
    k = k or settings.MEMORY_TOP_K
    floor = settings.MEMORY_MIN_SIMILARITY if min_similarity is None else min_similarity
    vec = embed(alert_text(alert))

    if _pg():
        with connection.cursor() as c:
            c.execute(
                """
                SELECT m.alert_id, a.title, m.confirmed_verdict, 1 - (m.embedding_vec <=> %s::vector)
                FROM memory_alertmemory m JOIN alerts_alert a ON a.id = m.alert_id
                WHERE m.confirmed_verdict <> '' AND m.alert_id <> %s AND m.embedding_vec IS NOT NULL
                ORDER BY m.embedding_vec <=> %s::vector
                LIMIT %s
                """,
                [_vec_literal(vec), alert.id or 0, _vec_literal(vec), k],
            )
            rows = c.fetchall()
        hits = [Precedent(r[0], r[1], r[2], float(r[3])) for r in rows]
    else:
        qs = (AlertMemory.objects.exclude(confirmed_verdict="").exclude(alert_id=alert.id)
              .select_related("alert").order_by("-updated_at")[: settings.MEMORY_SCAN_LIMIT])
        hits = sorted(
            (Precedent(m.alert_id, m.alert.title, m.confirmed_verdict, cosine(vec, m.embedding))
             for m in qs),
            key=lambda p: p.similarity, reverse=True,
        )[:k]
    return [h for h in hits if h.similarity >= floor]
