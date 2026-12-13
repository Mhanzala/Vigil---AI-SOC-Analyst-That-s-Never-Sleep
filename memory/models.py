from django.db import models


class AlertMemory(models.Model):
    """One embedding per triaged alert.

    `embedding` (JSON) is the portable copy. On Postgres a migration also adds an
    `embedding_vec vector(N)` column with an HNSW index, kept in sync by memory.store.
    Only analyst-confirmed memories are used as precedents, so the model never learns
    from its own unreviewed guesses.
    """

    alert = models.OneToOneField("alerts.Alert", on_delete=models.CASCADE, related_name="memory")
    text = models.TextField()
    embedding = models.JSONField()
    model_verdict = models.CharField(max_length=32, blank=True)
    confirmed_verdict = models.CharField(max_length=32, blank=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)
