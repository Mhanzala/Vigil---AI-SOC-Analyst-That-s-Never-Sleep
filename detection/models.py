from django.db import models


class AttackTechnique(models.Model):
    id = models.CharField(primary_key=True, max_length=16)  # T1059 / T1059.001
    name = models.CharField(max_length=255)
    tactics = models.JSONField(default=list)
    is_subtechnique = models.BooleanField(default=False)
    deprecated = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.id} {self.name}"


class SigmaRule(models.Model):
    LEVELS = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

    rule_id = models.CharField(max_length=64, unique=True, help_text="Sigma `id` (UUID)")
    title = models.CharField(max_length=512, db_index=True)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=32, blank=True)
    level = models.CharField(max_length=16, blank=True)
    logsource = models.JSONField(default=dict)
    tags = models.JSONField(default=list)
    techniques = models.JSONField(default=list, help_text="ATT&CK technique IDs from tags")
    tactics = models.JSONField(default=list, help_text="ATT&CK tactics from tags")
    falsepositives = models.JSONField(default=list)
    references = models.JSONField(default=list)
    source_path = models.CharField(max_length=1024, blank=True)
    raw = models.TextField()
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def severity(self) -> int | None:
        return self.LEVELS.get(self.level)

    def __str__(self):
        return self.title
