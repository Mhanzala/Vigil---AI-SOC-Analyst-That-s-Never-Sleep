from django.db import models


class Alert(models.Model):
    class Status(models.TextChoices):
        NEW = "new"
        TRIAGING = "triaging"
        TRIAGED = "triaged"
        FAILED = "failed"

    source = models.CharField(max_length=64, help_text="e.g. wazuh, sentinel, elastic, sigma")
    external_id = models.CharField(max_length=255)
    title = models.CharField(max_length=512)
    description = models.TextField(blank=True)
    severity = models.PositiveSmallIntegerField(default=3, help_text="1 (info) to 5 (critical)")
    rule_id = models.CharField(max_length=255, blank=True, help_text="Sigma / vendor rule id")
    raw = models.JSONField(default=dict)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.NEW)
    error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["source", "external_id"], name="uniq_alert_source_ext")
        ]
        indexes = [models.Index(fields=["status", "created_at"])]
        ordering = ["-created_at"]

    def __str__(self):
        return f"[{self.source}] {self.title}"


class Enrichment(models.Model):
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name="enrichments")
    ioc_type = models.CharField(max_length=16)  # ip, domain, url, sha256, md5, sha1
    ioc_value = models.CharField(max_length=2048)
    provider = models.CharField(max_length=32)
    malicious_score = models.FloatField(null=True, help_text="Normalised 0-1, None if unknown")
    data = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)


class TriageResult(models.Model):
    class Verdict(models.TextChoices):
        TRUE_POSITIVE = "true_positive"
        BENIGN_POSITIVE = "benign_positive"
        FALSE_POSITIVE = "false_positive"
        NEEDS_REVIEW = "needs_review"

    alert = models.OneToOneField(Alert, on_delete=models.CASCADE, related_name="triage")
    verdict = models.CharField(max_length=32, choices=Verdict.choices)
    confidence = models.FloatField()
    priority = models.PositiveSmallIntegerField(default=3, help_text="1 (low) to 5 (urgent)")
    summary = models.TextField()
    reasoning = models.TextField(blank=True)
    recommended_actions = models.JSONField(default=list)
    mitre_techniques = models.JSONField(default=list, help_text='[{"id","name","tactics"}]')
    escalated = models.BooleanField(default=False, help_text="Strong tier was used")
    model_path = models.JSONField(default=list, help_text="Models consulted, in order")
    total_cost_usd = models.DecimalField(max_digits=10, decimal_places=6, default=0)
    precedents = models.JSONField(default=list, help_text="Similar confirmed alerts shown to the model")
    sigma_rule = models.ForeignKey("detection.SigmaRule", null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="triage_results")
    effective_severity = models.PositiveSmallIntegerField(null=True, blank=True,
                                                          help_text="After rule-level adjustment")
    created_at = models.DateTimeField(auto_now_add=True)


class AnalystFeedback(models.Model):
    """A human analyst's final call on an alert. Ground truth for accuracy and memory."""

    alert = models.OneToOneField(Alert, on_delete=models.CASCADE, related_name="feedback")
    verdict = models.CharField(max_length=32, choices=TriageResult.Verdict.choices)
    model_verdict = models.CharField(max_length=32, help_text="Vigil's verdict at feedback time")
    agreed = models.BooleanField()
    analyst = models.CharField(max_length=128)
    note = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
