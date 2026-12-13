from rest_framework import serializers

from .models import Alert, AnalystFeedback, Enrichment, TriageResult


class FeedbackSerializer(serializers.ModelSerializer):
    class Meta:
        model = AnalystFeedback
        fields = ["verdict", "analyst", "note", "model_verdict", "agreed", "created_at", "updated_at"]
        read_only_fields = ["model_verdict", "agreed", "created_at", "updated_at"]


class AlertIngestSerializer(serializers.Serializer):
    source = serializers.CharField(max_length=64)
    external_id = serializers.CharField(max_length=255)
    title = serializers.CharField(max_length=512)
    description = serializers.CharField(required=False, allow_blank=True, default="")
    severity = serializers.IntegerField(min_value=1, max_value=5, default=3)
    rule_id = serializers.CharField(required=False, allow_blank=True, default="")
    raw = serializers.DictField(required=False, default=dict)


class EnrichmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Enrichment
        fields = ["ioc_type", "ioc_value", "provider", "malicious_score", "data"]


class TriageSerializer(serializers.ModelSerializer):
    class Meta:
        model = TriageResult
        exclude = ["id", "alert"]


class AlertSerializer(serializers.ModelSerializer):
    triage = TriageSerializer(read_only=True)
    enrichments = EnrichmentSerializer(many=True, read_only=True)
    feedback = FeedbackSerializer(read_only=True)

    class Meta:
        model = Alert
        fields = [
            "id", "source", "external_id", "title", "description", "severity", "rule_id",
            "status", "error", "created_at", "triage", "enrichments", "feedback",
        ]
