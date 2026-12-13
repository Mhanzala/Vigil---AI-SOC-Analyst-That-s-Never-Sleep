from django.contrib import admin

from .models import Alert, Enrichment, TriageResult


class EnrichmentInline(admin.TabularInline):
    model = Enrichment
    extra = 0
    readonly_fields = ["ioc_type", "ioc_value", "provider", "malicious_score", "data"]


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ["id", "source", "title", "severity", "status", "verdict", "created_at"]
    list_filter = ["status", "source", "severity", "triage__verdict"]
    search_fields = ["title", "external_id", "rule_id"]
    inlines = [EnrichmentInline]

    @admin.display(description="Verdict")
    def verdict(self, obj):
        return getattr(getattr(obj, "triage", None), "verdict", "-")


@admin.register(TriageResult)
class TriageAdmin(admin.ModelAdmin):
    list_display = ["alert", "verdict", "confidence", "priority", "escalated", "total_cost_usd"]
    list_filter = ["verdict", "escalated"]
