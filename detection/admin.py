from django.contrib import admin

from .models import AttackTechnique, SigmaRule


@admin.register(SigmaRule)
class SigmaRuleAdmin(admin.ModelAdmin):
    list_display = ["title", "level", "status", "techniques", "updated_at"]
    list_filter = ["level", "status"]
    search_fields = ["title", "rule_id", "description"]


@admin.register(AttackTechnique)
class AttackTechniqueAdmin(admin.ModelAdmin):
    list_display = ["id", "name", "tactics", "is_subtechnique", "deprecated"]
    search_fields = ["id", "name"]
    list_filter = ["is_subtechnique", "deprecated"]
