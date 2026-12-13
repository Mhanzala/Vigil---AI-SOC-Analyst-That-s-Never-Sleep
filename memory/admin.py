from django.contrib import admin

from .models import AlertMemory


@admin.register(AlertMemory)
class AlertMemoryAdmin(admin.ModelAdmin):
    list_display = ["alert", "model_verdict", "confirmed_verdict", "updated_at"]
    list_filter = ["confirmed_verdict"]
    readonly_fields = ["text", "embedding"]
