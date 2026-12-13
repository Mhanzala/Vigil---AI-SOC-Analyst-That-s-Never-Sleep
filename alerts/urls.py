from django.urls import path

from .api import AlertDetailView, AlertIngestView, AlertListView

urlpatterns = [
    path("alerts/ingest", AlertIngestView.as_view(), name="alert-ingest"),
    path("alerts", AlertListView.as_view(), name="alert-list"),
    path("alerts/<int:pk>", AlertDetailView.as_view(), name="alert-detail"),
]
