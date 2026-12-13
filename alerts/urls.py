from django.urls import path

from .api import AlertDetailView, AlertFeedbackView, AlertIngestView, AlertListView, MetricsView

urlpatterns = [
    path("alerts/ingest", AlertIngestView.as_view(), name="alert-ingest"),
    path("alerts", AlertListView.as_view(), name="alert-list"),
    path("alerts/<int:pk>", AlertDetailView.as_view(), name="alert-detail"),
    path("alerts/<int:pk>/feedback", AlertFeedbackView.as_view(), name="alert-feedback"),
    path("metrics", MetricsView.as_view(), name="metrics"),
]
