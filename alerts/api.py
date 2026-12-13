from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404
from rest_framework import generics, status
from rest_framework.response import Response
from rest_framework.views import APIView

from .metrics import compute_metrics
from .models import Alert, AnalystFeedback
from .serializers import AlertIngestSerializer, AlertSerializer, FeedbackSerializer
from .tasks import triage_alert


class AlertIngestView(APIView):
    """POST an alert from a SIEM/EDR. Dedupes on (source, external_id) and queues triage."""

    def post(self, request):
        ser = AlertIngestSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = ser.validated_data
        try:
            with transaction.atomic():
                alert = Alert.objects.create(**data)
        except IntegrityError:
            existing = Alert.objects.get(source=data["source"], external_id=data["external_id"])
            return Response(
                {"id": existing.id, "status": existing.status, "duplicate": True},
                status=status.HTTP_200_OK,
            )
        transaction.on_commit(lambda: triage_alert.delay(alert.id))
        return Response({"id": alert.id, "status": alert.status}, status=status.HTTP_202_ACCEPTED)


class AlertListView(generics.ListAPIView):
    serializer_class = AlertSerializer

    def get_queryset(self):
        qs = Alert.objects.select_related("triage").prefetch_related("enrichments")
        if s := self.request.query_params.get("status"):
            qs = qs.filter(status=s)
        if v := self.request.query_params.get("verdict"):
            qs = qs.filter(triage__verdict=v)
        return qs


class AlertDetailView(generics.RetrieveAPIView):
    serializer_class = AlertSerializer
    queryset = Alert.objects.select_related("triage", "feedback").prefetch_related("enrichments")


class AlertFeedbackView(APIView):
    """Analyst confirms or overrides Vigil's verdict. Confirmed verdicts become precedents."""

    def post(self, request, pk):
        from memory.store import confirm

        alert = get_object_or_404(Alert.objects.select_related("triage"), pk=pk)
        triage = getattr(alert, "triage", None)
        if triage is None:
            return Response({"detail": "Alert has not been triaged yet."},
                            status=status.HTTP_409_CONFLICT)
        ser = FeedbackSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        verdict = ser.validated_data["verdict"]
        if verdict == "needs_review":
            return Response({"verdict": ["Analyst feedback must be a final verdict."]},
                            status=status.HTTP_400_BAD_REQUEST)
        with transaction.atomic():
            fb, created = AnalystFeedback.objects.update_or_create(
                alert=alert,
                defaults=dict(
                    verdict=verdict,
                    analyst=ser.validated_data["analyst"],
                    note=ser.validated_data.get("note", ""),
                    model_verdict=triage.verdict,
                    agreed=(verdict == triage.verdict),
                ),
            )
            confirm(alert, verdict)
        return Response(FeedbackSerializer(fb).data,
                        status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


class MetricsView(APIView):
    def get(self, request):
        return Response(compute_metrics())
