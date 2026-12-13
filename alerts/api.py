from django.db import IntegrityError, transaction
from rest_framework import generics, status
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Alert
from .serializers import AlertIngestSerializer, AlertSerializer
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
    queryset = Alert.objects.select_related("triage").prefetch_related("enrichments")
