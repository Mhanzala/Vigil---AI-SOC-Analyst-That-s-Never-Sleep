import logging

from celery import shared_task

from .models import Alert

log = logging.getLogger(__name__)


@shared_task(bind=True, max_retries=2, default_retry_delay=30, acks_late=True)
def triage_alert(self, alert_id: int):
    from triage.service import run_triage  # local import keeps worker start-up light

    alert = Alert.objects.get(pk=alert_id)
    if alert.status == Alert.Status.TRIAGED:
        return {"skipped": True}
    alert.status = Alert.Status.TRIAGING
    alert.save(update_fields=["status", "updated_at"])
    try:
        result = run_triage(alert)
    except Exception as exc:  # noqa: BLE001
        log.exception("Triage failed for alert %s", alert_id)
        if self.request.retries < self.max_retries:
            raise self.retry(exc=exc)
        alert.status = Alert.Status.FAILED
        alert.error = repr(exc)[:2000]
        alert.save(update_fields=["status", "error", "updated_at"])
        raise
    return {"alert": alert_id, "verdict": result.verdict, "cost": str(result.total_cost_usd)}
