import os

os.environ.setdefault("VIGIL_LOCMEM_CACHE", "1")
os.environ.setdefault("CELERY_TASK_ALWAYS_EAGER", "1")

import pytest  # noqa: E402

from enrichment import providers as ep  # noqa: E402
from enrichment.iocs import IOC  # noqa: E402


class FakeIntel(ep.Provider):
    """Offline stand-in for VT/AbuseIPDB/GreyNoise."""

    name = "fakeintel"
    supports = {"ip", "domain", "url", "sha256", "md5", "sha1"}
    table = {
        "185.220.101.4": 0.95,   # known bad
        "8.8.8.8": 0.0,          # clean
        "203.0.113.50": 0.4,     # grey zone (documentation range is not global, see test)
        "evil-update.xyz": 0.9,
        "45.83.64.1": 0.4,       # grey zone
    }

    def enabled(self):
        return True

    def lookup(self, ioc: IOC, client):
        score = self.table.get(ioc.value)
        return ep.EnrichmentResult(self.name, ioc, score, f"fake score {score}")


@pytest.fixture(autouse=True)
def offline_intel(monkeypatch, settings):
    settings.LLM_FAST_MODEL = "mock:fast"
    settings.LLM_STRONG_MODEL = "mock:strong"
    settings.TRIAGE_MAX_COST_USD = 0.05
    settings.CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
    from config.celery import app

    app.conf.task_always_eager = True
    monkeypatch.setattr(ep, "PROVIDERS", [FakeIntel()])
    from django.core.cache import cache

    cache.clear()
