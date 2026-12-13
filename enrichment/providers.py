"""Threat-intel providers. Each returns a normalised EnrichmentResult or None if not applicable."""
from __future__ import annotations

import base64
import hashlib
import logging
from dataclasses import dataclass, field

import httpx
from django.conf import settings
from django.core.cache import cache

from .iocs import IOC

log = logging.getLogger(__name__)


@dataclass
class EnrichmentResult:
    provider: str
    ioc: IOC
    malicious_score: float | None  # 0..1, None = unknown
    summary: str
    data: dict = field(default_factory=dict)


class Provider:
    name = "base"
    supports: set[str] = set()

    def api_key(self) -> str:
        return ""

    def enabled(self) -> bool:
        return bool(self.api_key())

    def lookup(self, ioc: IOC, client: httpx.Client) -> EnrichmentResult | None:
        raise NotImplementedError

    def enrich(self, ioc: IOC, client: httpx.Client) -> EnrichmentResult | None:
        if ioc.type not in self.supports or not self.enabled():
            return None
        key = "enr:" + hashlib.sha1(f"{self.name}|{ioc.type}|{ioc.value}".encode()).hexdigest()
        cached = cache.get(key)
        if cached is not None:
            return cached or None  # {} cached = known miss
        try:
            res = self.lookup(ioc, client)
        except httpx.HTTPError as e:
            log.warning("%s lookup failed for %s: %s", self.name, ioc.value, e)
            return None  # don't cache transient failures
        cache.set(key, res or {}, settings.ENRICHMENT_CACHE_SECONDS)
        return res


class VirusTotal(Provider):
    name = "virustotal"
    supports = {"ip", "domain", "url", "sha256", "sha1", "md5"}
    base = "https://www.virustotal.com/api/v3"

    def api_key(self):
        return settings.VIRUSTOTAL_API_KEY

    def lookup(self, ioc, client):
        if ioc.type == "ip":
            path = f"/ip_addresses/{ioc.value}"
        elif ioc.type == "domain":
            path = f"/domains/{ioc.value}"
        elif ioc.type == "url":
            vid = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
            path = f"/urls/{vid}"
        else:
            path = f"/files/{ioc.value}"
        r = client.get(self.base + path, headers={"x-apikey": self.api_key()})
        if r.status_code == 404:
            return EnrichmentResult(self.name, ioc, None, "Not seen by VirusTotal")
        r.raise_for_status()
        stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
        mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        score = min(1.0, (mal + 0.5 * sus) / total * 4)  # 25% engines flagging ≈ certain
        return EnrichmentResult(
            self.name, ioc, round(score, 3),
            f"VT: {mal} malicious, {sus} suspicious of {total} engines", {"stats": stats},
        )


class AbuseIPDB(Provider):
    name = "abuseipdb"
    supports = {"ip"}

    def api_key(self):
        return settings.ABUSEIPDB_API_KEY

    def lookup(self, ioc, client):
        r = client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ioc.value, "maxAgeInDays": 90},
            headers={"Key": self.api_key(), "Accept": "application/json"},
        )
        r.raise_for_status()
        d = r.json()["data"]
        conf = d.get("abuseConfidenceScore", 0)
        keep = {k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "countryCode",
                                      "isp", "usageType", "isTor", "lastReportedAt")}
        return EnrichmentResult(
            self.name, ioc, conf / 100,
            f"AbuseIPDB: confidence {conf}%, {d.get('totalReports', 0)} reports, "
            f"{d.get('isp') or 'unknown ISP'} ({d.get('countryCode') or '??'})",
            keep,
        )


class GreyNoise(Provider):
    name = "greynoise"
    supports = {"ip"}

    def api_key(self):
        return settings.GREYNOISE_API_KEY

    def lookup(self, ioc, client):
        r = client.get(
            f"https://api.greynoise.io/v3/community/{ioc.value}",
            headers={"key": self.api_key(), "Accept": "application/json"},
        )
        if r.status_code == 404:
            return EnrichmentResult(self.name, ioc, None, "GreyNoise: not observed scanning the internet")
        r.raise_for_status()
        d = r.json()
        cls = d.get("classification", "unknown")
        if d.get("riot"):
            score, label = 0.0, f"known benign service ({d.get('name')})"
        else:
            score = {"malicious": 0.85, "benign": 0.0}.get(cls)
            label = f"{cls} internet noise" if d.get("noise") else cls
        return EnrichmentResult(self.name, ioc, score, f"GreyNoise: {label}", d)


PROVIDERS: list[Provider] = [VirusTotal(), AbuseIPDB(), GreyNoise()]


def enrich_iocs(iocs: list[IOC], providers: list[Provider] | None = None) -> list[EnrichmentResult]:
    providers = providers if providers is not None else PROVIDERS
    out: list[EnrichmentResult] = []
    with httpx.Client(timeout=settings.ENRICHMENT_TIMEOUT_SECONDS) as client:
        for ioc in iocs:
            for p in providers:
                if (res := p.enrich(ioc, client)) is not None:
                    out.append(res)
    return out
