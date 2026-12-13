"""Extract indicators of compromise from alert text and raw payloads."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_SHA1 = re.compile(r"\b[a-f0-9]{40}\b", re.I)
_MD5 = re.compile(r"\b[a-f0-9]{32}\b", re.I)

# Things that look like domains but are almost always noise in logs.
_DOMAIN_NOISE_TLDS = {"exe", "dll", "log", "txt", "json", "ps1", "bat", "local", "internal", "lan"}
_DOMAIN_ALLOW = {"microsoft.com", "windows.com", "windowsupdate.com", "google.com", "apple.com"}

MAX_IOCS = 25  # cap enrichment cost per alert


@dataclass(frozen=True)
class IOC:
    type: str
    value: str


def refang(text: str) -> str:
    return (
        text.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".")
        .replace("[:]", ":").replace("[://]", "://")
    )


def _flatten(obj, out: list[str]) -> None:
    if isinstance(obj, dict):
        for v in obj.values():
            _flatten(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _flatten(v, out)
    elif obj is not None:
        out.append(str(obj))


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


def extract_iocs(*texts: str, raw: dict | None = None) -> list[IOC]:
    parts = [t for t in texts if t]
    if raw:
        _flatten(raw, parts)
    blob = refang("\n".join(parts))

    found: dict[tuple[str, str], IOC] = {}

    def add(t: str, v: str):
        key = (t, v.lower())
        if key not in found and len(found) < MAX_IOCS:
            found[key] = IOC(t, v.lower() if t != "url" else v)

    urls = _URL.findall(blob)
    for u in urls:
        add("url", u.rstrip(".,);]"))
    for h in _SHA256.findall(blob):
        add("sha256", h)
    blob_no256 = _SHA256.sub(" ", blob)
    for h in _SHA1.findall(blob_no256):
        add("sha1", h)
    for h in _MD5.findall(_SHA1.sub(" ", blob_no256)):
        add("md5", h)
    for ip in _IPV4.findall(blob):
        if _is_public_ip(ip):
            add("ip", ip)
    for d in _DOMAIN.findall(_URL.sub(" ", blob)):
        d = d.lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld.isdigit() or tld in _DOMAIN_NOISE_TLDS:
            continue
        if any(d == a or d.endswith("." + a) for a in _DOMAIN_ALLOW):
            continue
        add("domain", d)
    return list(found.values())
